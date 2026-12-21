#!/usr/bin/env python3
"""Put each built fuzz target's stored corpus where ClusterFuzzLite looks for it.

Why this exists (#10137). ClusterFuzzLite's run_fuzzers finds a corpus by paging
through EVERY artifact in the repository, and its loop never stops on an empty
page. For a target with no stored corpus it can keep requesting pages until the
repository's shared GITHUB_TOKEN API quota is gone, which fails unrelated
workflows (run 50813967458 died at page 4850). Batch mode had a second problem: a failed
download is only logged, so batch fuzzed from seeds and uploaded that small
result as the target's newest corpus.

So the workflows run this script first. It asks for each corpus BY NAME and unpacks it into <workspace>/cifuzz-corpus/<target>. run_fuzzers is
then given a token GitHub refuses at once: its own lookup ends after one
request, and it fuzzes from the files already in that directory.

  --on-error seeds   PR runs. A target whose corpus cannot be fetched is fuzzed
                     from its seeds, with a warning.
  --on-error fail    Batch, coverage and prune runs. Exit 1, so nothing is
                     uploaded over a good corpus.

A target that has NO stored corpus is not an error in either mode: that is a new
target, and its first batch run creates the corpus.

Only artifacts uploaded by this repository's own runs on dev are used.
"""

import argparse
import http.client
import json
import mmap
import os
import re
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

TARGET_NAME = re.compile(r"[A-Za-z0-9_-]+")
FUZZ_ENTRY_POINT = b"LLVMFuzzerTestOneInput"  # how upstream recognises a target
CORPUS_BRANCH = "dev"
MAX_PAGES = 5  # of 100 artifacts with one target's name
MAX_CANDIDATES = 3  # newest first; an older one is used only if a newer is damaged
ATTEMPTS = 3
SOCKET_TIMEOUT = 20  # seconds without any data
TOTAL_TIMEOUT = 120  # seconds for one response, however slowly it arrives
STEP_BUDGET = float(os.environ.get("CFLITE_STEP_BUDGET", "300"))  # seconds for all targets
RETRY_DELAY = float(os.environ.get("CFLITE_RETRY_DELAY", "3"))


class FetchError(Exception):
    """The corpus may exist but could not be fetched."""


class DamagedArtifact(Exception):
    """The artifact was downloaded but does not hold a usable corpus."""


class EmptyArtifact(DamagedArtifact):
    """A sound archive with no files in it."""


class DropAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    """Artifact downloads redirect to blob storage, which must not get the token."""

    def redirect_request(self, *args, **kwargs):
        request = super().redirect_request(*args, **kwargs)
        if request is not None:
            request.remove_header("Authorization")
        return request


OPENER = urllib.request.build_opener(DropAuthOnRedirect)


def annotate(level, message):
    text = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::{level} title=cflite corpus::{text}", flush=True)


def get(url, token, out, give_up_at):
    """Write the response body to `out`, retrying network faults and 5xx."""
    for attempt in range(1, ATTEMPTS + 1):
        if time.monotonic() >= give_up_at:
            raise FetchError(f"the {STEP_BUDGET:.0f}s budget for all corpora is spent")
        out.seek(0)
        out.truncate()
        request = urllib.request.Request(url, headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "cflite-fetch-corpora",
        })
        deadline = min(time.monotonic() + TOTAL_TIMEOUT, give_up_at)
        try:
            with OPENER.open(request, timeout=SOCKET_TIMEOUT) as response:
                expected = response.headers.get("Content-Length")
                while chunk := response.read1(1 << 20):
                    out.write(chunk)
                    if time.monotonic() > deadline:
                        raise TimeoutError("the response took too long")
            if expected is not None and out.tell() != int(expected):
                raise OSError(f"got {out.tell()} of {expected} bytes")
            out.seek(0)
            return
        except urllib.error.HTTPError as error:
            fault = f"HTTP {error.code}"
            error.close()
            if error.code < 500:  # 401, 403 (quota), 404: asking again cannot help
                raise FetchError(fault) from None
        except (OSError, ValueError, http.client.HTTPException) as error:
            fault = f"{type(error).__name__}: {error}"
        if attempt < ATTEMPTS:
            time.sleep(RETRY_DELAY * attempt)
    raise FetchError(f"{fault} ({ATTEMPTS} attempts)")


def find_artifacts(api, repo, token, target, give_up_at):
    """Live corpora of `target` from this repository's dev runs, newest first.

    Empty only once every record of that name has been seen: "none on this page"
    is not "no stored corpus", and batch overwrites on the second.
    """
    seen = 0
    for page in range(1, MAX_PAGES + 1):
        query = urllib.parse.urlencode(
            {"name": f"cifuzz-corpus-{target}", "per_page": 100, "page": page})
        usable = []
        with tempfile.TemporaryFile() as body:
            get(f"{api}/repos/{repo}/actions/artifacts?{query}", token, body, give_up_at)
            try:
                answer = json.load(body)
                total, records = int(answer["total_count"]), answer["artifacts"]
                for artifact in records:
                    run = artifact["workflow_run"] or {}
                    if (not artifact["expired"]
                            and artifact["name"] == f"cifuzz-corpus-{target}"
                            and run.get("head_branch") == CORPUS_BRANCH
                            and run.get("repository_id") is not None
                            and run.get("head_repository_id") == run.get("repository_id")):
                        usable.append((artifact["created_at"], int(artifact["id"])))
                seen += len(records)
            except (ValueError, KeyError, TypeError, AttributeError) as error:
                raise FetchError(f"unexpected artifact list ({type(error).__name__})") from None
        if usable:
            return [artifact_id for _, artifact_id in sorted(usable, reverse=True)]
        if seen >= total:
            return []
        if not records:  # upstream's endless case: the count promises more than there is
            break
    raise FetchError(f"saw {seen} of {total} artifacts of that name and none was usable")


def unpack(archive, target, directory):
    """Unpack the artifact (a zip holding one tar) into `directory`."""
    try:
        with zipfile.ZipFile(archive) as outer, \
                outer.open(f"cifuzz-corpus-{target}.tar") as inner:
            count = 0
            with tarfile.open(fileobj=inner, mode="r|") as tar:
                for member in tar:
                    if member.isdir():
                        continue
                    if not member.isreg():
                        raise DamagedArtifact("unexpected entry type")
                    tar.extract(member, directory, filter="data")
                    count += 1
            while inner.read(1 << 20):  # zipfile checks the CRC only at the end
                pass
    except (zipfile.BadZipFile, tarfile.TarError, KeyError, EOFError, ValueError,
            RuntimeError, zlib.error) as error:
        raise DamagedArtifact(f"{type(error).__name__}: {error}") from None
    if count == 0:
        raise EmptyArtifact("the archive holds no files")
    return count


def fetch(api, repo, token, target, corpora, give_up_at):
    """Return the number of files placed, or None if there is no stored corpus."""
    candidates = find_artifacts(api, repo, token, target, give_up_at)
    if not candidates:
        return None
    tried, only_empty = [], True
    for artifact_id in candidates[:MAX_CANDIDATES]:
        # Unpack beside the destination, then rename: never a partial corpus.
        staging = tempfile.mkdtemp(prefix=".fetch-", dir=corpora)
        try:
            with tempfile.TemporaryFile() as archive:
                get(f"{api}/repos/{repo}/actions/artifacts/{artifact_id}/zip", token, archive,
                    give_up_at)
                count = unpack(archive, target, staging)
            os.chmod(staging, 0o755)
            os.rename(staging, os.path.join(corpora, target))
            return count
        except DamagedArtifact as error:
            tried.append(str(artifact_id))
            only_empty = only_empty and isinstance(error, EmptyArtifact)
            annotate("warning", f"{target}: artifact {artifact_id} is unusable ({error})")
        finally:
            shutil.rmtree(staging, ignore_errors=True)
    if only_empty and len(candidates) <= MAX_CANDIDATES:
        return None  # only empty corpora: nothing to lose, and failing would never end
    raise FetchError(f"the newest stored copies are unusable; delete artifacts {', '.join(tried)} "
                     "to recover, a re-run cannot help")


def built_targets(build_out):
    names = []
    for entry in sorted(os.scandir(build_out), key=lambda item: item.name):
        if not entry.is_file(follow_symlinks=False) or not os.access(entry.path, os.X_OK):
            continue
        if not TARGET_NAME.fullmatch(entry.name) or entry.stat().st_size == 0:
            continue
        with open(entry.path, "rb") as binary, \
                mmap.mmap(binary.fileno(), 0, access=mmap.ACCESS_READ) as content:
            if content.find(FUZZ_ENTRY_POINT) != -1:
                names.append(entry.name)
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--on-error", choices=("seeds", "fail"), required=True)
    strict = parser.parse_args().on_error == "fail"

    workspace = os.environ["GITHUB_WORKSPACE"]
    repo = os.environ["GITHUB_REPOSITORY"]
    token = os.environ["GH_TOKEN"]
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    corpora = os.path.join(workspace, "cifuzz-corpus")

    try:
        targets = built_targets(os.path.join(workspace, "build-out"))
    except OSError as error:
        targets, reason = [], f"could not list the built targets ({error.strerror})"
    else:
        reason = "found no built targets"
    if not targets:
        annotate("error" if strict else "warning", reason)
        return 1 if strict else 0

    os.makedirs(corpora, exist_ok=True)
    failed = []
    give_up_at = time.monotonic() + STEP_BUDGET
    for target in targets:
        try:
            count = fetch(api, repo, token, target, corpora, give_up_at)
        except (FetchError, OSError) as error:
            failed.append(target)
            annotate("error" if strict else "warning",
                     f"{target}: could not fetch the stored corpus ({error})"
                     + ("" if strict else "; fuzzing it from seeds"))
            if strict:
                break
            continue
        if count is None:
            annotate("notice", f"{target}: no stored corpus from dev (new target, or expired); "
                               "fuzzing it from seeds")
        else:
            print(f"{target}: {count} files", flush=True)
    if failed and strict:
        annotate("error", "stopping, so that no corpus or coverage report built "
                          "without the stored corpus replaces a good one. HTTP 403 or 5xx: "
                          "re-run later. See docs/ci-architecture.md, ClusterFuzzLite.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
