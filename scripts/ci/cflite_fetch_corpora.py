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

  --verify-uploads   After the batch run. run_fuzzers only logs a failed corpus
                     upload, so the run would stay green with nothing stored.
                     Exit 1 unless every built target has a corpus uploaded by
                     THIS run; warn when one is under half the size of the
                     copy before it.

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

TARGET_NAME = re.compile(r"[A-Za-z0-9_-]+")
FUZZ_ENTRY_POINT = b"LLVMFuzzerTestOneInput"  # how upstream recognises a target
CORPUS_BRANCH = "dev"
MAX_PAGES = 5  # of 100 artifacts with one target's name
MAX_DAMAGED = 3  # then stop trying older copies
ATTEMPTS = 3
SOCKET_TIMEOUT = 20  # seconds without any data
TOTAL_TIMEOUT = 120  # seconds for one response, however slowly it arrives
RETRY_DELAY = float(os.environ.get("CFLITE_RETRY_DELAY", "3"))


class FetchError(Exception):
    """The corpus may exist but could not be fetched."""


class DamagedArtifact(Exception):
    """The artifact was downloaded but does not hold a usable corpus."""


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
            raise FetchError("the time budget for all corpora is spent")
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
    """Return (live corpora of `target` from this repo's dev runs, newest first;
    whether every artifact of that name was seen and its origin was known)."""
    name = f"cifuzz-corpus-{target}"
    seen, totals, usable, unclear = set(), set(), [], False
    for page in range(1, MAX_PAGES + 1):
        paging = urllib.parse.urlencode({"per_page": 100, "page": page})
        with tempfile.TemporaryFile() as body:
            get(f"{api}/repos/{repo}/actions/artifacts?name={urllib.parse.quote(name)}&{paging}",
                token, body, give_up_at)
            try:
                answer = json.load(body)
                total, records = int(answer["total_count"]), answer["artifacts"]
                totals.add(total)
                for artifact in records:
                    artifact_id, run = int(artifact["id"]), artifact["workflow_run"] or {}
                    if artifact_id in seen:
                        continue
                    seen.add(artifact_id)
                    if artifact["expired"] or artifact["name"] != name:
                        continue
                    if run.get("head_branch") is None or run.get("repository_id") is None:
                        unclear = True  # may be ours: do not use it, do not rule it out
                    elif (run["head_branch"] == CORPUS_BRANCH
                            and run.get("head_repository_id") == run["repository_id"]):
                        usable.append((artifact["created_at"], artifact_id))
                usable.sort(reverse=True)
            except (ValueError, KeyError, TypeError, AttributeError) as error:
                raise FetchError(f"unexpected artifact list ({type(error).__name__})") from None
        if len(seen) >= total or not records:
            break
    # A total that changed between pages means the list moved, so one may be missed.
    return [artifact_id for _, artifact_id in usable], totals == {len(seen)} and not unclear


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
                        raise ValueError("unexpected entry type")
                    tar.extract(member, directory, filter="data")
                    count += 1
            while inner.read(1 << 20):  # zipfile checks the CRC only at the end
                pass
    except OSError:
        raise  # this machine's fault (disk full), not the archive's
    except Exception as error:  # any way at all an archive can be unreadable
        raise DamagedArtifact(f"{type(error).__name__}: {error}") from None
    return count


def fetch(api, repo, token, target, corpora, give_up_at):
    """Return the number of files placed, or None if there is no stored corpus.

    None lets batch upload a corpus grown from seeds, so it needs proof: every
    artifact of that name was seen, and none held a corpus or was damaged.
    """
    candidates, saw_all = find_artifacts(api, repo, token, target, give_up_at)
    damaged = []
    for artifact_id in candidates:
        # Unpack beside the destination, then rename: never a partial corpus.
        staging = tempfile.mkdtemp(prefix=".fetch-", dir=corpora)
        try:
            with tempfile.TemporaryFile() as archive:
                get(f"{api}/repos/{repo}/actions/artifacts/{artifact_id}/zip", token, archive,
                    give_up_at)
                count = unpack(archive, target, staging)
            if count:
                os.chmod(staging, 0o755)
                os.rename(staging, os.path.join(corpora, target))
                return count
            annotate("warning", f"{target}: artifact {artifact_id} is empty")
        except DamagedArtifact as error:
            annotate("warning", f"{target}: artifact {artifact_id} is damaged ({error})")
            damaged.append(str(artifact_id))
            if len(damaged) == MAX_DAMAGED:
                break
        finally:
            shutil.rmtree(staging, ignore_errors=True)
    if damaged:
        raise FetchError(f"no usable copy; a re-run cannot help, delete damaged artifacts "
                         f"{', '.join(damaged)} first")
    if not saw_all:
        raise FetchError("GitHub's artifact list was incomplete or changed while reading it")
    return None


def verify_uploads(api, repo, token, targets, run_id, give_up_at):
    """Return the targets with no corpus uploaded by run `run_id`.

    One named request per target in the usual case: the newest artifacts come
    first, so this run's upload is on the first page.
    """
    missing = []
    for target in targets:
        name = f"cifuzz-corpus-{target}"
        ours, earlier = None, []
        for page in range(1, MAX_PAGES + 1):
            paging = urllib.parse.urlencode({"per_page": 100, "page": page})
            with tempfile.TemporaryFile() as body:
                get(f"{api}/repos/{repo}/actions/artifacts?name={urllib.parse.quote(name)}&{paging}",
                    token, body, give_up_at)
                try:
                    records = json.load(body)["artifacts"]
                    for artifact in records:
                        run = artifact["workflow_run"] or {}
                        if artifact["expired"] or artifact["name"] != name:
                            continue
                        entry = (artifact["created_at"], int(artifact["size_in_bytes"]))
                        if str(run.get("id")) == run_id:
                            ours = max(ours, entry) if ours else entry
                        elif run.get("head_branch") == CORPUS_BRANCH:
                            earlier.append(entry)
                except (ValueError, KeyError, TypeError, AttributeError) as error:
                    raise FetchError(f"unexpected artifact list ({type(error).__name__})") from None
            if ours or not records:
                break
        if ours is None:
            missing.append(target)
            annotate("error", f"{target}: this run uploaded no corpus")
            continue
        print(f"{target}: uploaded {ours[1]} bytes", flush=True)
        if earlier and ours[1] * 2 < max(earlier)[1]:
            annotate("warning", f"{target}: the uploaded corpus is {ours[1]} bytes, under half of "
                                f"the copy before it ({max(earlier)[1]} bytes)")
    return missing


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
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--on-error", choices=("seeds", "fail"))
    mode.add_argument("--verify-uploads", action="store_true")
    args = parser.parse_args()
    strict = args.verify_uploads or args.on_error == "fail"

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

    if args.verify_uploads:
        give_up_at = time.monotonic() + float(os.environ.get("CFLITE_STEP_BUDGET", "300"))
        try:
            missing = verify_uploads(api, repo, token, targets, os.environ["GITHUB_RUN_ID"],
                                     give_up_at)
        except (FetchError, OSError) as error:
            annotate("error", f"could not check the uploaded corpora ({error})")
            return 1
        return 1 if missing else 0

    os.makedirs(corpora, exist_ok=True)
    failed = []
    # 22 corpora took upstream about 80s on 2026-12-13. The jobs that may not go
    # on without them get longer; each has at least 15 minutes to spare.
    budget = float(os.environ.get("CFLITE_STEP_BUDGET", "900" if strict else "300"))
    give_up_at = time.monotonic() + budget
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
                          "without the stored corpus replaces a good one. What "
                          "to do: docs/ci-architecture.md, ClusterFuzzLite.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
