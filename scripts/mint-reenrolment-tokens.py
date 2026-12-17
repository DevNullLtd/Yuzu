#!/usr/bin/env python3
"""Mint one single-use enrollment token per agent id, for agents that `enforce` refuses.

  export YUZU_TOKEN=...            # API token of an administrator (never on the command line)
  scripts/mint-reenrolment-tokens.py --url https://yuzu.example:8443 --ids ids.txt --out tokens.tsv

ids.txt: one agent id per line (docs/user-manual/upgrading.md, "Recovering locked-out agents", steps
1 and 2: only ids that you checked are your own devices). tokens.tsv is created with mode 0600 and
never overwritten (on Windows the mode does not protect it: use a private folder); each line is `<agent id><TAB><token>`. Any of these tokens can enrol ANY id, so
keep the file as secret as a password, delete it afterwards and revoke the tokens you did not use.
Nothing secret is printed.
"""
import argparse
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

BATCH = 1000  # the route takes up to 10000; a smaller batch loses less when a request fails
# One path segment and one TSV field: no whitespace, quote or separator.
ID = re.compile(r"[A-Za-z0-9._:@-]{1,256}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the administrator's token to another address."""

    def redirect_request(self, *args, **kwargs):
        return None


def read_ids(path):
    with open(path, encoding="utf-8") as f:
        ids = list(dict.fromkeys(line.strip() for line in f if line.strip()))
    bad = [i for i in ids if not ID.fullmatch(i)]
    if bad:
        raise SystemExit(f"{path}: {len(bad)} line(s) are not an agent id, first: {bad[0]!r}")
    if not ids:
        raise SystemExit(f"{path}: no agent id")
    return ids


def mint(opener, url, token, count, label, ttl_hours):
    """Returns (tokens, error). The server can mint some tokens and then fail: it returns those."""
    req = urllib.request.Request(
        url + "/api/settings/enrollment-tokens/batch",
        data=json.dumps({"label": label, "count": count, "max_uses": 1,
                         "ttl_hours": ttl_hours}).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    error = None
    try:
        with opener.open(req, timeout=120) as r:
            body = r.read()
    except urllib.error.HTTPError as e:
        body, error = e.read(), f"HTTP {e.code}"
    except OSError as e:
        return [], f"no answer ({e}); tokens may exist: revoke those labelled {label}-*"
    try:
        tokens = json.loads(body).get("tokens", [])
    except (ValueError, AttributeError):
        return [], error or "the answer is not JSON"
    if not isinstance(tokens, list) or not all(isinstance(t, str) and t for t in tokens):
        return [], error or "the answer has no token list"
    if error is None and len(tokens) != count:
        error = f"asked for {count} tokens, got {len(tokens)}"
    return tokens[:count], error


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True, help="the server's web address")
    ap.add_argument("--ids", required=True, help="file with one agent id per line")
    ap.add_argument("--out", required=True, help="file to create: <agent id><TAB><token>")
    ap.add_argument("--ttl-hours", type=int, default=24, help="1 to 168, default 24")
    ap.add_argument("--label", default="reenrol", help="token label prefix, to find them again")
    ap.add_argument("--ca", help="PEM file of the CA that issued the server's web certificate")
    a = ap.parse_args(argv)
    token = os.environ.get("YUZU_TOKEN", "").strip()
    # http.client would put a value that it refuses, such as one with a line break, in its error text.
    if not re.fullmatch(r"[!-~]+", token):
        raise SystemExit("set YUZU_TOKEN to an administrator's API token (printable ASCII, no spaces)")
    if not 1 <= a.ttl_hours <= 168:
        raise SystemExit("--ttl-hours must be 1 to 168")
    u = urllib.parse.urlsplit(a.url)
    if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1")):
        raise SystemExit("--url must be https:// (http:// only to this machine): the token is sent to it")
    if not u.hostname or u.username is not None or u.path not in ("", "/") or u.query or u.fragment:
        raise SystemExit("--url must be only scheme, host and port, such as https://yuzu.example:8443")
    # Connect to exactly what was checked above, never to another reading of the same text.
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    base = f"{u.scheme}://{host}" + (f":{u.port}" if u.port else "")
    ids = read_ids(a.ids)
    handlers = [NoRedirect,
                urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=a.ca))]
    if u.scheme == "http":
        # http_proxy would send the token in clear text to another machine (https uses CONNECT).
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    # O_EXCL: never overwrite tokens that were minted before, never follow a planted link.
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    done = 0
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        while done < len(ids):
            part = ids[done:done + BATCH]
            tokens, error = mint(opener, base, token, len(part), a.label, a.ttl_hours)
            for agent, t in zip(part, tokens):
                out.write(f"{agent}\t{t}\n")
            out.flush()
            os.fsync(out.fileno())
            done += len(tokens)
            if error:
                print(f"stopped: {error}. {done} of {len(ids)} ids have a token in {a.out}; run again "
                      f"with the other ids and another --out", file=sys.stderr)
                return 1
    print(f"{done} single-use tokens, valid {a.ttl_hours} h, written to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
