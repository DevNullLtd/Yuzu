#!/usr/bin/env python3
"""Pin: every legacy `/events` htmx SSE consumer stops on the server's `stream-closed` frame (#7815).

The legacy GET /events stream ends with a final `event: stream-closed` frame when the server closes
it because the caller's access is gone (credential revoked, authority changed, store unavailable).
The 30 minute lifetime end is a different event, `stream-renew`, which no markup may name: the
client must reconnect after it. The htmx SSE
extension (static_js_bundle.cpp, `ensureEventSource`) retries a closed EventSource forever, backing
off to once a minute, UNLESS the element that carries `sse-connect` also carries
`sse-close="<event>"` and that event arrives: it then calls `source.close()`. So every server-rendered
element with `sse-connect="/events"` must carry `sse-close="stream-closed"` in the same tag.

This scans the product UI sources (`server/core/src/*.cpp`) for the markup and fails on a tag that
has the first attribute without the second. It also requires at least the three known sites, so a
rename of the attribute cannot turn the gate into a no-op. Unit tests pin the rendered pages
(test_dashboard_ui.cpp, test_groups_page.cpp, test_settings_page_ui.cpp); this catches a new page.

WHAT THIS DOES NOT PROVE: markup assembled at runtime from pieces (a JS `setAttribute('sse-connect',
...)` call, as the dashboard heartbeat watchdog does, re-arms an element that already carries the
attribute in its static tag), or a `/events` URL built with a query string.

Usage: python3 -I tests/test_legacy_events_sse_close_lexical.py
Self-test: python3 -I tests/test_legacy_events_sse_close_lexical.py --selftest
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "server" / "core" / "src"

CONNECT = re.compile(r"""sse-connect\s*=\s*["']/events["']""")
CLOSE = re.compile(r"""sse-close\s*=\s*["']stream-closed["']""")
RENEW = re.compile(r"""sse-close\s*=\s*["']stream-renew["']""")
MIN_SITES = 3  # dashboard_ui.cpp, groups_ui.cpp, settings_ui.cpp


def tag_around(text: str, at: int) -> str:
    """The opening tag that contains offset `at`: from the last `<` before it to the next `>`."""
    start = text.rfind("<", 0, at)
    end = text.find(">", at)
    if start < 0 or end < 0:
        return text[at:at + 200]
    return text[start:end + 1]


def scan(files: dict):
    """(sites, failures) over {name: text}."""
    sites, fails = 0, []
    for name, text in sorted(files.items()):
        for m in CONNECT.finditer(text):
            sites += 1
            if not CLOSE.search(tag_around(text, m.start())):
                line = text.count("\n", 0, m.start()) + 1
                fails.append('%s:%d: sse-connect="/events" without sse-close="stream-closed" in the same tag'
                             % (name, line))
    for name, text in sorted(files.items()):
        if RENEW.search(text):
            fails.append('%s: sse-close="stream-renew" would stop the client at the 30 minute lifetime '
                         'renewal; only stream-closed may stop it' % name)
    return sites, fails


def load():
    return {p.name: p.read_text(encoding="utf-8", errors="replace") for p in SRC.glob("*_ui.cpp")}


def check(files: dict):
    sites, fails = scan(files)
    if sites < MIN_SITES:
        fails.append("found %d sse-connect=\"/events\" sites, expected at least %d (did the markup move?)"
                     % (sites, MIN_SITES))
    return fails


def selftest():
    ok = '<div hx-ext="sse" sse-connect="/events" sse-close="stream-closed">'
    multi = '<div\n hx-ext="sse"\n sse-connect="/events"\n sse-close="stream-closed">'
    bad = '<div hx-ext="sse" sse-connect="/events">'
    assert scan({"a": ok + multi})[1] == [], "good markup must pass"
    assert len(scan({"a": ok + bad})[1]) == 1, "a tag without sse-close must fail"
    assert len(scan({"a": '<div sse-close="other" sse-connect="/events">'})[1]) == 1, "wrong event must fail"
    assert check({"a": ok}) != [], "fewer than the known sites must fail"
    assert scan({"a": '<div sse-connect="/other">'})[0] == 0, "other URLs are not sites"
    assert len(scan({"a": ok + '<div sse-close="stream-renew">'})[1]) == 1, "naming stream-renew must fail"
    print("selftest ok")
    return 0


def main():
    if "--selftest" in sys.argv:
        return selftest()
    fails = check(load())
    for f in fails:
        print("FAIL:", f)
    if fails:
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
