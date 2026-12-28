"""Native reports of a Meson gateway test run, and the text Common Test hides.

Used by scripts/test_gateway.py and scripts/integration-test.sh. Four jobs:

  * `fresh_report_dir`: one directory per Meson entry under meson-logs/, so the
    Common Test HTML tree and the EUnit surefire XML of a run are kept locally
    without two parallel entries sharing gateway/_build/test.
  * `ct_failure_details`: `ct:log` output goes only to Common Test's per-case
    HTML page, never to the console, so Meson's testlog.txt lacked it. For each
    failed case this returns that page as plain text.
  * `write_case_log`: every EUnit and Common Test case, in the format CI's case
    history imports (scripts/test/ci_case_history.py).
  * `drop_private_keys`: suites write generated private keys into Common Test's
    priv_dir, which lies inside the report tree that is kept. The scale suite
    keeps its results and node logs there too, so only key files go.

Diagnostics only: nothing here may change a run's verdict.
"""
import html
import os
import re
import shutil
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# Per case and per run, so one chatty case cannot bury the rest of testlog.txt.
MAX_CASE_LINES = 200
MAX_CASES = 25


def fresh_report_dir(log_dir, label):
    """An empty `<log_dir>/gateway-<label>`. Removes only that directory."""
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", label)
    path = Path(log_dir) / f"gateway-{slug}"
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)
    return path.resolve()


def drop_private_keys(report_dir):
    """Delete each PEM private key in a Common Test priv_dir (always named log_private)."""
    for private in Path(report_dir).rglob("log_private"):
        for path in sorted(private.rglob("*")):
            try:
                if (path.is_file() and not path.is_symlink() and path.stat().st_size < 1 << 20
                        and b"PRIVATE KEY-----" in path.read_bytes()):
                    path.unlink()
            except OSError as exc:
                print(f"[gateway_test_artifacts] private key check failed: {path}: {exc}", file=sys.stderr)


def _failed_cases(suite_log):
    """(case, html file name) of every failed case in a CT suite.log."""
    case = logfile = None
    for line in suite_log.read_text(encoding="utf-8", errors="replace").splitlines():
        key, _, value = line.partition(" ")
        value = value.strip()
        if key == "=case":
            case, logfile = value, None
        elif key == "=logfile":
            logfile = value
        elif key == "=result" and value.startswith("failed") and case and logfile:
            yield case, logfile


def _page_text(page):
    text = page.read_text(encoding="utf-8", errors="replace")
    text = re.sub(r"(?is)<(script|style|head)\b.*?</\1>", "", text)
    text = html.unescape(re.sub(r"<[^>]+>", "", text)).replace("\U0001f517", "")
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    footer = next((i for i, line in enumerate(lines) if line.startswith("Test run history")), len(lines))
    # Everything above "Started at" is the case's config and directory listing.
    start = next((i for i, line in enumerate(lines) if line.startswith("=== Started at")), 0)
    return lines[start:footer]


def ct_failure_details(report_dir):
    """Plain-text Common Test page of each failed case under report_dir."""
    out = []
    shown = total = 0
    for suite_log in sorted(Path(report_dir).glob("ct_run.*/*.logs/run.*/suite.log")):
        for case, logfile in _failed_cases(suite_log):
            total += 1
            if shown == MAX_CASES:
                continue
            shown += 1
            page = suite_log.parent / logfile
            out.append(f"---- {case} ({page})")
            try:
                lines = _page_text(page)
            except OSError as exc:
                lines = [f"(could not read the page: {exc})"]
            out += [f"  {line}" for line in lines[:MAX_CASE_LINES]]
            if len(lines) > MAX_CASE_LINES:
                out.append(f"  ... {len(lines) - MAX_CASE_LINES} more lines in the page")
    if total > shown:
        out.append(f"---- {total - shown} more failed cases: open {report_dir}/index.html")
    return "\n".join(out)


def _eunit_cases(report_dir):
    for path in sorted(Path(report_dir).glob("TEST-*.xml")):
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError:
            yield f"(unreadable report {path.name})", "incomplete", 0.0
            continue
        for case in root.iter("testcase"):
            # "mod:53 -limits_test_/0-fun-18- (text)": the line and the fun's number change
            # with unrelated edits, so neither is part of the name.
            name = re.sub(r"^(\w+):\d+ ", r"\1 ", " ".join(case.get("name", "").split()))
            name = re.sub(r"-(\w+)/(\d+)-fun-\d+-", r"\1", name)
            # EUnit has no skip of its own: surefire's <skipped> is a cancelled test (it timed
            # out, or its setup failed), and such a run fails.
            status = ("failure" if case.find("failure") is not None or case.find("error") is not None
                      else "incomplete" if case.find("skipped") is not None else "success")
            yield name, status, float(case.get("time") or 0)


def _ct_cases(report_dir):
    for path in sorted(Path(report_dir).glob("ct_run.*/*.logs/run.*/suite.log")):
        name = result = value_was = None
        # The extra "=case" flushes the last case.
        for line in [*path.read_text(encoding="utf-8", errors="replace").splitlines(), "=case"]:
            key, _, value = line.partition(" ")
            value = value.strip()
            if key == "=case":
                # No "=elapsed": it was cut off, lacks what its suite requires, or never ran because its group's or suite's init or
                # an earlier case of its sequence failed, and that has a failed row of its own.
                if name:
                    yield name, result or "incomplete", 0.0
                name, result = value, None
            elif key == "=result":
                value_was = value
                result = ("success" if value.startswith("ok") else "failure"
                          if value.startswith(("failed", "auto_skipped: {require_failed")) else "skipped")
            elif key == "=elapsed" and name and result:
                secs = float(value.rstrip("s") or 0)
                if value_was.startswith("auto_skipped"):
                    result = "failure"  # it did start: its init_per_testcase crashed or timed out
                elif value_was.startswith("failed: timeout"):
                    secs /= 1000  # Common Test prints a timetrap's milliseconds as seconds
                # init_per_suite and friends are not cases, unless one is what went wrong.
                if result != "success" or not re.search(r":(init|end)_per_\w+$", name):
                    yield name, result, secs
                name = None


def write_case_log(report_dir, suite, entry, cut_short=False):
    """Write this run's cases into $YUZU_TEST_CASE_LOG_DIR; a no-op when it is unset. `cut_short`:
    the run was killed or EUnit cancelled tests, some of which no report names."""
    out_dir = os.environ.get("YUZU_TEST_CASE_LOG_DIR")
    if not out_dir or suite not in ("eunit", "ct"):
        return
    def esc(text):
        return text.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")
    lines = [f"#yuzu-cases\t1\tgateway_{suite}\t\t{esc(entry)}"]
    for name, status, secs in (_eunit_cases if suite == "eunit" else _ct_cases)(report_dir):
        lines.append(f"E\t{status}\t{round(secs * 1000)}\t{esc(name)}")
    if cut_short:
        lines.append("E\tincomplete\t0\t(run cut short: some tests have no result)")
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", entry)
    (Path(out_dir) / f"{slug}-{os.getpid()}.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
