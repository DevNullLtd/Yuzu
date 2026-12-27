"""Native reports of a Meson gateway test run, and the text Common Test hides.

Used by scripts/test_gateway.py. Two jobs:

  * `fresh_report_dir`: one directory per Meson entry under meson-logs/, so the
    Common Test HTML tree and the EUnit surefire XML of a run are kept locally
    without two parallel entries sharing gateway/_build/test.
  * `ct_failure_details`: `ct:log` output goes only to Common Test's per-case
    HTML page, never to the console, so Meson's testlog.txt lacked it. For each
    failed case this returns that page as plain text.

Diagnostics only: nothing here may change a run's verdict.
"""
import html
import re
import shutil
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
