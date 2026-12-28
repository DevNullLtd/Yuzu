#!/usr/bin/env python3
"""#10620 drift guard: the YuzuGuardianFixWritesStalled alert must read the gauge the server exports.

`promtool test rules` feeds a rule a hand-typed series name, so a server-side rename of
`yuzu_fleet_guardian_fix_writes_stalled` (or of the `yuzu.guardian_fix_writes_stalled` heartbeat tag
it is derived from) leaves every promtool case green while the alert can never fire (the #2553
"parses but cannot fire" class). The C++ pin test binds the agent's emitter to the server table but
cannot see the alert, the runbook anchor or the docs. This gate does, by source text only (no build):

  1. The agent's heartbeat header still names the tag `yuzu.guardian_fix_writes_stalled`.
  2. kGuardianHealthMetrics has a row for that tag; its gauge name is G.
  3. docs/prometheus/yuzu-alerts.yml has the alert `YuzuGuardianFixWritesStalled`, its `expr` names G
     as a whole identifier, it carries NO `for:` (Ruling 139: the first nonzero is the trigger; a
     `for:` shorter than the [5m] window holds nothing and a longer one drops short stalls), has
     severity warning, and a `runbook_url` whose anchor is `a-fix-write-that-does-not-finish`.
  4. The runbook heading that anchor names still exists in docs/user-manual/guaranteed-state.md.
  5. docs/user-manual/metrics.md names the alert, and docs/prometheus's promtool file has at least
     MIN_CASES cases that name it (what each catches is recorded in that file's comments).

Usage:
  python3 -I tests/test_guardian_fix_writes_stalled_alert_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TAG = "yuzu.guardian_fix_writes_stalled"
ALERT = "YuzuGuardianFixWritesStalled"
ANCHOR = "a-fix-write-that-does-not-finish"
HEADING = "#### A fix write that does not finish"
MIN_CASES = 8

FILES = {
    "heartbeat": "agents/core/src/guardian_health_heartbeat.hpp",
    "table": "server/core/src/guardian_health_fleet_tags.hpp",
    "alerts": "docs/prometheus/yuzu-alerts.yml",
    "promtool": "tests/prometheus/yuzu-alerts.test.yml",
    "metrics": "docs/user-manual/metrics.md",
    "runbook": "docs/user-manual/guaranteed-state.md",
}


def load() -> dict:
    return {k: (ROOT / v).read_text(encoding="utf-8") for k, v in FILES.items()}


def strip_cpp_line_comments(src: str) -> str:
    return "\n".join(re.sub(r"//.*$", "", ln) for ln in src.splitlines())


def alert_block(yml: str) -> str:
    """The alert's own text (comment lines dropped), from its `- alert:` line to the next
    non-comment line indented no deeper than that dash."""
    lines = yml.splitlines()
    for i, ln in enumerate(lines):
        m = re.match(r"^(\s*)- alert:\s*" + ALERT + r"\s*$", ln)
        if not m:
            continue
        indent = len(m.group(1))
        body = []
        for nxt in lines[i + 1:]:
            if nxt.strip() and not nxt.lstrip().startswith("#") and len(nxt) - len(nxt.lstrip()) <= indent:
                break
            if not nxt.lstrip().startswith("#"):
                body.append(nxt)
        return "\n".join(body)
    return ""


def table_gauge(table: str):
    m = re.search(r'\{\s*"' + re.escape(TAG) + r'"\s*,\s*"(yuzu_fleet_[a-z0-9_]+)"\s*,', strip_cpp_line_comments(table))
    return m.group(1) if m else None


def problems(f: dict) -> list:
    out = []
    if '"' + TAG + '"' not in strip_cpp_line_comments(f["heartbeat"]):
        out.append(f"{FILES['heartbeat']}: the heartbeat tag literal {TAG} is gone")
    gauge = table_gauge(f["table"])
    if gauge is None:
        out.append(f"{FILES['table']}: no kGuardianHealthMetrics row for {TAG}")
    block = alert_block(f["alerts"])
    if not block:
        out.append(f"{FILES['alerts']}: alert {ALERT} not found")
    else:
        m = re.search(r"\n\s*expr:(.*?)(?=\n\s*(?:for|labels|annotations|keep_firing_for):)", "\n" + block, re.S)
        expr = m.group(1) if m else ""
        if gauge and not re.search(r"(?<![A-Za-z0-9_])" + re.escape(gauge) + r"(?![A-Za-z0-9_])", expr):
            out.append(f"alert {ALERT} expr does not name the exported gauge {gauge}")
        if re.search(r"\n\s*for:", "\n" + block):
            out.append(f"alert {ALERT} has a `for:` (Ruling 139: no hold; see the rule comment)")
        if not re.search(r"\n\s*severity:\s*warning\s*\n", "\n" + block + "\n"):
            out.append(f"alert {ALERT} is not severity warning")
        r = re.search(r'runbook_url:\s*"([^"]+)"', block)
        if not r or not r.group(1).endswith("#" + ANCHOR):
            out.append(f"alert {ALERT} runbook_url does not end in #{ANCHOR}")
    if HEADING not in f["runbook"]:
        out.append(f"{FILES['runbook']}: heading '{HEADING}' (the runbook anchor) is gone")
    if ALERT not in f["metrics"]:
        out.append(f"{FILES['metrics']}: does not name {ALERT}")
    cases = [c for c in re.split(r"(?m)^(?=  - interval:)", f["promtool"]) if ALERT in c and "input_series" in c]
    if len(cases) < MIN_CASES:
        out.append(f"{FILES['promtool']}: {len(cases)} cases name {ALERT}, need at least {MIN_CASES}")
    return out


class Gate(unittest.TestCase):
    def mutated(self, key, fn):
        f = load()
        f[key] = fn(f[key])
        return problems(f)

    def test_no_drift(self):
        self.assertEqual(problems(load()), [])

    def test_self_check_gauge_rename_in_table(self):
        p = self.mutated("table", lambda s: s.replace("yuzu_fleet_guardian_fix_writes_stalled", "yuzu_fleet_guardian_fix_writes_stuck"))
        self.assertTrue(any("does not name the exported gauge" in x for x in p), p)

    def test_self_check_tag_row_removed(self):
        p = self.mutated("table", lambda s: s.replace('"' + TAG + '"', '"yuzu.guardian_fix_other"'))
        self.assertTrue(any("no kGuardianHealthMetrics row" in x for x in p), p)

    def test_self_check_heartbeat_tag_renamed(self):
        p = self.mutated("heartbeat", lambda s: s.replace('"' + TAG + '"', '"yuzu.guardian_fix_other"'))
        self.assertTrue(any("heartbeat tag literal" in x for x in p), p)

    def test_self_check_alert_expr_typo(self):
        def typo(s):
            i = s.index("- alert: " + ALERT)
            j = s.index("yuzu_fleet_guardian_fix_writes_stalled", i)
            return s[:j] + "yuzu_fleet_guardian_fix_writes_stalle" + s[j + len("yuzu_fleet_guardian_fix_writes_stalled"):]
        self.assertTrue(any("does not name" in x for x in self.mutated("alerts", typo)))

    def test_self_check_for_added(self):
        def add(s):
            i = s.index("- alert: " + ALERT)
            j = s.index("        labels:", i)
            return s[:j] + "        for: 5m\n" + s[j:]
        self.assertTrue(any("has a `for:`" in x for x in self.mutated("alerts", add)))

    def test_self_check_alert_deleted(self):
        self.assertTrue(any("not found" in x for x in self.mutated("alerts", lambda s: s.replace("- alert: " + ALERT, "- alert: Other"))))

    def test_self_check_runbook_heading_renamed(self):
        self.assertTrue(any("anchor" in x for x in self.mutated("runbook", lambda s: s.replace(HEADING, "#### Renamed"))))

    def test_self_check_metrics_row_missing(self):
        self.assertTrue(any("metrics.md" in x for x in self.mutated("metrics", lambda s: s.replace(ALERT, "X"))))

    def test_self_check_promtool_cases_deleted(self):
        self.assertTrue(any("cases name" in x for x in self.mutated("promtool", lambda s: s.replace(ALERT, "Y"))))


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=1)
