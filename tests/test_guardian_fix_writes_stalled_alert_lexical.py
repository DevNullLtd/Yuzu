#!/usr/bin/env python3
"""#10620 drift guard: the YuzuGuardianFixWritesStalled alert must read the gauge the server exports.

`promtool test rules` feeds a rule a hand-typed series name, so a server-side rename of
`yuzu_fleet_guardian_fix_writes_stalled` (or of the `yuzu.guardian_fix_writes_stalled` heartbeat tag
it is derived from) leaves every promtool case green while the alert can never fire (the #2553
"parses but cannot fire" class). The C++ pin test binds the agent's emitter to the server table but
cannot see the alert, the runbook anchor or the docs. This gate does, by source text only (no build):

  1. The agent's heartbeat header still names the tag `yuzu.guardian_fix_writes_stalled`.
  2. kGuardianHealthMetrics has a row for that tag; its gauge name is G.
  3. docs/prometheus/yuzu-alerts.yml has exactly one alert `YuzuGuardianFixWritesStalled`, in the
     group `yuzu-fleet-spark-rung1`, whose `expr` is exactly `sum by (job) (max_over_time(G[5m])) > 0`
     (so G is named as a whole identifier and the window, aggregation and comparison cannot drift),
     with NO `for:` and NO `keep_firing_for:` (Ruling 139: the first nonzero is the trigger; a `for:`
     shorter than the [5m] window holds nothing and a longer one drops short stalls), severity
     warning, and a `runbook_url` whose anchor is `a-fix-write-that-does-not-finish`.
  4. The runbook heading that anchor names still exists in docs/user-manual/guaranteed-state.md.
  5. No other gauge row of server/core/src/guardian_health_fleet_tags.hpp (every table in the file, not
     only kGuardianHealthMetrics) is named by any rule or annotation (the alert is the one row of the
     family that has one).
  6. docs/user-manual/metrics.md names the alert, and tests/prometheus/yuzu-alerts.test.yml has at
     least MIN_CASES cases named `fix writes stalled - ...` (what each catches is recorded in that
     file's comments).

What this does NOT prove: it pins the text of the rule, not its behaviour. `promtool test rules` is the
semantic gate, and `meson test --suite docs` skips it unless YUZU_TEST_ENABLE_PROMTOOL_DOCKER=1 is set,
so on a developer machine only CI's Prometheus alert-rules check covers semantics.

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
MIN_CASES = 12
GROUP = "yuzu-fleet-spark-rung1"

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
    """C++ source with block and line comments removed (a tag inside a comment is not a tag)."""
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return "\n".join(re.sub(r"//.*$", "", ln) for ln in src.splitlines())


def live_text(chunk: str) -> str:
    return "\n".join(ln for ln in chunk.splitlines() if not ln.lstrip().startswith("#"))


def case_is_real(chunk: str) -> bool:
    """A promtool case for this alert: a `fix writes stalled - ` name line, at least one series
    under input_series, and an assertion block that names ALERT (as `alertname: ALERT` or
    `alertname="ALERT"`), all outside comments."""
    live = live_text(chunk)
    return bool(
        re.search(r"(?m)^    name: fix writes stalled - ", live)
        and re.search(r"(?m)^    input_series:\s*\n\s+- series:", live)
        and re.search(r"(?m)^    (?:alert_rule_test|promql_expr_test):", live)
        and re.search(r"(?m)^[^#\n]*alertname(?::\s*|=\")" + ALERT + r"\b", live)
    )


def case_asserts_firing(chunk: str) -> bool:
    """A case that asserts the alert IS firing: an expected alert (`exp_labels`) or an ALERTS
    sample whose value is 1."""
    live = live_text(chunk)
    return bool(re.search(r"(?m)^\s+exp_labels:", live) or re.search(r"(?m)^\s+value:\s*1\s*$", live))


def other_health_gauges(table: str, gauge) -> list:
    rows = re.findall(r'\{\s*"yuzu\.[a-z0-9_.]+"\s*,\s*"(yuzu_fleet_[a-z0-9_]+)"', strip_cpp_line_comments(table))
    return sorted({g for g in rows if g != gauge})


def alert_blocks(yml: str) -> list:
    """Every alert named ALERT, as (group name, text with comment lines dropped), the text running from
    its `- alert:` line to the next non-comment line indented no deeper than that dash."""
    lines = yml.splitlines()
    found = []
    group = ""
    for i, ln in enumerate(lines):
        g = re.match(r"^\s*- name:\s*(\S+)\s*$", ln)
        if g:
            group = g.group(1)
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
        found.append((group, "\n".join(body)))
    return found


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
    blocks = alert_blocks(f["alerts"])
    if not blocks:
        out.append(f"{FILES['alerts']}: alert {ALERT} not found")
    else:
        if len(blocks) != 1:
            out.append(f"{FILES['alerts']}: {len(blocks)} alerts named {ALERT}, need exactly one")
        group, block = blocks[0]
        if group != GROUP:
            out.append(f"alert {ALERT} is in group '{group}', expected {GROUP}")
        m = re.search(r"\n\s*expr:(.*?)(?=\n\s*(?:\"?for\"?|labels|annotations|\"?keep_firing_for\"?)\s*:)", "\n" + block, re.S)
        expr = re.sub(r"^[|>][+-]?\d*\s*", "", " ".join((m.group(1) if m else "").split()))
        if gauge and not re.search(r"(?<![A-Za-z0-9_])" + re.escape(gauge) + r"(?![A-Za-z0-9_])", expr):
            out.append(f"alert {ALERT} expr does not name the exported gauge {gauge}")
        if gauge and expr != f"sum by (job) (max_over_time({gauge}[5m])) > 0":
            out.append(f"alert {ALERT} expr is not exactly `sum by (job) (max_over_time({gauge}[5m])) > 0`: {expr!r}")
        if re.search(r"\n\s*[\"']?for[\"']?\s*:", "\n" + block):
            out.append(f"alert {ALERT} has a `for:` (Ruling 139: no hold; see the rule comment)")
        if re.search(r"\n\s*[\"']?keep_firing_for[\"']?\s*:", "\n" + block):
            out.append(f"alert {ALERT} has `keep_firing_for:` (it would hold the alert past the window)")
        if not re.search(r"\n\s*severity:\s*warning\s*\n", "\n" + block + "\n"):
            out.append(f"alert {ALERT} is not severity warning")
        r = re.search(r'runbook_url:\s*"([^"]+)"', block)
        if not r or not r.group(1).endswith("#" + ANCHOR):
            out.append(f"alert {ALERT} runbook_url does not end in #{ANCHOR}")
    live_alerts = "\n".join(ln for ln in f["alerts"].splitlines() if not ln.lstrip().startswith("#"))
    for other in other_health_gauges(f["table"], gauge):
        if re.search(r"(?<![A-Za-z0-9_])" + re.escape(other) + r"(?![A-Za-z0-9_])", live_alerts):
            out.append(f"{FILES['alerts']}: a rule or annotation names {other}; ALERT is the one row of the health family with an alert (Ruling 139), another needs its own ruling and a change here")
    visible = re.sub(r"<!--.*?(?:-->|\Z)", "", f["runbook"], flags=re.S)
    if not re.search(r"(?m)^" + re.escape(HEADING) + r"[ \t]*$", visible):
        out.append(f"{FILES['runbook']}: heading '{HEADING}' (the runbook anchor) is gone or has text after it (a suffix changes the anchor)")
    if ALERT not in f["metrics"]:
        out.append(f"{FILES['metrics']}: does not name {ALERT}")
    cases = [c for c in re.split(r"(?m)^(?=  - interval:)", f["promtool"]) if case_is_real(c)]
    if len(cases) < MIN_CASES:
        out.append(f"{FILES['promtool']}: {len(cases)} cases named 'fix writes stalled - ...' that assert on {ALERT}, need at least {MIN_CASES}")
    if not any(case_asserts_firing(c) for c in cases):
        out.append(f"{FILES['promtool']}: no 'fix writes stalled - ...' case asserts that {ALERT} fires")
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
        self.assertTrue(any("cases named" in x for x in self.mutated("promtool", lambda s: s.replace("name: fix writes stalled - ", "name: other - "))))

    def test_self_check_three_cases_deleted(self):
        def drop(s):
            return re.sub(r"(?m)^    name: fix writes stalled - (?:two replicas|a blip|the text)[^\n]*", "    name: other - x", s, count=3)
        self.assertTrue(any("cases named" in x for x in self.mutated("promtool", drop)))

    def test_self_check_for_with_space_and_quotes(self):
        for form in ("        for : 5m\n", '        "for": 5m\n'):
            def add(s, form=form):
                i = s.index("- alert: " + ALERT)
                j = s.index("        labels:", i)
                return s[:j] + form + s[j:]
            self.assertTrue(any("has a `for:`" in x for x in self.mutated("alerts", add)), form)

    def test_self_check_keep_firing_for(self):
        def add(s):
            i = s.index("- alert: " + ALERT)
            j = s.index("        labels:", i)
            return s[:j] + "        keep_firing_for: 10m\n" + s[j:]
        self.assertTrue(any("keep_firing_for" in x for x in self.mutated("alerts", add)))

    def test_self_check_expr_semantics_drift(self):
        for old, new in (("[5m]", "[6m]"), ("sum by (job)", "max by (job)"), ("> 0", ">= 0")):
            def mut(s, old=old, new=new):
                i = s.index("- alert: " + ALERT)
                j = s.index(old, i)
                return s[:j] + new + s[j + len(old):]
            self.assertTrue(any("is not exactly" in x for x in self.mutated("alerts", mut)), old)

    def test_self_check_expr_prefix_and_block_scalars(self):
        def with_expr(first):
            def mut(s):
                i = s.index("- alert: " + ALERT)
                j = s.index("expr: |", i)
                k = s.index("sum by (job)", j)
                return s[:j] + "expr: " + first + s[k:]
            return mut
        for bad in ("-", "+", "\"-", "'"):
            self.assertTrue(any("is not exactly" in x for x in self.mutated("alerts", with_expr(bad))), bad)
        for good in ("|-\n          ", ">\n          ", "|+\n          "):
            self.assertEqual(self.mutated("alerts", with_expr(good)), [], good)

    def test_self_check_heading_with_suffix(self):
        self.assertTrue(any("text after it" in x for x in self.mutated("runbook", lambda s: s.replace(HEADING, HEADING + " (Windows)"))))

    def test_self_check_heading_in_unterminated_comment(self):
        self.assertTrue(any("anchor" in x for x in self.mutated("runbook", lambda s: s.replace(HEADING, "<!--\n" + HEADING))))

    def test_self_check_assertions_for_another_alert(self):
        def other(s):
            return s.replace("alertname: " + ALERT, "alertname: Other").replace('alertname="' + ALERT + '"', 'alertname="Other"')
        self.assertTrue(any("that assert on" in x for x in self.mutated("promtool", other)))

    def test_self_check_alert_named_only_in_a_trailing_comment(self):
        def trailing(s):
            return s.replace("alertname: " + ALERT, "alertname: Other  # alertname: " + ALERT).replace('alertname="' + ALERT + '"', 'alertname="Other"  # alertname="' + ALERT + '"')
        self.assertTrue(any("that assert on" in x for x in self.mutated("promtool", trailing)))

    def test_self_check_no_case_asserts_firing(self):
        def never(s):
            return re.sub(r"(?m)^(\s+)exp_labels:", r"\1exp_other:", re.sub(r"(?m)^(\s+value:\s*)1\s*$", r"\g<1>0", s))
        self.assertTrue(any("asserts that" in x for x in self.mutated("promtool", never)))

    def test_self_check_heading_in_html_comment(self):
        self.assertTrue(any("anchor" in x for x in self.mutated("runbook", lambda s: s.replace(HEADING, "<!-- " + HEADING + " -->"))))

    def test_self_check_tag_in_block_comment(self):
        self.assertTrue(any("heartbeat tag literal" in x for x in self.mutated("heartbeat", lambda s: s.replace('"' + TAG + '"', '/* "' + TAG + '" */'))))

    def test_self_check_vacuous_and_commented_cases(self):
        marker = "name: fix writes stalled - a sustained stall fires at once"

        def vacuous(s):
            i = s.index(marker)
            j = s.index("    input_series:\n", i)
            k = s.index("    promql_expr_test:", j)
            return s[:j] + "    input_series: []\n" + s[k:]

        def commented(s):
            i = s.index(marker)
            j = s.index("    input_series:", i)
            return s[:j] + "    # input_series:" + s[j + len("    input_series:"):]

        self.assertTrue(any("cases named" in x for x in self.mutated("promtool", vacuous)))
        self.assertTrue(any("cases named" in x for x in self.mutated("promtool", commented)))

    def test_self_check_other_health_gauge_gains_an_alert(self):
        def add(s):
            return s.replace("      - alert: " + ALERT, "      - alert: Other\n        expr: yuzu_fleet_guardian_unhealthy_suppressed > 0\n      - alert: " + ALERT, 1)
        self.assertTrue(any("one row of the health family" in x for x in self.mutated("alerts", add)))

    def test_self_check_alert_moved_to_other_group(self):
        def move(s):
            i = s.index("- alert: " + ALERT)
            j = s.rindex("- name: yuzu-fleet-spark-rung1", 0, i)
            return s[:j] + "- name: yuzu-fleet-moved" + s[j + len("- name: yuzu-fleet-spark-rung1"):]
        self.assertTrue(any("expected " + GROUP in x for x in self.mutated("alerts", move)))

    def test_self_check_second_alert_block(self):
        def dup(s):
            i = s.index("      - alert: " + ALERT)
            return s[:i] + "      - alert: " + ALERT + "\n        expr: vector(1)\n" + s[i:]
        self.assertTrue(any("need exactly one" in x for x in self.mutated("alerts", dup)))


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=1)
