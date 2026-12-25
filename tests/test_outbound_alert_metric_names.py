#!/usr/bin/env python3
"""The outbound alerts and docs may name only series the server really exports.

`promtool test rules` cannot know the exporter: it feeds a rule hand-written input series, so
a rule (and its test) that names `yuzu_server_outbound_requests_totall` parses, passes every
case, and can never fire in production. That is the "parses but cannot fire" class (#2553, the
observability conventions' shipped-alert-rules row). This test closes it for the outbound
request engine by comparing against the places the names are defined:

  * exported = every `"yuzu_server_outbound_*"` string literal in
    server/core/src/outbound_*.hpp and outbound_*.cpp
  * the rule file (docs/prometheus/yuzu-alerts.yml), its promtool cases
    (tests/prometheus/yuzu-alerts.test.yml) and the user manual metrics reference
    (docs/user-manual/metrics.md) may name ONLY exported outbound series;
  * the metrics reference must document EVERY exported name;
  * the `yuzu-outbound` rule group must exist, every rule in it must read at least one exported
    series, and every rule in it must have at least one promtool case that names it;
  * a `yuzu_server_leader_*` series that group reads must be one leader_metrics.hpp exports.

Comments count: a name in a comment that is not exported is still a documentation lie. A token
followed by `_` (a prefix such as `yuzu_server_outbound_`) is a prefix, not a name.

Usage:
  python3 -I tests/test_outbound_alert_metric_names.py
  python3 -I tests/test_outbound_alert_metric_names.py --repo-root DIR
"""
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TAG = "test_outbound_alert_metric_names"

SOURCE_DIR = "server/core/src"
LEADER_HPP = "server/core/src/leader_metrics.hpp"
ALERTS = "docs/prometheus/yuzu-alerts.yml"
CASES = "tests/prometheus/yuzu-alerts.test.yml"
DOC = "docs/user-manual/metrics.md"
CONSUMERS = (ALERTS, CASES, DOC)
GROUP = "yuzu-outbound"

_TOKEN = re.compile(r"yuzu_server_outbound_[a-z_]*[a-z]")
_LEADER_TOKEN = re.compile(r"yuzu_server_leader_[a-z_]*[a-z]")
_LITERAL = re.compile(r'"(yuzu_server_outbound_[a-z_]*[a-z])"')
_LEADER_LITERAL = re.compile(r'"(yuzu_server_leader_[a-z_]*[a-z])"')


def tokens(text, pattern=_TOKEN):
    """Every complete metric-name token in `text` (a prefix followed by `_` is not a name)."""
    out = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in pattern.finditer(line):
            end = m.end()
            if end < len(line) and line[end] == "_":
                continue
            out.setdefault(m.group(0), lineno)
    return out


def exported_names(sources):
    """The outbound series names in `sources` (a mapping of relative path to text)."""
    out = set()
    for text in sources.values():
        out |= {m.group(1) for m in _LITERAL.finditer(text)}
    return out


def group_body(alerts_text):
    """The text of the `yuzu-outbound` group, or None when it is missing."""
    parts = re.split(r"^  - name: " + re.escape(GROUP) + r"\s*$", alerts_text, maxsplit=1,
                     flags=re.M)
    if len(parts) != 2:
        return None
    return re.split(r"^  - name: ", parts[1], maxsplit=1, flags=re.M)[0]


def group_alerts(body):
    """(alert name, text of that rule) for every rule in the group body."""
    pieces = re.split(r"^      - alert: ", body, flags=re.M)[1:]
    return [(p.split("\n", 1)[0].strip(), p) for p in pieces]


def rule_expr(rule_text):
    if "expr: |" not in rule_text:
        return ""
    return re.split(r"^        (?:for|labels|annotations):", rule_text.split("expr: |", 1)[1],
                    maxsplit=1, flags=re.M)[0]


def problems(sources, read):
    """`sources` maps outbound source paths to text; `read(rel)` returns another file's text."""
    out = []
    exported = exported_names(sources)
    if len(exported) < 20:
        out.append(f"{SOURCE_DIR}/outbound_*: expected the outbound series literals, found "
                   f"{len(exported)} ({sorted(exported)}); did the literals move?")
    for rel in CONSUMERS:
        for name, lineno in sorted(tokens(read(rel)).items(), key=lambda kv: kv[1]):
            if name not in exported:
                out.append(f"{rel}:{lineno}: `{name}` is not exported by {SOURCE_DIR}/outbound_* "
                           f"(a rule or doc naming it can never match a real series)")
    doc_tokens = tokens(read(DOC))
    for name in sorted(exported):
        if name not in doc_tokens:
            out.append(f"{DOC}: exported metric `{name}` is not documented")
    alerts_text = read(ALERTS)
    body = group_body(alerts_text)
    if body is None:
        out.append(f"{ALERTS}: group `{GROUP}` not found")
        return out
    rules = group_alerts(body)
    if not rules:
        out.append(f"{ALERTS}: group `{GROUP}` has no rules")
    leader_exported = {m.group(1) for m in _LEADER_LITERAL.finditer(read(LEADER_HPP))}
    cases_text = read(CASES)
    for alert, text in rules:
        expr = rule_expr(text)
        if not tokens(expr):
            out.append(f"{ALERTS}: alert {alert} references no yuzu_server_outbound_* series")
        for name in tokens(expr, _LEADER_TOKEN):
            if name not in leader_exported:
                out.append(f"{ALERTS}: alert {alert} reads `{name}`, which {LEADER_HPP} "
                           f"does not export")
        if f'alertname="{alert}"' not in cases_text:
            out.append(f"{CASES}: alert {alert} has no promtool case that names it")
    return out


def load_sources(root):
    root = Path(root)
    out = {}
    for pattern in ("outbound_*.hpp", "outbound_*.cpp"):
        for p in sorted((root / SOURCE_DIR).glob(pattern)):
            out[f"{SOURCE_DIR}/{p.name}"] = p.read_text(encoding="utf-8")
    return out


def _reader(root):
    root = Path(root)

    def read(rel):
        return (root / rel).read_text(encoding="utf-8")

    return read


class OutboundAlertMetricNames(unittest.TestCase):
    root = ROOT

    def test_every_referenced_name_is_exported_and_documented(self):
        out = problems(load_sources(self.root), _reader(self.root))
        for m in out:
            print(f"\n::error::{TAG}: {m}", file=sys.stderr)
        self.assertEqual(out, [])


class CheckerSelfTest(unittest.TestCase):
    """The checker itself: a renamed or undocumented name must make it FAIL."""

    NAMES = ["yuzu_server_outbound_" + n for n in (
        "requests_total", "queue_depth", "queue_bytes", "needs_resolution",
        "needs_resolution_oldest_age_seconds", "audit_owed", "retries_total",
        "submit_refused_total", "oldest_due_age_seconds", "credential_unavailable_total",
        "credential_binding_mismatch_total", "retention_passes_total", "retention_deleted_total",
        "tombstones", "in_flight", "paced_total", "throttled_total", "reclaimed_total",
        "stale_settlements_total", "send_outcomes_total", "audit_failures_total")]
    SRC = {"server/core/src/outbound_x.cpp":
           "".join(f'constexpr const char* k{i} = "{n}";\n' for i, n in enumerate(NAMES))}
    LEADER = 'inline constexpr const char* A = "yuzu_server_leader_is_leader";\n'
    DOC_TEXT = " ".join(f"`{n}`" for n in NAMES) + "\n"
    ALERTS_TEXT = (
        "groups:\n  - name: yuzu-other\n    rules:\n"
        "      - alert: Other\n        expr: |\n          vector(1) > 0\n        for: 0m\n"
        "  - name: yuzu-outbound\n    rules:\n"
        "      - alert: A1\n        expr: |\n"
        "          sum by (job) (increase(yuzu_server_outbound_requests_total[15m])) > 0\n"
        "        for: 0m\n        labels:\n          severity: warning\n"
        "      - alert: A2\n        expr: |\n"
        "          max by (job) (yuzu_server_outbound_audit_owed\n"
        "            and on (job, instance) (yuzu_server_leader_is_leader == 1)) > 0\n"
        "        for: 15m\n"
        "  - name: yuzu-later\n    rules:\n"
        "      - alert: Later\n        expr: |\n          vector(1) > 0\n")
    CASES_TEXT = ("alertname=\"A1\" series 'yuzu_server_outbound_requests_total{job=\"x\"}'\n"
                  "alertname=\"A2\"\n")

    def texts(self, **over):
        t = {ALERTS: self.ALERTS_TEXT, CASES: self.CASES_TEXT, DOC: self.DOC_TEXT,
             LEADER_HPP: self.LEADER}
        t.update(over)
        return t

    def run_check(self, sources=None, **over):
        t = self.texts(**over)
        return problems(self.SRC if sources is None else sources, t.__getitem__)

    def test_clean_tree_passes(self):
        self.assertEqual(self.run_check(), [])

    def test_renamed_name_in_alert_fails(self):
        out = self.run_check(**{ALERTS: self.ALERTS_TEXT.replace("requests_total", "requests_totall")})
        self.assertTrue(any("requests_totall" in m and "not exported" in m for m in out), out)

    def test_renamed_name_in_promtool_case_fails(self):
        out = self.run_check(**{CASES: self.CASES_TEXT.replace("requests_total", "requests_tota")})
        self.assertTrue(any("requests_tota" in m and "not exported" in m for m in out), out)

    def test_renamed_name_in_doc_fails(self):
        out = self.run_check(**{DOC: self.DOC_TEXT + "`yuzu_server_outbound_nonesuch`\n"})
        self.assertTrue(any("nonesuch" in m and "not exported" in m for m in out), out)

    def test_undocumented_export_fails(self):
        out = self.run_check(**{DOC: self.DOC_TEXT.replace(
            "`yuzu_server_outbound_oldest_due_age_seconds`", "")})
        self.assertTrue(any("oldest_due_age_seconds" in m and "not documented" in m for m in out),
                        out)

    def test_prefix_is_not_a_name(self):
        self.assertEqual(tokens("see yuzu_server_outbound_* and yuzu_server_outbound_ for all"), {})
        self.assertEqual(tokens("a yuzu_server_outbound_queue_{depth} prefix"), {})

    def test_alert_with_no_series_fails(self):
        out = self.run_check(**{ALERTS: self.ALERTS_TEXT.replace(
            "sum by (job) (increase(yuzu_server_outbound_requests_total[15m])) > 0", "vector(1) > 0")})
        self.assertTrue(any("A1" in m and "references no" in m for m in out), out)

    def test_unexported_leader_name_in_alert_fails(self):
        out = self.run_check(**{ALERTS: self.ALERTS_TEXT.replace("leader_is_leader", "leader_epoch")})
        self.assertTrue(any("yuzu_server_leader_epoch" in m and "does not export" in m for m in out),
                        out)

    def test_alert_without_a_promtool_case_fails(self):
        out = self.run_check(**{CASES: self.CASES_TEXT.replace('alertname="A2"', "")})
        self.assertTrue(any("A2" in m and "no promtool case" in m for m in out), out)

    def test_missing_group_fails(self):
        out = self.run_check(**{ALERTS: "groups: []\n"})
        self.assertTrue(any("group `yuzu-outbound` not found" in m for m in out), out)

    def test_other_groups_are_not_checked_for_series(self):
        out = self.run_check()
        self.assertFalse(any("Other" in m or "Later" in m for m in out), out)

    def test_moved_literals_fail(self):
        out = self.run_check(sources={"server/core/src/outbound_x.cpp": "// nothing here\n"})
        self.assertTrue(any("did the literals move" in m for m in out), out)

    def test_real_tree_loader_reads_the_sources(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / SOURCE_DIR
            p.mkdir(parents=True)
            (p / "outbound_x.cpp").write_text(self.SRC["server/core/src/outbound_x.cpp"],
                                              encoding="utf-8")
            (p / "other.cpp").write_text('"yuzu_server_outbound_ignored"\n', encoding="utf-8")
            got = exported_names(load_sources(d))
        self.assertEqual(got, set(self.NAMES))


def main(argv):
    args = list(argv[1:])
    rest = []
    while args:
        a = args.pop(0)
        if a == "--repo-root" and args:
            OutboundAlertMetricNames.root = Path(args.pop(0))
        else:
            rest.append(a)
    result = unittest.main(argv=[argv[0]] + rest, exit=False).result
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
