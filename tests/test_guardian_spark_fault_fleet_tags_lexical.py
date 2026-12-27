#!/usr/bin/env python3
"""#7658 drift guard for the Guardian Spark fault-counter fleet signal.

The agent exports six new Guardian tags. Three are the Spark runtime's should-stay-0 catch counters
(`yuzu.guardian_health_probe_failures`, `_sweep_snapshot_failures`, `_sweep_health_query_failures`),
written by `emit_guardian_spark_fault_tags` (agents/core/src/guardian_health_heartbeat.hpp) from
`GuardianSparkFaultStats`, including 0, only while the Spark path is live. Three are routine volume
counters (`yuzu.guardian_rules_skipped`, `yuzu.guardian_rules_rebuilt_unhealthy`,
`yuzu.guardian_valve_forced_reapplies`), rows of the SUM table.
The server reads the three fault tags through `kGuardianSparkFaultMetrics` in
server/core/src/guardian_health_fleet_tags.hpp as a COUNT OF AGENTS per `os`
(`yuzu_fleet_agents_guardian_*{os}`, plus the two meta gauges `yuzu_fleet_agents_guardian_spark_fault_reporting{os}`
and `yuzu_fleet_agents_guardian_spark_fault_tag_rejected{os}`).

tests/unit/server/test_guardian_health_fleet_tags.cpp binds the agent's REAL emitters to the table
and pins both structs with sizeof, but it stays green under a coordinated rename of the agent tag
and the table row, and it cannot see the three things this file pins, none of which a C++ test
checks. By source text only (no build) it enforces:

  1. The three tags `emit_guardian_spark_fault_tags` writes equal the tags of the server count table
     (both directions), the table parses completely, row 0 is the presence tag with
     `kGuardianSparkFaultPresenceIndex = 0`, gauge names follow `yuzu_fleet_agents_` + the tag
     minus `yuzu.`, are unique and distinct from the two meta gauges, and the header is 7-bit
     ASCII (HELP text). No fault tag is also a row of the SUM or the age table (it would be summed).
  2. The three routine tags are written by the agent header and are rows of the SUM table (both
     directions), and the routine tags are not in the fault table.
  3. server.cpp registers HELP by looping over the fault table (a hand-copied name list drifts from
     what recompute_metrics publishes) and describes both meta gauges; agent_registry.cpp clears
     the whole family each sweep (every gauge carries `os`), reads the tags through the table, and
     PUBLISHES each count labelled by os, gated on `reporting > 0`, plus the two meta gauges (the
     publish expressions are required, not just identifiers: a needle that survives in a comment
     proves nothing).
  4. agent.cpp calls `emit_guardian_spark_fault_tags(tags, guardian_->spark_fault_stats())`
     exactly once, with the argument undefaulted (a defaulted value would turn `nullopt`, "not
     measured", into a measured 0), after `//` and `/* */` comments and literal `#if 0` regions
     are stripped. Deleting this one call site is caught by no other test.
  5. docs/user-manual/metrics.md has a TABLE ROW for every new gauge and every new tag.
  6. No alert expression reads any of the new gauges (a latched since-restart count and a routine
     volume sum must never be alerted on without a reasoned entry in this gate).
  7. The fix-round rules: the two meta gauges keep their `_spark_fault_` names; the three volume rows
     are the LAST three rows of the SUM table, carry their own 2^53-1 bound through
     `is_guardian_health_volume_row`, and never feed `health_reported_any`; the fault-trio sweep
     counts an agent as measured only when the presence tag parsed AND every sibling is present;
     and server.cpp runs the recompute sweep through `run_health_sweep_contained` (a throw must not
     end the thread). The agent-side insertion order (presence tag LAST) is pinned in
     tests/test_guardian_heartbeat_wiring_lexical.py invariant (e).

Lexical only: it cannot see that recompute_metrics reads a row correctly (that is
tests/unit/server/test_agent_health_store.cpp, "REAL AgentHealthStore: guardian spark fault ...").
The self-tests apply in-memory mutations and require problems() to report each one.

Usage: python3 tests/test_guardian_spark_fault_fleet_tags_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGENT_HEARTBEAT_HPP = ROOT / "agents" / "core" / "src" / "guardian_health_heartbeat.hpp"
AGENT_CPP = ROOT / "agents" / "core" / "src" / "agent.cpp"
TAGS_HPP = ROOT / "server" / "core" / "src" / "guardian_health_fleet_tags.hpp"
AGENT_REGISTRY_CPP = ROOT / "server" / "core" / "src" / "agent_registry.cpp"
SERVER_CPP = ROOT / "server" / "core" / "src" / "server.cpp"
METRICS_MD = ROOT / "docs" / "user-manual" / "metrics.md"
ALERTS_YML = ROOT / "docs" / "prometheus" / "yuzu-alerts.yml"

ROUTINE_TAGS = ("yuzu.guardian_rules_skipped", "yuzu.guardian_rules_rebuilt_unhealthy",
                "yuzu.guardian_valve_forced_reapplies")
ROUTINE_GAUGES = ("yuzu_fleet_guardian_rules_skipped", "yuzu_fleet_guardian_rules_rebuilt_unhealthy",
                  "yuzu_fleet_guardian_valve_forced_reapplies")
TAG_RE = r"yuzu\.guardian_[a-z0-9_]+"
FAULT_GAUGE_RE = r"yuzu_fleet_agents_guardian_[a-z0-9_]+"
EMIT_FN = "emit_guardian_spark_fault_tags"


# The two comment strippers below are a deliberate copy of the ones in
# test_guardian_baseline_fleet_tags_lexical.py, so this gate does not import another test module
# (a rename or rework there must not break this file). If you fix a stripper bug, fix both.
def strip_if0(src: str) -> str:
    """Blank every line of a literal `#if 0` region (nesting-aware; an `#else` of the outermost
    `#if 0` is live again). Line count is preserved."""
    out = []
    dead = 0
    for line in src.splitlines():
        directive = line.strip()
        if dead == 0:
            if re.match(r"#\s*if\s+0\b", directive):
                dead = 1
                out.append("")
            else:
                out.append(line)
            continue
        if re.match(r"#\s*if", directive):
            dead += 1
        elif re.match(r"#\s*endif", directive):
            dead -= 1
        elif dead == 1 and re.match(r"#\s*(else|elif)\b", directive):
            dead = 0
        out.append("")
    return "\n".join(out)


def strip_line_comments(src: str) -> str:
    """Remove `#if 0` regions, `/* */` blocks and `//` comments, leaving string, character and raw
    string literals intact (a `//` inside a string is code). Newlines are kept so a stripped block
    cannot join two statements. Despite its historic name this also strips block comments."""
    src = strip_if0(src)
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        two = src[i:i + 2]
        if two == "//":
            while i < n and src[i] != "\n":
                i += 1
        elif two == "/*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(" " + "\n" * src.count("\n", i, j))
            i = j
        elif c == "R" and src[i + 1:i + 2] == '"' and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            m = re.match(r'R"([^()\\\s]{0,16})\(', src[i:])
            end = src.find(")" + m.group(1) + '"', i + m.end()) if m else -1
            j = n if end < 0 else end + len(m.group(1)) + 2
            out.append(src[i:j])
            i = j
        elif c == '"' or (c == "'" and not (i > 0 and src[i - 1].isalnum())):
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


strip = strip_line_comments


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def table_block(src: str, name: str) -> str:
    m = re.search(name + r"\[\]\s*=\s*\{(.*?)\n\};", strip(src), re.S)
    return m.group(1) if m else ""


def fault_rows() -> list:
    """(tag, gauge) per kGuardianSparkFaultMetrics row, in table order."""
    blk = table_block(read(TAGS_HPP), "kGuardianSparkFaultMetrics")
    return re.findall(r'\{\s*"(' + TAG_RE + r')"\s*,\s*"(' + FAULT_GAUGE_RE + r')"\s*,', blk)


def sum_tags() -> set:
    blk = table_block(read(TAGS_HPP), "kGuardianHealthMetrics")
    return set(re.findall(r'\{\s*"(' + TAG_RE + r')"\s*,', blk))


def age_tags() -> set:
    blk = table_block(read(TAGS_HPP), "kGuardianHealthAgeMetrics")
    return set(re.findall(r'\{\s*"(' + TAG_RE + r')"\s*,', blk))


def meta_gauges() -> list:
    return re.findall(r'kGuardianSparkFault(?:ReportingGauge|TagRejectedGauge)\s*=\s*"(' + FAULT_GAUGE_RE + r')"',
                      strip(read(TAGS_HPP)))


def agent_fault_tags() -> set:
    """Tags the agent's emitter writes: constants named in emit_guardian_spark_fault_tags' body,
    resolved to their string literals."""
    src = strip(read(AGENT_HEARTBEAT_HPP))
    consts = dict(re.findall(r'char\s+(k\w+)\[\]\s*=\s*"(' + TAG_RE + r')"', src))
    m = re.search(r"void\s+" + EMIT_FN + r"\s*\(.*?\n\}", src, re.S)
    body = m.group(0) if m else ""
    return {consts[c] for c in re.findall(r"tags\[(k\w+)\]", body) if c in consts}


def agent_literals() -> set:
    return set(re.findall(r'"(' + TAG_RE + r')"', strip(read(AGENT_HEARTBEAT_HPP))))


def alert_exprs() -> str:
    """All alert text with comment lines dropped (an alert may not read a new gauge)."""
    return "\n".join(ln for ln in read(ALERTS_YML).splitlines() if not ln.lstrip().startswith("#"))


def problems() -> list:
    out = []
    rows = fault_rows()
    if not rows:
        return ["could not parse kGuardianSparkFaultMetrics from guardian_health_fleet_tags.hpp (stale pattern)"]

    # 1. complete parse, tag sets equal both ways, row 0, names, encoding, disjointness
    blk = table_block(read(TAGS_HPP), "kGuardianSparkFaultMetrics")
    literals = re.findall(r'"' + TAG_RE + r'"', blk)
    if len(literals) != len(rows):
        out.append(f"kGuardianSparkFaultMetrics holds {len(literals)} tag literals but only {len(rows)} rows "
                   f"parsed: a row was reformatted out of the gate's reach")
    table_tags = {r[0] for r in rows}
    emitted = agent_fault_tags()
    if not emitted:
        out.append(f"could not resolve any tag written by {EMIT_FN} in guardian_health_heartbeat.hpp (stale pattern)")
    for t in sorted(emitted - table_tags):
        out.append(f"the agent writes {t} but no server fault-table row reads it (a write nobody reads)")
    for t in sorted(table_tags - emitted):
        out.append(f"the server fault table reads {t} but {EMIT_FN} never writes it (dead gauge)")
    if rows[0][0] != "yuzu.guardian_health_probe_failures":
        out.append("row 0 of kGuardianSparkFaultMetrics must be yuzu.guardian_health_probe_failures "
                   "(_reporting keys on it)")
    if not re.search(r"kGuardianSparkFaultPresenceIndex\s*=\s*0\s*;", strip(read(TAGS_HPP))):
        out.append("kGuardianSparkFaultPresenceIndex must be 0")
    for tag, gauge in rows:
        want = "yuzu_fleet_agents_" + tag[len("yuzu."):]
        if gauge != want:
            out.append(f"{tag} must roll up to {want}, found {gauge}")
    gauges = [r[1] for r in rows] + meta_gauges()
    if len(meta_gauges()) != 2:
        out.append(f"expected 2 meta gauges (reporting, tag_rejected), got {meta_gauges()}")
    dup = {g for g in gauges if gauges.count(g) > 1}
    if dup:
        out.append(f"duplicate gauge names: {sorted(dup)}")
    try:
        read(TAGS_HPP).encode("ascii")
    except UnicodeEncodeError as e:
        out.append(f"guardian_health_fleet_tags.hpp must be 7-bit ASCII (HELP text): {e}")
    for t in sorted(table_tags & (sum_tags() | age_tags())):
        out.append(f"{t} is a row of the fault count table AND the SUM/age table (it would be summed or maxed too)")

    # 2. the three routine tags: agent writes them, SUM table reads them, fault table does not
    lits = agent_literals()
    sums = sum_tags()
    for t in ROUTINE_TAGS:
        if t not in lits:
            out.append(f"the agent header no longer carries the routine tag {t}")
        if t not in sums:
            out.append(f"kGuardianHealthMetrics has no row for the routine tag {t}")
        if t in table_tags:
            out.append(f"the routine tag {t} must not be in the fault count table")

    # 3. server.cpp HELP registration and agent_registry.cpp rollup go through the table
    srv = strip(read(SERVER_CPP))
    if not re.search(r"for\s*\(\s*const\s+auto&\s+(\w+)\s*:\s*detail::kGuardianSparkFaultMetrics\s*\)\s*"
                     r"metrics_\.describe\(\s*\1\.gauge\s*,\s*\1\.help\s*,", srv):
        out.append("server.cpp must register HELP with `for (const auto& m : detail::kGuardianSparkFaultMetrics) "
                   "metrics_.describe(m.gauge, m.help, ...)` (a hand-listed name drifts from recompute_metrics)")
    for needle in ("kGuardianSparkFaultReportingGauge", "kGuardianSparkFaultReportingHelp",
                   "kGuardianSparkFaultTagRejectedGauge", "kGuardianSparkFaultTagRejectedHelp"):
        if needle not in srv:
            out.append(f"server.cpp no longer describes the meta gauges via {needle}")
    reg = re.sub(r"\s+", "", strip(read(AGENT_REGISTRY_CPP)))
    if not re.search(r"for\(constauto&(\w+):kGuardianSparkFaultMetrics\)metrics\.clear_gauge_family\(\1\.gauge\);", reg):
        out.append("agent_registry.cpp must clear every kGuardianSparkFaultMetrics gauge each sweep "
                   "(every gauge carries `os`: an os that left would linger)")
    for g in ("kGuardianSparkFaultReportingGauge", "kGuardianSparkFaultTagRejectedGauge"):
        if f"metrics.clear_gauge_family({g});" not in reg:
            out.append(f"agent_registry.cpp must clear {g} each sweep (it carries `os`)")
        if f"metrics.gauge({g},{{{{kGuardianSparkFaultLabelOs,os}}}}).set(" not in reg:
            out.append(f"agent_registry.cpp must publish `metrics.gauge({g}, {{{{kGuardianSparkFaultLabelOs, os}}}})"
                       f".set(...)` (the identifier surviving elsewhere is not the gauge being published)")
    if not re.search(r"metrics\.gauge\(kGuardianSparkFaultMetrics\[([A-Za-z_]\w*)\]\.gauge,"
                     r"\{\{kGuardianSparkFaultLabelOs,os\}\}\)\.set\(static_cast<double>\(bucket\.counts\[\1\]\)\)", reg):
        out.append("agent_registry.cpp must publish `metrics.gauge(kGuardianSparkFaultMetrics[<var>].gauge, "
                   "{{kGuardianSparkFaultLabelOs, os}}).set(static_cast<double>(bucket.counts[<var>]))`")
    if not re.search(r"if\(bucket\.reporting>0\)for\(std::size_t(\w+)=0;\1<kNGuardianSparkFaultMetrics;\+\+\1\)"
                     r"metrics\.gauge\(kGuardianSparkFaultMetrics\[", reg):
        out.append("agent_registry.cpp must publish a count only under `if (bucket.reporting > 0)` "
                   "(an os with no measured agent has NO count series: not measured, never clean)")
    for needle in ("kNGuardianSparkFaultMetrics", "kGuardianSparkFaultPresenceIndex",
                   "classify_guardian_spark_fault_value", "kGuardianSparkFaultMetrics[i].tag"):
        if needle not in reg:
            out.append(f"agent_registry.cpp no longer references {needle}")

    # 4. the agent.cpp call site
    flat = re.sub(r"\s+", "", strip(read(AGENT_CPP)))
    n = len(re.findall(re.escape(EMIT_FN) + r"\(", flat))
    if n != 1:
        out.append(f"agent.cpp must call {EMIT_FN}(...) exactly once in the heartbeat block (found {n}): "
                   f"a deleted call site is caught by no other test")
    if f"yuzu::agent::{EMIT_FN}(tags,guardian_->spark_fault_stats())" not in flat:
        out.append(f"agent.cpp must feed {EMIT_FN} from guardian_->spark_fault_stats() undefaulted "
                   f"(nullopt means NOT measured, never a measured 0)")

    # 7. fix-round rules (see the module docstring)
    hpp = re.sub(r"\s+", "", strip(read(TAGS_HPP)))
    for needle, why in (
        ('kGuardianSparkFaultReportingGauge="yuzu_fleet_agents_guardian_spark_fault_reporting";',
         "the reporting meta gauge must be named ..._guardian_spark_fault_reporting"),
        ('kGuardianSparkFaultTagRejectedGauge="yuzu_fleet_agents_guardian_spark_fault_tag_rejected";',
         "the tag_rejected meta gauge must be named ..._guardian_spark_fault_tag_rejected"),
        ("kMaxGuardianHealthVolumeCount=(1ULL<<53)-1ULL;", "the volume ceiling must be 2^53 - 1"),
        ("kMaxHealthVolumeTokenDigits=16;", "the volume digit gate must be 16"),
        ("kNGuardianHealthVolumeRows=3;", "there must be exactly three volume rows"),
        ('kGuardianHealthMetrics[kNGuardianHealthMetrics-3].tag}=="yuzu.guardian_rules_skipped"',
         "the third-last SUM row must be the rules_skipped volume row"),
        ('kGuardianHealthMetrics[kNGuardianHealthMetrics-2].tag}=="yuzu.guardian_rules_rebuilt_unhealthy"',
         "the second-last SUM row must be the rules_rebuilt_unhealthy volume row"),
        ('kGuardianHealthMetrics[kNGuardianHealthMetrics-1].tag}=="yuzu.guardian_valve_forced_reapplies"',
         "the last SUM row must be the valve_forced_reapplies volume row"),
    ):
        if needle not in hpp:
            out.append(f"guardian_health_fleet_tags.hpp: {why}")
    regflat = re.sub(r"\s+", "", strip(read(AGENT_REGISTRY_CPP)))
    for needle, why in (
        ("constboolvolume=is_guardian_health_volume_row(i);",
         "the SUM loop must pick the volume bound through is_guardian_health_volume_row"),
        ("parse_guardian_health_volume_count(raw)", "the volume rows must parse with the volume bound"),
        ("add_guardian_health_volume(gh_sum[i],*v)", "the volume rows must accumulate saturating"),
        ("if(!volume)health_reported_any=true;", "the volume rows must NOT feed health_reported_any"),
        ("constboolmeasured=presence_valid&&present==kNGuardianSparkFaultMetrics;",
         "an agent is measured only if the presence tag parsed AND every sibling tag is present"),
        ("if(value_rejected||(present>0&&!measured))++bucket.rejected;",
         "a partial or refused tag set must be counted once in rejected"),
        ("if(measured){++bucket.reporting;", "only a measured agent may be counted in reporting and the counts"),
    ):
        if needle not in regflat:
            out.append(f"agent_registry.cpp: {why}")
    srv = re.sub(r"\s+", "", strip(read(SERVER_CPP)))
    if "detail::run_health_sweep_contained([this]{health_store_.recompute_metrics(metrics_,detail::kAgentHealthStaleness);}," not in srv:
        out.append("server.cpp must run the recompute sweep through detail::run_health_sweep_contained "
                   "(an uncontained throw in the recompute thread terminates the process)")

    # 5. metrics.md table rows
    md = read(METRICS_MD)
    for name in gauges + list(ROUTINE_GAUGES) + sorted(table_tags | set(ROUTINE_TAGS)):
        if not re.search(r"(?m)^\|\s*`" + re.escape(name) + r"[`{]", md):
            out.append(f"docs/user-manual/metrics.md has no table row for {name}")

    # 6. no alert reads these gauges
    ex = alert_exprs()
    for g in gauges + list(ROUTINE_GAUGES):
        if g in ex:
            out.append(f"an alert in docs/prometheus/yuzu-alerts.yml reads {g}: a latched since-restart count "
                       f"and a routine volume sum must not back an alert without a recorded decision")
    return out


class GuardianSparkFaultFleetTagsLexical(unittest.TestCase):
    def _problems_with(self, transforms):
        """problems() with each path in `transforms` read through its function."""
        global read
        real_read = read
        try:
            read = lambda p: transforms[p](real_read(p)) if p in transforms else real_read(p)  # noqa: E731
            return problems()
        finally:
            read = real_read

    def test_no_drift(self):
        found = problems()
        self.assertEqual(found, [], "\n" + "\n".join(f"  - {p}" for p in found))

    def test_self_check_detects_a_coordinated_agent_and_table_rename(self):
        # The C++ pin test stays green (both sides moved together); only metrics.md still names the
        # old tag.
        old, new = "yuzu.guardian_sweep_snapshot_failures", "yuzu.guardian_sweep_snapshot_faults"
        self.assertIn(old, read(AGENT_HEARTBEAT_HPP), "stale pattern: tag not in the agent header")
        self.assertIn(old, read(TAGS_HPP), "stale pattern: tag not in the server table")
        found = self._problems_with({AGENT_HEARTBEAT_HPP: lambda s: s.replace(old, new),
                                     TAGS_HPP: lambda s: s.replace(old, new)})
        self.assertTrue(any("metrics.md has no table row for " + new in p for p in found), found)

    def test_self_check_detects_a_renamed_agent_tag_alone(self):
        found = self._problems_with({AGENT_HEARTBEAT_HPP: lambda s: s.replace(
            '"yuzu.guardian_sweep_health_query_failures"', '"yuzu.guardian_sweep_health_query_failuresz"')})
        self.assertTrue(any("never writes it" in p for p in found), found)
        self.assertTrue(any("no server fault-table row reads it" in p for p in found), found)

    def test_self_check_detects_a_dropped_table_row(self):
        row = re.search(r'\n    \{"yuzu\.guardian_sweep_health_query_failures",.*?"\},\n', read(TAGS_HPP), re.S)
        self.assertIsNotNone(row, "stale pattern: last fault row not found")
        found = self._problems_with({TAGS_HPP: lambda s: s.replace(row.group(0), "\n", 1)})
        self.assertTrue(any("no server fault-table row reads it" in p for p in found), found)

    def test_self_check_detects_a_row_the_regex_cannot_parse(self):
        found = self._problems_with({TAGS_HPP: lambda s: s.replace(
            '"yuzu_fleet_agents_guardian_health_probe_failures",',
            'std::string("yuzu_fleet_agents_guardian_health_probe_failures").c_str(),', 1)})
        self.assertTrue(any("reformatted out of the gate's reach" in p for p in found), found)

    def test_self_check_detects_a_reordered_presence_row(self):
        found = self._problems_with({TAGS_HPP: lambda s: s.replace(
            "kGuardianSparkFaultPresenceIndex = 0", "kGuardianSparkFaultPresenceIndex = 1")})
        self.assertTrue(any("kGuardianSparkFaultPresenceIndex must be 0" in p for p in found), found)

    def test_self_check_detects_a_fault_tag_added_to_the_sum_table(self):
        found = self._problems_with({TAGS_HPP: lambda s: s.replace(
            '    {"yuzu.guardian_rules_skipped",',
            '    {"yuzu.guardian_health_probe_failures", "yuzu_fleet_guardian_health_probe_failures", "x"},\n'
            '    {"yuzu.guardian_rules_skipped",', 1)})
        self.assertTrue(any("AND the SUM/age table" in p for p in found), found)

    def test_self_check_detects_a_missing_routine_sum_row(self):
        found = self._problems_with({TAGS_HPP: lambda s: s.replace(
            '{"yuzu.guardian_rules_skipped", "yuzu_fleet_guardian_rules_skipped",',
            '{"yuzu.guardian_rules_skippedx", "yuzu_fleet_guardian_rules_skipped",', 1)})
        self.assertTrue(any("no row for the routine tag yuzu.guardian_rules_skipped" in p for p in found), found)

    def test_self_check_detects_a_hand_listed_describe(self):
        found = self._problems_with({SERVER_CPP: lambda s: s.replace(
            "for (const auto& m : detail::kGuardianSparkFaultMetrics)\n            metrics_.describe(m.gauge, m.help, \"gauge\");",
            "metrics_.describe(\"yuzu_fleet_agents_guardian_health_probe_failures\", \"x\", \"gauge\");", 1)})
        self.assertTrue(any("server.cpp must register HELP" in p for p in found), found)

    def test_self_check_detects_a_dropped_clear(self):
        found = self._problems_with({AGENT_REGISTRY_CPP: lambda s: s.replace(
            "metrics.clear_gauge_family(kGuardianSparkFaultReportingGauge);", "", 1)})
        self.assertTrue(any("must clear kGuardianSparkFaultReportingGauge" in p for p in found), found)

    def test_self_check_detects_a_literal_index_publish(self):
        pat = r"\.gauge\(kGuardianSparkFaultMetrics\[i\]\.gauge,"
        self.assertIsNotNone(re.search(pat, read(AGENT_REGISTRY_CPP)), "stale pattern: publish not found")
        found = self._problems_with({AGENT_REGISTRY_CPP: lambda s: re.sub(
            pat, ".gauge(kGuardianSparkFaultMetrics[0].gauge,", s, count=1)})
        self.assertTrue(any("must publish `metrics.gauge(kGuardianSparkFaultMetrics[<var>]" in p for p in found), found)

    def test_self_check_detects_an_ungated_count_publish(self):
        found = self._problems_with({AGENT_REGISTRY_CPP: lambda s: s.replace(
            "if (bucket.reporting > 0)\n            for", "if (true)\n            for", 1)})
        self.assertTrue(any("only under `if (bucket.reporting > 0)`" in p for p in found), found)

    def test_self_check_detects_a_deleted_meta_publish(self):
        found = self._problems_with({AGENT_REGISTRY_CPP: lambda s: s.replace(
            "metrics.gauge(kGuardianSparkFaultTagRejectedGauge, {{kGuardianSparkFaultLabelOs, os}})",
            "metrics.gauge(kGuardianBackendTagRejectedGauge)", 1)})
        self.assertTrue(any("must publish `metrics.gauge(kGuardianSparkFaultTagRejectedGauge" in p for p in found), found)

    def test_self_check_detects_a_deleted_agent_emit_call(self):
        pat = r"yuzu::agent::emit_guardian_spark_fault_tags\(\s*tags, guardian_->spark_fault_stats\(\)\);"
        self.assertIsNotNone(re.search(pat, read(AGENT_CPP)), "stale pattern: call not found")
        found = self._problems_with({AGENT_CPP: lambda s: re.sub(pat, "// call removed", s, count=1)})
        self.assertTrue(any(f"{EMIT_FN}(...) exactly once" in p for p in found), found)

    def test_self_check_detects_a_block_comment_wrapped_emit_call(self):
        pat = r"(yuzu::agent::emit_guardian_spark_fault_tags\(\s*tags, guardian_->spark_fault_stats\(\)\);)"
        found = self._problems_with({AGENT_CPP: lambda s: re.sub(pat, r"/* \1 */", s, count=1)})
        self.assertTrue(any(f"{EMIT_FN}(...) exactly once" in p for p in found), found)

    def test_self_check_detects_a_defaulted_emit_argument(self):
        pat = r"guardian_->spark_fault_stats\(\)\);"
        found = self._problems_with({AGENT_CPP: lambda s: re.sub(
            r"(emit_guardian_spark_fault_tags\(\s*tags,\s*)guardian_->spark_fault_stats\(\)\);",
            r"\1GuardianSparkFaultStats{});", s, count=1)})
        self.assertTrue(any("undefaulted" in p for p in found), found)

    def test_self_check_detects_a_missing_metrics_row(self):
        found = self._problems_with({METRICS_MD: lambda s: s.replace(
            "| `yuzu_fleet_agents_guardian_spark_fault_reporting{os}` |",
            "| `yuzu_fleet_agents_guardian_spark_fault_reportingx{os}` |", 1)})
        self.assertTrue(any("no table row for yuzu_fleet_agents_guardian_spark_fault_reporting" in p
                            for p in found), found)

    def test_self_check_detects_a_missing_routine_metrics_row(self):
        found = self._problems_with({METRICS_MD: lambda s: s.replace(
            "| `yuzu_fleet_guardian_rules_skipped` |", "| `yuzu_fleet_guardian_rules_skippedx` |", 1)})
        self.assertTrue(any("no table row for yuzu_fleet_guardian_rules_skipped" in p for p in found), found)

    def test_self_check_detects_a_reverted_meta_gauge_name(self):
        found = self._problems_with({TAGS_HPP: lambda s: s.replace(
            '"yuzu_fleet_agents_guardian_spark_fault_reporting";', '"yuzu_fleet_agents_guardian_reporting";', 1)})
        self.assertTrue(any("must be named ..._guardian_spark_fault_reporting" in p for p in found), found)

    def test_self_check_detects_a_raised_volume_ceiling(self):
        found = self._problems_with({TAGS_HPP: lambda s: s.replace(
            "(1ULL << 53) - 1ULL;", "1'000'000'000ULL;", 1)})
        self.assertTrue(any("volume ceiling must be 2^53 - 1" in p for p in found), found)

    def test_self_check_detects_volume_rows_feeding_the_reporting_meta(self):
        found = self._problems_with({AGENT_REGISTRY_CPP: lambda s: s.replace(
            "if (!volume)\n                    health_reported_any = true;", "health_reported_any = true;", 1)})
        self.assertTrue(any("must NOT feed health_reported_any" in p for p in found), found)

    def test_self_check_detects_a_dropped_sibling_requirement(self):
        found = self._problems_with({AGENT_REGISTRY_CPP: lambda s: s.replace(
            "presence_valid && present == kNGuardianSparkFaultMetrics;", "presence_valid;", 1)})
        self.assertTrue(any("presence tag parsed AND every sibling" in p for p in found), found)

    def test_self_check_detects_an_uncontained_recompute_sweep(self):
        found = self._problems_with({SERVER_CPP: lambda s: s.replace(
            "detail::run_health_sweep_contained(", "(", 1)})
        self.assertTrue(any("run_health_sweep_contained" in p for p in found), found)

    def test_self_check_detects_an_alert_reading_a_gauge(self):
        found = self._problems_with({ALERTS_YML: lambda s: s + "\n      - alert: X\n        expr: yuzu_fleet_agents_guardian_health_probe_failures{os=\"windows\"} > 0\n"})
        self.assertTrue(any("an alert in docs/prometheus/yuzu-alerts.yml reads" in p for p in found), found)


if __name__ == "__main__":
    sys.exit(unittest.main(verbosity=2))
