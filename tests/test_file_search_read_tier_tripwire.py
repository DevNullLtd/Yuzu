#!/usr/bin/env python3
"""Tripwire: the stored rows of the file_search and interaction plugins stay in the EXISTING Forensics read tier.

file_search is dispatched under FileRetrieval with AdminOrApproval (a Forensics row is single-target; a
search must stay launchable at a group or the fleet), yet what it stores is withheld from every reader
without a global Forensics:Read. ONE catalogue flag on its row (`StoredRowTier::ForensicsRead`) makes
`derive_forensics_plugin_set` put it in the set every read surface already holds, so the live bus, the
failure-text sanitiser, the SQL exclusion, the tracker scrub, the result-set refusal, the hardware notice
and the `response.forensics.read` audit row all apply with no edit: no second tier, no second permission
check, no new audit verb. A unit test cannot see most of these rows go missing; this gate pins them.

The interaction plugin is the second flagged plugin: it is dispatched under Infrastructure (a dialog or a
survey must stay launchable at a group or the fleet), but every one of its seven rows carries the flag,
because the tier is per plugin and what it stores (the text a user typed, the account that gave it) is
personal data. Its fragment is pinned for the compile-time check that every row carries the flag, and for
the two rows the owner ruled on: survey_result (a read) and survey_cancel (Infrastructure Write, no approval).

Pinned over server/core/src (comments stripped): the enum and its ordinary default, the one derivation, the
two catalogue defect rules and the four properties of EACH file_search row (the fragment holds exactly
FILE_SEARCH_ROWS rows, and each states each property once), the row count and the two new rows of the
interaction fragment; the tier flag named only in the enum, the derivation and the three
fragments; the plugin named by a string literal only in its fragment, the
enablement table and the action descriptions (a name-keyed special case, or a seed for the plugin in
server.cpp, is a second path around the set); no second-tier or new-audit-verb spelling. The four
`unrestricted_internal_consumer()` sites stay pinned, per site, by tests/test_response_store_read_tripwire.py.

The job results reader (#9233) is pinned the same way: `job_match` is named by no server source but
file_search_job_store.cpp, which holds exactly the four statements the file holds today (three of the answer
writer, one the results SELECT); `read_results_page` is called at exactly one production site, an `->` call inside
`FileSearchJobRunner::results`, and a `.` call anywhere fails; the runner's `results` is bound at exactly one
site, `make_ports`; and the two functions keep their order of checks (the runner: audit sink, reader
tri-state, lookup, store read, size trim, read row, the page returned only after its read row; the route:
the wired check, gate, query, resolver once, port), so a refactor that reads a row before the Forensics
answer, returns a page before its read row, or asks the resolver twice, fails here.

GREP LIMIT: lexical; it cannot see a branch that never runs, a plugin name built at run time or one split
across adjacent string literals (the unit tests assert the behaviour). `--selftest` deletes each required
statement (a row statement from each row in turn) and appends each forbidden spelling in memory and requires
the gate to name it.

Usage: python3 -I tests/test_file_search_read_tier_tripwire.py [--selftest]
"""
from __future__ import annotations

import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
SRC = os.path.join("server", "core", "src")
CAP_HPP = os.path.join(SRC, "command_capability.hpp")
SET_HPP = os.path.join(SRC, "forensics_plugin_set.hpp")
FRAGMENT = os.path.join(SRC, "capability_decls", "plugin_action_catalogue_file_search.hpp")
INTERACTION_FRAGMENT = os.path.join(SRC, "capability_decls", "plugin_action_catalogue_interaction.hpp")
CERT_FRAGMENT = os.path.join(SRC, "capability_decls", "plugin_action_catalogue_certificates.hpp")
FILTER_HPP = os.path.join(SRC, "response_tier_filter.hpp")
ENABLEMENT = os.path.join(SRC, "enablement_units.hpp")
STORE_CPP = os.path.join(SRC, "file_search_job_store.cpp")
RUNNER_CPP = os.path.join(SRC, "file_search_job_runner.cpp")
ROUTES_CPP = os.path.join(SRC, "file_search_job_routes.cpp")
MCP_CPP = os.path.join(SRC, "mcp_file_search_job.cpp")
DESCRIPTIONS = os.path.join(SRC, "agent_registry.cpp")
HINT = (" (this gate pins where the file_search and interaction stored rows are read; if the rule was legitimately "
        "changed, update docs/authz-model.md section 4 and the routed-concerns Forensics-tier row first, "
        "then tests/test_file_search_read_tier_tripwire.py)")

# The comment-free, whitespace-collapsed text the sibling #4990 gate already uses: one scanner, so a
# comment that mentions a token can neither satisfy nor break a check here either.
_spec = importlib.util.spec_from_file_location(
    "forensics_tier_wiring_lexical", os.path.join(HERE, "test_forensics_tier_wiring_lexical.py"))
_sib = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _sib
_spec.loader.exec_module(_sib)
canonical = _sib.canonical

# Each row: (id, file, a C++ snippet, why). The snippet is canonicalised like the text it is looked for
# in, so line wrapping and indentation do not matter.
REQUIRED: list[tuple[str, str, str, str]] = [
    ("tier-enum", CAP_HPP,
     "enum class StoredRowTier : uint8_t { Ordinary, ForensicsRead, };",
     "the catalogue flag that puts a plugin's stored rows in the Forensics read tier"),
    ("tier-default", CAP_HPP, "StoredRowTier stored_rows{StoredRowTier::Ordinary};",
     "a row's stored rows are ordinary unless it says otherwise: a changed default would withhold every plugin"),
    ("derive-adds-flagged", SET_HPP,
     "if (cap.stored_rows == StoredRowTier::ForensicsRead) names.push_back(ascii_lower(cap.plugin));",
     "the ONE place a flagged plugin joins the set every read surface holds"),
    ("defect-flagged-dash", SET_HPP,
     "for (const auto& plugin : flagged) { if (plugin.find('-') != std::string::npos)",
     "a flagged plugin whose name holds '-' cannot be told apart by the hardware poll's command-id split"),
    ("defect-flagged-mixed", SET_HPP, "if (ordinary_elsewhere.contains(plugin))",
     "the tier is per plugin: a flagged plugin with an ordinary row would withhold that row's output too"),
    ("row-plugin", FRAGMENT, '.plugin = "file_search",', "the flagged row is the file_search row"),
    ("row-stored-rows", FRAGMENT, ".stored_rows = StoredRowTier::ForensicsRead,",
     "without the flag the search results are readable at Response:Read"),
    ("row-dispatch-securable", FRAGMENT, '.securable = "FileRetrieval",',
     "the dispatch securable stays FileRetrieval, so fleet and group targeting stay possible"),
    ("row-gate", FRAGMENT, ".execute_gate = ExecuteGate::AdminOrApproval,",
     "launching a search by a non-administrator needs an approval"),
    ("interaction-rows", INTERACTION_FRAGMENT, "std::array<CommandCapability, 7> kPluginActionCatalogueInteraction",
     "the interaction plugin has seven rows, all in this fragment: a new row is a deliberate change here"),
    ("interaction-all-flagged", INTERACTION_FRAGMENT,
     "static_assert(std::ranges::all_of(kPluginActionCatalogueInteraction, [](const CommandCapability& row) { "
     "return row.stored_rows == StoredRowTier::ForensicsRead; }),",
     "the tier is per plugin: one unflagged interaction row would put every other row's answers back at Response:Read"),
    ("interaction-survey-result", INTERACTION_FRAGMENT,
     '.action = "survey_result", .dispatch_class = DispatchClass::ReadOnly, .mutability = Mutability::None, '
     '.securable = "Infrastructure", .operation = authz::Operation::Read, .risk_tier = authz::RiskTier::Medium, '
     '.execute_gate = ExecuteGate::None, .stored_rows = StoredRowTier::ForensicsRead,',
     "survey_result reads answers: a read on the dispatch securable, with the answers themselves behind Forensics:Read"),
    ("interaction-survey-cancel", INTERACTION_FRAGMENT,
     '.action = "survey_cancel", .dispatch_class = DispatchClass::Mutating, .mutability = Mutability::Irreversible, '
     '.securable = "Infrastructure", .operation = authz::Operation::Write, .risk_tier = authz::RiskTier::Medium, '
     '.execute_gate = ExecuteGate::None, .stored_rows = StoredRowTier::ForensicsRead,',
     "owner ruling 2026-11-28: survey_cancel needs Infrastructure Write and no approval step"),
    ("cert-rule", CERT_FRAGMENT,
     "if (row.stored_rows != StoredRowTier::ForensicsRead) return false;",
     "the rule the assertion applies: every certificates row must carry the Forensics read flag"),
    ("cert-all-rows", CERT_FRAGMENT,
     "static_assert(all_rows_forensics_read(kPluginActionCatalogueCertificates),",
     "the tier is per plugin: one row without the flag would split the plugin across two tiers"),
]

# The job results reader: (id, file, snippet, expected count in that file, why). The count is over the
# canonical text of that file, so a comment that mentions the snippet counts for nothing.
COUNTS: list[tuple[str, str, str, int, str]] = [
    ("job-match-statements", STORE_CPP, "file_search_job_store.job_match", 4,
     "job_match is touched by the answer writer's three statements and the one results SELECT, and nothing else: "
     "a new statement is a new reader or writer of Forensics-tier rows"),
    ("job-match-results-select", STORE_CPP, "FROM dev LEFT JOIN file_search_job_store.job_match m ON m.job_id = $1", 1,
     "the results SELECT reads job_match once, joined to the devices of one job"),
]
# Spellings counted across the whole tree: (id, snippet, the one file that holds it, why).
ONE_SITE: list[tuple[str, str, str, str]] = [
    ("results-reader-call", "->read_results_page(", RUNNER_CPP,
     "FileSearchJobStore::read_results_page is called only by FileSearchJobRunner::results, after the Forensics answer"),
    ("results-port-binding", "runner->results(", ROUTES_CPP,
     "the runner's results is bound once, by make_ports: a second route or tool reaches it through that binding"),
]
# Statements that must keep this order inside one function: (id, file, start marker, end marker, snippets, why).
ORDER: list[tuple[str, str, str, str, list[str], str]] = [
    ("results-order-runner", RUNNER_CPP, "FileSearchJobRunner::results(", "FileSearchJobRunner::view(",
     ["if (!d_.audit)", "if (!reader)", "reader->has_value()", "find_for(job_id, actor)", "->read_results_page(",
      "results_fit(page.entries, job_id, request.page_bytes)", "d_.audit(row(kForensicsReadVerb", "return page;"],
     "no row is read before the audit sink and the Forensics answer are judged, and no page is returned before its read row"),
    ("results-order-route", ROUTES_CPP, "void handle_results(", "void handle_cancel(",
     ["if (!wired(d) || !d.forensics_visibility_fn || !d.ports.results)", "admit(d, req, res, kResultsVerb",
      "parse_results_query(", "d.forensics_visibility_fn(req)", "d.ports.results("],
     "the unwired answer comes first, the gate runs before the query is read, the resolver is asked once and "
     "after the query, and the port is last"),
    ("results-order-mcp", MCP_CPP, "std::optional<Answer> results(", "std::optional<Answer> cancel(",
     ["if (!wired(d, c) || !c.forensics || !d.ports.results)", "admit(c, rows, routes::kResultsVerb",
      "parse_results_query(", "c.forensics()", "d.ports.results("],
     "the same order on the MCP tool: unwired, gate, query, resolver, port"),
]
# Spellings counted inside one function (id, file, start marker, end marker, snippet, count, why).
IN_FUNCTION: list[tuple[str, str, str, str, str, int, str]] = [
    ("results-resolver-once", ROUTES_CPP, "void handle_results(", "void handle_cancel(",
     "d.forensics_visibility_fn(req)", 1, "the resolver is asked once per request"),
    ("results-mcp-resolver-once", MCP_CPP, "std::optional<Answer> results(", "std::optional<Answer> cancel(",
     "c.forensics()", 1, "the resolver is asked once per tool call"),
]

# A "row-" statement is required once in EACH catalogue row, not once in the fragment. A row is an
# innermost brace block naming `.plugin` or `.action`; their number is pinned, so an added or lost row
# is acknowledged here.
FILE_SEARCH_ROWS = 2
ROW_BLOCK = re.compile(r"\{[^{}]*\}")
ROW_MARK = re.compile(r"\.(?:plugin|action)=")


def catalogue_rows(text: str) -> list[re.Match[str]]:
    return [m for m in ROW_BLOCK.finditer(text) if ROW_MARK.search(m.group())]


# Spellings that must NOT occur anywhere under server/core/src (a second tier, a new audit verb).
FORBIDDEN: list[tuple[str, str, str]] = [
    ("second-tier", r"\bTierVisibility\b|\brestricted_names\b|\bsame_securable\w*|StoredRowTier::SameSecurable",
     "stored file_search rows have no second read tier: they use the Forensics tier"),
    ("new-audit-verb", r"response\.restricted",
     "reads of stored file_search rows audit as response.forensics.read, never a verb of their own"),
    ("results-reader-dot-call", r"\.read_results_page\(",
     "read_results_page is called only by the runner's `->` call: a `.` call is a second reader of job_match"),
]

# The files that may name the tier flag, and the files that may name the plugin by a string literal.
TIER_FLAG_FILES = frozenset({CAP_HPP, SET_HPP, FRAGMENT, INTERACTION_FRAGMENT, CERT_FRAGMENT})
PLUGIN_NAME_FILES = frozenset({FRAGMENT, ENABLEMENT, DESCRIPTIONS})
TIER_FLAG = re.compile(r"\bStoredRowTier\b|\bstored_rows\b")
# A quote, or the raw-string opener `"(`, then the name, in any case: a SQL literal ('file_search' inside a
# string), a case variant and R"(file_search)" are all names. A bare identifier is not (f(file_search)).
PLUGIN_NAME = re.compile(r'(?:["\']|"\()file_search\b', re.IGNORECASE)

# A cheap raw-text prefilter: only a file that mentions one of these is canonicalised.
_PREFILTER = re.compile(
    r'file_search|StoredRowTier|stored_rows|response\.restricted|job_match|read_results_page|->results\(|'
    r"TierVisibility|restricted_names|same_securable", re.IGNORECASE)
_SRC_EXTS = (".cpp", ".hpp", ".h", ".cc")


def load(root: str = REPO_ROOT) -> dict[str, str]:
    """{path relative to the repo: canonical text} for every file that matters to a check."""
    wanted = {CAP_HPP, SET_HPP, FRAGMENT, INTERACTION_FRAGMENT, CERT_FRAGMENT, STORE_CPP, RUNNER_CPP, ROUTES_CPP,
              MCP_CPP}
    out: dict[str, str] = {}
    for dirpath, _dirs, files in os.walk(os.path.join(root, SRC)):
        for name in files:
            if not name.endswith(_SRC_EXTS):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            with open(full, encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
            if rel in wanted or _PREFILTER.search(raw):
                out[rel] = canonical(raw)
    return out


def _slice(text: str, start: str, end: str) -> str | None:
    """The text from the first `start` to the next `end`, or None when either marker is missing."""
    a = text.find(canonical(start).strip())
    if a < 0:
        return None
    b = text.find(canonical(end).strip(), a)
    return None if b < 0 else text[a:b]


def reader_problems(texts: dict[str, str]) -> list[tuple[str, str]]:
    """The job results reader pins: where job_match is named, how many sites, in what order."""
    found: list[tuple[str, str]] = []
    for rid, path, snippet, n, why in COUNTS:
        got = texts.get(path, "").count(canonical(snippet).strip())
        if got != n:
            found.append((rid, f"{path} holds `{snippet}` {got} time(s), expected {n}: {why}{HINT}"))
    for path, text in sorted(texts.items()):
        if path != STORE_CPP and re.search(r"\bjob_match\b", text):
            found.append(("job-match-outside", f"{path} names job_match; only {STORE_CPP} may: its one reader is "
                          f"FileSearchJobStore::read_results_page{HINT}"))
    for rid, snippet, home, why in ONE_SITE:
        needle = canonical(snippet).strip()
        sites = {path: t.count(needle) for path, t in texts.items() if needle in t}
        if sites != {home: 1}:
            found.append((rid, f"`{snippet}` is spelled at {sites or 'no site'}, expected exactly once in {home}: "
                          f"{why}{HINT}"))
    for rid, path, start, end, snippet, n, why in IN_FUNCTION:
        body = _slice(texts.get(path, ""), start, end)
        got = -1 if body is None else body.count(canonical(snippet).strip())
        if got != n:
            found.append((rid, f"{path}: `{snippet}` appears {got} time(s) between `{start}` and `{end}`, "
                          f"expected {n}: {why}{HINT}"))
    for rid, path, start, end, snippets, why in ORDER:
        body = _slice(texts.get(path, ""), start, end)
        at = [-1 if body is None else body.find(canonical(x).strip()) for x in snippets]
        if body is None or min(at) < 0 or at != sorted(at):
            found.append((rid, f"{path}: the statements {snippets} are missing or out of order between "
                          f"`{start}` and `{end}`: {why}{HINT}"))
    return found


def problems(texts: dict[str, str]) -> list[tuple[str, str]]:
    """Every violated rule as (id, message); empty when the gate holds."""
    found: list[tuple[str, str]] = []
    for rid, path, snippet, why in REQUIRED:
        text = texts.get(path)
        needle = canonical(snippet).strip()
        if text is None:
            found.append((rid, f"{path} is missing: {why}{HINT}"))
        elif rid.startswith("row-"):
            if any(m.group().count(needle) != 1 for m in catalogue_rows(text)) or needle not in text:
                found.append((rid, f"{path}: not every row holds `{snippet}` exactly once: {why}{HINT}"))
        elif needle not in text:
            found.append((rid, f"{path} no longer holds `{snippet}`: {why}{HINT}"))
    rows = len(catalogue_rows(texts.get(FRAGMENT, "")))
    if rows != FILE_SEARCH_ROWS:
        found.append(("row-count", f"{FRAGMENT} holds {rows} catalogue rows, expected {FILE_SEARCH_ROWS}{HINT}"))
    for rid, pattern, why in FORBIDDEN:
        for path, text in sorted(texts.items()):
            if re.search(pattern, text):
                found.append((rid, f"{path} spells a forbidden form: {why}{HINT}"))
    for path, text in sorted(texts.items()):
        if path not in TIER_FLAG_FILES and TIER_FLAG.search(text):
            found.append(("tier-flag-outside", f"{path} names the stored-row tier flag; only the enum, the "
                          f"derivation and the file_search, interaction and certificates fragments may{HINT}"))
        if path not in PLUGIN_NAME_FILES and PLUGIN_NAME.search(text):
            found.append(("plugin-name-outside", f"{path} names the file_search plugin by a string literal; "
                          f"a name-keyed special case is a second path around the Forensics set{HINT}"))
    return found + reader_problems(texts)


def selftest() -> int:
    """Mutate the real sources in memory (nothing on disk is touched) and require each mutation named."""
    failures: list[str] = []

    def expect(cond: bool, what: str) -> None:
        if not cond:
            failures.append(what)
            print(f"FAIL: {what}", file=sys.stderr)

    def ids(texts: dict[str, str]) -> set[str]:
        return {rid for rid, _ in problems(texts)}

    base = load()
    expect(problems(base) == [], "the real tree must pass the gate: " + "; ".join(m for _, m in problems(base)))
    expect(len(REQUIRED) >= 15, "the required-statement list must not shrink silently")

    for rid, path, snippet, _why in REQUIRED:
        text = base.get(path, "")
        needle = canonical(snippet).strip()
        if needle not in text:
            expect(False, f"{rid}: the statement does not match the real source (stale snippet)")
            continue
        if rid.startswith("row-"):
            for i, row in enumerate(catalogue_rows(text)):
                cut = row.group().replace(needle, "", 1)
                deleted = dict(base, **{path: text[:row.start()] + cut + text[row.end():]})
                expect(cut != row.group() and rid in ids(deleted),
                       f"{rid}: deleting its statement from row {i} was NOT detected")
        else:
            deleted = dict(base, **{path: text.replace(needle, "", 1)})
            expect(rid in ids(deleted), f"{rid}: deleting its statement was NOT detected")
        # A comment that merely mentions the statement must not satisfy it.
        commented = dict(base, **{path: canonical("// " + snippet + "\n")})
        expect(rid in ids(commented), f"{rid}: a comment mentioning its statement satisfied it")

    # A lost row, and an added row that states none of the properties.
    fragment = base.get(FRAGMENT, "")
    rows = catalogue_rows(fragment)
    expect(len(rows) == FILE_SEARCH_ROWS, "the row finder must see every file_search row")
    for i, row in enumerate(rows):
        lost = dict(base, **{FRAGMENT: fragment[:row.start()] + fragment[row.end():]})
        expect("row-count" in ids(lost), f"row-count: losing row {i} was NOT detected")
    bare = ids(dict(base, **{FRAGMENT: fragment + canonical('{.action = "x",}')}))
    expect({"row-count", "row-plugin", "row-stored-rows", "row-dispatch-securable", "row-gate"} <= bare,
           "row-*: an added row without the statements was NOT detected")

    for rid, pattern, _why in FORBIDDEN:
        spelling = {"second-tier": "TierVisibility x;", "new-audit-verb": '"response.restricted.read"',
                    "results-reader-dot-call": "store.read_results_page(j, a, 1, 2);"}[rid]
        expect(rid in ids(dict(base, **{FILTER_HPP: base.get(FILTER_HPP, "") + canonical(spelling)})),
               f"{rid}: appending its spelling was NOT detected")
        expect(re.search(pattern, canonical("// " + spelling)) is None,
               f"{rid}: a comment spelling must not count")
    for spelling in ("restricted_names()", "StoredRowTier::SameSecurable", "same_securable_granted"):
        expect("second-tier" in ids(dict(base, **{FILTER_HPP: base.get(FILTER_HPP, "") + canonical(spelling + ";")})),
               f"second-tier: `{spelling}` was NOT detected")

    # Naming the flag, or the plugin, in a file outside the pinned lists.
    outside = os.path.join(SRC, "forensics_read_audit.hpp")
    expect("tier-flag-outside" in ids(dict(base, **{outside: canonical("auto t = StoredRowTier::Ordinary;")})),
           "tier-flag-outside: the flag named in another file was NOT detected")
    expect("tier-flag-outside" in ids(dict(base, **{outside: canonical("if (cap.stored_rows == x) {}")})),
           "tier-flag-outside: .stored_rows read in another file was NOT detected")
    expect("plugin-name-outside" in ids(dict(base, **{outside: canonical('if (p == "file_search") {}')})),
           "plugin-name-outside: the plugin named in another file was NOT detected")
    expect("plugin-name-outside" not in ids(dict(base, **{outside: canonical('// "file_search" in a comment')})),
           "plugin-name-outside: a comment mention must not count")
    server_cpp = os.path.join(SRC, "server.cpp")  # the removed default-off seed must not come back
    seed = canonical('seed_kill_switch_default_off("file_search");')
    expect("plugin-name-outside" in ids(dict(base, **{server_cpp: base.get(server_cpp, "") + seed})),
           "plugin-name-outside: a file_search seed in server.cpp was NOT detected")
    for what, spelling in (("a SQL literal", 'auto q = "WHERE plugin = \'file_search\'";'),
                           ("a case variant", 'if (p == "File_Search") {}'),
                           ("a raw string", 'auto r = R"(file_search)";')):
        expect("plugin-name-outside" in ids(dict(base, **{outside: canonical(spelling)})),
               f"plugin-name-outside: {what} in another file was NOT detected")
    expect("plugin-name-outside" not in ids(dict(base, **{outside: canonical("use(file_search);")})),
           "plugin-name-outside: a bare identifier must not count")

    # The job results reader: a copy, a deletion and a reordering of each pinned statement.
    outside_cpp = os.path.join(SRC, "file_search_job_api.hpp")
    expect("job-match-outside" in ids(dict(base, **{outside_cpp: canonical('auto q = "SELECT * FROM job_match";')})),
           "job-match-outside: job_match named in another file was NOT detected")
    expect("job-match-outside" not in ids(dict(base, **{outside_cpp: canonical("// job_match in a comment\n")})),
           "job-match-outside: a comment mention must not count")
    expect("job-match-outside" not in ids(dict(base, **{outside_cpp: canonical('auto n = "job_match_row_bytes";')})),
           "job-match-outside: a longer identifier must not count")
    for rid, path, snippet, n, _why in COUNTS:
        text = base.get(path, "")
        needle = canonical(snippet).strip()
        expect(text.count(needle) == n, f"{rid}: the statement does not match the real source (stale snippet)")
        expect(rid in ids(dict(base, **{path: text + needle})), f"{rid}: an extra copy was NOT detected")
        expect(rid in ids(dict(base, **{path: text.replace(needle, "", 1)})),
               f"{rid}: deleting a copy was NOT detected")
    stray = canonical('const auto s = "SELECT 1 FROM file_search_job_store.job_match";')
    expect("job-match-statements" in ids(dict(base, **{STORE_CPP: base.get(STORE_CPP, "") + stray})),
           "job-match-statements: a new statement in the store was NOT detected")
    for rid, snippet, home, _why in ONE_SITE:
        needle = canonical(snippet).strip()
        expect(rid in ids(dict(base, **{outside_cpp: canonical(snippet + "x);")})),
               f"{rid}: a second site was NOT detected")
        expect(rid in ids(dict(base, **{home: base.get(home, "").replace(needle, "", 1)})),
               f"{rid}: losing the one site was NOT detected")
        expect(rid not in ids(dict(base, **{outside_cpp: canonical("// " + snippet + "x);\n")})),
               f"{rid}: a comment mention must not count")
    for rid, path, start, end, snippet, n, _why in IN_FUNCTION:
        text = base.get(path, "")
        body = _slice(text, start, end) or ""
        needle = canonical(snippet).strip()
        expect(body.count(needle) == n, f"{rid}: the statement does not match the real source (stale snippet)")
        at = text.find(body)
        expect(rid in ids(dict(base, **{path: text[:at] + body + needle + text[at + len(body):]})),
               f"{rid}: a second ask was NOT detected")
        expect(rid in ids(dict(base, **{path: text.replace(body, body.replace(needle, "", 1), 1)})),
               f"{rid}: losing the ask was NOT detected")
    for rid, path, start, end, snippets, _why in ORDER:
        text = base.get(path, "")
        body = _slice(text, start, end) or ""
        at = text.find(body)
        for x in snippets:
            needle = canonical(x).strip()
            expect(needle in body, f"{rid}: `{x}` does not match the real source (stale snippet)")
            moved = body.replace(needle, "", 1) + needle  # the statement runs last instead of in its place
            if x != snippets[-1]:
                expect(rid in ids(dict(base, **{path: text[:at] + moved + text[at + len(body):]})),
                       f"{rid}: moving `{x}` to the end was NOT detected")
            expect(rid in ids(dict(base, **{path: text.replace(body, body.replace(needle, "", 1), 1)})),
                   f"{rid}: deleting `{x}` was NOT detected")

    print(f"selftest: {len(failures)} failure(s)")
    return 1 if failures else 0


def main() -> int:
    if "--selftest" in sys.argv[1:]:
        return selftest()
    found = problems(load())
    for rid, msg in found:
        print(f"FAIL [{rid}]: {msg}", file=sys.stderr)
    if found:
        return 1
    print("test_file_search_read_tier_tripwire: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
