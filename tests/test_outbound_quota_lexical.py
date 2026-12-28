#!/usr/bin/env python3
"""PR 2.1 lexical gate: the outbound quota engine stays pure, bounded and neutral.

What it reads: server/core/src/outbound_quota_groups.{hpp,cpp} (the engine), the sender
(outbound_sender.{hpp,cpp}, for check 5 only) and docs/user-manual/metrics.md (check 6). Comments and
string literals are blanked before the code checks, so a comment satisfies nothing and trips
nothing. A source scan: it says nothing about what runs; the behavioural proof is
tests/unit/server/test_outbound_quota_groups.cpp.

  1. Purity of the includes: the engine includes no store, `pg/`, `httplib`, `spdlog`, secret or
     transport header, and not the sender.
  2. No clock and no sleep: the engine reads no process clock (`now` is passed in) and never sleeps.
  3. No thread: the engine starts none and detaches none.
  4. No call out under the lock: between a lock guard and the end of its block the engine calls
     neither the metrics registry nor any counting helper (the engine writes no counter; the sender
     counts, and `seed_metrics` only creates the series).
  5. Neutrality: neither the engine nor the sender names a vendor's rate-limit header (the
     `RateLimit` family); header names live in packs, fixtures and docs only.
  6. Metrics: the three counter names are constants of the engine, appear in docs/user-manual/
     metrics.md, and the series the engine creates carry only the labels `reason` and `result`.
  7. Bounds and the cap: kMaxGroups is 1024 and kMaxBuckets is 4096, and `hold_group` holds a
     duration at kRetryAfterHorizonCap.
  8. One mutex: the header declares exactly one `std::mutex` and every guard in the source takes it.

The self-test mutates synthetic in-memory copies of the real files only; the real-tree test runs the
live checks over the tree this file sits in. The mutation suite for the engine itself is
tests/unit/server/mutants/outbound_quota_mutants.py.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = "server/core/src/"
HPP = SRC + "outbound_quota_groups.hpp"
CPP = SRC + "outbound_quota_groups.cpp"
SENDER = (SRC + "outbound_sender.hpp", SRC + "outbound_sender.cpp")
METRICS_DOC = "docs/user-manual/metrics.md"
FILES = (HPP, CPP) + SENDER + (METRICS_DOC,)

METRIC_NAMES = (
    "yuzu_server_outbound_quota_deferred_total",
    "yuzu_server_outbound_quota_observations_total",
    "yuzu_server_outbound_quota_group_holds_total",
)
ALLOWED_LABELS = {"reason", "result"}
FORBIDDEN_INCLUDES = ("httplib", "pg/", "_store.hpp", "spdlog", "secret_codec", "secure_buffer",
                      "outbound_transport", "outbound_sender")
CLOCK_RE = re.compile(
    r"\b(?:steady_clock|system_clock|high_resolution_clock|file_clock|utc_clock)\s*::\s*now\b"
    r"|\bclock_gettime\b|\bgettimeofday\b|\bstd::time\s*\(|\bsleep_for\b|\bsleep_until\b"
    r"|\bthis_thread\b|\busleep\b|\bnanosleep\b")
THREAD_RE = re.compile(r"\bstd::(?:thread|jthread|async)\b|\bpthread_create\b|\.detach\s*\(")
GUARD_RE = re.compile(r"\bstd::(?:lock_guard|unique_lock|scoped_lock)\b")
OUTCALL_RE = re.compile(r"\bmetrics_\b|->\s*counter\s*\(|\.\s*increment\s*\(|->\s*describe\s*\("
                        r"|\bcount\s*\(|\bspdlog\b")
RATELIMIT_RE = re.compile(r"ratelimit", re.IGNORECASE)

_STRIP_RE = re.compile(r"//[^\n]*|/\*.*?\*/|\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)+'", re.S)


def blank(text):
    """`text` with comments and string literals replaced by spaces (newlines and offsets kept)."""
    return _STRIP_RE.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), text)


def block_end(text, pos):
    """Offset of the `}` that closes the block `pos` is in (len(text) when unclosed)."""
    depth = 0
    for i in range(pos, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            if depth == 0:
                return i
            depth -= 1
    return len(text)


def function_body(code, name):
    """The text between the braces of the function `name` (a definition, in blanked code)."""
    m = re.search(r"\b" + re.escape(name) + r"\s*\([^;{]*\)\s*(?:const\s*)?\{", code)
    if not m:
        return None
    start = m.end()
    return code[start:block_end(code, start)]


def check1(files):
    probs = []
    for f in (HPP, CPP):
        for n, line in enumerate(files[f].splitlines(), 1):
            m = re.match(r"\s*#\s*include\s*[<\"]([^>\"]+)[>\"]", line)
            if m and any(bad in m.group(1) for bad in FORBIDDEN_INCLUDES):
                probs.append(f"{f}:{n}: includes {m.group(1)} (the engine is pure)")
    return probs


def check2_3(files):
    probs = []
    for f in (HPP, CPP):
        code = blank(files[f])
        for rx, what in ((CLOCK_RE, "reads a clock or sleeps"), (THREAD_RE, "starts a thread")):
            for m in rx.finditer(code):
                probs.append(f"{f}: {what}: {m.group().strip()}")
    return probs


def check4(files):
    probs = []
    code = blank(files[CPP])
    for m in GUARD_RE.finditer(code):
        held = code[m.end():block_end(code, m.end())]
        for bad in OUTCALL_RE.finditer(held):
            probs.append(f"{CPP}: `{bad.group().strip()}` while a lock is held")
    return probs


def check5(files):
    return [f"{f}: names a rate-limit header" for f in (HPP, CPP) + SENDER
            if RATELIMIT_RE.search(files[f])]


def check6(files):
    probs = []
    for name in METRIC_NAMES:
        if name not in files[HPP]:
            probs.append(f"{HPP}: counter name {name} is not a constant of the engine")
        if name not in files[METRICS_DOC]:
            probs.append(f"{METRICS_DOC}: no row for {name}")
    for label in re.findall(r"\{\s*\{\s*\"(\w+)\"\s*,", files[CPP]):
        if label not in ALLOWED_LABELS:
            probs.append(f"{CPP}: series label `{label}` (only reason and result are allowed)")
    for label in re.findall(r"\(\s*\{\s*\{\s*\"(\w+)\"\s*,", files[CPP]):
        if label not in ALLOWED_LABELS:
            probs.append(f"{CPP}: series label `{label}`")
    return sorted(set(probs))


def check7(files):
    probs = []
    for const, value in (("kMaxGroups", 1024), ("kMaxBuckets", 4096)):
        m = re.search(r"\b" + const + r"\s*=\s*(\d+)\s*;", blank(files[HPP]))
        if not m or int(m.group(1)) != value:
            probs.append(f"{HPP}: {const} is not {value}")
    body = function_body(blank(files[CPP]), "OutboundQuotaGroups::hold_group")
    if body is None or "kRetryAfterHorizonCap" not in body:
        probs.append(f"{CPP}: hold_group does not hold a duration at kRetryAfterHorizonCap")
    return probs


def check8(files):
    probs = []
    if len(re.findall(r"\bstd::mutex\b", blank(files[HPP]))) != 1:
        probs.append(f"{HPP}: the engine must declare exactly one std::mutex")
    for m in re.finditer(r"\bstd::lock_guard\s*<[^>]*>\s+\w+\s*([{(])\s*([^})]*)", blank(files[CPP])):
        if m.group(2).strip() != "mutex_":
            probs.append(f"{CPP}: a guard takes `{m.group(2).strip()}`, not mutex_")
    return probs


def problems(files):
    out = []
    for check in (check1, check2_3, check4, check5, check6, check7, check8):
        out += check(files)
    return out


def read_real(root=ROOT):
    return {f: (pathlib.Path(root) / f).read_text(encoding="utf-8", errors="replace")
            for f in FILES}


class RealTree(unittest.TestCase):
    def test_the_tree_passes(self):
        probs = problems(read_real())
        self.assertEqual(probs, [], "\n".join(probs))


class SelfTest(unittest.TestCase):
    """Each mutation of the real text must be flagged, or the gate is decorative."""

    @classmethod
    def setUpClass(cls):
        cls.real = read_real()

    def mutate(self, name, fn):
        files = dict(self.real)
        before = files[name]
        files[name] = fn(before)
        self.assertNotEqual(before, files[name], "the mutation did not change the text")
        return problems(files)

    def flagged(self, got, needle):
        self.assertTrue(any(needle in g for g in got), f"{needle!r} not flagged: {got}")

    def test_the_real_tree_is_clean_before_mutating(self):
        self.assertEqual(problems(self.real), [])

    def test_a_forbidden_include_is_flagged(self):
        for inc in ('"outbound_connection_store.hpp"', "<httplib.h>", "<spdlog/spdlog.h>",
                    '"outbound_sender.hpp"', '"pg/pg_pool.hpp"'):
            got = self.mutate(CPP, lambda t, i=inc: t.replace("#include <algorithm>",
                                                                "#include <algorithm>\n#include " + i, 1))
            self.flagged(got, "includes")

    def test_a_clock_read_is_flagged(self):
        got = self.mutate(CPP, lambda t: t.replace(
            "if (duration <= std::chrono::seconds{0})",
            "const auto n = std::chrono::steady_clock::now();\n    if (duration <= std::chrono::seconds{0})", 1))
        self.flagged(got, "reads a clock")

    def test_a_sleep_is_flagged(self):
        got = self.mutate(CPP, lambda t: t.replace(
            "if (duration <= std::chrono::seconds{0})",
            "std::this_thread::sleep_for(std::chrono::seconds{1});\n    if (duration <= std::chrono::seconds{0})", 1))
        self.flagged(got, "reads a clock or sleeps")

    def test_a_thread_is_flagged(self):
        got = self.mutate(CPP, lambda t: t.replace(
            "if (duration <= std::chrono::seconds{0})",
            "std::thread([] {}).detach();\n    if (duration <= std::chrono::seconds{0})", 1))
        self.flagged(got, "starts a thread")

    def test_a_clock_or_thread_only_in_a_comment_or_string_is_not_flagged(self):
        got = self.mutate(CPP, lambda t: t.replace(
            "if (duration <= std::chrono::seconds{0})",
            '// std::chrono::steady_clock::now() and std::thread are not used here\n'
            '    const char* s = "steady_clock::now()";\n    (void)s;\n'
            "    if (duration <= std::chrono::seconds{0})", 1))
        self.assertEqual(got, [])

    def test_a_counter_under_the_lock_is_flagged(self):
        got = self.mutate(CPP, lambda t: t.replace(
            "        decide_locked(out, group, scope, budgeted, now);\n",
            "        decide_locked(out, group, scope, budgeted, now);\n"
            "        count(kDeferredMetric, {}, {});\n", 1))
        self.flagged(got, "while a lock is held")

    def test_the_registry_under_the_lock_is_flagged(self):
        got = self.mutate(CPP, lambda t: t.replace(
            "        decide_locked(out, group, scope, budgeted, now);\n",
            "        decide_locked(out, group, scope, budgeted, now);\n"
            "        metrics_->counter(kDeferredMetric).increment();\n", 1))
        self.flagged(got, "while a lock is held")

    def test_a_rate_limit_header_in_the_engine_or_the_sender_is_flagged(self):
        for name in (HPP, CPP) + SENDER:
            got = self.mutate(name, lambda t: t + '\n// reads X-RateLimit-Remaining\n')
            self.flagged(got, "rate-limit header")

    def test_a_missing_doc_row_is_flagged(self):
        got = self.mutate(METRICS_DOC, lambda t: t.replace(METRIC_NAMES[1], "yuzu_other"))
        self.flagged(got, METRIC_NAMES[1])

    def test_a_group_label_is_flagged(self):
        got = self.mutate(CPP, lambda t: t.replace('{{"reason", std::string{quota_why_name(why)}}}',
                                                   '{{"group", std::string{quota_why_name(why)}}}'))
        self.flagged(got, "series label `group`")

    def test_a_changed_bound_is_flagged(self):
        got = self.mutate(HPP, lambda t: t.replace("kMaxBuckets = 4096", "kMaxBuckets = 1000000"))
        self.flagged(got, "kMaxBuckets")

    def test_a_missing_cap_is_flagged(self):
        got = self.mutate(CPP, lambda t: t.replace(
            "duration = std::min(duration, kRetryAfterHorizonCap);", ""))
        self.flagged(got, "kRetryAfterHorizonCap")

    def test_a_second_mutex_is_flagged(self):
        got = self.mutate(HPP, lambda t: t.replace("    mutable std::mutex mutex_;",
                                                    "    mutable std::mutex mutex_;\n    std::mutex other_;"))
        self.flagged(got, "exactly one std::mutex")

    def test_a_guard_on_another_mutex_is_flagged(self):
        got = self.mutate(CPP, lambda t: t.replace(
            "const std::lock_guard<std::mutex> lock{mutex_};\n    return holds_.size()",
            "const std::lock_guard<std::mutex> lock{other_};\n    return holds_.size()", 1))
        self.flagged(got, "not mutex_")


if __name__ == "__main__":
    unittest.main()
