#!/usr/bin/env python3
"""Static lexical gate: the File path verification stays ON at 5 s unless the operator sets it (#7877 item 48).

The File mechanism's periodic directory-identity verification (#5719 item 5) is ON by default,
every 5 s, and an operator can set the interval, or turn it off with 0, at boot through
--spark-file-path-verify-interval (env YUZU_AGENT_SPARK_FILE_PATH_VERIFY_INTERVAL). A default of
0 would silently switch off the periodic rename check fleet-wide (the parent watch still detects
a rename where it is armed, but not where it cannot be), and nothing unit-tests the two links that
carry the operator's value (or its absence) into the factory: main.cpp's option and agent.cpp's
call (the Catch2 cases observe the factory default, the Config default and the clamp). Pinned here:

  1. agents/core/src/main.cpp: the option `--spark-file-path-verify-interval` is bound to
     `cfg.spark_file_path_verify_interval_s`, its chain carries `->default_val(5)` and the env
     name, and it carries NO validator (`->check(`, `CLI::Range`, `->transform(`): CLI11 runs a
     validator on an ENVIRONMENT value and silently drops a value that fails it. The range is
     checked after `CLI11_PARSE(app, argc, argv);` with `< 0 ||` and `> 86400`, refusing with
     EXIT_FAILURE.
  2. agents/core/src/agent.cpp: exactly one statement
     `const auto <name> = clamp_file_path_verify(cfg_.spark_file_path_verify_interval_s);` and
     exactly one `make_file_mechanism(` call, whose arguments are exactly
     `spark_detached_workers_, <name>`.
  3. agents/core/include/yuzu/agent/agent.hpp: the field default is
     `int spark_file_path_verify_interval_s{5};` exactly once.

Every pattern and every mutation anchor here is FILE-owned (it names the File option, field or
env var), never generic text shared with the Registry option: the Registry default is expected to
change in its own change, and a shared anchor would turn this gate red there.

Robustness: comments are stripped (string literals kept) and whitespace collapsed before matching,
so a comment quoting a pattern cannot satisfy it. Carries an in-memory mutation self-test; a
mutation whose pattern no longer matches fails loudly (stale pattern) rather than passing
vacuously. WHAT THIS CANNOT PROVE: it is lexical. It does not run the CLI parser (so it cannot see
a default installed by some other route), it does not follow a second construction of the File
mechanism added in another file, and it cannot see control flow that keeps the tokens but changes
which value reaches the call. Parser behaviour (unset, empty, 0, negative, over-range, malformed)
is observed by running the built agent, not by this gate.

Usage: python3 tests/test_file_verify_wiring_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAIN_CPP = ROOT / "agents" / "core" / "src" / "main.cpp"
AGENT_CPP = ROOT / "agents" / "core" / "src" / "agent.cpp"
AGENT_HPP = ROOT / "agents" / "core" / "include" / "yuzu" / "agent" / "agent.hpp"
HINT = (" (this gate pins the File verification default-on wiring; if the files were"
        " legitimately restructured, update the patterns AND the MUTATIONS in"
        " tests/test_file_verify_wiring_lexical.py)")

OPT = "--spark-file-path-verify-interval"
FIELD = "spark_file_path_verify_interval_s"
ENV = "YUZU_AGENT_SPARK_FILE_PATH_VERIFY_INTERVAL"

_TOKEN = re.compile(r'"(?:\\.|[^"\\\n])*"|//[^\n]*|/\*.*?\*/', re.S)


def normalise(src):
    """Strip comments (string literals kept) and collapse whitespace."""
    def keep(m):
        return m.group(0) if m.group(0).startswith('"') else " "
    return re.sub(r"\s+", " ", _TOKEN.sub(keep, src))


def statement_from(t, start):
    """The text from `start` to the first `;` that is outside a string literal."""
    i = start
    while i < len(t):
        c = t[i]
        if c == '"':
            m = re.compile(r'"(?:\\.|[^"\\])*"').match(t, i)
            i = m.end() if m else i + 1
            continue
        if c == ";":
            return t[start:i + 1]
        i += 1
    return t[start:]


def main_problems(src):
    t = normalise(src)
    out = []
    starts = [m.start() for m in re.finditer(re.escape('app.add_option("' + OPT + '"'), t)]
    if len(starts) != 1:
        return ["main.cpp does not declare the option %s exactly once (found %d)%s"
                % (OPT, len(starts), HINT)]
    stmt = statement_from(t, starts[0])
    if not re.search(r'^app\.add_option\("' + re.escape(OPT) + r'", cfg\.' + FIELD + r",", stmt):
        out.append("the option is no longer bound to cfg.%s%s" % (FIELD, HINT))
    if "->default_val(5)" not in stmt:
        out.append("the option's chain no longer carries ->default_val(5): the default is not "
                   "the 5 s that keeps verification on" + HINT)
    if '->envname("' + ENV + '")' not in stmt:
        out.append("the option's chain no longer names the env var " + ENV + HINT)
    for banned in ("->check(", "CLI::Range", "->transform(", "->each(", "->expected("):
        if banned in stmt:
            out.append("the option carries `%s`: CLI11 silently drops an environment value that "
                       "fails a validator, so the range must be checked after the parse%s"
                       % (banned, HINT))
    parse = t.find("CLI11_PARSE(app, argc, argv);")
    check = re.search(
        r"if \( ?cfg\." + FIELD + r" < 0 \|\| cfg\." + FIELD + r" > 86400 ?\) \{"
        r"[^{}]*return EXIT_FAILURE; ?\}", t)
    if parse < 0:
        out.append("main.cpp no longer calls CLI11_PARSE(app, argc, argv)" + HINT)
    elif not check:
        out.append("the post-parse 0..86400 range check (refusing with EXIT_FAILURE) is gone or "
                   "changed" + HINT)
    elif check.start() < parse:
        out.append("the range check no longer follows CLI11_PARSE" + HINT)
    return out


def agent_problems(src):
    t = normalise(src)
    out = []
    decls = re.findall(
        r"const auto (\w+) = clamp_file_path_verify\( ?cfg_\." + FIELD + r" ?\);", t)
    calls = re.findall(r"make_file_mechanism\(", t)
    if len(decls) != 1:
        out.append("agent.cpp does not hold exactly one `const auto <x> = "
                   "clamp_file_path_verify(cfg_.%s);` (found %d)%s" % (FIELD, len(decls), HINT))
    if len(calls) != 1:
        out.append("agent.cpp does not call make_file_mechanism( exactly once (found %d): a "
                   "second construction site is a second default%s" % (len(calls), HINT))
    if len(decls) == 1 and len(calls) == 1:
        want = r"make_file_mechanism\( ?spark_detached_workers_, ?%s ?\)" % re.escape(decls[0])
        if not re.search(want, t):
            out.append("the make_file_mechanism call no longer passes exactly "
                       "(spark_detached_workers_, %s), the clamped operator value%s"
                       % (decls[0], HINT))
    return out


def hpp_problems(src):
    t = normalise(src)
    n = len(re.findall(r"\bint " + FIELD + r"\{5\};", t))
    if n != 1:
        return ["agent.hpp does not declare `int %s{5};` exactly once (found %d)%s"
                % (FIELD, n, HINT)]
    return []


def problems(main_src, agent_src, hpp_src):
    return main_problems(main_src) + agent_problems(agent_src) + hpp_problems(hpp_src)


# (name, file key, old text, new text). Each `old` must occur exactly once in its file, and is
# anchored on File-owned text.
HELP_END = 'Env: YUZU_AGENT_SPARK_FILE_PATH_VERIFY_INTERVAL.")\n        ->default_val(5)'
MUTATIONS = [
    ("main.cpp default 5 -> 0", "main", HELP_END,
     HELP_END.replace("->default_val(5)", "->default_val(0)")),
    ("main.cpp default 5 -> 60", "main", HELP_END,
     HELP_END.replace("->default_val(5)", "->default_val(60)")),
    ("main.cpp gains a CLI::Range validator", "main", HELP_END,
     HELP_END.replace("->default_val(5)", "->default_val(5)->check(CLI::Range(0, 86400))")),
    ("main.cpp env name dropped", "main",
     '->envname("YUZU_AGENT_SPARK_FILE_PATH_VERIFY_INTERVAL");', ';'),
    ("main.cpp ceiling widened", "main",
     "cfg.spark_file_path_verify_interval_s > 86400",
     "cfg.spark_file_path_verify_interval_s > 864000"),
    ("main.cpp range check removed", "main",
     "cfg.spark_file_path_verify_interval_s < 0 ||", "false ||"),
    ("main.cpp option bound to another field", "main",
     'app.add_option("--spark-file-path-verify-interval", cfg.spark_file_path_verify_interval_s,',
     'app.add_option("--spark-file-path-verify-interval", cfg.spark_disable,'),
    ("agent.cpp passes a literal to the factory", "agent",
     "make_file_mechanism(spark_detached_workers_, file_path_verify)",
     "make_file_mechanism(spark_detached_workers_, std::chrono::milliseconds{0})"),
    ("agent.cpp factory called with one argument", "agent",
     "make_file_mechanism(spark_detached_workers_, file_path_verify)",
     "make_file_mechanism(spark_detached_workers_)"),
    ("agent.cpp clamps another field", "agent",
     "clamp_file_path_verify(cfg_.spark_file_path_verify_interval_s);",
     "clamp_file_path_verify(cfg_.spark_disable);"),
    ("agent.cpp real call commented out, quoted in a comment", "agent",
     "                try_register(SparkType::File,\n"
     "                             make_file_mechanism(spark_detached_workers_, file_path_verify));",
     "                // make_file_mechanism(spark_detached_workers_, file_path_verify)\n"
     "                try_register(SparkType::File, nullptr);"),
    ("agent.hpp field default 5 -> 0", "hpp",
     "int spark_file_path_verify_interval_s{5};", "int spark_file_path_verify_interval_s{0};"),
]


class FileVerifyDefaultWiring(unittest.TestCase):
    srcs = {
        "main": MAIN_CPP.read_text(encoding="utf-8"),
        "agent": AGENT_CPP.read_text(encoding="utf-8"),
        "hpp": AGENT_HPP.read_text(encoding="utf-8"),
    }

    def test_clean(self):
        self.assertEqual(problems(self.srcs["main"], self.srcs["agent"], self.srcs["hpp"]), [])

    def test_mutations_are_caught(self):
        for name, key, old, new in MUTATIONS:
            with self.subTest(name):
                self.assertEqual(self.srcs[key].count(old), 1, "stale mutation pattern: " + name)
                mutated = dict(self.srcs)
                mutated[key] = self.srcs[key].replace(old, new)
                self.assertTrue(problems(mutated["main"], mutated["agent"], mutated["hpp"]),
                                "mutation not caught: " + name)


if __name__ == "__main__":
    sys.exit(unittest.main(verbosity=1))
