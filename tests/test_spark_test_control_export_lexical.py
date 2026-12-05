#!/usr/bin/env python3
"""#8985 lexical gate: no production caller of a Spark mechanism test-control export.

agents/core/src/spark_mechanism.hpp declares `*_for_test` free functions (set_service_test_controls_
for_test, file_debug_counters_for_test, ...) that are YUZU_EXPORT, so nothing but convention stops
production code reaching them. Over agents/core/src, agents/plugins and server/core/src
(test_*.cpp excluded), with comments and string contents blanked by cpp_lex_helper:
  (a) no name declared as `*_for_test` in spark_mechanism.hpp appears outside that header, except
      its own DEFINITION in spark_service.cpp, spark_file.cpp and spark_registry.cpp (an
      occurrence followed by `(ISparkMechanism` or `(const ISparkMechanism`). A call passes a
      variable, so a call inside those three files is still flagged.

Stated limits: the names are read from the header, so an export declared elsewhere is not seen; a
call through a macro or a re-declared alias is not seen; the definition shape is matched on text.
Lexical only; the self-test plants a call in memory and requires it flagged.
"""
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
HEADER = "agents/core/src/spark_mechanism.hpp"
SCAN_DIRS = ("agents/core/src", "agents/plugins", "server/core/src")
DEFINERS = ("agents/core/src/spark_service.cpp", "agents/core/src/spark_file.cpp",
            "agents/core/src/spark_registry.cpp")
DEFINITION = re.compile(r"\s*\(\s*(?:const\s+)?ISparkMechanism\b")


def sources():
    out = {}
    for d in SCAN_DIRS:
        for ext in ("*.cpp", "*.hpp", "*.h", "*.cc", "*.mm"):
            for p in (ROOT / d).rglob(ext):
                rel = p.relative_to(ROOT).as_posix()
                if rel != HEADER and not p.name.startswith("test_"):
                    out[rel] = p.read_text(encoding="utf-8", errors="replace")
    return out


def declared(header_text):
    return set(re.findall(r"\b(\w+_for_test)\s*\(", lexh.code_only(header_text)))


def problems(srcs, names):
    pat = re.compile(r"\b(" + "|".join(sorted(names)) + r")\b")
    found = []
    for rel, raw in sorted(srcs.items()):
        if not pat.search(raw):  # lexing the whole tree is slow: lex only files that name one
            continue
        code = lexh.code_only(raw)
        for m in pat.finditer(code):
            if rel in DEFINERS and DEFINITION.match(code, m.end()):
                continue
            found.append(f"{rel}: names {m[1]}, a test-control export of spark_mechanism.hpp")
    return found


class SparkTestControlExport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srcs = sources()
        cls.names = declared((ROOT / HEADER).read_text(encoding="utf-8"))

    def test_tree(self):
        self.assertIn("set_service_test_controls_for_test", self.names)  # else the scan is vacuous
        self.assertGreaterEqual(len(self.names), 9, self.names)
        for rel in DEFINERS:  # the production scan really visits the definition files
            self.assertIn(rel, self.srcs)
        self.assertIn("agents/core/src/agent.cpp", self.srcs)
        self.assertEqual(problems(self.srcs, self.names), [])

    def test_selftest_planted_call_is_caught(self):
        call = "void f(ISparkMechanism& m) { set_service_test_controls_for_test(m, {}); }\n"
        for rel in ("agents/core/src/agent.cpp", "agents/core/src/spark_service.cpp",
                    "server/core/src/planted.cpp"):
            got = problems({**self.srcs, rel: self.srcs.get(rel, "") + "\n" + call}, self.names)
            self.assertEqual(len(got), 1, (rel, got))
            self.assertTrue(got[0].startswith(rel + ":"), got)

    def test_selftest_comments_and_literals_are_not_calls(self):
        text = ('// set_service_test_controls_for_test(m, {})\n'
                '/* registry_debug_counters_for_test( */\n'
                'auto s = "file_debug_counters_for_test(";\n')
        self.assertEqual(problems({"agents/core/src/planted.cpp": text}, self.names), [])


if __name__ == "__main__":
    sys.exit(unittest.main(argv=[sys.argv[0]]) or 0)
