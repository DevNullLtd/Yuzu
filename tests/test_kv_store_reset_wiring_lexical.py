#!/usr/bin/env python3
"""Static lexical gate over agents/core/src/agent.cpp: the `yuzu.kv_store_reset` heartbeat tag.

`KvStore::moved_aside_at_open()` has unit cases (tests/unit/test_kv_store.cpp), but nothing
exercises the heartbeat loop that reads it (no seam in agent.cpp, #1492), and the agent has no
/metrics endpoint, so the tag and the log are all an operator gets after a store was moved aside.
This gate pins that the tag is written exactly once, with value "1", under exactly the guard
`if (kv_store_ && kv_store_->moved_aside_at_open())`.

`//` comments are stripped and whitespace is collapsed before matching, so line wrapping and comment
text cannot satisfy or break the check. Lexical only: code disabled by `#if 0` or wrapped in
`/* */` still matches. The self-test applies one in-memory mutation and requires it to go red.

Usage: python3 tests/test_kv_store_reset_wiring_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

AGENT_CPP = Path(__file__).resolve().parent.parent / "agents" / "core" / "src" / "agent.cpp"
TAG = "test_kv_store_reset_wiring_lexical"
GUARDED = (r"if \( ?kv_store_ && kv_store_->moved_aside_at_open\( ?\) ?\) "
           r'tags\["yuzu\.kv_store_reset"\] = "1";')


def problems(src):
    """[] when agent.cpp writes the tag once, under the guard."""
    t = re.sub(r"[ \t\n\r\f\v]+", " ", re.sub(r"//.*", "", src))
    if len(re.findall(GUARDED, t)) == 1 and t.count('"yuzu.kv_store_reset"') == 1:
        return []
    return ['agent.cpp must write tags["yuzu.kv_store_reset"] = "1" exactly once, directly under '
            "`if (kv_store_ && kv_store_->moved_aside_at_open())` (if the heartbeat block was "
            "legitimately restructured, update this gate)"]


class KvStoreResetWiringLexical(unittest.TestCase):
    def setUp(self):
        self.raw = AGENT_CPP.read_text(encoding="utf-8")

    def test_source_is_clean(self):
        p = problems(self.raw)
        for m in p:
            print(f"\n::error::{TAG}: {m}", file=sys.stderr)
        self.assertEqual(p, [])

    def test_mutation_is_caught(self):
        # The guard weakened to "a store exists": every healthy agent would report a reset.
        mutated, n = re.subn(r"kv_store_ && kv_store_->moved_aside_at_open\(\)", "kv_store_",
                             self.raw)
        self.assertEqual(n, 1, "mutation changed nothing (stale pattern)")
        self.assertTrue(problems(mutated), "mutation was NOT detected by the gate")


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
