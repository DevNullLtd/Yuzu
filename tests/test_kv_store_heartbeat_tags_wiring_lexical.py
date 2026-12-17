#!/usr/bin/env python3
"""Static lexical gate over agents/core/src/agent.cpp: the two KV store heartbeat tags,
`yuzu.kv_store_reset` and `yuzu.kv_store_unavailable`.

`KvStore::moved_aside_at_open()` has unit cases (tests/unit/test_kv_store.cpp), but nothing
exercises the heartbeat loop (no seam in agent.cpp, #1492), and the agent has no /metrics
endpoint, so the tags and the log are all an operator gets after a store was moved aside or could
not be opened. This gate pins that each tag is written exactly once, with value "1", directly under
its guard: `if (kv_store_ && kv_store_->moved_aside_at_open())` for the reset and
`if (!kv_store_)` for the unavailable store.

`//` comments are stripped and whitespace is collapsed before matching, so line wrapping and comment
text cannot satisfy or break the check. Lexical only: code disabled by `#if 0` or wrapped in
`/* */` still matches. The self-test applies one in-memory mutation per tag and requires each to go
red.

Usage: python3 tests/test_kv_store_heartbeat_tags_wiring_lexical.py
"""
import re
import sys
import unittest
from pathlib import Path

AGENT_CPP = Path(__file__).resolve().parent.parent / "agents" / "core" / "src" / "agent.cpp"
TAG = "test_kv_store_heartbeat_tags_wiring_lexical"
# tag -> (the guard as source text, the guard as a pattern)
TAGS = {
    "yuzu.kv_store_reset": ("if (kv_store_ && kv_store_->moved_aside_at_open())",
                            r"if \( ?kv_store_ && kv_store_->moved_aside_at_open\( ?\) ?\)"),
    "yuzu.kv_store_unavailable": ("if (!kv_store_)", r"if \( ?! ?kv_store_ ?\)"),
}


def problems(src):
    """[] when agent.cpp writes each tag once, under its guard."""
    t = re.sub(r"[ \t\n\r\f\v]+", " ", re.sub(r"//.*", "", src))
    out = []
    for name, (guard, pattern) in TAGS.items():
        write = r' tags\["' + re.escape(name) + r'"\] = "1";'
        if len(re.findall(pattern + write, t)) != 1 or t.count(f'"{name}"') != 1:
            out.append(f'agent.cpp must write tags["{name}"] = "1" exactly once, directly under '
                       f"`{guard}` (if the heartbeat block was legitimately restructured, update "
                       "this gate)")
    return out


class KvStoreTagWiringLexical(unittest.TestCase):
    def setUp(self):
        self.raw = AGENT_CPP.read_text(encoding="utf-8")

    def test_source_is_clean(self):
        p = problems(self.raw)
        for m in p:
            print(f"\n::error::{TAG}: {m}", file=sys.stderr)
        self.assertEqual(p, [])

    def mutation_is_caught(self, pattern, replacement):
        mutated, n = re.subn(pattern, replacement, self.raw)
        self.assertEqual(n, 1, "mutation changed nothing (stale pattern)")
        self.assertTrue(problems(mutated), "mutation was NOT detected by the gate")

    def test_reset_mutation_is_caught(self):
        # The guard weakened to "a store exists": every healthy agent would report a reset.
        self.mutation_is_caught(r"kv_store_ && kv_store_->moved_aside_at_open\(\)", "kv_store_")

    def test_unavailable_mutation_is_caught(self):
        # The guard inverted: every healthy agent would report no KV storage.
        self.mutation_is_caught(r'!kv_store_\)(\s*tags\["yuzu\.kv_store_unavailable"\])',
                                r"kv_store_)\1")


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
