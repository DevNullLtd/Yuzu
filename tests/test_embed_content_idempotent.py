#!/usr/bin/env python3
"""Regression net for server/core/scripts/embed_content.py's write-if-changed
behaviour (meson `docs` suite).

meson.build runs the generator as a build_always_stale custom_target whose
ninja rule has restat=1: an output whose mtime did not move prunes the
recompile of bundled_content.cpp and the relink of libyuzu_server_core /
yuzu-server / yuzu_server_tests. If the generator rewrites an unchanged file,
or its output is not deterministic, every `ninja` invocation silently pays
that cost again (~30 s measured). Nothing fails; the build just gets slow, so
only a test can hold the property.

Runs the real generator against the real content/ tree, into a per-run
yuzu_test_ temp dir. Needs PyYAML (hard build dependency; fail-closed like
test_capability_gate_consistency.py).
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import yaml  # type: ignore[import-not-found]  # noqa: F401
except ImportError:
    print("ERROR: test_embed_content_idempotent.py requires PyYAML "
          "(`pip install pyyaml`).", file=sys.stderr)
    sys.exit(1)

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "server" / "core" / "scripts" / "embed_content.py"
CONTENT = ROOT / "content"
PAST_NS = 1_000_000_000 * 10**9   # 2001-09-09: far from any plausible 'now'


def run_gen(out: Path, hashseed: str | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    if hashseed is not None:
        env["PYTHONHASHSEED"] = hashseed
    return subprocess.run([sys.executable, str(SCRIPT), str(CONTENT), str(out)],
                          capture_output=True, text=True, env=env, timeout=60)


class EmbedContentIdempotent(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="yuzu_test_embed_")
        self.addCleanup(self._td.cleanup)
        self.out = Path(self._td.name) / "bundled_content.cpp"

    def generate(self, **kw) -> bytes:
        r = run_gen(self.out, **kw)
        self.assertEqual(r.returncode, 0, r.stderr)
        return self.out.read_bytes()

    def test_second_run_is_byte_identical_and_does_not_touch_output(self):
        ref = self.generate()
        # Not vacuous: a real bundle, not an empty/skipped one.
        self.assertGreater(len(ref), 10_000)
        self.assertIn(b'R"BCT(', ref)
        # Backdate so a coarse-mtime filesystem cannot mask a rewrite.
        os.utime(self.out, ns=(PAST_NS, PAST_NS))
        self.assertEqual(self.out.stat().st_mtime_ns, PAST_NS)
        r = run_gen(self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.out.read_bytes(), ref)
        self.assertEqual(self.out.stat().st_mtime_ns, PAST_NS,
                         "unchanged output was rewritten: restat pruning is lost "
                         "and every ninja run recompiles + relinks the server")

    def test_truncated_output_is_rewritten(self):
        ref = self.generate()
        self.out.write_bytes(ref[: len(ref) // 2])      # crash-mid-write shape
        r = run_gen(self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.out.read_bytes(), ref)

    def test_empty_and_missing_output_are_written(self):
        ref = self.generate()
        self.out.write_bytes(b"")
        run_gen(self.out)
        self.assertEqual(self.out.read_bytes(), ref)
        self.out.unlink()
        r = run_gen(self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.out.read_bytes(), ref)

    def test_single_flipped_byte_is_rewritten(self):
        ref = self.generate()
        bad = bytearray(ref)
        bad[len(bad) // 2] ^= 0x01                      # same length, one bit
        self.out.write_bytes(bytes(bad))
        os.utime(self.out, ns=(PAST_NS, PAST_NS))
        r = run_gen(self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.out.read_bytes(), ref)
        self.assertGreater(self.out.stat().st_mtime_ns, PAST_NS)

    @unittest.skipIf(sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                     "needs POSIX permissions enforced on the caller")
    def test_readonly_output_with_equal_bytes_is_tolerated(self):
        ref = self.generate()
        self.out.chmod(0o444)
        self.addCleanup(lambda: self.out.chmod(0o644))
        r = run_gen(self.out)          # must not try to open for write
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.out.read_bytes(), ref)

    def test_output_is_deterministic_across_hash_seeds(self):
        ref = self.generate(hashseed="0")
        for seed in ("1", "2", "random"):
            other = Path(self._td.name) / f"seed{seed}.cpp"
            r = run_gen(other, hashseed=seed)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(other.read_bytes(), ref,
                             f"PYTHONHASHSEED={seed} changed the bytes: "
                             "nondeterministic output defeats the byte compare")

    def test_stdout_counts_are_nonzero(self):          # guards an empty content root
        r = run_gen(self.out)
        m = re.search(r"\((\d+) definitions, (\d+) sets", r.stdout)
        self.assertIsNotNone(m, r.stdout)
        self.assertGreater(int(m.group(1)), 0)

    def test_real_tree_emits_the_outbound_pack_table(self):
        self.assertIn(b"kBundledOutboundPacks", self.generate())


PACK_DECL = b"kBundledOutboundPacks = {\n"


class EmbedOutboundPacks(unittest.TestCase):
    """content/packs/**/*.json is embedded byte for byte as (file name, bytes)."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="yuzu_test_embed_packs_")
        self.addCleanup(self._td.cleanup)
        base = Path(self._td.name)
        self.root = base / "content"
        (self.root / "definitions").mkdir(parents=True)
        (self.root / "packs").mkdir()
        (self.root / "definitions" / "d.yaml").write_bytes(
            b"kind: InstructionDefinition\nmetadata:\n  id: t.d\n"
            b"spec:\n  execution:\n    plugin: p\n    action: a\n")
        self.out = base / "bundled_content.cpp"

    def run_tree(self):
        return subprocess.run([sys.executable, str(SCRIPT), str(self.root), str(self.out)],
                              capture_output=True, text=True, timeout=60)

    def pack(self, rel, data):
        p = self.root / "packs" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def table(self):
        text = self.out.read_bytes()
        start = text.index(PACK_DECL) + len(PACK_DECL)
        return text[start:text.index(b"\n};", start - 1)]

    def test_no_pack_gives_an_empty_table(self):
        r = self.run_tree()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.table(), b"")

    def test_bytes_are_embedded_unchanged_with_the_name_and_sorted(self):
        # A duplicate key and odd spacing must reach the C++ parser as written.
        body = b'{ "a": 1,\n\t"a": 2 }\n'
        self.pack("b.json", body)
        self.pack("sub/a.json", b"{}")
        r = self.run_tree()
        self.assertEqual(r.returncode, 0, r.stderr)
        table = self.table()
        self.assertIn(b'{R"BCT(a.json)BCT", R"BCT({})BCT"},', table)
        self.assertIn(b'{R"BCT(b.json)BCT", R"BCT(' + body + b')BCT"},', table)
        self.assertLess(table.index(b"a.json"), table.index(b"b.json"))

    def test_a_large_pack_is_split_and_joins_back(self):
        body = b'{"k":"' + b"x" * 130_000 + b'"}'
        self.pack("big.json", body)
        r = self.run_tree()
        self.assertEqual(r.returncode, 0, r.stderr)
        chunks = re.findall(rb'R"BCT\((.*?)\)BCT"', self.table(), re.DOTALL)
        self.assertEqual(chunks[0], b"big.json")
        self.assertEqual(b"".join(chunks[1:]), body)

    def test_bad_bytes_fail_the_build(self):
        for label, data in (("non-ascii", b'{"a":"\xc3\xa9"}'), ("nul", b'{"a":"\x00"}'),
                            ("cr", b'{}\r\n'), ("delimiter", b'{"a":")BCT\""}')):
            with self.subTest(label):
                self.pack("bad.json", data)
                r = self.run_tree()
                self.assertNotEqual(r.returncode, 0, label)
                self.assertIn("bad.json", r.stderr)
                self.assertFalse(self.out.exists())

    def test_two_files_of_one_name_fail_the_build(self):
        self.pack("one/x.json", b"{}")
        self.pack("two/x.json", b"{}")
        r = self.run_tree()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("x.json", r.stderr)

    def test_unchanged_run_does_not_rewrite(self):
        self.pack("a.json", b"{}")
        self.assertEqual(self.run_tree().returncode, 0)
        os.utime(self.out, ns=(PAST_NS, PAST_NS))
        self.assertEqual(self.run_tree().returncode, 0)
        self.assertEqual(self.out.stat().st_mtime_ns, PAST_NS)


if __name__ == "__main__":
    unittest.main()
