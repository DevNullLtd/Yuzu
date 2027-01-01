#!/usr/bin/env python3
"""Outbound REST engine: the digest list of the shipped request packs.

`tests/outbound_pack_digests.json` lists every pack file under `content/packs/**/*.json` with its
name, version and the SHA-256 of its bytes. A server keeps the first digest it records for a name
and version (docs/adr/0082-outbound-pack-store.md), so a pack whose bytes change without a new
version makes every database that recorded the old bytes report a mismatch. This gate keeps the
list and the tree equal, and, in CI, keeps a listed entry from being changed or dropped.

Plain run (no arguments), also the meson test:
  1. every `content/packs/**/*.json` file, in any subfolder, which is the set the build embeds
     (`server/core/scripts/embed_content.py`), parses (strict: no duplicate key, no NaN or
     Infinity), names a pack as `[a-z][a-z0-9_]{0,63}` that does not start with `custom_` (that
     prefix is the imported packs': a server refuses to import a pack without it, so a shipped
     name with it could never be told from an import) with a version of 1 or more, and its name,
     version and SHA-256 are listed;
  2. the list is well formed: an object with exactly `format` (1) and `packs`; each entry exactly
     `name` (not starting with `custom_`), `version`, `sha256` (64 lower-case hex); no name and
     version twice; no digest twice.

`--base <commit>`: the plain checks, then the list as it was at `<commit>` (read with `git show`)
must still be in the tree: every entry there is present, with the same digest. The run prints how
many entries it compared. A commit without the list passes and the run says so (the list is new
there). Any other git failure fails.

The self-test mutates synthetic input only; the real-tree tests run the checks over the tree this
file sits in.
"""
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIST_PATH = "tests/outbound_pack_digests.json"
PACKS_DIR = "content/packs"
_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
IMPORTED_PREFIX = "custom_"  # kImportedNamePrefix in server/core/src/outbound_pack_admin.hpp
ADMIN_HEADER = "server/core/src/outbound_pack_admin.hpp"
_PREFIX_CONSTANT_RE = re.compile(
    r'\binline\s+constexpr\s+std::string_view\s+kImportedNamePrefix\s*=\s*"([^"]*)"\s*;')
_ENTRY_KEYS = {"name", "version", "sha256"}


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _no_constant(name):
    raise ValueError(f"{name} is not allowed")


def parse_strict(text):
    """The JSON value of `text`; ValueError for a duplicate key, NaN, Infinity or bad syntax."""
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except json.JSONDecodeError as e:
        raise ValueError(str(e)) from e


def _is_count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def read_list(text):
    """(entries, problems): entries is a list of (name, version, sha256) for the well-formed
    entries; problems names every fault in the list."""
    try:
        doc = parse_strict(text)
    except ValueError as e:
        return [], [f"{LIST_PATH} is not valid JSON: {e}"]
    if not isinstance(doc, dict) or set(doc) != {"format", "packs"}:
        return [], [f"{LIST_PATH} must be an object with exactly `format` and `packs`"]
    problems = []
    if doc["format"] != 1 or isinstance(doc["format"], bool):
        problems.append("`format` must be 1")
    if not isinstance(doc["packs"], list):
        return [], problems + ["`packs` must be an array"]
    entries, seen, digests = [], set(), set()
    for n, e in enumerate(doc["packs"]):
        where = f"packs[{n}]"
        if not isinstance(e, dict) or set(e) != _ENTRY_KEYS:
            problems.append(f"{where} must be an object with exactly name, version and sha256")
            continue
        ok = True
        if not isinstance(e["name"], str) or not _NAME_RE.fullmatch(e["name"]):
            problems.append(f"{where}: name is not [a-z][a-z0-9_]{{0,63}}")
            ok = False
        elif e["name"].startswith(IMPORTED_PREFIX):
            problems.append(f"{where}: name {e['name']} starts with {IMPORTED_PREFIX}, which only "
                            f"an imported pack may")
            ok = False
        if not _is_count(e["version"]):
            problems.append(f"{where}: version is not a whole number of 1 or more")
            ok = False
        if not isinstance(e["sha256"], str) or not _DIGEST_RE.fullmatch(e["sha256"]):
            problems.append(f"{where}: sha256 is not 64 lower-case hex digits")
            ok = False
        if not ok:
            continue
        key = (e["name"], e["version"])
        if key in seen:
            problems.append(f"{where}: {key[0]} version {key[1]} is listed twice")
            continue
        if e["sha256"] in digests:
            problems.append(f"{where}: the digest of {key[0]} version {key[1]} is listed twice")
            continue
        seen.add(key)
        digests.add(e["sha256"])
        entries.append((e["name"], e["version"], e["sha256"]))
    return entries, problems


def shipped_packs(files):
    """(packs, problems): packs is a list of (file, name, version, sha256) for `files`, a mapping
    of relative path to bytes."""
    packs, problems = [], []
    for rel in sorted(files):
        data = files[rel]
        try:
            doc = parse_strict(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            problems.append(f"{rel} is not strict JSON: {e}")
            continue
        name = doc.get("name") if isinstance(doc, dict) else None
        version = doc.get("version") if isinstance(doc, dict) else None
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            problems.append(f"{rel}: name is not [a-z][a-z0-9_]{{0,63}}")
        elif name.startswith(IMPORTED_PREFIX):
            problems.append(f"{rel}: name {name} starts with {IMPORTED_PREFIX}, which only an "
                            f"imported pack may")
        elif not _is_count(version):
            problems.append(f"{rel}: version is not a whole number of 1 or more")
        else:
            packs.append((rel, name, version, hashlib.sha256(data).hexdigest()))
    return packs, problems


def prefix_problems(header_text):
    """Problems with the hand copy of the imported prefix above: the header does not define
    `kImportedNamePrefix` exactly once, or its literal is not IMPORTED_PREFIX."""
    found = _PREFIX_CONSTANT_RE.findall(header_text)
    if len(found) != 1:
        return [f"{ADMIN_HEADER} does not define kImportedNamePrefix exactly once as a string literal"]
    if found[0] != IMPORTED_PREFIX:
        return [f"kImportedNamePrefix is {found[0]!r} in {ADMIN_HEADER} but this gate refuses "
                f"{IMPORTED_PREFIX!r}"]
    return []


def check(files, list_text):
    """Problems with the list against the shipped pack files (path to bytes)."""
    entries, problems = read_list(list_text)
    packs, more = shipped_packs(files)
    problems += more
    listed = {(n, v): d for n, v, d in entries}
    for rel, name, version, digest in packs:
        want = listed.get((name, version))
        if want is None:
            problems.append(f"{rel}: {name} version {version} (sha256 {digest}) is not listed in "
                            f"{LIST_PATH}")
        elif want != digest:
            problems.append(f"{rel}: {name} version {version} has sha256 {digest} but the list "
                            f"holds {want}; a changed pack needs a new version")
    seen = {}
    for rel, name, version, _ in packs:
        if (name, version) in seen:
            problems.append(f"{rel} and {seen[(name, version)]} both hold {name} version {version}")
        seen[(name, version)] = rel
    return problems


def check_base(base_text, tree_text):
    """(problems, compared) for the entries of the list at the base that the tree's list lacks or
    changes. `base_text` is None when the base has no list; `compared` is then None, else the number
    of well-formed base entries that were compared."""
    if base_text is None:
        return [], None
    base, problems = read_list(base_text)
    problems = [f"at the base: {p}" for p in problems]
    tree = {(n, v): d for n, v, d in read_list(tree_text)[0]}
    for name, version, digest in base:
        here = tree.get((name, version))
        if here is None:
            problems.append(f"{name} version {version} is listed at the base and missing here")
        elif here != digest:
            problems.append(f"{name} version {version} is listed at the base with sha256 {digest} "
                            f"and here with {here}; a listed entry is never changed")
    return problems, len(base)


class GitFailure(Exception):
    pass


def list_at(commit, root=ROOT):
    """The list's text at `commit`, or None when that commit has no such file. GitFailure for any
    other git failure (an unknown commit included)."""
    def run(*args):
        try:
            return subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=False)
        except OSError as e:
            raise GitFailure(f"git could not run: {e}") from e

    if not commit or commit.startswith("-"):
        raise GitFailure("the base is not a commit")
    probe = run("cat-file", "-e", f"{commit}^{{commit}}")
    if probe.returncode != 0:
        raise GitFailure(f"{commit} is not a commit here: {probe.stderr.decode(errors='replace')}")
    tree = run("ls-tree", commit, "--", LIST_PATH)
    if tree.returncode != 0:
        raise GitFailure(f"git ls-tree failed: {tree.stderr.decode(errors='replace')}")
    if not tree.stdout.strip():
        return None
    shown = run("show", f"{commit}:{LIST_PATH}")
    if shown.returncode != 0:
        raise GitFailure(f"git show failed: {shown.stderr.decode(errors='replace')}")
    try:
        return shown.stdout.decode("utf-8")
    except UnicodeDecodeError as e:
        raise GitFailure(f"the list at {commit} is not UTF-8: {e}") from e


def read_tree(root=ROOT):
    """(files, list_text) of the tree under `root`. The files are every regular `*.json` file under
    `content/packs`, in any subfolder, keyed by the path relative to `root`: the set the build
    embeds."""
    root = pathlib.Path(root)
    files = {}
    base = root / PACKS_DIR
    if base.is_dir():
        for p in sorted(base.rglob("*.json")):
            if p.is_file():
                files[p.relative_to(root).as_posix()] = p.read_bytes()
    return files, (root / LIST_PATH).read_text(encoding="utf-8")


def run_base(commit, root=ROOT):
    """(problems, note) for the plain checks and the base comparison over the tree under `root`.
    `note` says how many base entries were compared, or that the base has no list."""
    files, text = read_tree(root)
    problems = check(files, text)
    note = ""
    try:
        more, compared = check_base(list_at(commit, root), text)
        problems += more
        if compared is None:
            note = f"the base {commit} has no list, so no entry was compared"
        else:
            noun = "entry" if compared == 1 else "entries"
            note = f"compared {compared} {noun} listed at the base {commit}"
    except GitFailure as e:
        problems.append(f"cannot read the list at the base: {e}")
    return problems, note


# --- tests ------------------------------------------------------------------------------------
def _pack(name="alpha", version=1, extra=""):
    return (f'{{"name": "{name}", "version": {version}, "definitions": []{extra}}}\n').encode()


def _list(*entries):
    return json.dumps({"format": 1, "packs": [
        {"name": n, "version": v, "sha256": d} for n, v, d in entries]})


def _digest(data):
    return hashlib.sha256(data).hexdigest()


class RealTree(unittest.TestCase):
    def test_the_list_matches_the_shipped_packs(self):
        files, text = read_tree()
        self.assertEqual([], check(files, text))

    def test_the_gate_is_not_vacuous(self):
        files, text = read_tree()
        packs, problems = shipped_packs(files)
        self.assertEqual([], problems)
        self.assertTrue(packs)
        self.assertIn("servicenow_table", [p[1] for p in packs])
        self.assertTrue(read_list(text)[0])

    def test_the_prefix_is_the_one_in_the_header(self):
        header = (ROOT / ADMIN_HEADER).read_text(encoding="utf-8")
        self.assertEqual([], prefix_problems(header))
        self.assertIn('kImportedNamePrefix = "custom_"', header)

    def test_the_gate_reads_the_set_the_build_embeds(self):
        embedder = (ROOT / "server/core/scripts/embed_content.py").read_text(encoding="utf-8")
        self.assertIn('(root / "packs").rglob("*.json")', embedder)


class PrefixMutants(unittest.TestCase):
    GOOD = 'inline constexpr std::string_view kImportedNamePrefix = "custom_";\n'

    def test_the_good_header_passes(self):
        self.assertEqual([], prefix_problems(self.GOOD))

    def test_another_prefix_or_no_constant_fails(self):
        for text in (self.GOOD.replace("custom_", "user_"), self.GOOD.replace("custom_", ""),
                     "", "// " + self.GOOD.replace("inline constexpr", "inline const"),
                     self.GOOD + self.GOOD,
                     self.GOOD.replace('"custom_"', "std::string_view{}")):
            self.assertTrue(prefix_problems(text), text)


class Mutants(unittest.TestCase):
    def setUp(self):
        self.data = _pack()
        self.files = {"content/packs/a.json": self.data}
        self.good = _list(("alpha", 1, _digest(self.data)))

    def test_good_input_passes(self):
        self.assertEqual([], check(self.files, self.good))

    def test_an_unlisted_pack_fails(self):
        self.assertTrue(check(self.files, _list()))
        self.assertTrue(check(self.files, _list(("alpha", 2, _digest(self.data)))))
        self.assertTrue(check(self.files, _list(("beta", 1, _digest(self.data)))))

    def test_a_changed_pack_fails(self):
        changed = {"content/packs/a.json": _pack(extra=', "throttle": 1')}
        problems = check(changed, self.good)
        self.assertTrue(any("needs a new version" in p for p in problems))

    def test_a_new_version_needs_its_own_entry(self):
        files = {"content/packs/a.json": _pack(version=2)}
        self.assertTrue(check(files, self.good))
        both = _list(("alpha", 1, _digest(self.data)), ("alpha", 2, _digest(_pack(version=2))))
        self.assertEqual([], check(files, both))

    def test_a_listed_pack_that_is_no_longer_shipped_is_fine(self):
        self.assertEqual([], check({}, self.good))

    def test_two_files_with_one_name_and_version_fail(self):
        # Different bytes: both the digest check and the duplicate check speak.
        files = {"content/packs/a.json": self.data,
                 "content/packs/b.json": _pack(extra=', "throttle": 1')}
        self.assertTrue(any("both hold alpha version 1" in p for p in check(files, self.good)))
        # Identical bytes: the digest is the listed one, so only the duplicate check speaks.
        same = {"content/packs/a.json": self.data, "content/packs/vendor/b.json": self.data}
        problems = check(same, self.good)
        self.assertEqual(1, len(problems), problems)
        self.assertIn("both hold alpha version 1", problems[0])

    def test_bad_pack_files_fail(self):
        for data in (b"not json", b'{"name": "a", "name": "b", "version": 1}',
                     b'{"name": "A", "version": 1}', b'{"name": "alpha", "version": 0}',
                     b'{"name": "alpha", "version": true}', b'{"name": "alpha", "version": NaN}',
                     b'{"name": "alpha"}', b"[]", b"\xff"):
            self.assertTrue(check({"content/packs/a.json": data}, self.good), data)

    def test_a_shipped_pack_named_with_the_imported_prefix_fails(self):
        for name in ("custom_alpha", "custom_", "custom_x_y"):
            data = _pack(name)
            files = {"content/packs/a.json": data}
            # Listed with its true digest, so nothing but the name rule can fail it: the file
            # fails, and so does the list entry.
            problems = check(files, _list((name, 1, _digest(data))))
            self.assertEqual(2, len(problems), (name, problems))
            self.assertTrue(all("starts with custom_" in p for p in problems), problems)
            self.assertTrue(any("content/packs/a.json" in p for p in problems), problems)
            # The file alone is enough to fail the run.
            packs, found = shipped_packs(files)
            self.assertEqual(1, len(found), (name, found))
            self.assertIn("content/packs/a.json", found[0])
        # In a subfolder too, and beside a good pack.
        data = _pack("custom_beta")
        files = {"content/packs/a.json": self.data, "content/packs/vendor/b.json": data}
        problems = check(files, _list(("alpha", 1, _digest(self.data)),
                                      ("custom_beta", 1, _digest(data))))
        self.assertEqual(2, len(problems), problems)
        self.assertTrue(all("custom_beta" in p for p in problems), problems)
        self.assertTrue(any("content/packs/vendor/b.json" in p for p in problems), problems)

    def test_a_name_that_only_contains_or_resembles_the_prefix_passes(self):
        for name in ("custom", "customer_x", "my_custom_x", "xcustom_y", "custom1_x"):
            data = _pack(name)
            self.assertEqual([], check({"content/packs/a.json": data},
                                       _list((name, 1, _digest(data)))), name)

    def test_a_list_entry_named_with_the_imported_prefix_fails(self):
        problems = read_list(_list(("custom_alpha", 1, _digest(self.data))))[1]
        self.assertEqual(1, len(problems), problems)
        self.assertIn("starts with custom_", problems[0])
        # Even when no file ships it.
        self.assertTrue(check({}, _list(("custom_alpha", 1, _digest(self.data)))))

    def test_a_list_that_lists_a_pair_twice_fails(self):
        d = _digest(self.data)
        # The same pair twice with one digest: only the pair check speaks, the digest check is
        # reached only by the second entry's own digest.
        problems = read_list(_list(("alpha", 1, d), ("alpha", 1, d)))[1]
        self.assertEqual(["packs[1]: alpha version 1 is listed twice"], problems)
        problems = read_list(_list(("alpha", 1, d), ("alpha", 1, "0" * 64)))[1]
        self.assertEqual(["packs[1]: alpha version 1 is listed twice"], problems)
        self.assertTrue(check(self.files, _list(("alpha", 1, d), ("alpha", 1, "0" * 64))))

    def test_a_list_that_lists_a_digest_twice_fails(self):
        d = _digest(self.data)
        problems = read_list(_list(("alpha", 1, d), ("beta", 1, d)))[1]
        self.assertEqual(["packs[1]: the digest of beta version 1 is listed twice"], problems)
        self.assertTrue(check(self.files, _list(("alpha", 1, d), ("beta", 1, d))))

    def test_a_malformed_list_fails(self):
        d = _digest(self.data)
        entry = {"name": "alpha", "version": 1, "sha256": d}
        bad = [
            "", "[]", "{}", "not json",
            json.dumps({"format": 2, "packs": [entry]}),
            json.dumps({"format": True, "packs": [entry]}),
            json.dumps({"packs": [entry]}),
            json.dumps({"format": 1, "packs": [entry], "extra": 1}),
            json.dumps({"format": 1, "packs": entry}),
            json.dumps({"format": 1, "packs": [dict(entry, extra=1)]}),
            json.dumps({"format": 1, "packs": [{"name": "alpha", "version": 1}]}),
            json.dumps({"format": 1, "packs": [dict(entry, name="Alpha")]}),
            json.dumps({"format": 1, "packs": [dict(entry, version=0)]}),
            json.dumps({"format": 1, "packs": [dict(entry, version=True)]}),
            json.dumps({"format": 1, "packs": [dict(entry, version="1")]}),
            json.dumps({"format": 1, "packs": [dict(entry, sha256=d.upper())]}),
            json.dumps({"format": 1, "packs": [dict(entry, sha256=d[:-1])]}),
            json.dumps({"format": 1, "packs": ["x"]}),
            '{"format": 1, "format": 1, "packs": []}',
            '{"format": NaN, "packs": []}',
        ]
        for text in bad:
            self.assertTrue(read_list(text)[1], text)
            self.assertTrue(check(self.files, text), text)

    def test_an_empty_list_of_packs_is_well_formed(self):
        self.assertEqual([], read_list(_list())[1])


class NestedPacks(unittest.TestCase):
    """read_tree over a temporary tree: a pack in a subfolder is read, as the build embeds it."""

    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory(prefix="yuzu_test_digests_")
        self.addCleanup(self._tmp.cleanup)
        self.root = pathlib.Path(self._tmp.name)
        (self.root / "tests").mkdir()
        (self.root / PACKS_DIR / "vendor" / "deep").mkdir(parents=True)

    def put(self, rel, data):
        (self.root / rel).write_bytes(data)

    def test_a_pack_in_a_subfolder_is_read_and_must_be_listed(self):
        self.put("content/packs/top.json", _pack("alpha"))
        self.put("content/packs/vendor/deep/beta.json", _pack("beta"))
        self.put(LIST_PATH, _list(("alpha", 1, _digest(_pack("alpha")))).encode())
        files, text = read_tree(self.root)
        self.assertEqual(["content/packs/top.json", "content/packs/vendor/deep/beta.json"],
                         sorted(files))
        problems = check(files, text)
        self.assertEqual(1, len(problems), problems)
        self.assertIn("content/packs/vendor/deep/beta.json: beta version 1", problems[0])

    def test_a_changed_pack_in_a_subfolder_needs_a_new_version(self):
        self.put("content/packs/vendor/beta.json", _pack("beta", extra=', "throttle": 1'))
        self.put(LIST_PATH, _list(("beta", 1, _digest(_pack("beta")))).encode())
        files, text = read_tree(self.root)
        self.assertTrue(any("needs a new version" in p for p in check(files, text)))

    def test_only_regular_json_files_are_read(self):
        self.put("content/packs/vendor/notes.txt", b"x")
        (self.root / "content/packs/dir.json").mkdir()
        self.put(LIST_PATH, _list().encode())
        self.assertEqual({}, read_tree(self.root)[0])


class BaseMutants(unittest.TestCase):
    D1, D2 = "1" * 64, "2" * 64

    def test_no_list_at_the_base_passes_and_says_nothing_was_compared(self):
        self.assertEqual(([], None), check_base(None, _list(("alpha", 1, self.D1))))

    def test_the_same_list_and_a_longer_list_pass_and_count_the_base_entries(self):
        base = _list(("alpha", 1, self.D1))
        self.assertEqual(([], 1), check_base(base, base))
        self.assertEqual(([], 1), check_base(
            base, _list(("alpha", 1, self.D1), ("alpha", 2, self.D2))))
        self.assertEqual(([], 0), check_base(_list(), _list(("alpha", 1, self.D1))))

    def test_a_changed_entry_fails(self):
        base = _list(("alpha", 1, self.D1))
        problems, compared = check_base(base, _list(("alpha", 1, self.D2)))
        self.assertTrue(any("is never changed" in p for p in problems), problems)
        self.assertEqual(1, compared)

    def test_a_missing_entry_fails(self):
        base = _list(("alpha", 1, self.D1), ("beta", 1, self.D2))
        for tree in (_list(("alpha", 1, self.D1)), _list(),
                     _list(("alpha", 2, self.D1), ("beta", 1, self.D2))):
            problems = check_base(base, tree)[0]
            self.assertTrue(any("missing here" in p for p in problems), (tree, problems))

    def test_an_unreadable_list_here_fails_when_the_base_has_entries(self):
        problems = check_base(_list(("alpha", 1, self.D1)), "not json")[0]
        self.assertTrue(any("missing here" in p for p in problems), problems)

    def test_a_malformed_base_list_fails(self):
        problems = check_base("not json", _list())[0]
        self.assertTrue(any(p.startswith("at the base: ") for p in problems), problems)


class GitReads(unittest.TestCase):
    """list_at over a throwaway repository in a temporary directory."""

    def git(self, *args):
        subprocess.run(["git", "-C", self.dir, "-c", "user.name=t", "-c", "user.email=t@example.com",
                        "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)

    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory(prefix="yuzu_test_digests_")
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name
        self.git("init", "-q")
        (pathlib.Path(self.dir) / "tests").mkdir()

    def commit(self, name, text=None):
        if text is not None:
            (pathlib.Path(self.dir) / LIST_PATH).write_text(text, encoding="utf-8")
        else:
            (pathlib.Path(self.dir) / "tests" / name).write_text("x", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c")
        out = subprocess.run(["git", "-C", self.dir, "rev-parse", "HEAD"], check=True,
                             capture_output=True, text=True)
        return out.stdout.strip()

    def test_a_commit_without_the_list_gives_none(self):
        self.assertIsNone(list_at(self.commit("other.txt"), self.dir))

    def test_a_commit_with_the_list_gives_its_text(self):
        text = _list(("alpha", 1, "1" * 64))
        self.assertEqual(text, list_at(self.commit("", text), self.dir))

    def test_the_text_is_the_commit_s_not_the_working_tree_s(self):
        text = _list(("alpha", 1, "1" * 64))
        sha = self.commit("", text)
        (pathlib.Path(self.dir) / LIST_PATH).write_text("changed", encoding="utf-8")
        self.assertEqual(text, list_at(sha, self.dir))

    def test_other_git_failures_fail(self):
        self.commit("other.txt")
        for bad in ("0" * 40, "no-such-branch", "", "--help", "HEAD:tests"):
            with self.assertRaises(GitFailure, msg=bad):
                list_at(bad, self.dir)
        with self.assertRaises(GitFailure):
            list_at("HEAD", self.dir + "/tests/no/such/dir")

    def test_run_base_says_how_many_entries_it_compared(self):
        data = _pack()
        root = pathlib.Path(self.dir)
        (root / PACKS_DIR).mkdir(parents=True)
        (root / PACKS_DIR / "a.json").write_bytes(data)
        text = _list(("alpha", 1, _digest(data)))
        before = self.commit("other.txt")
        (root / LIST_PATH).write_text(text, encoding="utf-8")
        problems, note = run_base(before, self.dir)
        self.assertEqual([], problems)
        self.assertIn("has no list", note)
        after = self.commit("", text)
        problems, note = run_base(after, self.dir)
        self.assertEqual([], problems)
        self.assertIn("compared 1 entry", note)
        (root / LIST_PATH).write_text(_list(), encoding="utf-8")
        problems, note = run_base(after, self.dir)
        self.assertTrue(any("missing here" in p for p in problems), problems)

    def test_a_tree_that_is_not_a_repository_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="yuzu_test_digests_") as d:
            with self.assertRaises(GitFailure):
                list_at("HEAD", d)


def main(argv):
    if argv and argv[0] == "--base":
        if len(argv) != 2:
            print("usage: test_outbound_pack_digests.py [--base <commit>]", file=sys.stderr)
            return 2
        problems, note = run_base(argv[1])
        for p in problems:
            print(f"error: {p}", file=sys.stderr)
        if not problems:
            print(f"outbound pack digest list: ok; {note}")
        return 1 if problems else 0
    if argv:
        print("usage: test_outbound_pack_digests.py [--base <commit>]", file=sys.stderr)
        return 2
    result = unittest.main(argv=[sys.argv[0]], exit=False)
    return 0 if result.result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
