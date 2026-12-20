"""Lexical tripwire: the files plugin's path actions do no unbounded work on the caller's path.

PART 1, the seven content and write actions (file_hash, read, search_content, replace, delete_lines, write_content,
append) and the two temp actions: the front door is the first call that sees the caller's path, no action body
canonicalises, stats or opens anything itself (the bounded agent-core reads and write do), and admit_target asks the
reserved check about the target only through target_refusal, after the mount list.

PART 2, `exists`: it refuses a network/device path up front and never falls back to the RAW caller path (WP10
review finding). The refusal is Windows-only code, so this pins the shape on every host; the pure predicate is
covered by test_local_path_policy.cpp."""
import pathlib
import re
import unittest

SRC = pathlib.Path(__file__).resolve().parents[1] / "agents/plugins/files/src/files_actions.cpp"

SEVEN = ("file_hash", "read", "search_content", "replace", "delete_lines", "write_content", "append")
# Work on the path that has no deadline.
UNBOUNDED = re.compile(r"\b(validate_path\w*|path_is_reserved\w*|is_reserved_canonical|action_refused_mounts)\s*\("
                       r"|\bfs::|std::filesystem|\b[io]?fstream\b")


def body(code, head):
    i = code.index(head)
    j = code.index("{", code.index(")", i))
    depth = 0
    for k in range(j, len(code)):
        depth += (code[k] == "{") - (code[k] == "}")
        if depth == 0:
            return code[j:k + 1]
    raise AssertionError(f"unbalanced body: {head}")


def door_problems(src):
    code = re.sub(r"//[^\n]*", "", src)
    out = []
    functions = [(name, f"int do_{name}(", "path") for name in SEVEN]
    functions.append(("create_temp_entry", "int create_temp_entry(", "directory"))
    for name, head, argument in functions:
        b = body(code, head)
        door = re.search(r"const auto target = front_door\(ctx, %s, [^;]*\);\s*if \(!target\)\s*return 1;" % argument, b)
        if not door:
            out.append(f"{name}: the front door, returning on a refusal, is missing")
            continue
        # Ahead of the door the argument is only read from the parameters and tested for empty.
        before = re.sub(r'auto %s = params\.get\("%s"\);|\b%s\.empty\(\)|"[^"\n]*"' % ((argument,) * 3), "",
                        b[:door.start()])
        if re.search(r"\b%s\b" % argument, before):
            out.append(f"{name}: the front door must be the first call that sees {argument}")
    admit = body(code, "admit_target(yuzu::CommandContext& ctx,")
    ordered = re.search(r"auto list = action_refused_mounts\(target\);\s*"
                        r"const auto refusal = [\w:]*target_refusal\(\s*list,[^;]*target_on_refused_mount\(target, mounts\);"
                        r"[^;]*make_reserved_check\(\)\(target\);", admit)
    if not ordered or admit.count("make_reserved_check") != 1 or admit.index("action_refused_mounts") > admit.index(
            "make_reserved_check"):
        out.append("admit_target: the mount list comes first and the reserved check is asked only through target_refusal")
    for name, head in [(n, h) for n, h, _ in functions] + [("do_create_temp", "int do_create_temp("),
                                                           ("do_create_temp_dir", "int do_create_temp_dir(")]:
        if found := UNBOUNDED.search(body(code, head)):
            out.append(f"{name}: does unbounded work on a path ({found[0].strip()})")
    return out


class NoUnboundedPreCheck(unittest.TestCase):
    def test_tree(self):
        self.assertEqual(door_problems(SRC.read_text()), [])

    def test_selftest_mutations_are_caught(self):
        src = SRC.read_text()
        door = 'const auto target = front_door(ctx, path, params.get("base_dir"));'
        for old, new, needle in (
            (door, "const auto target = std::optional{std::string{path}};", "file_hash: the front door"),
            (door, "const auto early = admit_target(ctx, std::string{path});\n        " + door,
             "file_hash: the front door must be the first call"),
            (door, "if (!fs::exists(path)) return 1;\n        " + door, "file_hash: does unbounded work"),
            (door, "auto v = validate_path(path, {});\n        " + door, "file_hash: does unbounded work"),
            (door, "auto v = path_refused_as_network(path);\n        " + door,
             "file_hash: the front door must be the first call"),
            ("    auto list = action_refused_mounts(target);",
             "    if (yuzu::filesystem::make_reserved_check()(target))\n        return std::nullopt;\n"
             "    auto list = action_refused_mounts(target);", "admit_target: the mount list comes first"),
            ("[&target] { return yuzu::filesystem::make_reserved_check()(target); });", "[] { return false; });",
             "admit_target: the mount list comes first"),
            ("const auto target = front_door(ctx, directory, {});",
             "const auto target = std::optional{std::string{directory}};", "create_temp_entry: the front door"),
        ):
            with self.subTest(new=new):
                self.assertIn(old, src)
                got = door_problems(src.replace(old, new, 1))
                self.assertTrue(any(needle in p for p in got), got)


class ExistsNoRawFallback(unittest.TestCase):
    def body(self):
        s = SRC.read_text()
        i = s.index("int do_exists(")
        return s[i:s.index("int do_list_dir(", i)]

    def test_refusal_precedes_validation(self):
        b = self.body()
        self.assertIn("path_refusal(path)", b)
        self.assertLess(b.index("path_refusal(path)"), b.index("validate_path_or_parent_ex("))

    def test_the_refusal_branch_is_live_and_returns(self):
        # The up-front refusal must be a real condition that returns an error row: neutralising it
        # (`if (false && ...)`, a removed `return 1`) must fail here.
        b = self.body()
        i = b.index("path_refusal(path)")
        branch = b[i - 40:b.index("validate_path_or_parent_ex(")]
        # The EXACT condition: any extra clause (`; false && ...`) or a different test fails here.
        self.assertIn(
            "if (const auto refusal = path_refusal(path); yuzu::shared::local_path::refused(refusal)) {",
            branch)
        self.assertNotRegex(branch, r"if\s*\(\s*(false|0)\b")
        self.assertIn("return 1;", branch)
        self.assertIn('"error|{}"', branch)

    def test_exists_row_follows_the_canonical_recheck(self):
        # ONE consistent answer: the canonical re-check runs before any `exists|` row, so a refusal
        # is an error row alone and never `exists|true` followed by an error.
        b = self.body()
        self.assertLess(b.index("validate_path(path, base_dir)"), b.index('"exists|{}"'))

    def test_no_raw_path_fallback(self):
        b = self.body()
        self.assertIsNone(re.search(r"std::string\{path\}", b), "raw caller path used after validation")
        self.assertIsNone(re.search(r"canon\.empty\(\)\s*\?\s*path_str", b))


if __name__ == "__main__":
    unittest.main()
