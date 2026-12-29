#!/usr/bin/env python3
"""Lexical tripwire: the device tag key's custody rules that a reviewer cannot see from one file.

The key lives in agents/core (agents/core/include/yuzu/agent/tag_key_store.hpp is the contract). Best-effort
text pins over its translation units, read through cpp_lex_helper (comments and dead `#if 0` blocks removed;
string contents kept or blanked as each check needs): a name built at run time or reached by indirection is
not caught. Checks:
  1. no key accessor: every member function of `class TagKey` returns one of a frozen set of types (the
     TagKeyOpen answer, the 16-byte MAC, the verify answer, the generation), the only data members are the
     32-byte key (held in the shared wiping array type) and the generation, the only friend is TagKeyOpener, and `key_` is named once in the whole
     header (its declaration, so no inline body reads it);
  2. logging: every spdlog call in the key's files is a bare string literal from a frozen set (no format
     arguments at all, so no value can reach a log line), and no other output channel (printf family,
     std::cout/cerr/clog, syslog, os_log, NSLog, OutputDebugString) appears in them; each frozen line occurs
     once in tag_key_store.cpp, `tag key created` inside open_or_create and `tag key rotated` inside rotate,
     so a first boot and a rotation each log their own line;
  3. privileges: no backup semantics flag, privilege adjustment, token open or privilege name in any of the
     key's files, so the documented "enables no privilege" holds. The gate reads the key's own files only: the
     shared opener (agents/shared/win_no_reparse_open.hpp) is not one of them, and it passes the backup
     semantics flag on its drive-root directory open, which every directory open needs;
  4. consumers: no file under agents/, server/, common/ or sdk/ outside the key's own files names the key
     store (tag_key_store, tag_key_format, TagKey and its companion types) except the files in CONSUMERS; a
     change that reads the key adds its file there on purpose, in the same change as its own review; and no
     file outside the key's own files spells a call to `TagKey::rotate` (across whitespace or a comment) or
     aliases `TagKey` with a using-declaration or a typedef, which would hide one;
  5. verify answers: `TagMacCheck` has exactly the two enumerators, so no "trusted" value can appear;
  6. create-side protection (Windows): every `CreateFileW` that asks for CREATE_NEW passes `dacl.sa()`, so the
     key file exists with the owner-only descriptor from its first moment, and `dacl.apply(` comes before the
     first `WriteFile(`, so no key byte is written until the DACL is applied by handle;
  7. non-vacuity: every file exists and holds the construct its check is about.
Each check carries planted violations (self_check) and shapes that must stay clean: a banned name inside a
comment or a string literal is not a site.
"""
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

HEADER = "agents/core/include/yuzu/agent/tag_key_store.hpp"
FORMAT = "agents/shared/tag_key_format.hpp"
RANDOM = "agents/core/src/crypto_random.hpp"
COMMON_TU = "agents/core/src/tag_key_store.cpp"
WINDOWS_TU = "agents/core/src/tag_key_store_win.cpp"
MACOS_TU = "agents/core/src/tag_key_store_mac.cpp"
KEY_FILES = (HEADER, FORMAT, RANDOM, COMMON_TU, WINDOWS_TU, MACOS_TU)
# Files that name the key store without being a consumer of it: the key's own files and the build list.
OWNING = set(KEY_FILES) | {"agents/core/meson.build"}
# Files that may read the key, each added on purpose with its own review: the walk's pure tag rules and the
# agent-core reads that open the key and hold it for the walk, and the two Imprint files that hold the opened key
# and hand it to the walk (neither calls the key: tests/test_imprint_source_tripwire.py pins that).
CONSUMERS: set[str] = {
    "agents/core/include/yuzu/agent/walk_tag.hpp",
    "agents/core/include/yuzu/agent/walk_read.hpp",
    "agents/core/src/walk_read.cpp",
    "agents/plugins/imprint/src/imprint_baseline.hpp",
    "agents/plugins/imprint/src/imprint_baseline.cpp",
}
CONSUMER_ROOTS = ("agents", "server", "common", "sdk")
SKIPPED_DIRS = {".git", "vcpkg_installed", "subprojects", "node_modules", "__pycache__"}

# The return types of the members of TagKey: the open answer, the 16-byte MAC, the verify answer, the
# generation. A new accessor of any other type fails here.
ALLOWED_RETURNS = {"TagKeyOpen", "std::array<unsigned char, 16>", "TagMacCheck", "std::uint8_t"}
ALLOWED_DATA = {"yuzu::shared::SecretArray<32> key_", "std::uint8_t generation_"}
ALLOWED_FRIENDS = {"friend struct TagKeyOpener"}
SPECIFIERS = re.compile(r"\[\[nodiscard\]\]|\bstatic\b|\bconstexpr\b|\binline\b|\bexplicit\b|\bYUZU_EXPORT\b")

FROZEN_LOG = {("warn", "tag key created"), ("warn", "tag key rotated")}
# The one function each frozen line is logged in (check_log_homes).
LOG_HOME = {("warn", "tag key created"): "open_or_create", ("warn", "tag key rotated"): "rotate"}
LOG_SITE = re.compile(r"\bspdlog\s*::\s*\w+")
LOG_CALL = re.compile(r'\bspdlog\s*::\s*(\w+)\s*\(\s*"((?:[^"\\]|\\.)*)"\s*\)')
OTHER_OUTPUT = re.compile(
    r"\b(printf|fprintf|vprintf|dprintf|puts|fputs|perror|syslog|NSLog|os_log\w*|OutputDebugString\w*)\b"
    r"|\bstd::(cout|cerr|clog)\b")

PRIVILEGE = re.compile(
    r"\b(FILE_FLAG_BACKUP_SEMANTICS|AdjustTokenPrivileges|LookupPrivilegeValue\w*|OpenProcessToken|"
    r"OpenThreadToken|Se[A-Z]\w*Privilege|SE_\w+_NAME)\b")

CONSUMER_NAMES = re.compile(
    r"tag_key_store|tag_key_format|yuzu/agent/tag_key|"
    r"\b(TagKey|TagKeyOpen|TagKeyOps|TagKeyStatus|TagKeyReason|TagKeyOpener|TagKeyFileRead|"
    r"TagKeyTempWrite|TagKeyPublish|TagMacCheck|kTagKeyFileName)\b")

CREATE_CALL = re.compile(r"\bCreateFileW\s*\(")
CREATE_NEW = re.compile(r"\bCREATE_NEW\b")
DACL_SA = re.compile(r"\bdacl\s*\.\s*sa\s*\(\s*\)")
DACL_APPLY = re.compile(r"\bdacl\s*\.\s*apply\s*\(")
WRITE_CALL = re.compile(r"\bWriteFile\s*\(")

CLASS_OPEN = re.compile(r"\bclass\s+(?:YUZU_EXPORT\s+)?TagKey\s*\{")
ENUM_OPEN = re.compile(r"\benum\s+class\s+TagMacCheck\s*\{([^}]*)\}")
ENUMERATORS = {"mismatch", "authentic_needs_continuity"}


def class_body(code: str):
    """The text between the braces of `class TagKey`, or None."""
    m = CLASS_OPEN.search(code)
    if not m:
        return None
    depth, start = 1, m.end()
    for i in range(start, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return code[start:i]
    return None


def declarations(body: str):
    """Top-level declarations of a class body: split at `;`, and after the closing brace of an inline body."""
    out, cur, depth = [], [], 0
    for ch in body:
        if ch == "{":
            depth += 1
            cur.append(ch)
        elif ch == "}":
            depth -= 1
            cur.append(ch)
            if depth == 0:
                out.append("".join(cur))
                cur = []
        elif ch == ";" and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    cleaned = []
    for d in out:
        d = re.sub(r"\b(public|private|protected)\s*:", " ", d)
        d = re.sub(r"\s+", " ", d).strip()
        if d:
            cleaned.append(d)
    return cleaned


def check_accessors(name: str, src: str):
    """Check 1 over the header text."""
    code = lexh.code_only(src)
    body = class_body(code)
    if body is None:
        return [f"{name}: `class TagKey` not found: the accessor check would pass on nothing"]
    errs = []
    for decl in declarations(body):
        if "(" in decl:
            m = re.match(r"(?P<pre>.*?)(?P<name>~?\w+|operator\s*\S+)\s*\(", decl)
            if not m:
                errs.append(f"{name}: cannot read the member declaration {decl!r}")
                continue
            fn, ret = m.group("name"), SPECIFIERS.sub("", m.group("pre")).strip()
            if re.search(r"\bkey_\b", decl):
                errs.append(f"{name}: a member function reads the key bytes: {decl!r}")
            elif fn in ("TagKey", "~TagKey"):
                continue
            elif fn.startswith("operator"):
                if ret.replace(" ", "") != "TagKey&":
                    errs.append(f"{name}: operator returns {ret!r}: {decl!r}")
            elif ret.replace(" ", "") not in {r.replace(" ", "") for r in ALLOWED_RETURNS}:
                errs.append(f"{name}: member {fn} returns {ret!r}, not one of the frozen answers "
                            f"(a key accessor?): {decl!r}")
        elif decl.startswith("friend"):
            if decl not in ALLOWED_FRIENDS:
                errs.append(f"{name}: friend other than TagKeyOpener: {decl!r}")
        else:
            data = re.sub(r"\s*(=.*|\{.*)$", "", decl).strip()
            if data.replace(" ", "") not in {d.replace(" ", "") for d in ALLOWED_DATA}:
                errs.append(f"{name}: data member {data!r} is not the key or the generation")
    key_names = len(re.findall(r"\bkey_\b", code))
    if key_names != 1:
        errs.append(f"{name}: `key_` is named {key_names} times, not once (its declaration)")
    return errs


def check_logging(name: str, src: str):
    """Check 2."""
    errs = []
    sites = LOG_SITE.findall(lexh.code_only(src))
    calls = LOG_CALL.findall(lexh.live_text(src))
    if len(sites) != len(calls):
        errs.append(f"{name}: {len(sites)} spdlog call(s) but {len(calls)} of the bare-literal form: "
                    "a log call with arguments or a non-literal message")
    for level, text in calls:
        if (level, text) not in FROZEN_LOG:
            errs.append(f"{name}: spdlog::{level}({text!r}) is not in the frozen set")
    for m in OTHER_OUTPUT.finditer(lexh.code_only(src)):
        errs.append(f"{name}: output channel {m.group(0)!r}")
    return errs


def function_body(code: str, name: str):
    """The text between the braces of `static TagKeyOpen <name>(...) {...}`, or None."""
    m = re.search(r"\bstatic\s+TagKeyOpen\s+" + re.escape(name) + r"\s*\(", code)
    if not m:
        return None
    depth, i = 0, m.end() - 1
    while i < len(code):  # the parameter list
        depth += code[i] == "("
        depth -= code[i] == ")"
        i += 1
        if depth == 0:
            break
    open_at = code.find("{", i)
    if open_at < 0:
        return None
    depth = 0
    for j in range(open_at, len(code)):
        depth += code[j] == "{"
        depth -= code[j] == "}"
        if depth == 0:
            return code[open_at + 1:j]
    return None


def check_log_homes(name: str, src: str):
    """Check 2, second half: each frozen line is logged once in the file, and in its own function."""
    code = lexh.live_text(src)
    errs = []
    for (level, text), fn in LOG_HOME.items():
        call = re.compile(r"\bspdlog\s*::\s*" + level + r"\s*\(\s*\"" + re.escape(text) + r"\"\s*\)")
        body = function_body(code, fn)
        if body is None:
            errs.append(f"{name}: no function {fn}: its log line cannot be placed")
        elif len(call.findall(body)) != 1:
            errs.append(f"{name}: spdlog::{level}({text!r}) occurs {len(call.findall(body))} times in {fn}, "
                        "not once")
        if len(call.findall(code)) != 1:
            errs.append(f"{name}: spdlog::{level}({text!r}) occurs {len(call.findall(code))} times in the "
                        f"file, not once (it belongs to {fn} alone)")
    return errs


def check_privileges(name: str, src: str):
    """Check 3 (string contents kept: a privilege name in a literal is a site)."""
    return [f"{name}: {m.group(0)!r}: the key's files enable no privilege"
            for m in PRIVILEGE.finditer(lexh.live_text(src))]


def check_enum(name: str, src: str):
    """Check 5."""
    m = ENUM_OPEN.search(lexh.code_only(src))
    if not m:
        return [f"{name}: `enum class TagMacCheck` not found"]
    got = {e.strip() for e in m.group(1).split(",") if e.strip()}
    if got != ENUMERATORS:
        return [f"{name}: TagMacCheck has {sorted(got)}, not exactly {sorted(ENUMERATORS)}"]
    return []


def call_args(code: str, open_paren: int):
    """The text between the parentheses that open at `open_paren`, or None when they never close."""
    depth = 0
    for i in range(open_paren, len(code)):
        if code[i] == "(":
            depth += 1
        elif code[i] == ")":
            depth -= 1
            if depth == 0:
                return code[open_paren + 1:i]
    return None


def check_create_protection(name: str, src: str):
    """Check 6, over the Windows translation unit."""
    code = lexh.code_only(src)
    errs, creates = [], 0
    for m in CREATE_CALL.finditer(code):
        args = call_args(code, m.end() - 1)
        if args is None:
            errs.append(f"{name}: a CreateFileW call never closes")
        elif CREATE_NEW.search(args):
            creates += 1
            if not DACL_SA.search(args):
                errs.append(f"{name}: a CREATE_NEW CreateFileW does not pass dacl.sa(): the key file would "
                            "exist under the directory's inherited access before any DACL is applied")
    if creates == 0:
        errs.append(f"{name}: no CREATE_NEW CreateFileW: the create-side check would pass on nothing")
    apply_at, write_at = DACL_APPLY.search(code), WRITE_CALL.search(code)
    if apply_at is None or write_at is None:
        errs.append(f"{name}: no dacl.apply( or no WriteFile(: the ordering check would pass on nothing")
    elif apply_at.start() > write_at.start():
        errs.append(f"{name}: dacl.apply( comes after the first WriteFile(: key bytes would be written "
                    "before the DACL is applied by handle")
    return errs


def check_consumer(rel: str, raw: str):
    """Check 4, over the raw text: a name in a comment of another file is still a reference."""
    if rel in OWNING or rel in CONSUMERS:
        return []
    return [f"{rel}: names the tag key store ({m.group(0)!r}); no consumer is allowed yet"
            for m in list(CONSUMER_NAMES.finditer(raw))[:1]]


ROTATE_CALL = re.compile(r"\bTagKey\s*::\s*rotate\w*")
KEY_NAME = re.compile(r"\bTagKey\b")
ROTATE_NAME = re.compile(r"\brotate")
# `using K = [const] [ns::]TagKey;` and `typedef [const] [ns::]TagKey K;`: a name for the key type itself. A
# smart pointer or container of it is not one, because `rotate` is a static member of TagKey alone.
KEY_ALIAS = re.compile(r"\busing\s+\w+\s*=\s*(?:const\s+)?(?:\w+\s*::\s*)*TagKey\s*;"
                       r"|\btypedef\s+(?:const\s+)?(?:\w+\s*::\s*)*TagKey\s+\w+\s*;")


def check_rotate(rel: str, raw: str):
    """Check 4, second half: `TagKey::rotate` (and its test seam) is named only by the key's own files. The
    consumer list above lets a file read the key, never replace it: the custody row makes a rotate caller a
    security decision, and the two Imprint files are listed consumers whole, so check 4 alone cannot see one.
    The raw text is a superset of the lexed code, so a file that does not name `TagKey` is skipped before the
    slow lexer runs. The match is on the lexed code, so a comment between the tokens does not hide a call. A name
    for the key type outside its own files is refused whether or not `rotate` is spelled beside it, because the
    alias can sit in a header and the call in a file that never writes `TagKey`."""
    if rel in OWNING or KEY_NAME.search(raw) is None:
        return []
    code = lexh.code_only(raw)
    errs = [f"{rel}: gives TagKey another name ({m.group(0)!r}): a call to its replacement would not be seen"
            for m in list(KEY_ALIAS.finditer(code))[:1]]
    if ROTATE_NAME.search(raw) is not None:
        errs += [f"{rel}: names {m.group(0)!r}: no production caller of the key's replacement is allowed"
                 for m in list(ROTATE_CALL.finditer(code))[:1]]
    return errs


def self_check():
    errs = []

    def expect(label, got, want_hit):
        if bool(got) != want_hit:
            errs.append(f"self-check: {label}: {'not flagged' if want_hit else 'flagged ' + str(got)}")

    clean_header = (
        "enum class TagMacCheck { mismatch, authentic_needs_continuity };\n"
        "class YUZU_EXPORT TagKey {\npublic:\n"
        "  TagKey(const TagKey&) = delete;\n  TagKey& operator=(const TagKey&) = delete;\n"
        "  TagKey(TagKey&& other) noexcept;\n  TagKey& operator=(TagKey&& other) noexcept;\n"
        "  [[nodiscard]] static TagKeyOpen open_or_create(const std::filesystem::path& d);\n"
        "  [[nodiscard]] std::array<unsigned char, 16> mac(std::span<const std::byte> m) const;\n"
        "  [[nodiscard]] TagMacCheck verify(std::span<const std::byte> m,\n"
        "                                   std::span<const unsigned char, 16> mac) const;\n"
        "  [[nodiscard]] std::uint8_t generation() const noexcept { return generation_; }\n"
        "private:\n  friend struct TagKeyOpener;\n  TagKey(std::uint8_t g, const std::array<unsigned char, 32>& k) noexcept;\n"
        "  yuzu::shared::SecretArray<32> key_;\n  std::uint8_t generation_;\n};\n")
    expect("the clean header", check_accessors("h", clean_header), False)
    plants = {
        "span accessor": "  [[nodiscard]] std::span<const unsigned char> key_bytes() const;\n",
        "array accessor": "  [[nodiscard]] const std::array<unsigned char, 32>& raw() const { return key_; }\n",
        "pointer accessor": "  [[nodiscard]] const unsigned char* data() const;\n",
        "string accessor": "  [[nodiscard]] std::string export_key() const;\n",
        "hex accessor": "  [[nodiscard]] std::string hex() const;\n",
        "extra data member": "  std::string cache_;\n",
        "extra friend": "  friend struct Consumer;\n",
        "a raw array as the key member": "  std::array<unsigned char, 32> other_;\n",
    }
    for label, plant in plants.items():
        expect(label, check_accessors("h", clean_header.replace("private:\n", plant + "private:\n")), True)
    expect("the key held in a raw array, not the wiping type",
           check_accessors("h", clean_header.replace("yuzu::shared::SecretArray<32> key_;",
                                                      "std::array<unsigned char, 32> key_;")), True)
    expect("a comment naming an accessor",
           check_accessors("h", clean_header.replace("private:\n", "// const unsigned char* data() const;\nprivate:\n")),
           False)
    expect("no class", check_accessors("h", "struct Other {};"), True)

    log_clean = 'void f() { spdlog::warn("tag key created"); }\n'
    expect("the frozen log call", check_logging("c", log_clean), False)
    expect("a log call with an argument", check_logging("c", 'void f() { spdlog::warn("tag key {}", 1); }'), True)
    expect("a log call with a variable", check_logging("c", "void f() { spdlog::warn(msg); }"), True)
    expect("a new log message", check_logging("c", 'void f() { spdlog::info("tag key loaded"); }'), True)
    expect("the frozen message at another level", check_logging("c", 'void f() { spdlog::error("tag key created"); }'), True)
    expect("a log call in a comment", check_logging("c", '// spdlog::error("k {}", key);\n' + log_clean), False)
    expect("spdlog named in a literal", check_logging("c", 'const char* s = "spdlog::error(k)";\n' + log_clean), False)
    expect("an include of spdlog", check_logging("c", "#include <spdlog/spdlog.h>\n" + log_clean), False)
    expect("printf", check_logging("c", 'void f() { printf("%d", 1); }'), True)
    expect("std::cerr", check_logging("c", "void f() { std::cerr << 1; }"), True)
    expect("a dead branch", check_logging("c", '#if 0\nspdlog::info("x {}", 1);\n#endif\n' + log_clean), False)

    log_rotated = 'void f() { spdlog::warn("tag key rotated"); }\n'
    expect("both frozen lines", check_logging("c", log_clean + log_rotated), False)
    homes = (
        "struct Opener {\n"
        "  static TagKeyOpen open_or_create(const std::filesystem::path& d, const TagKeyOps& ops) {\n"
        '    if (created) spdlog::warn("tag key created");\n    return build(l, created);\n  }\n'
        "  static TagKeyOpen rotate(const std::filesystem::path& d, const TagKeyOps& ops) {\n"
        '    spdlog::warn("tag key rotated");\n    return build(l, true);\n  }\n'
        "};\n")
    created_line = 'spdlog::warn("tag key created");'
    rotated_line = 'spdlog::warn("tag key rotated");'
    expect("each line in its own function", check_log_homes("c", homes), False)
    expect("a call in a comment is not a site",
           check_log_homes("c", homes.replace("return build(l, true);", "// spdlog::warn(\"tag key rotated\");\n return build(l, true);")),
           False)
    expect("rotate logs the created line", check_log_homes("c", homes.replace(rotated_line, created_line)), True)
    expect("both lines in rotate", check_log_homes("c", homes.replace(rotated_line, created_line + " " + rotated_line)
                                                   .replace("if (created) " + created_line, "")), True)
    expect("swapped", check_log_homes("c", homes.replace(created_line, "@@").replace(rotated_line, created_line)
                                      .replace("@@", rotated_line)), True)
    expect("the created line twice", check_log_homes("c", homes.replace(
        "return build(l, created);", created_line + " return build(l, created);")), True)
    expect("the rotated line twice", check_log_homes("c", homes.replace(
        "return build(l, true);", rotated_line + " return build(l, true);")), True)
    expect("no rotated line", check_log_homes("c", homes.replace(rotated_line, "")), True)
    expect("no rotate function", check_log_homes("c", homes.replace("TagKeyOpen rotate(", "TagKeyOpen replace(")), True)

    for bad in ("FILE_FLAG_BACKUP_SEMANTICS", "AdjustTokenPrivileges(h, FALSE, &t, 0, 0, 0)", "OpenProcessToken(a, b, &c)",
                "LookupPrivilegeValueW(0, SE_BACKUP_NAME, &l)", "const wchar_t* n = L\"SeBackupPrivilege\"",
                "auto n = \"SeRestorePrivilege\"", "SE_TAKE_OWNERSHIP_NAME", "OpenThreadToken(a, b, c, &d)"):
        expect(f"privilege {bad}", check_privileges("w", f"void f() {{ {bad}; }}"), True)
    expect("a privilege named in a comment", check_privileges("w", "// no AdjustTokenPrivileges here\nint x;"), False)
    expect("an ordinary Windows call", check_privileges("w", "void f() { CreateFileW(p, a, 0, s, CREATE_NEW, 0, 0); }"), False)

    expect("the two enumerators", check_enum("h", "enum class TagMacCheck { mismatch, authentic_needs_continuity };"), False)
    expect("a third enumerator", check_enum("h", "enum class TagMacCheck { mismatch, authentic_needs_continuity, trusted };"), True)
    expect("a missing enumerator", check_enum("h", "enum class TagMacCheck { mismatch };"), True)
    expect("a renamed enumerator", check_enum("h", "enum class TagMacCheck { mismatch, trusted };"), True)

    create_clean = (
        "void f() { yuzu::win::OwnerOnlyDbDacl dacl; HANDLE h = ::CreateFileW(temp.c_str(), a, 0, dacl.sa(),\n"
        "  CREATE_NEW, n, nullptr); dacl.apply(h); ::WriteFile(h, b, len, &w, nullptr); }\n")
    expect("the clean create", check_create_protection("w", create_clean), False)
    expect("CREATE_NEW without dacl.sa()",
           check_create_protection("w", create_clean.replace("dacl.sa()", "nullptr")), True)
    expect("CREATE_NEW with another descriptor",
           check_create_protection("w", create_clean.replace("dacl.sa()", "&other_sa")), True)
    expect("dacl.sa() only in a comment",
           check_create_protection("w", create_clean.replace("dacl.sa()", "nullptr /* dacl.sa() */")), True)
    expect("dacl.sa() only in a string",
           check_create_protection("w", create_clean.replace("dacl.sa()", 'nullptr, "dacl.sa()"')), True)
    expect("apply after the first write",
           check_create_protection("w", create_clean.replace(
               "dacl.apply(h); ::WriteFile(h, b, len, &w, nullptr);",
               "::WriteFile(h, b, len, &w, nullptr); dacl.apply(h);")), True)
    expect("no apply", check_create_protection("w", create_clean.replace("dacl.apply(h);", "")), True)
    expect("apply named in a comment only",
           check_create_protection("w", create_clean.replace("dacl.apply(h);", "// dacl.apply(h);\n")), True)
    expect("no write", check_create_protection("w", create_clean.replace("::WriteFile(h, b, len, &w, nullptr);", "")), True)
    expect("no CREATE_NEW", check_create_protection("w", create_clean.replace("CREATE_NEW", "OPEN_EXISTING")), True)
    expect("an OPEN_EXISTING call beside the clean create",
           check_create_protection("w", create_clean + "void g() { ::CreateFileW(p, a, 0, nullptr, OPEN_EXISTING, 0, 0); }"),
           False)

    expect("a plugin including the store", check_consumer("agents/plugins/x/src/a.cpp", '#include <yuzu/agent/tag_key_store.hpp>'), True)
    expect("a plugin naming TagKey", check_consumer("agents/plugins/x/src/a.cpp", "auto k = yuzu::agent::TagKey::open_or_create(d);"), True)
    expect("a server file naming it in a comment", check_consumer("server/core/src/a.cpp", "// reads TagKey"), True)
    expect("an unrelated tag key name", check_consumer("server/core/src/a.cpp", "constexpr auto kMaxTagKeyLength = 64; kTagKeyword"), False)
    expect("an owning file", check_consumer(COMMON_TU, "TagKey"), False)
    expect("a listed consumer", check_consumer("agents/core/include/yuzu/agent/walk_tag.hpp", "TagKey"), False)
    expect("a file beside the listed consumer", check_consumer("agents/core/include/yuzu/agent/walk_tag2.hpp", "TagKey"), True)
    expect("a listed consumer calling rotate",
           check_rotate("agents/plugins/imprint/src/imprint_baseline.cpp", "void f(){ TagKey::rotate(dir); }"), True)
    expect("rotate across a space", check_rotate("agents/core/src/walk_read.cpp", "void f(){ yuzu::agent::TagKey :: rotate (d); }"), True)
    expect("the test seam", check_rotate("agents/core/src/walk_read.cpp", "void f(){ TagKey::rotate_for_test(d, ops); }"), True)
    expect("rotate in a comment", check_rotate("agents/core/src/walk_read.cpp", "// TagKey::rotate has no caller\n"), False)
    expect("rotate in an owning file", check_rotate(COMMON_TU, "TagKey::rotate(d);"), False)
    expect("an unrelated rotate", check_rotate("agents/core/src/walk_read.cpp", "void f(){ Log::rotate(); }"), False)
    walk = "agents/core/src/walk_read.cpp"
    expect("a comment between the tokens", check_rotate(walk, "void f(){ TagKey /* x */ :: rotate(d); }"), True)
    expect("a comment after the scope operator", check_rotate(walk, "void f(){ TagKey::/* x */rotate(d); }"), True)
    expect("a line comment splitting the call", check_rotate(walk, "void f(){ TagKey // x\n :: rotate(d); }"), True)
    expect("a line break between the tokens", check_rotate(walk, "void f(){ yuzu::agent::TagKey\n::\nrotate(d); }"), True)
    expect("a using-alias then its rotate", check_rotate(walk, "using K = TagKey;\nvoid f(){ K::rotate(d); }"), True)
    expect("a qualified using-alias then its rotate",
           check_rotate(walk, "using K = yuzu::agent::TagKey;\nvoid f(){ K::rotate(d); }"), True)
    expect("a using-alias alone", check_rotate(walk, "using K = yuzu::agent::TagKey;"), True)
    expect("a using-alias split over lines", check_rotate(walk, "using K =\n    TagKey;"), True)
    expect("a const using-alias", check_rotate(walk, "using K = const TagKey;"), True)
    expect("a typedef then its rotate", check_rotate(walk, "typedef yuzu::agent::TagKey K;\nvoid f(){ K::rotate(d); }"), True)
    expect("a typedef alone", check_rotate(walk, "typedef TagKey K;"), True)
    expect("a using-alias in a plugin header", check_rotate("agents/plugins/imprint/src/imprint_fs.hpp",
                                                           "using K = TagKey;"), True)
    expect("an alias in a comment", check_rotate(walk, "// using K = TagKey;\nint x;"), False)
    expect("an alias in a string", check_rotate(walk, 'const char* s = "using K = TagKey;"; // TagKey'), False)
    expect("an alias in an owning file", check_rotate(COMMON_TU, "using K = TagKey; K::rotate(d);"), False)
    expect("a pointer alias", check_rotate(walk, "using KeyPtr = std::shared_ptr<const TagKey>;\nvoid f(){}"), False)
    expect("a typedef of a pointer", check_rotate(walk, "typedef std::shared_ptr<const TagKey> KeyPtr;"), False)
    expect("a using-declaration of the name", check_rotate(walk, "using yuzu::agent::TagKey;\nvoid f(){}"), False)
    expect("TagKey beside an unrelated rotate", check_rotate(walk, "std::shared_ptr<const TagKey> key;\nvoid f(){ Log::rotate(); }"), False)
    expect("rotate named with no TagKey", check_rotate(walk, "void f(){ Log::rotate(); }"), False)
    return errs


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


def main() -> int:
    errs = self_check()
    if errs:
        for e in errs:
            print("FAIL:", e)
        return 1
    missing = [f for f in KEY_FILES if not (ROOT / f).is_file()]
    if missing:
        print("FAIL: missing", missing, ": the gate would pass vacuously")
        return 1
    for rel, needed in ((COMMON_TU, "spdlog::warn"), (WINDOWS_TU, "CryptProtectData"),
                        (WINDOWS_TU, "CREATE_NEW"), (MACOS_TU, "renameatx_np"), (MACOS_TU, "fstat"),
                        (FORMAT, "mac16"), (RANDOM, "crypto_random_bytes")):
        if needed not in lexh.code_only(read(rel)) and needed not in lexh.live_text(read(rel)):
            errs.append(f"{rel}: does not contain {needed}: the gate would pass vacuously")
    errs += check_accessors(HEADER, read(HEADER))
    errs += check_enum(HEADER, read(HEADER))
    errs += check_create_protection(WINDOWS_TU, read(WINDOWS_TU))
    errs += check_log_homes(COMMON_TU, read(COMMON_TU))
    for rel in KEY_FILES:
        errs += check_logging(rel, read(rel))
        errs += check_privileges(rel, read(rel))
    scanned = 0
    for top in CONSUMER_ROOTS:
        for dirpath, dirnames, filenames in os.walk(ROOT / top):
            dirnames[:] = [d for d in dirnames if d not in SKIPPED_DIRS and not d.startswith("build")]
            for fn in filenames:
                path = pathlib.Path(dirpath) / fn
                scanned += 1
                text = path.read_text(encoding="utf-8", errors="replace")
                errs += check_consumer(path.relative_to(ROOT).as_posix(), text)
                errs += check_rotate(path.relative_to(ROOT).as_posix(), text)
    if scanned < 100:
        errs.append(f"consumer scan read {scanned} files: the walk found nothing to check")
    for e in errs:
        print("FAIL:", e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
