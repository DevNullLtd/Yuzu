#!/usr/bin/env python3
"""Lexical pin: the files plugin's reserved-path decision (path_is_reserved_unguarded) keeps
its NUL refusal, its POSIX /dev/fd refusal, its macOS /.vol/ refusal and its per-decision
re-resolution of the reserved set. These rules cannot be driven through the plugin seam on Linux
(a NUL is truncated before the plugin; /.vol and macOS /dev/fd do not exist here), so a deleted call
would leave every runtime test green. BEST-EFFORT tripwire: it reads the function body (comments
stripped) and checks the calls are present, in an order where the cheap refusals precede the
snapshot read.

It also pins the /proc link legs (#8072): the caller's spelling is judged before any resolution in
`path_is_reserved_unguarded`, `validate_path_impl` and `validate_path_or_parent_impl`, the
magic-link probe runs after the existing existence check, and `ioc` judges the same spelling before
its mount judge and probes after it. A resolved /proc link answers as its target, so no runtime test
of the resolved path can notice a deleted call.

It pins that every dispatched action reaches the refusal (the content and write actions through their one
admission step), and that the search digest hashes no file the decision refuses."""
import pathlib
import re
import sys

SRC = pathlib.Path(__file__).resolve().parent.parent / "agents/plugins/files/src/files_actions.cpp"
IOC_SRC = pathlib.Path(__file__).resolve().parent.parent / "agents/plugins/ioc/src/ioc_plugin.cpp"
SEARCH_SRC = SRC.parent

# The call by which each dispatched action reaches the reserved-path refusal. The names are read from the
# dispatcher, so a new action with no entry here fails.
ACTION_GUARDS = {
    "exists": "path_is_reserved_raw(path)",
    "list_dir": "path_is_reserved(entry.path())",
    "file_hash": "content_reader(ctx, *target)",
    "read": "content_reader(ctx, *target)",
    "search_content": "content_reader(ctx, *target)",
    "replace": 'read_original(ctx, *target, "files:replace")',
    "delete_lines": 'read_original(ctx, *target, "files:delete_lines")',
    "write_content": "admit_target(ctx, *target)",
    "append": "admit_target(ctx, *target)",
    "create_temp": "create_temp_entry(ctx,",
    "create_temp_dir": "create_temp_entry(",
    "get_acl": "validate_path(path, base_dir)",
    "get_signature": "validate_path(path, base_dir)",
    "get_version_info": "validate_path(path, base_dir)",
}
# The steps those calls go through: (function, the whole statement that refuses).
GUARD_STEPS = (
    ("admit_target(yuzu::CommandContext& ctx,",
     "[&target] { return yuzu::filesystem::make_reserved_check()(target); }); if (!refusal.empty()) { "
     'ctx.write_output(std::format("error|{}", refusal)); return std::nullopt; }'),
    ("content_reader(yuzu::CommandContext& ctx,",
     "auto refused = admit_target(ctx, target); if (!refused) return std::nullopt;"),
    ("read_original(yuzu::CommandContext& ctx,",
     "auto refused = admit_target(ctx, target); if (!refused) return std::nullopt;"),
    ("int create_temp_entry(", "auto refused = admit_target(ctx, *target); if (!refused) return 1;"),
    ("std::string validate_path_impl(", "if (is_reserved_canonical(canonical.string()))"),
    ("std::string validate_path_or_parent_impl(",
     "if (is_reserved_canonical((canonical_parent / fs::path(path_str).filename()).string()))"),
    ("bool is_reserved_canonical(", "return path_is_reserved_raw(canonical);"),
)


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def body(text: str, name: str) -> str:
    i = text.index(name)
    j = text.index("{", i)
    depth = 0
    for k in range(j, len(text)):
        depth += text[k] == "{"
        depth -= text[k] == "}"
        if depth == 0:
            return text[j : k + 1]
    raise SystemExit("unbalanced body")


def main() -> int:
    src = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else SRC
    code = strip_comments(src.read_text())
    b = body(code, "bool path_is_reserved_unguarded(")
    # #8731: the per-call re-resolution is the lifted function `refresh_reserved_list`, shared by this
    # decision and by the per-walk cache; its body is pinned here, where `refresh` used to be a lambda.
    rb = body(code, "bool refresh_reserved_list(")
    flat_rb = re.sub(r"\s+", " ", rb)
    problems = []

    def need(needle, why):
        if needle not in b:
            problems.append(f"missing {needle!r}: {why}")

    need("contains_nul(path_bytes(p))", "a NUL in the candidate path must refuse (UTF-8 bytes, never p.string())")
    need("contains_nul(cs)", "a NUL in the canonical path must refuse")
    need("is_agent_stdio_file(canon)", "the agent's own stdout/stderr file (launchd/systemd log redirection)")
    need("path_from_bytes(f)", "the reserved Set is UTF-8: rebuild paths with path_from_bytes, never fs::path{std::string}")
    need("path_from_bytes(d)", "the reserved Set is UTF-8: rebuild paths with path_from_bytes, never fs::path{std::string}")
    # Whole-statement pins for the five sites that rebuild the UTF-8 reserved Set, and for the inverse itself.
    flat_b = re.sub(r"\s+", " ", b)
    for stmt in ("const auto id = identity_of(canon, path_from_bytes(f));",
                 "fs::exists(path_from_bytes(d), e4)",
                 "fs::recursive_directory_iterator it{path_from_bytes(d), fs::directory_options::none, e4}",
                 "const auto id = identity_of(a, path_from_bytes(d));",
                 "if (yuzu::filesystem::reserved::is_agent_stdio_file(canon)) return true;"):
        if stmt not in flat_b:
            problems.append(f"the reserved decision lost the statement: {stmt}")
    if "fs::path cur = path_from_bytes(v[i]);" not in flat_rb:
        problems.append("refresh_reserved_list lost the statement: fs::path cur = path_from_bytes(v[i]);")
    if re.search(r"fs::path\s*[({]\s*(?:std::string\s*[({]\s*)?v\[i\]\b", rb) or re.search(r"fs::path\{v\[i\]\}", rb):
        problems.append("refresh_reserved_list rebuilds a reserved path with a narrow constructor")
    if not re.search(r"fs::path path_from_bytes\(const std::string& s\) \{ #ifdef _WIN32 return fs::path\{yuzu::win::to_wide\(s\)\}; #else return fs::path\{s\}; #endif \}", re.sub(r"\s+", " ", code)):
        problems.append("path_from_bytes is not exactly to_wide on Windows and the narrow path on POSIX")
    if re.search(r"fs::path\s*[({]\s*(?:std::string\s*[({]\s*)?(?:f|d|v\[i\])\b", b):
        problems.append("the reserved decision rebuilds a reserved path with a narrow constructor")
    if re.search(r"fs::path\{(?:f|d|v\[i\])\}", b):
        problems.append("the reserved decision rebuilds a reserved path with the narrow fs::path{std::string} (ACP on MSVC)")
    need("is_dev_fd_path(cs)", "canonical /dev/fd spelling")
    need("is_dev_fd_path(path_bytes(p.lexically_normal()))", "literal /dev/fd spelling")
    need("#ifdef __APPLE__", "the /.vol/ refusal is macOS only")
    need("is_apple_vol_path(path_bytes(p.lexically_normal()))", "literal /.vol/")
    need("is_apple_vol_path(cs)", "canonical /.vol/")
    need("refresh_reserved_list(snapshot.files)", "per-decision re-resolution of reserved files")
    need("refresh_reserved_list(snapshot.dirs)", "per-decision re-resolution of reserved dirs")
    if "contains_nul(path_bytes(p))" in b and "g_reserved_mu" in b:
        if b.index("contains_nul(path_bytes(p))") > b.index("g_reserved_mu"):
            problems.append("the NUL refusal must precede the reserved-set snapshot")
    # Whole-statement pins: the call, its `return true`, and the exact argument spelling, so a
    # weakened condition (`&&` for `||`, a dropped argument, `if (false && ...)`) is caught too.
    flat = re.sub(r"\s+", " ", b)
    R = r"yuzu::filesystem::reserved::"
    pins = {
        "nul literal": r"^\{ if \(" + R + r"contains_nul\(path_bytes\(p\)\)\) return true;",
        "nul canonical": r"if \(" + R + r"contains_nul\(cs\)\) return true;",
        "dev_fd": r"if \(\s*" + R + r"is_dev_fd_path\(cs\) \|\| " + R
        + r"is_dev_fd_path\(path_bytes\(p\.lexically_normal\(\)\)\)\) return true;",
        "vol": r"#ifdef __APPLE__ if \(" + R + r"is_apple_vol_path\(path_bytes\(p\.lexically_normal\(\)\)\) \|\| "
        + R + r"is_apple_vol_path\(cs\)\) return true;",
        "refresh": r"if \(!refresh_reserved_list\(snapshot\.files\) \|\| !refresh_reserved_list\(snapshot\.dirs\)\) return true;",
        # FAIL CLOSED on a link chain the system cannot resolve (MSVC ERROR_CANT_RESOLVE_FILENAME 1921 has no
        # errc mapping): only absent / unsearchable skips an entry, every other error refuses.
        "eloop": r"if \(rec\) \{ if \(absent_error\(rec\) \|\| rec == std::errc::permission_denied \|\| "
                 r"rec == std::errc::operation_not_permitted\) \{ ok = false; break; \} return false; \} "
                 r"const auto st = fs::symlink_status\(cur, rec\); if \(rec && !absent_error\(rec\)\) return false;",
        "winalias": r"#ifdef _WIN32 if \(yuzu::filesystem::reserved::is_windows_alias_spelling\("
                    r"path_bytes\(p\)\)\) return true; #endif",
        "unresolved": r"if \(ok && !resolved\) return false;",
    }
    # eloop and unresolved now live in refresh_reserved_list's body.
    for name, rx in pins.items():
        target = flat_rb if name in ("eloop", "unresolved") else flat
        if not re.search(rx, target):
            problems.append(f"whole-statement pin {name!r} not found (condition weakened or removed)")
    check_walk_cache_wiring(code, flat, problems)
    # path_bytes must be EXACTLY the non-throwing shared converter, validate_path / validate_path_or_parent_ex
    # must turn any throw into a refusal, and do_exists must tell a throw apart from "does not exist".
    flat_code = re.sub(r"\s+", " ", code)
    if "std::string path_bytes(const fs::path& p) { return yuzu::filesystem::action_mounts::path_utf8(p); }" not in flat_code:
        problems.append("path_bytes is not exactly the non-throwing action_mounts::path_utf8 (u8string()/string() throw on MSVC)")
    if not re.search(r"std::string validate_path\(std::string_view raw_path, std::string_view base_dir\) \{ try \{ return validate_path_impl\(raw_path, base_dir\); \} catch \(\.\.\.\) \{ return \{\}; \} \}", flat_code):
        problems.append("validate_path is not exactly a try/catch(...) wrapper returning an empty refusal over validate_path_impl")
    if not re.search(r"std::string validate_path_or_parent_ex\(std::string_view raw_path, std::string_view base_dir, bool\* threw\) \{ try \{ return validate_path_or_parent_impl\(raw_path, base_dir\); \} catch \(\.\.\.\) \{ if \(threw\) \*threw = true; return \{\}; \} \}", flat_code):
        problems.append("validate_path_or_parent_ex is not exactly the flagging try/catch(...) wrapper")
    if "bool validate_threw = false; auto validated = validate_path_or_parent_ex(path, base_dir, &validate_threw); if (validate_threw) {" not in flat_code:
        problems.append("do_exists does not tell a validate throw apart from a nonexistent path")
    # path::string() throws on MSVC for a name the active code page cannot hold, and the guard turns a throw
    # into a REFUSAL: every non-ACP file name was refused as reserved. The decision converts through
    # path_bytes (UTF-8) only.
    if re.search(r"\.string\(\)", b):
        problems.append("the reserved decision calls .string(): use path_bytes() (MSVC throws for a non-ACP name)")
    if re.search(r"if \(false|if \(0\b", flat):
        problems.append("a disabled branch (`if (false` / `if (0`) in the decision")
    if not re.search(r"constexpr int kMaxLinkHops = 40;", re.sub(r"\s+", " ", code)):
        problems.append("kMaxLinkHops is not the pinned 40")
    check_proc_link_legs(code, flat, flat_code, problems)
    check_action_guards(code, problems)
    selftest_action_guards(code, problems)
    check_digest_hook(problems)
    ioc = strip_comments((pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else IOC_SRC).read_text())
    check_ioc_proc_link_legs(ioc, problems)
    for p in problems:
        print("FAIL:", p)
    if problems:
        return 1
    print("files reserved-path wiring lexical gate: OK")
    return 0


def check_walk_cache_wiring(code: str, flat: str, problems: list) -> None:
    """#8731: the per-walk cache. Nothing at runtime proves the plugin USES it (a dropped argument
    leaves every behavioural test green and silently restores the per-entry cost), and its cached
    decision must stay fail-closed. BEST-EFFORT: lexical."""
    flat_code = re.sub(r"\s+", " ", code)
    if "if (const auto cached = decide_cached(*wc, canon, cs, snapshot)) {" not in flat or "return *cached;" not in flat:
        problems.append("path_is_reserved_unguarded no longer asks decide_cached(*wc, canon, cs, snapshot) before the full decision")
    made = re.sub(r"\s+", " ", body(code, "std::function<bool(const std::string&)> yuzu::filesystem::make_reserved_check("))
    if ("[walk = std::make_shared<yuzu::filesystem::reserved::WalkCache>()]" not in made
            or "path_is_reserved(candidate, walk.get())" not in made):
        problems.append("make_reserved_check (the search walk's check) does not share one WalkCache per slice")
    if "bool path_is_reserved(const fs::path& p, yuzu::filesystem::reserved::WalkCache* wc = nullptr) { try { return path_is_reserved_unguarded(p, wc); } catch (...) { return true; } }" not in flat_code:
        problems.append("path_is_reserved is not exactly the try/catch(...)-refuses wrapper that forwards the cache")
    if "wc.link_index(*r, rsv::list_reserved_dir)" not in flat_code:
        problems.append("decide_cached no longer builds the hard-link index with the shared rsv::list_reserved_dir")
    if "bool list_reserved_dir(" in flat_code:
        problems.append("the plugin defines its own list_reserved_dir again: extend the shared one in filesystem_reserved_walk_cache.hpp")
    db = re.sub(r"\s+", " ", body(code, "std::optional<bool> decide_cached("))
    for needle, why in (("if (r->refused) return true;", "a resolver failure refuses"),
                        ("if (r->resolved.empty()) return std::nullopt;", "an empty set falls back to the full decision"),
                        ("if (rsv::is_agent_reserved_path(r->resolved, cs)) return true;", "the string rule"),
                        ("if (e3 && !absent_error(e3)) return true;", "an unreadable candidate refuses"),
                        ("if (cand.kind == rsv::StatKind::Error) return true;", "a candidate stat error refuses"),
                        ("if (idx->refuse) return true;", "a refusing hard-link scan refuses"),
                        ("if (ar.kind == rsv::StatKind::Error) return true;", "an ancestor stat error refuses"),
                        ("may_be_hard_link = e3 || links > 1;", "a link count that cannot be read counts as a possible hard link"),
                        ("if (id && *id == cand.id) return true;", "the candidate is compared with every reserved FILE identity"),
                        ("if (cand.kind == rsv::StatKind::Present && idx->contains(cand.id)) return true;", "the candidate is compared with the hard-link index"),
                        ("!r->dir_ids.empty()", "the ancestor loop runs only when a reserved dir exists (as the full decision does)"),
                        ("if (id && *id == ar.id) return true;", "each ancestor is compared with every reserved DIR identity"),
                        ("if (!r) return std::nullopt;", "no usable cache entry falls back to the full decision")):
        if needle not in db:
            problems.append(f"decide_cached lost its fail-closed statement ({why}): {needle}")
    if "constexpr std::size_t kMaxScan = yuzu::filesystem::reserved::kMaxLinkScanEntries;" not in flat_code:
        problems.append("the inline hard-link scan cap is no longer the shared kMaxLinkScanEntries")


def in_order(text: str, first: str, second: str) -> bool:
    return first in text and second in text and text.index(first) < text.index(second)


def check_action_guards(code: str, problems: list) -> None:
    actions = re.findall(r"return actions\.do_(\w+)\(ctx, params\);", code)
    if sorted(actions) != sorted(ACTION_GUARDS):
        problems.append(f"the dispatched actions differ from the guarded list: {sorted(actions)}")
    steps = [(f"int do_{name}(", ACTION_GUARDS[name]) for name in actions if name in ACTION_GUARDS]
    for head, statement in steps + list(GUARD_STEPS):
        if statement not in re.sub(r"\s+", " ", body(code, head)):
            problems.append(f"{head.split('(')[0]} lost its reserved-path guard: {statement}")


def selftest_action_guards(code: str, problems: list) -> None:
    for old, new in (("make_reserved_check()(target)", "make_reserved_check()({})"),
                     ("const auto chunks = content_reader(ctx, *target);", "const auto chunks = open(*target);"),
                     ("return actions.do_append(ctx, params);", "return actions.do_extra(ctx, params);")):
        caught: list = []
        check_action_guards(code.replace(old, new, 1), caught)
        if old not in code or not caught:
            problems.append(f"selftest: the action-guard check does not catch a change of {old!r}")


def check_digest_hook(problems: list) -> None:
    """find_by_hash is the one search action that reads contents: every file passes the decision first."""
    for file, statement in (
        ("file_search_os.hpp", "if (!reserved || reserved(path)) return {.reserved = true, .digest = {}};"),
        ("file_search_driver.hpp",
         "(!in.sha256.empty() || in.hide_reserved) && in.make_reserved_check ? in.make_reserved_check() : ReservedCheck{};"),
        ("file_search_driver.hpp", "if (in.hide_reserved && leg.reserved_entry(dir, e, reserved)) return Emitted::none;"),
        ("file_search_driver.hpp", ".hide_reserved = req.hide_reserved,"),
        ("file_search_execute.hpp", "req->hide_reserved = by_dir;"),
        ("file_search_shell.cpp", "b.make_reserved_check = make_reserved;"),
        ("file_search_plugin.cpp", "run_live_slice(req, &yuzu::filesystem::make_reserved_check)"),
    ):
        flat = re.sub(r"\s+", " ", strip_comments((SEARCH_SRC / file).read_text()))
        if statement not in flat:
            problems.append(f"{file} lost a reserved guard of the search walk: {statement}")
        elif file == "file_search_os.hpp" and not in_order(flat, statement, "digest_content("):
            problems.append("search_digest must judge the path before it hashes")


def check_proc_link_legs(code: str, flat: str, flat_code: str, problems: list) -> None:
    """A /proc kernel link answers as its target once resolved: judge the caller's spelling first, and
    probe for a magic link on a route that spells none."""
    # The spelling leg of the decision: pure, so before the canonicalising call.
    if "if (raw_spells_proc_secret(path_bytes(p))) return true;" not in flat:
        problems.append("path_is_reserved_unguarded lost the caller-spelling /proc test")
    elif not in_order(flat, "raw_spells_proc_secret(path_bytes(p))", "fs::weakly_canonical(p, ec)"):
        problems.append("the caller-spelling /proc test must precede the canonicalising call")
    if "return yuzu::filesystem::reserved::is_proc_secret_spelling(raw, cwd, own_pid());" not in flat_code:
        problems.append("raw_spells_proc_secret is not exactly the is_proc_secret_spelling decision")
    vb = re.sub(r"\s+", " ", body(code, "std::string validate_path_impl("))
    if not in_order(vb, "if (raw_spells_proc_secret(raw_path)) return {};", "path_refused_as_network(raw_path)"):
        problems.append("validate_path_impl must judge the caller's /proc spelling before any other call")
    if "if (!fs::exists(path_str, ec)) return {}; if (yuzu::shared::local_path::crosses_procfs_magic_link(path_str)) return {};" not in vb:
        problems.append("validate_path_impl must probe for a /proc magic link straight after the existence check")
    elif not in_order(vb, "crosses_procfs_magic_link(path_str)", "fs::canonical(path_str, ec)"):
        problems.append("validate_path_impl must probe before it canonicalises")
    pb = re.sub(r"\s+", " ", body(code, "std::string validate_path_or_parent_impl("))
    if "if (raw_path.empty()) return {}; if (raw_spells_proc_secret(raw_path)) return {};" not in pb:
        problems.append("validate_path_or_parent_impl must judge the caller's /proc spelling first")
    if "if (parent.empty() || !fs::exists(parent, ec)) return {}; if (yuzu::shared::local_path::crosses_procfs_magic_link(path_bytes(parent))) return {};" not in pb:
        problems.append("validate_path_or_parent_impl must probe the parent for a /proc magic link after the existence check")


def check_ioc_proc_link_legs(code: str, problems: list) -> None:
    """ioc.check has no execute gate: it judges the same spelling, and probes only after its mount judge."""
    b = re.sub(r"\s+", " ", body(code, "Examined examine_path_impl("))
    spelled = "lp::posix_spelling_matches(path, cwd, lp::posix_pseudo_fs_path)"
    if spelled not in b:
        problems.append("ioc examine_path_impl must refuse a /proc, /sys or /dev caller spelling (both `..` forms)")
    if not in_order(b, spelled, "guard.judge(path)"):
        problems.append("ioc must judge the caller's spelling BEFORE the mount judge resolves it")
    if "lp::crosses_procfs_magic_link(path)" not in b:
        problems.append("ioc examine_path_impl lost the /proc magic-link probe")
    elif not in_order(b, "lp::refused(j.refusal)", "lp::crosses_procfs_magic_link(path)"):
        problems.append("ioc must probe only AFTER the mount judge has passed the path (no path touch ahead of the guard)")


if __name__ == "__main__":
    sys.exit(main())
