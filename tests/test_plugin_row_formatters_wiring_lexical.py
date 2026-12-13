#!/usr/bin/env python3
"""Best-effort lexical tripwire (WP11): endpoint-derived plugin result rows must be built by the
neutralising formatters, not by a raw std::format.

The unit tests drive the pure formatters directly, so a plugin leg reverted to a raw
`std::format("proc|...")` would leave them all green. This pins the call sites:

  * processes_plugin.cpp: exactly one call each of format_query_row (list + query = 2 sites),
    format_hashed_row and format_tree_row, and no raw `std::format("proc|`;
  * network_config_plugin.cpp: two format_bypass_row sites and no raw `std::format("bypass|`;
    network_config_parsers.hpp's `ie_proxy_rows` (the Windows proxy rows) one format_bypass_row and
    two format_proxy_address_row sites;
  * installed_apps_plugin.cpp: format_query_row once and format_user_app_row at the three
    list_per_user legs (Windows, Linux, macOS system; the macOS brew leg is removed, WP13/F19), no raw `"user_app|` format;
  * network_config_plugin.cpp: TWO format_proxy_address_row sites (the credential chokepoint:
    a raw `std::format("proxy_address|` would leak proxy credentials) and no raw proxy_address row;
  * procfetch_plugin.cpp: three yuzu::procfetch::format_row sites, no raw `"{}|{}|{}|{}"` row;
  * wmi_plugin.cpp: format_row_line once and format_property_line once, no raw row/property row;
  * filesystem_plugin.cpp: row_field on list_dir's entry name and the Windows version-info value;
    filesystem_search_dir.hpp: search_dir's `result|` row is built in one place, format_result_row,
    which passes the path through row_field, and the walk emits only through it; the plugin calls
    that walk once and writes each row it is handed unchanged (#6478).

  * vuln_scan_plugin.cpp: one yuzu::vuln::finding_row and one yuzu::vuln::inventory_row site (the
    registry-sourced name, version and finding text), and no escape_pipes helper or raw `"{}|{}"` row.

A tripwire, not proof: it counts spellings in comment-stripped source. Self-checks run in
memory against deliberately broken copies.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    # a dead `#if 0 ... #endif` block must not count as a call site (non-nested: the first
    # #endif ends it, which can only UNDER-strip, i.e. fail toward a louder gate)
    return re.sub(r"^[ \t]*#[ \t]*if[ \t]+0\b.*?^[ \t]*#[ \t]*endif\b", "", src, flags=re.S | re.M)


def check(files: dict) -> list:
    errs = []
    proc = files["processes"]
    for name, want in (("format_query_row(", 2), ("format_hashed_row(", 1), ("format_tree_row(", 1)):
        if proc.count("yuzu::processes::" + name) != want:
            errs.append(f"processes_plugin.cpp: expected {want} x {name}, got "
                        f"{proc.count('yuzu::processes::' + name)}")
    if re.search(r'(?:std|fmt)::format\(\s*"proc\|', proc):
        errs.append('processes_plugin.cpp: raw std::format("proc|...") row')
    nc = files["network_config"]
    if nc.count("format_bypass_row(") != 2:
        errs.append(f"network_config_plugin.cpp: expected 2 x format_bypass_row, got {nc.count('format_bypass_row(')}")
    ncp = files["network_config_parsers"]
    if ncp.count("rows.push_back(format_bypass_row(") != 1:
        errs.append("network_config_parsers.hpp: expected 1 x rows.push_back(format_bypass_row( in ie_proxy_rows")
    if re.search(r'(?:std|fmt)::format\(\s*"bypass\|', nc):
        errs.append('network_config_plugin.cpp: raw std::format("bypass|...") row')
    ia = files["installed_apps"]
    if ia.count("parsers::format_query_row(") != 1:
        errs.append("installed_apps_plugin.cpp: expected 1 x parsers::format_query_row")
    if ia.count("parsers::format_user_app_row(") != 3:
        errs.append(f"installed_apps_plugin.cpp: expected 3 x parsers::format_user_app_row, got "
                    f"{ia.count('parsers::format_user_app_row(')}")
    if re.search(r'"user_app\|', ia):
        errs.append('installed_apps_plugin.cpp: raw "user_app|..." row format')
    if nc.count("format_proxy_address_row(") != 2:
        errs.append(f"network_config_plugin.cpp: expected 2 x format_proxy_address_row, got "
                    f"{nc.count('format_proxy_address_row(')}")
    if ncp.count("rows.push_back(format_proxy_address_row(") != 2:
        errs.append("network_config_parsers.hpp: expected 2 x rows.push_back(format_proxy_address_row( in ie_proxy_rows")
    if re.search(r'(?:std|fmt)::format\(\s*"proxy_address\|', nc):
        errs.append('network_config_plugin.cpp: raw std::format("proxy_address|...") row (credential leak)')
    pf = files["procfetch"]
    if pf.count("yuzu::procfetch::format_row(") != 3:
        errs.append(f"procfetch_plugin.cpp: expected 3 x format_row, got {pf.count('yuzu::procfetch::format_row(')}")
    if re.search(r'(?:std|fmt)::format\(\s*"\{\}\|\{\}\|\{\}\|\{\}"', pf):
        errs.append("procfetch_plugin.cpp: raw pid|name|path|sha1 row format")
    wm = files["wmi"]
    if wm.count("yuzu::wmi::format_row_line(") != 1 or wm.count("yuzu::wmi::format_property_line(") != 1:
        errs.append("wmi_plugin.cpp: expected one format_row_line and one format_property_line")
    if re.search(r'(?:std|fmt)::format\(\s*"(row\{\}|property)\|', wm):
        errs.append("wmi_plugin.cpp: raw row/property format")
    fsx, sdh = files["filesystem"], files["filesystem_search_dir"]
    for needle in ("row_field(entry_name)", "row_field(val)"):
        if fsx.count("yuzu::filesystem::acl::" + needle) != 1:
            errs.append(f"filesystem_plugin.cpp: expected yuzu::filesystem::acl::{needle} once")
    for needle in ("acl::row_field(path_utf8)", "emit(format_result_row("):
        if sdh.count(needle) != 1:
            errs.append(f"filesystem_search_dir.hpp: expected {needle} once")
    if (fsx + sdh).count('"result|') != 1:
        errs.append('filesystem: a "result|" row is built outside format_result_row')
    passthrough = r"sd::walk_search_dir\([^;]*\[&\]\(const std::string& row\)\s*\{\s*ctx\.write_output\(row\);\s*\}\);"
    if fsx.count("sd::walk_search_dir(") != 1 or not re.search(passthrough, fsx):
        errs.append("filesystem_plugin.cpp: expected one sd::walk_search_dir call that writes each row unchanged")
    vs = files["vuln_scan"]
    for name in ("finding_row(", "inventory_row("):
        if vs.count("yuzu::vuln::" + name) != 1:
            errs.append(f"vuln_scan_plugin.cpp: expected 1 x yuzu::vuln::{name}, got {vs.count('yuzu::vuln::' + name)}")
    if "escape_pipes" in vs or re.search(r'(?:std|fmt)::format\(\s*"\{\}\|\{\}', vs):
        errs.append("vuln_scan_plugin.cpp: raw or escape_pipes-only row format")
    return errs


def load() -> dict:
    p = ROOT / "agents" / "plugins"
    return {
        "processes": strip_comments((p / "processes/src/processes_plugin.cpp").read_text(encoding="utf-8")),
        "network_config": strip_comments((p / "network_config/src/network_config_plugin.cpp").read_text(encoding="utf-8")),
        "network_config_parsers": strip_comments((p / "network_config/src/network_config_parsers.hpp").read_text(encoding="utf-8")),
        "installed_apps": strip_comments((p / "installed_apps/src/installed_apps_plugin.cpp").read_text(encoding="utf-8")),
        "procfetch": strip_comments((p / "procfetch/src/procfetch_plugin.cpp").read_text(encoding="utf-8")),
        "wmi": strip_comments((p / "wmi/src/wmi_plugin.cpp").read_text(encoding="utf-8")),
        "filesystem": strip_comments((p / "filesystem/src/filesystem_plugin.cpp").read_text(encoding="utf-8")),
        "filesystem_search_dir": strip_comments((p / "filesystem/src/filesystem_search_dir.hpp").read_text(encoding="utf-8")),
        "vuln_scan": strip_comments((p / "vuln_scan/src/vuln_scan_plugin.cpp").read_text(encoding="utf-8")),
    }


def main() -> int:
    files = load()
    errs = check(files)
    # self-checks: a reverted site must be caught
    bad = dict(files)
    bad["processes"] = files["processes"].replace("yuzu::processes::format_tree_row(", "std::format(\"proc|{}\", ", 1)
    assert check(bad), "self-check: reverted processes site not caught"
    bad = dict(files)
    bad["network_config"] = files["network_config"].replace("yuzu::network_config::format_bypass_row(", "std::format(\"bypass|{}\", ", 1)
    assert check(bad), "self-check: reverted bypass site not caught"
    bad = dict(files)
    bad["network_config_parsers"] = files["network_config_parsers"].replace("rows.push_back(format_proxy_address_row(", "rows.push_back(std::format(", 1)
    assert check(bad), "self-check: reverted ie_proxy_rows site not caught"
    bad = dict(files)
    bad["installed_apps"] = files["installed_apps"].replace("parsers::format_user_app_row(", "std::format(\"user_app|{}\", ", 1)
    assert check(bad), "self-check: reverted user_app leg not caught"
    bad = dict(files)
    bad["network_config"] = files["network_config"].replace("yuzu::network_config::format_proxy_address_row(", "std::format(\"proxy_address|{}\", ", 1)
    assert check(bad), "self-check: reverted proxy_address site not caught"
    bad = dict(files)
    bad["procfetch"] = files["procfetch"].replace("yuzu::procfetch::format_row(", "std::format(\"{}|{}|{}|{}\", ", 1)
    assert check(bad), "self-check: reverted procfetch site not caught"
    bad = dict(files)
    bad["wmi"] = files["wmi"].replace("yuzu::wmi::format_property_line(", "std::format(\"property|{}|{}\", ", 1)
    assert check(bad), "self-check: reverted wmi site not caught"
    bad = dict(files)
    bad["filesystem"] = files["filesystem"].replace("yuzu::filesystem::acl::row_field(entry_name)", "entry_name", 1)
    assert check(bad), "self-check: reverted filesystem site not caught"
    bad = dict(files)
    bad["filesystem_search_dir"] = files["filesystem_search_dir"].replace("acl::row_field(path_utf8)", "std::string(path_utf8)", 1)
    assert check(bad), "self-check: unescaped search_dir row not caught"
    bad = dict(files)
    bad["filesystem"] = files["filesystem"] + 'ctx.write_output(std::format("result|{}|{}", entry_path, type_str));'
    assert check(bad), "self-check: raw search_dir row in the plugin not caught"
    bad = dict(files)
    bad["filesystem"] = files["filesystem"].replace("sd::walk_search_dir(", "walk_by_hand(", 1)
    assert check(bad), "self-check: search_dir bypassing the walk not caught"
    bad = dict(files)
    bad["vuln_scan"] = files["vuln_scan"].replace("yuzu::vuln::finding_row(", "std::format(\"{}|{}\", ", 1)
    assert check(bad), "self-check: reverted vuln_scan finding site not caught"
    bad = dict(files)
    bad["vuln_scan"] = files["vuln_scan"].replace("yuzu::vuln::inventory_row(", "escape_pipes(", 1)
    assert check(bad), "self-check: reverted vuln_scan inventory site not caught"
    # dead code and the fmt:: spelling: a call site in `#if 0` does not count, and a raw
    # fmt::format("proxy_address|...") is as bad as the std:: one
    dead = strip_comments("#if 0\nyuzu::network_config::format_proxy_address_row(x);\n#endif\nint y;")
    assert "format_proxy_address_row" not in dead, "self-check: #if 0 block not stripped"
    bad = dict(files)
    bad["network_config"] = files["network_config"].replace("yuzu::network_config::format_proxy_address_row(", "fmt::format(\"proxy_address|{}\", ", 1)
    assert check(bad), "self-check: fmt::format proxy_address row not caught"
    for e in errs:
        print("FAIL:", e)
    if not errs:
        print("ok")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
