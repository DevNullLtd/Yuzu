#!/usr/bin/env python3
"""Best-effort lexical tripwire (WP11): endpoint-derived plugin result rows must be built by the
neutralising formatters, not by a raw std::format.

The unit tests drive the pure formatters directly, so a plugin leg reverted to a raw
`std::format("proc|...")` would leave them all green. This pins the call sites:

  * processes_plugin.cpp: exactly one call each of format_query_row (list + query = 2 sites),
    format_hashed_row and format_tree_row, and no raw `std::format("proc|`; one report_unevaluated
    inside each of do_list, do_list_hashed, do_list_tree and do_query (#10690); exactly one
    build_open_files_answer call (every open_files row is written by it) and no raw
    `"descriptor|` or `"summary|` row text in the shell; exactly one connection_row call;
  * network_config_plugin.cpp: two format_bypass_row sites and no raw `std::format("bypass|`;
    network_config_parsers.hpp's `ie_proxy_rows` (the Windows proxy rows) one format_bypass_row and
    two format_proxy_address_row sites;
  * network_config_plugin.cpp and network_config_parsers.hpp: every adapter, ip, dns, arp,
    cache_entry and dns_stats row is built by its formatter (call counts below), and the only
    `std::format("<row>|` left is the formatter bodies in the header (#8152);
  * network_config_plugin.cpp: emit_windows_dns_cache_failure at the three Windows dns_cache failure
    sites and emit_adapter_list_failure once, with the Linux leg's `dns_cache|not_available` the only
    sentinel literal left in the file (#9156, #8881);
  * installed_apps_plugin.cpp: format_query_row once and format_user_app_row at the three
    list_per_user legs (Windows, Linux, macOS system; the macOS brew leg is removed, WP13/F19), no raw `"user_app|` format;
  * network_config_plugin.cpp: TWO format_proxy_address_row sites (the credential chokepoint:
    a raw `std::format("proxy_address|` would leak proxy credentials) and no raw proxy_address row;
  * procfetch_plugin.cpp: three yuzu::procfetch::format_row sites, no raw `"{}|{}|{}|{}"` row;
  * wmi_plugin.cpp: format_row_line once and format_property_line once, no raw row/property row;
  * files_actions.cpp: row_field on list_dir's entry name and the Windows version-info value.

  * netstat_plugin.cpp: the four Windows TCP emit sites each take their peer from
    yuzu::netstat::windows_peer (a listener has no peer), and no other site reads dwRemotePort (#10587);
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


def function_body(src: str, name: str):
    """The text between the braces of `int <name>(` in comment-stripped source, or None."""
    m = re.search(r"\bint\s+" + re.escape(name) + r"\s*\([^)]*\)\s*\{", src)
    if not m:
        return None
    depth, i = 1, m.end()
    while i < len(src) and depth:
        depth += {"{": 1, "}": -1}.get(src[i], 0)
        i += 1
    return src[m.end():i - 1] if depth == 0 else None


def check(files: dict) -> list:
    errs = []
    proc = files["processes"]
    for name, want in (("format_query_row(", 2), ("format_hashed_row(", 1), ("format_tree_row(", 1)):
        if proc.count("yuzu::processes::" + name) != want:
            errs.append(f"processes_plugin.cpp: expected {want} x {name}, got "
                        f"{proc.count('yuzu::processes::' + name)}")
    if re.search(r'(?:std|fmt)::format\(\s*"proc\|', proc):
        errs.append('processes_plugin.cpp: raw std::format("proc|...") row')
    # open_files: its rows come from one builder (the neutralising row formatters live behind it),
    # so a shell that wrote a row of its own would skip them.
    if proc.count("yuzu::processes::build_open_files_answer(") != 1:
        errs.append("processes_plugin.cpp: expected 1 x yuzu::processes::build_open_files_answer, got "
                    f"{proc.count('yuzu::processes::build_open_files_answer(')}")
    if re.search(r'"(?:descriptor|summary)\|', proc):
        errs.append('processes_plugin.cpp: raw "descriptor|..." or "summary|..." row text in the shell')
    # connections: every socket row goes through the neutralising connection_row.
    if proc.count("processes::connection_row(") != 1:
        errs.append("processes_plugin.cpp: expected 1 x processes::connection_row, got "
                    f"{proc.count('processes::connection_row(')}")
    # The four listing actions report the processes a filter could not judge, each once and inside
    # its own body: a dropped call leaves a partial answer reading as whole (#10690).
    for action in ("do_list", "do_list_hashed", "do_list_tree", "do_query"):
        body = function_body(proc, action)
        if body is None:
            errs.append(f"processes_plugin.cpp: no {action} body found")
        elif body.count("report_unevaluated(ctx, tally, unevaluated)") != 1:
            errs.append(f"processes_plugin.cpp: expected 1 x report_unevaluated in {action}, got "
                        f"{body.count('report_unevaluated(ctx, tally, unevaluated)')}")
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
    # (formatter, calls in the plugin TU, calls in the parsers header's Windows row builders)
    for name, in_plugin, in_parsers in (("format_adapter_row", 2, 1), ("format_ip_row", 3, 1),
                                        ("format_dns_row", 2, 1), ("format_arp_row", 3, 0),
                                        ("format_cache_entry_row", 1, 0),
                                        ("format_cache_line_row", 1, 0),
                                        ("format_dns_stats_row", 1, 0)):
        got = nc.count("yuzu::network_config::" + name + "(")
        if got != in_plugin:
            errs.append(f"network_config_plugin.cpp: expected {in_plugin} x {name}, got {got}")
        got = len(re.findall(r"out\.rows\.push_back\(\s*" + name + r"\(", ncp))
        if got != in_parsers:
            errs.append(f"network_config_parsers.hpp: expected {in_parsers} x out.rows.push_back({name}(, got {got}")
    for row, bodies in (("adapter", 1), ("ip", 1), ("dns", 1), ("arp", 1), ("cache_entry", 2),
                        ("dns_stats", 1)):
        raw = r'(?:std|fmt)::format\(\s*"' + row + r'\|'
        if re.search(raw, nc):
            errs.append(f'network_config_plugin.cpp: raw std::format("{row}|...") row')
        if len(re.findall(raw, ncp)) != bodies:
            errs.append(f'network_config_parsers.hpp: expected {bodies} x std::format("{row}|...") (the formatter bodies)')
    # the Windows dns_cache failures (#9156) and the adapter-list failure (#8881): one writer each, so
    # a branch cannot write its sentinel without declaring the status
    got = nc.count("yuzu::network_config::emit_windows_dns_cache_failure(")
    if got != 3:
        errs.append(f"network_config_plugin.cpp: expected 3 x emit_windows_dns_cache_failure, got {got}")
    got = nc.count("yuzu::network_config::emit_adapter_list_failure(")
    if got != 1:
        errs.append(f"network_config_plugin.cpp: expected 1 x emit_adapter_list_failure, got {got}")
    got = nc.count("dns_cache|not_available")
    if got != 1:
        errs.append(f"network_config_plugin.cpp: expected exactly one dns_cache|not_available literal "
                    f"(the Linux leg's), got {got}")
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
    fsx = files["files_actions"]
    for needle in ("row_field(entry_name)", "row_field(val)"):
        if fsx.count("yuzu::filesystem::acl::" + needle) != 1:
            errs.append(f"files_actions.cpp: expected yuzu::filesystem::acl::{needle} once")
    vs = files["vuln_scan"]
    for name in ("finding_row(", "inventory_row("):
        if vs.count("yuzu::vuln::" + name) != 1:
            errs.append(f"vuln_scan_plugin.cpp: expected 1 x yuzu::vuln::{name}, got {vs.count('yuzu::vuln::' + name)}")
    if "escape_pipes" in vs or re.search(r'(?:std|fmt)::format\(\s*"\{\}\|\{\}', vs):
        errs.append("vuln_scan_plugin.cpp: raw or escape_pipes-only row format")
    ns = files["netstat"]
    got = ns.count("yuzu::netstat::windows_peer(")
    if got != 4:
        errs.append(f"netstat_plugin.cpp: expected 4 x yuzu::netstat::windows_peer, got {got}")
    got = ns.count("row.dwRemotePort")
    if got != 4:
        errs.append(f"netstat_plugin.cpp: expected dwRemotePort read only by the four windows_peer calls, got {got}")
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
        "files_actions": strip_comments((p / "files/src/files_actions.cpp").read_text(encoding="utf-8")),
        "netstat": strip_comments((p / "netstat/src/netstat_plugin.cpp").read_text(encoding="utf-8")),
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
    bad["processes"] = files["processes"].replace("yuzu::processes::build_open_files_answer(", "std::make_pair(", 1)
    assert check(bad), "self-check: a dropped build_open_files_answer call not caught"
    bad = dict(files)
    bad["processes"] = files["processes"].replace("processes::connection_row(", "std::format(\"{}|{}\", ", 1)
    assert check(bad), "self-check: a dropped connection_row call not caught"
    for raw in ('std::format("descriptor|{}", 1)', 'std::string{"summary|"}'):
        bad = dict(files)
        bad["processes"] = files["processes"] + "\nauto row = " + raw + ";\n"
        assert check(bad), f"self-check: a raw open_files row ({raw}) in the shell not caught"
    for action in ("do_list", "do_list_hashed", "do_list_tree", "do_query"):
        body = function_body(files["processes"], action)
        assert body is not None, f"self-check: {action} body not found"
        bad = dict(files)
        bad["processes"] = files["processes"].replace(
            body, body.replace("report_unevaluated(ctx, tally, unevaluated);", "", 1), 1)
        assert check(bad), f"self-check: a dropped report_unevaluated in {action} not caught"
    bad = dict(files)
    bad["network_config"] = files["network_config"].replace("yuzu::network_config::format_bypass_row(", "std::format(\"bypass|{}\", ", 1)
    assert check(bad), "self-check: reverted bypass site not caught"
    bad = dict(files)
    bad["network_config_parsers"] = files["network_config_parsers"].replace("rows.push_back(format_proxy_address_row(", "rows.push_back(std::format(", 1)
    assert check(bad), "self-check: reverted ie_proxy_rows site not caught"
    bad = dict(files)
    bad["network_config"] = files["network_config"].replace("yuzu::network_config::format_arp_row(", "std::format(\"arp|{}\", ", 1)
    assert check(bad), "self-check: reverted network_config arp site not caught"
    bad = dict(files)
    bad["network_config_parsers"] = re.sub(r"out\.rows\.push_back\(\s*format_ip_row\(", "out.rows.push_back(std::format(\"ip|{}\", ", files["network_config_parsers"], count=1)
    assert check(bad), "self-check: reverted windows ip row site not caught"
    bad = dict(files)
    bad["network_config"] = files["network_config"].replace("yuzu::network_config::emit_windows_dns_cache_failure(", "ctx.write_output(\"dns_cache|not_available|x\"); (", 1)
    assert check(bad), "self-check: an inline Windows dns_cache sentinel write not caught"
    bad = dict(files)
    bad["network_config"] = files["network_config"].replace("yuzu::network_config::emit_adapter_list_failure(", "(", 1)
    assert check(bad), "self-check: a dropped adapter-list failure writer not caught"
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
    bad["files_actions"] = files["files_actions"].replace("yuzu::filesystem::acl::row_field(entry_name)", "entry_name", 1)
    assert check(bad), "self-check: reverted filesystem site not caught"
    bad = dict(files)
    bad["vuln_scan"] = files["vuln_scan"].replace("yuzu::vuln::finding_row(", "std::format(\"{}|{}\", ", 1)
    assert check(bad), "self-check: reverted vuln_scan finding site not caught"
    bad = dict(files)
    bad["vuln_scan"] = files["vuln_scan"].replace("yuzu::vuln::inventory_row(", "escape_pipes(", 1)
    assert check(bad), "self-check: reverted vuln_scan inventory site not caught"
    bad = dict(files)
    bad["netstat"] = files["netstat"].replace("yuzu::netstat::windows_peer(", "std::make_pair(", 1)
    assert check(bad), "self-check: a netstat emit site that stopped using windows_peer not caught"
    bad = dict(files)
    bad["netstat"] = files["netstat"] + "\nauto p = ntohs(row.dwRemotePort);\n"
    assert check(bad), "self-check: a netstat site that reads the remote port itself not caught"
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
