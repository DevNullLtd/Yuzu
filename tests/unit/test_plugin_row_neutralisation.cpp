/**
 * test_plugin_row_neutralisation.cpp -- WP11: endpoint-derived strings in the
 * pipe/newline-delimited result rows must never add columns or forge rows, and
 * the network_config `proxy` row must not carry URL userinfo (credentials).
 *
 * The pure formatters are exercised on every OS; filesystem list_dir
 * run the real built plugin through LocalDispatcher on POSIX (a Windows file
 * name cannot hold '|' or LF).
 */
#include <catch2/catch_test_macros.hpp>

#include <installed_apps_parsers.hpp>
#include <network_config_parsers.hpp>
#include <processes_rows.hpp>
#include <row_field.hpp>
#include <procfetch_row.hpp>
#include <update_source_trust_parsers.hpp>
#include <wmi_rows.hpp>

#include "sync_source_device_ci.hpp"

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

#ifndef _WIN32
#include "files_dispatcher_test_support.hpp"
#include "local_dispatcher.hpp"
#include <yuzu/plugin.h>
#include <vector>
#endif

namespace {

// Count UNESCAPED pipes (a '\|' pair is data), mirroring the server decoder.
std::size_t delimiters(const std::string& row) {
    std::size_t n = 0;
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|')
            ++i;
        else if (row[i] == '|')
            ++n;
    }
    return n;
}

bool single_line(const std::string& row) {
    return row.find('\n') == std::string::npos && row.find('\r') == std::string::npos;
}

const std::string kHostile = "a|b\nforged|row\r|x";

} // namespace

TEST_CASE("processes.query row neutralises delimiters", "[plugin][row][wp11]") {
    const auto row = yuzu::processes::format_query_row(42, kHostile);
    CHECK(single_line(row));
    CHECK(delimiters(row) == 2);
    CHECK(row.rfind("proc|42|", 0) == 0);
}

TEST_CASE("procfetch row neutralises name and path", "[plugin][row][wp11]") {
    const auto row = yuzu::procfetch::format_row(7, kHostile, kHostile, "abc123");
    CHECK(single_line(row));
    CHECK(delimiters(row) == 3);
    CHECK(row.substr(row.rfind('|') + 1) == "abc123");
}

TEST_CASE("wmi rows neutralise key and value", "[plugin][row][wp11]") {
    const auto r = yuzu::wmi::format_row_line(3, kHostile, kHostile);
    CHECK(single_line(r));
    CHECK(delimiters(r) == 2);
    const auto p = yuzu::wmi::format_property_line(kHostile, kHostile);
    CHECK(single_line(p));
    CHECK(delimiters(p) == 2);
}

TEST_CASE("installed_apps query and list_per_user rows keep their field count",
          "[plugin][row][wp11]") {
    namespace ia = yuzu::installed_apps::parsers;
    const auto q = ia::format_query_row(kHostile, kHostile, kHostile);
    CHECK(single_line(q));
    CHECK(delimiters(q) == 3);
    const auto u = ia::format_user_app_row(kHostile, kHostile, kHostile, kHostile, kHostile);
    CHECK(single_line(u));
    CHECK(delimiters(u) == 5);
    // empty optional fields still render "-"
    CHECK(ia::format_query_row("n", "", "") == "app|n|-|-");
    CHECK(ia::format_user_app_row("u", "n", "", "", "") == "user_app|u|n|-|-|-");
}

TEST_CASE("network_config proxy row redacts userinfo", "[plugin][row][wp11]") {
    using yuzu::network_config::format_proxy_address_row;
    const auto has = [](const std::string& s, const char* needle) {
        return s.find(needle) != std::string::npos;
    };
    CHECK(format_proxy_address_row("http://bob:SEKR3T@proxy.example:3128/") ==
          "proxy_address|REDACTED@proxy.example:3128/");
    CHECK(format_proxy_address_row("http://bob:p%2f@ss@proxy:3128") ==
          "proxy_address|REDACTED@proxy:3128");
    CHECK(format_proxy_address_row("proxy.example:3128") == "proxy_address|proxy.example:3128");
    for (const char* in : {"bob:SEKR3T@proxy:3128", "bob@proxy:3128", "socks5://bob:SEKR3T@p:1080"}) {
        const auto row = format_proxy_address_row(in);
        CHECK_FALSE(has(row, "SEKR3T"));
        CHECK_FALSE(has(row, "bob"));
        CHECK(has(row, "REDACTED@"));
    }
    using yuzu::network_config::ProxyShape;
    CHECK(format_proxy_address_row("http=bob:SEKR3T@h:80;https=h2:443", ProxyShape::list) ==
          "proxy_address|REDACTED@h:80;https=h2:443");
    CHECK(format_proxy_address_row("http=h:80;https=h2:443", ProxyShape::list) ==
          "proxy_address|http=h:80;https=h2:443");
    // a hostile value still yields one row
    const auto row = format_proxy_address_row("http://u:p@h/\nproxy_type|none");
    CHECK(single_line(row));
    CHECK_FALSE(has(row, "u:p"));
}

TEST_CASE("proxy redaction: separators and odd characters inside credentials do not leak",
          "[plugin][row][wp11]") {
    using yuzu::network_config::format_proxy_address_row;
    using yuzu::network_config::ProxyShape;
    const auto has = [](const std::string& s, const char* n) {
        return s.find(n) != std::string::npos;
    };
    // {input, every fragment of the credential that must be absent}
    struct Case {
        const char* in;
        std::vector<const char*> secrets;
    };
    const std::vector<Case> cases{
        {"http://user:pa,ss@proxy:3128", {"user", "pa,", ",ss"}},
        {"http://user:p;w@host", {"user", "p;", "w@"}},
        {"http://user:p w@host", {"user", "p ", " w"}},
        {"http://user:p=w@host", {"user", "p=w"}},
        {"http://user:a:b@host", {"user", "a:b"}},
        {"http://user:p/q@host", {"user", "p/q"}},
        {"http://user:p@q@host", {"user", "p@q"}},
        {"user:secret=@host:80", {"user", "secret"}},
        {"user=pw@host:80", {"pw"}},
        {"a:b=c@host", {"a:b", "c@"}},
        {"alice:sekret@host:80/path", {"alice", "sekret"}},
        {"http://x:y@h:1;http://u2:pw2@h2:2", {"pw2", "u2"}},
    };
    for (const auto& c : cases) {
        for (const auto shape : {ProxyShape::single, ProxyShape::list}) {
            const auto row = format_proxy_address_row(c.in, shape);
            for (const char* sec : c.secrets)
                { INFO(c.in << " -> " << row << " leaks " << sec); CHECK_FALSE(has(row, sec)); }
            const std::string in{c.in};
            CHECK(row == "proxy_address|REDACTED@" + in.substr(in.rfind('@') + 1));
        }
    }
    // list values: credentials in the 2nd and 3rd entries, with separators inside
    const auto list = format_proxy_address_row(
        "http=h:80;https=u2:p,w2@h2:443;ftp=u3:p;3 x@h3:21;socks=h4:1080", ProxyShape::list);
    for (const char* sec : {"u2", "p,w2", "u3", "p;3", "x@"})
        CHECK_FALSE(has(list, sec));
    // the 1st entry has no '@' of its own and a later one does, so the split is
    // not trusted: everything up to the last '@' is over-redacted, the tail stays
    CHECK(has(list, "socks=h4:1080"));
    // a list with no '@' anywhere stays fully readable
    CHECK(format_proxy_address_row("http=h:80;https=h:443;socks=h4:1080", ProxyShape::list) ==
          "proxy_address|http=h:80;https=h:443;socks=h4:1080");
    // a credential that itself contains `;scheme://` or `;key=` (looks like an entry boundary)
    for (const char* in :
         {"http=h:80;https=u:pw;x://y@h2:80", "https=user:pw;http://y@h2:80",
          "https=user:pw;key=z@h2:80", "http=h:80;https=user:pw;x://y@h2:80;ftp=a:b@h3",
          "http=u:pw\r\nx://y@h", "a=b@c@d@h;https=x:y@z"}) {
        const auto row = format_proxy_address_row(in, ProxyShape::list);
        INFO(in << " -> " << row);
        for (const char* sec : {"u:pw", "user:pw", "a:b", "x:y", "b@", "d@"})
            CHECK_FALSE(has(row, sec));
        const std::string sin{in};
        CHECK(row == "proxy_address|REDACTED@" + sin.substr(sin.rfind('@') + 1));
    }
    // IPv6 literal, percent-encoding and a very long input stay correct and cheap
    CHECK(format_proxy_address_row("http=[::1]:80;https=[::2]:81", ProxyShape::list) ==
          "proxy_address|http=[::1]:80;https=[::2]:81");
    CHECK_FALSE(has(format_proxy_address_row("http=u:p%3Bq@[::1]:80", ProxyShape::list), "p%3Bq"));
    const std::string many = [] {
        std::string m;
        for (int i = 0; i < 100000; ++i)
            m += "a=b;";
        return m + "@";
    }();
    CHECK(format_proxy_address_row(many, ProxyShape::list) == "proxy_address|REDACTED@");
    // a hostile (non-plain) key never survives as an unredacted prefix
    CHECK_FALSE(has(format_proxy_address_row("user:secret=@host", ProxyShape::list), "secret"));
    CHECK_FALSE(has(format_proxy_address_row("us er:pw=x@host", ProxyShape::list), "pw"));
}

// A faithful copy of server/core/src/result_parsing.hpp find_unescaped_pipe /
// unescape_pipes / split_all_pipes: `\|` is an ESCAPED pipe. The agent tests do not
// link the server, so the decoder logic is reproduced here to prove the columns.
namespace {
std::vector<std::string> server_split(const std::string& line) {
    std::vector<std::string> parts;
    std::size_t pos = 0;
    const auto unesc = [](const std::string& s) {
        std::string o;
        for (std::size_t i = 0; i < s.size(); ++i) {
            if (s[i] == '\\' && i + 1 < s.size() && s[i + 1] == '|') {
                o += '|';
                ++i;
            } else {
                o += s[i];
            }
        }
        return o;
    };
    for (;;) {
        std::size_t p = pos;
        for (;;) {
            p = line.find('|', p);
            if (p == std::string::npos || p == 0 || line[p - 1] != '\\')
                break;
            ++p;
        }
        if (p == std::string::npos) {
            parts.push_back(unesc(line.substr(pos)));
            return parts;
        }
        parts.push_back(unesc(line.substr(pos, p - pos)));
        pos = p + 1;
    }
}
} // namespace

TEST_CASE("processes rows: a name ending in a backslash cannot glue onto the delimiter",
          "[plugin][row][wp11]") {
    const std::string hash(64, 'a');
    // comm `x\` (prctl by an unprivileged process): the old sanitize_field left the
    // backslash, `\|` was read by the server decoder as an escaped pipe and the
    // hash merged into the name column.
    const auto h = yuzu::processes::format_hashed_row(7, "x\\", hash, "/usr/bin/x");
    const auto cols = server_split(h);
    REQUIRE(cols.size() == 5);
    CHECK(cols[2] == "x/");
    CHECK(cols[3] == hash);
    CHECK(cols[4] == "/usr/bin/x");
    const auto t = yuzu::processes::format_tree_row(7, 1, "x\\", hash, "/usr/bin/x");
    const auto tc = server_split(t);
    REQUIRE(tc.size() == 6);
    CHECK(tc[3] == "x/");
    CHECK(tc[4] == hash);
    // list / query rows and a path ending in a backslash
    CHECK(server_split(yuzu::processes::format_query_row(7, "x\\")).size() == 3);
    CHECK(server_split(yuzu::processes::format_hashed_row(7, "n", hash, "C:\\dir\\")).size() == 5);
    // interior backslashes (Windows paths) are preserved
    CHECK(yuzu::processes::format_hashed_row(7, "n", "", "C:\\a\\b.exe") ==
          "proc|7|n||C:\\a\\b.exe");
}

TEST_CASE("network_config bypass row neutralises delimiters", "[plugin][row][wp11]") {
    const auto row = yuzu::network_config::format_bypass_row("*.local\nproxy_type|http\r|x");
    CHECK(single_line(row));
    CHECK(delimiters(row) == 1);
    CHECK(yuzu::network_config::format_bypass_row("*.local,169.254/16") ==
          "bypass|*.local,169.254/16");
}

TEST_CASE("network_config adapter, ip and dns rows keep their field count", "[plugin][row][8152]") {
    namespace nc = yuzu::network_config;
    const auto a = nc::format_adapter_row(kHostile, kHostile, "0", "up", nc::AdapterKind::tunnel);
    CHECK(single_line(a));
    CHECK(delimiters(a) == 5);
    CHECK(a.rfind("adapter|a\\|b forged\\|row \\|x|", 0) == 0);
    const auto i = nc::format_ip_row(kHostile, "10.0.0.1", 24, kHostile);
    CHECK(single_line(i));
    CHECK(delimiters(i) == 4);
    const auto d = nc::format_dns_row(kHostile, kHostile, "IPv4");
    CHECK(single_line(d));
    CHECK(delimiters(d) == 3);
    // a name ending in a backslash cannot glue onto the delimiter
    CHECK(nc::format_adapter_row("eth\\", "-", "0", "up", nc::AdapterKind::ethernet) ==
          "adapter|eth/|-|0|up|ethernet");
    CHECK(nc::format_ip_row("eth0", "10.0.0.1", 24, "-") == "ip|eth0|10.0.0.1|24|-");
    CHECK(nc::format_dns_row("system", "10.0.0.2", "IPv4") == "dns|system|10.0.0.2|IPv4");
}

TEST_CASE("network_config arp, cache_entry and dns_stats rows keep their field count",
          "[plugin][row][8152]") {
    namespace nc = yuzu::network_config;
    const auto a = nc::format_arp_row(kHostile, kHostile, kHostile, "dynamic");
    CHECK(single_line(a));
    CHECK(delimiters(a) == 4);
    // Windows shape: name, type, 0 and an empty fifth cell
    const auto w = nc::format_cache_entry_row(kHostile, "A");
    CHECK(single_line(w));
    CHECK(delimiters(w) == 4);
    CHECK(w.rfind("cache_entry|a\\|b forged\\|row \\|x|A|0|", 0) == 0);
    // Linux shape: one text cell
    const auto l = nc::format_cache_line_row(kHostile);
    CHECK(single_line(l));
    CHECK(delimiters(l) == 1);
    const auto st = nc::format_dns_stats_row(kHostile);
    CHECK(single_line(st));
    CHECK(delimiters(st) == 1);
    CHECK(nc::format_cache_line_row("x\\") == "cache_entry|x/");
    CHECK(nc::format_arp_row("eth0", "10.0.0.1", "aa:bb:cc:dd:ee:ff", "static") ==
          "arp|eth0|10.0.0.1|aa:bb:cc:dd:ee:ff|static");
}

TEST_CASE("network_config adapter and arp rows decode to the same cells in the server and device_ci readers",
          "[plugin][row][8152]") {
    namespace nc = yuzu::network_config;
    // name written -> name read: a pipe, a backslash before a pipe, a trailing backslash (written
    // as `/`), an empty name and a lone pipe.
    const struct {
        std::string name;
        std::string read;
    } names[] = {{"a|b", "a|b"}, {"a\\|b", "a\\|b"}, {"a\\", "a/"}, {"a\\|", "a\\|"},
                 {"", ""},       {"|", "|"}};
    const std::string mac = "aa:bb:cc:dd:ee:01";
    for (const auto& n : names) {
        CAPTURE(n.name);
        const auto adapter = nc::format_adapter_row(n.name, mac, "1000", "up", nc::AdapterKind::tunnel);
        const auto cells = server_split(adapter);
        REQUIRE(cells.size() == 6);
        CHECK(cells[1] == n.read);
        CHECK(cells[2] == mac);

        yuzu::agent::CiPluginOutputs out;
        out.adapters = adapter;
        const auto record = yuzu::agent::build_device_ci_record(out);
        CHECK(record.nic_count == "1");
        CHECK(record.primary_mac == mac);

        const auto arp = server_split(nc::format_arp_row(n.name, "10.0.0.1", mac, "dynamic"));
        REQUIRE(arp.size() == 5);
        CHECK(arp[1] == n.read);
        CHECK(arp[3] == mac);
    }
}

TEST_CASE("installed_apps user_app row covers the system and brew tags", "[plugin][row][wp11]") {
    namespace ia = yuzu::installed_apps::parsers;
    for (const char* tag : {"system", "brew"}) {
        const auto r = ia::format_user_app_row(tag, kHostile, kHostile, kHostile, "");
        CHECK(single_line(r));
        CHECK(delimiters(r) == 5);
    }
    CHECK(ia::format_user_app_row("brew", "wget", "1.2", "", "") == "user_app|brew|wget|1.2|-|-");
}

TEST_CASE("backslash-preserving row field: C:\\x stays C:\\x, a trailing backslash cannot glue",
          "[plugin][row][wp11]") {
    // procfetch
    CHECK(yuzu::procfetch::format_row(7, "svchost.exe", "C:\\Windows\\System32\\svchost.exe", "ab") ==
          "7|svchost.exe|C:\\Windows\\System32\\svchost.exe|ab");
    const auto pf = yuzu::procfetch::format_row(7, "x\\", "C:\\dir\\", "ab");
    CHECK(pf == "7|x/|C:\\dir/|ab");
    CHECK(server_split(pf).size() == 4);
    // wmi
    CHECK(yuzu::wmi::format_row_line(0, "Path", "C:\\x") == "row0|Path|C:\\x");
    const auto wr = yuzu::wmi::format_row_line(0, "k", "v\\");
    CHECK(wr == "row0|k|v/");
    CHECK(yuzu::wmi::format_property_line("Name\\", "C:\\x\\y") == "property|Name/|C:\\x\\y");
    CHECK(server_split(yuzu::wmi::format_property_line("Name\\", "v")).size() == 3);
    // installed_apps
    namespace ia = yuzu::installed_apps::parsers;
    CHECK(ia::format_query_row("A", "1\\", "C:\\P") == "app|A|1/|C:\\P");
    CHECK(server_split(ia::format_user_app_row("u\\", "n", "v", "p", "d\\")).size() == 6);
    CHECK(ia::format_user_app_row("brew", "wget", "C:\\v", "", "") == "user_app|brew|wget|C:\\v|-|-");
    // network_config
    CHECK(yuzu::network_config::format_bypass_row("C:\\x,*.local") == "bypass|C:\\x,*.local");
    CHECK(server_split(yuzu::network_config::format_bypass_row("a\\")).size() == 2);
    CHECK(yuzu::network_config::format_proxy_address_row("host\\") == "proxy_address|host/");
    CHECK(yuzu::network_config::format_proxy_address_row("\\\\srv\\share:80") ==
          "proxy_address|\\\\srv\\share:80");
    // the shared helper and the filesystem forwarder agree
    CHECK(yuzu::shared::row_field("C:\\a\\|b\r\n\\") == "C:\\a\\\\|b  /");
}

TEST_CASE("yuzu::shared::row_field: exact output on the thin spots", "[plugin][row][wp11]") {
    using yuzu::shared::row_field;
    CHECK(row_field("") == "");
    CHECK(row_field("\\") == "/");               // just a backslash: trailing, so folded
    CHECK(row_field("\\\\") == "\\/");          // `\\` -> interior kept, trailing folded
    CHECK(row_field("C:\\x") == "C:\\x");        // interior kept
    CHECK(row_field("C:\\x\\") == "C:\\x/");     // trailing folded
    CHECK(row_field("a|b") == "a\\|b");
    CHECK(row_field("a\\|b") == "a\\\\|b");      // `\|` input: pipe still escaped
    CHECK(row_field("|") == "\\|");
    CHECK(row_field("a\r\nb") == "a  b");
    CHECK(row_field("a\n") == "a ");
    CHECK(row_field(std::string_view("a\0b\0", 4)) == "a b "); // a NUL folds, it never cuts the field
    CHECK(row_field("caf\xc3\xa9 \xe2\x82\xac\\") == "caf\xc3\xa9 \xe2\x82\xac/");
    // idempotent on already-safe text, and never leaves a trailing backslash
    for (const char* in : {"", "\\", "x\\", "a|\\", "\\|\\", "end\r\n\\"}) {
        const auto out = row_field(in);
        CHECK((out.empty() || out.back() != '\\'));
        CHECK(single_line(out));
    }
    // a one-field row can never be merged with the next column
    CHECK(server_split("a|" + row_field("x\\") + "|b").size() == 3);
}

TEST_CASE("update_source_trust redaction still forwards to the shared logic", "[plugin][wp11]") {
    CHECK(yuzu::update_source_trust::redact_apt_word("http://u:pw@h.example/x") ==
          "http://REDACTED@h.example/x");
}

#ifndef _WIN32
namespace fsd = yuzu::test::filesystem_dispatcher_support;

TEST_CASE("filesystem list_dir neutralises hostile file names", "[filesystem][wp11]") {
    auto plugin = fsd::load_or_fail();
    if (!plugin)
        return;
    fsd::Tree t;
    t.write("evil|name\nforged|row|x", "data");

    {
        std::vector<YuzuParam> params{{"path", t.root.c_str()}};
        yuzu::agent::LocalDispatcher d;
        const auto r = d.run(plugin->descriptor, "list_dir", params);
        const auto rows = fsd::captured_rows(r.captured);
        REQUIRE(rows.size() == 1);
        CHECK(delimiters(rows[0]) == 3);
        CHECK(rows[0].rfind("entry|", 0) == 0);
    }
}
#endif
