/**
 * test_certificates_protocols_legs.cpp -- the certificates plugin's OS-free protocol legs: the three fixed source
 * plans and collect_source over fake boundaries (file, directory, registry, clock). Every
 * test feeds fixture strings; nothing touches a disk, a registry, a process or a clock. Portable, except the one
 * Windows-only case at the end, which lists a real drive root and creates nothing.
 *
 * Fixture provenance: CONSTRUCTED; none is a capture.
 */
#include <catch2/catch_test_macros.hpp>

#include "protocols_legs.hpp"
#include "secret_wipe_probe.hpp"

#include <fs_walk_win.hpp> // the pure part: the rule a Windows leg lists a root by (a Windows build adds the leg)
#include <mount_table_read.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#if defined(_WIN32)
#include <filesystem>
#else
#include <cstring>
#endif
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::certificates_protocols;

namespace {
namespace win = yuzu::agent::win;
namespace sc = yuzu::shared::cert;
namespace fr = yuzu::shared::fs_read;
namespace fsw = yuzu::shared::fs_walk;
using Bounded = yuzu::agent::BoundedStatus;
using TimePoint = std::chrono::steady_clock::time_point;

struct Fake {
    std::map<std::string, std::string> files;
    std::map<std::string, ReadStatus> file_status;
    std::map<std::string, yuzu::agent::BoundedStatus> file_answer; ///< how an `unanswered` read's call ended
    std::map<std::string, std::vector<std::string>> dirs;    ///< files under a directory
    std::map<std::string, std::vector<std::string>> subdirs; ///< directories under a directory
    std::map<std::string, ReadStatus> dir_status;
    std::map<std::string, yuzu::agent::BoundedStatus> dir_answer; ///< how an `unanswered` listing's call ended
    std::map<std::string, std::vector<SkippedEntry>> skipped; ///< entries a listing names but never enters
    std::vector<std::string> truncated_dirs;
    std::vector<const void*> text_blocks; ///< the block of every file text handed out
    std::map<std::string, win::RegRead> regs;   ///< by subkey, the 64-bit view
    std::map<std::string, win::RegRead> regs32; ///< by subkey, the 32-bit view (an absent key answers ERROR_FILE_NOT_FOUND)
    Bounded reg_status = Bounded::Completed; ///< how a registry call ends; anything else answers nothing
    std::vector<std::string> calls; ///< "read <path>", "list <dir>", "reg <subkey>"
    std::vector<std::vector<std::string>> reg_value_names; ///< the value names each registry call asked for
    std::vector<char> events;       ///< 'R' a read, 'W' a row
    std::size_t out_of_time_after = static_cast<std::size_t>(-1); ///< calls made before the clock runs out

    [[nodiscard]] Boundaries boundaries() {
        Boundaries b;
        b.read_file = [this](const std::string& path) {
            calls.push_back("read " + path);
            events.push_back('R');
            FileRead r;
            if (const auto s = file_status.find(path); s != file_status.end()) {
                r.status = s->second;
                if (const auto a = file_answer.find(path); a != file_answer.end())
                    r.answer = a->second;
                return r;
            }
            const auto it = files.find(path);
            if (it == files.end()) {
                r.status = ReadStatus::absent;
                return r;
            }
            r.status = ReadStatus::ok;
            r.text = yuzu::shared::SecretBytes(std::string_view(it->second));
            text_blocks.push_back(r.text.data());
            return r;
        };
        b.list_dir = [this](const std::string& dir, std::size_t) {
            calls.push_back("list " + dir);
            ListResult r;
            if (const auto s = dir_status.find(dir); s != dir_status.end()) {
                r.status = s->second;
                if (const auto a = dir_answer.find(dir); a != dir_answer.end())
                    r.answer = a->second;
                return r;
            }
            const auto it = dirs.find(dir);
            if (it == dirs.end()) {
                const auto d = subdirs.find(dir);
                if (d == subdirs.end()) {
                    r.status = ReadStatus::absent;
                    return r;
                }
                r.status = ReadStatus::ok;
                r.dirs = d->second;
                if (const auto k = skipped.find(dir); k != skipped.end())
                    r.skipped = k->second;
                return r;
            }
            r.status = ReadStatus::ok;
            r.names = it->second;
            if (const auto d = subdirs.find(dir); d != subdirs.end())
                r.dirs = d->second;
            if (const auto k = skipped.find(dir); k != skipped.end())
                r.skipped = k->second;
            r.truncated = std::find(truncated_dirs.begin(), truncated_dirs.end(), dir) != truncated_dirs.end();
            return r;
        };
        b.read_reg = [this](const win::RegRequest& q) {
            calls.push_back((q.wow64_32 ? "reg32 " : "reg ") + q.hklm_subkey);
            reg_value_names.push_back(q.value_names);
            win::RegRead r;
            r.status = reg_status;
            if (reg_status != Bounded::Completed)
                return r;
            const auto& view = q.wow64_32 ? regs32 : regs;
            if (const auto it = view.find(q.hklm_subkey); it != view.end())
                return it->second;
            r.win_error = 2;
            return r;
        };
        b.out_of_time = [this] { return calls.size() >= out_of_time_after; };
        b.windir = "C:\\Windows";
        b.program_data = "C:\\ProgramData";
        b.program_files = "C:\\Program Files";
        return b;
    }
};

struct Got {
    std::vector<std::string> rows;
    SourceEnd end;
};

/// True when the row carries the family and implementation of the source that emitted it: a source never speaks
/// for another identity, so a filter on either is exact.
bool row_matches_spec(const Row& r, const SourceSpec& spec) {
    return std::visit([&](const auto& x) { return x.family == spec.family && x.implementation == spec.implementation; }, r);
}

Got collect(const SourceSpec& spec, Fake& f, std::size_t stop_after_rows = static_cast<std::size_t>(-1)) {
    Got g;
    const auto b = f.boundaries();
    const RowSink sink = [&](const Row& r) {
        REQUIRE(row_matches_spec(r, spec));
        g.rows.push_back(format_row(r));
        f.events.push_back('W');
        return g.rows.size() < stop_after_rows;
    };
    g.end = collect_source(spec, b, sink);
    return g;
}

const SourceSpec& find(std::span<const SourceSpec> plan, std::string_view id) {
    for (const auto& s : plan)
        if (s.id == id)
            return s;
    FAIL("no such source " << id);
    return plan[0];
}

win::RegKeyValues child(std::string name, std::vector<win::RegValue> values = {}) {
    win::RegKeyValues k;
    k.child = std::move(name);
    k.values = std::move(values);
    return k;
}
win::RegValue dword(std::string name, std::uint64_t n) {
    win::RegValue v;
    v.name = std::move(name);
    v.present = true;
    v.type = 4;
    v.number = n;
    return v;
}
win::RegRead reg_children(std::vector<win::RegKeyValues> kids, bool truncated = false) {
    win::RegRead r;
    r.status = yuzu::agent::BoundedStatus::Completed;
    r.keys = std::move(kids);
    r.truncated = truncated;
    return r;
}

std::string nginx_with_include(const std::string& inc) {
    return "http { include " + inc + "; }\n";
}

/// The bounded content reader as the shell binds it, over one file's bytes served in the chunks asked, or
/// over one fixed refusal. Records every call: path, refused mounts, offset and bytes asked.
struct FakeReader {
    std::string bytes;
    fr::ReadStatus status = fr::ReadStatus::ok;
    Bounded call = Bounded::Completed;
    bool endless = false; ///< never reaches end of file
    std::size_t ok_calls = 0; ///< calls answered from `bytes` before `status` and `call` apply
    std::vector<std::string> paths;
    std::vector<std::vector<std::string>> mounts_seen;
    std::vector<std::pair<std::uint64_t, std::size_t>> asked;
    std::vector<const void*> blocks; ///< the block of every chunk handed out

    [[nodiscard]] ReaderFn fn() {
        return [this](const std::string& path, const std::vector<std::string>& mounts, std::uint64_t offset,
                      std::size_t max) {
            paths.push_back(path);
            mounts_seen.push_back(mounts);
            asked.emplace_back(offset, max);
            ReaderCall c;
            const bool degraded = asked.size() > ok_calls;
            c.call = degraded ? call : Bounded::Completed;
            if (c.call != Bounded::Completed) {
                c.chunk.status = fr::ReadStatus::unanswered; // what chunk_of makes of a call that did not complete
                return c;
            }
            c.chunk.status = degraded ? status : fr::ReadStatus::ok;
            if (c.chunk.status != fr::ReadStatus::ok)
                return c;
            c.chunk.stamp.size = bytes.size();
            if (endless) {
                c.chunk.bytes = yuzu::shared::SecretBytes(max, 'x');
                blocks.push_back(c.chunk.bytes.data());
                return c;
            }
            c.chunk.bytes = yuzu::shared::SecretBytes(std::string_view(bytes.substr((std::min)(static_cast<std::size_t>(offset), bytes.size()), max)));
            c.chunk.eof = c.chunk.bytes.size() < max;
            if (c.chunk.bytes.data() != nullptr) // a chunk that reached the end with no byte holds no block
                blocks.push_back(c.chunk.bytes.data());
            return c;
        };
    }
};

const Clock kFrozenClock = [] { return TimePoint{}; };
const TimePoint kNever = TimePoint::max();

fsw::DirEntry entry(std::string name, fsw::DirEntry::Type type) {
    fsw::DirEntry e;
    e.name = std::move(name);
    e.type = type;
    return e;
}

} // namespace

TEST_CASE("protocols legs: each OS plan lists every source in a fixed order and reads nothing", "[protocols][legs]") {
    Fake f; // plan_*() takes no boundary: nothing can have been read
    const auto ids = [](std::span<const SourceSpec> plan) {
        std::vector<std::string> out;
        for (const auto& s : plan)
            out.emplace_back(s.id);
        return out;
    };
    CHECK(ids(plan_linux()) ==
          std::vector<std::string>{"linux.openssl", "linux.crypto_policies", "linux.crypto_policies_ssh",
                                   "linux.crypto_policies_ipsec", "linux.gnutls", "linux.nginx", "linux.apache", "linux.java", "linux.sshd", "linux.ssh", "linux.strongswan", "linux.ipsec_conf",
                                   "linux.openvpn", "linux.networkmanager", "linux.wpa_supplicant"});
    CHECK(ids(plan_macos()) ==
          std::vector<std::string>{"mac.openssl", "mac.nginx", "mac.apache", "mac.java", "mac.sshd", "mac.ssh",
                                   "mac.strongswan", "mac.openvpn", "mac.profiles", "mac.managed_prefs"});
    const auto win_ids = ids(plan_windows());
    REQUIRE(win_ids.size() == 20);
    CHECK(win_ids.front() == "win.schannel.protocols");
    CHECK(win_ids[6] == "win.iis");
    CHECK(win_ids.back() == "win.apache");
    CHECK(ids(plan_linux()) == ids(plan_linux()));
    CHECK(f.calls.empty());
    // The unsupported sources of each OS are exactly these, each with its closed reason: a source that ships
    // unsupported is a decision, never a default.
    const auto unsupported = [](std::span<const SourceSpec> plan) {
        std::vector<std::pair<std::string, std::string>> out;
        for (const auto& s : plan)
            if (s.source_kind == "unsupported")
                out.emplace_back(std::string(s.id), collect_source(s, Boundaries{}, [](const Row&) { return true; }).reason().str());
        return out;
    };
    using Pairs = std::vector<std::pair<std::string, std::string>>;
    CHECK(unsupported(plan_windows()) ==
          Pairs{{"win.winrm", "winrm_listener_format"}, {"win.ipsec", "ipsec_policy_format"},
                {"win.ldaps", "implicit_certificate_selection"}, {"win.nginx", "no_fixed_location"},
                {"win.apache", "no_fixed_location"}});
    CHECK(unsupported(plan_linux()).empty());
    CHECK(unsupported(plan_macos()) == Pairs{{"mac.profiles", "profiles_not_readable"}, {"mac.managed_prefs", "binary_plist_unsupported"}});
}

TEST_CASE("protocols legs: every source over empty boundaries ends with a coverage state", "[protocols][legs]") {
    for (const auto plan : {plan_windows(), plan_linux(), plan_macos()})
        for (const auto& s : plan) {
            Fake f;
            const auto g = collect(s, f);
            INFO(s.id);
            CHECK_FALSE(g.end.interrupted);
            CHECK(g.end.rows == g.rows.size());
            if (s.source_kind == "unsupported") {
                CHECK(g.end.state() == CoverageState::unsupported);
                CHECK(f.calls.empty());
            } else if (s.source_kind == "file") {
                CHECK((g.end.state() == CoverageState::complete || g.end.state() == CoverageState::unsupported));
            }
        }
    Fake f;
    const auto g = collect(find(plan_windows(), "win.ldaps"), f);
    CHECK(g.end.reason() == reason::implicit_certificate_selection);
    CHECK(collect(find(plan_windows(), "win.nginx"), f).end.reason() == reason::no_fixed_location);
    CHECK(collect(find(plan_windows(), "win.ipsec"), f).end.reason() == reason::ipsec_policy_format);
}

TEST_CASE("protocols legs: an absent file is complete with reason absent, an unreadable one is inaccessible",
          "[protocols][legs]") {
    Fake f;
    const auto& sshd = find(plan_linux(), "linux.sshd");
    auto g = collect(sshd, f);
    CHECK(g.end.state() == CoverageState::complete);
    CHECK(g.end.reason() == reason::absent);
    CHECK(g.rows.empty()); // no file, no evidence: a default row would claim an sshd that was never seen

    f.file_status["/etc/ssh/sshd_config"] = ReadStatus::unreadable;
    g = collect(sshd, f);
    CHECK(g.end.state() == CoverageState::inaccessible);
    CHECK(g.end.reason() == reason::unreadable);
    CHECK(g.rows.empty());

    f.file_status["/etc/ssh/sshd_config"] = ReadStatus::refused_mount;
    CHECK(collect(sshd, f).end.reason() == reason::refused_mount);

    f.file_status["/etc/ssh/sshd_config"] = ReadStatus::mount_table_unreadable;
    g = collect(sshd, f);
    CHECK(g.end.state() == CoverageState::inaccessible);
    CHECK(g.end.reason() == reason::mount_table_unreadable);

    f.file_status["/etc/ssh/sshd_config"] = ReadStatus::over_bound;
    g = collect(sshd, f);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::config_over_parse_bound);

    // a listing refused for want of a mount table is its own reason too
    Fake d;
    d.files["/etc/nginx/nginx.conf"] = nginx_with_include("conf.d/*.conf");
    d.dir_status["/etc/nginx/conf.d"] = ReadStatus::mount_table_unreadable;
    g = collect(find(plan_linux(), "linux.nginx"), d);
    CHECK(g.end.state() == CoverageState::inaccessible);
    CHECK(g.end.reason() == reason::mount_table_unreadable);
}

TEST_CASE("protocols legs: a read the bounded call did not answer ends the source, names the cause and records no coverage",
          "[protocols][legs]") {
    const std::pair<Bounded, std::string_view> causes[] = {{Bounded::TimedOut, "deadline_exceeded"},
                                                           {Bounded::Busy, "call_in_progress"},
                                                           {Bounded::Abandoned, "abandoned_call_pending"}};
    for (const auto& [how, token] : causes) {
        Fake f;
        f.files["/etc/ssh/sshd_config"] = "Include a.conf b.conf c.conf\n";
        f.files["/etc/ssh/a.conf"] = "Ciphers a\n";
        f.files["/etc/ssh/b.conf"] = "MACs b\n";
        f.files["/etc/ssh/c.conf"] = "KexAlgorithms c\n";
        f.file_status["/etc/ssh/b.conf"] = ReadStatus::unanswered; // the second of three includes
        f.file_answer["/etc/ssh/b.conf"] = how;
        const auto g = collect(find(plan_linux(), "linux.sshd"), f);
        INFO(token);
        CHECK(g.end.unanswered == token);
        CHECK(g.end.state() == CoverageState::complete); // the miss is no coverage status: the next slice asks again
        CHECK(g.end.reason().empty());
        CHECK_FALSE(g.end.interrupted);
        CHECK(f.calls == std::vector<std::string>{"read /etc/ssh/sshd_config", "read /etc/ssh/a.conf", "read /etc/ssh/b.conf"});
        REQUIRE(g.rows.size() == 1);
        CHECK(g.rows[0].find("|ciphers|a") != std::string::npos);
    }

    // no later file or listing call of any kind, from another source's include either
    Fake d;
    d.files["/etc/nginx/nginx.conf"] = nginx_with_include("a.conf") + nginx_with_include("conf.d/*.conf");
    d.file_status["/etc/nginx/a.conf"] = ReadStatus::unanswered;
    d.file_answer["/etc/nginx/a.conf"] = Bounded::Busy;
    d.dirs["/etc/nginx/conf.d"] = {"x.conf"};
    d.files["/etc/nginx/conf.d/x.conf"] = "http { }\n";
    const auto g = collect(find(plan_linux(), "linux.nginx"), d);
    CHECK(g.end.unanswered == "call_in_progress");
    CHECK(g.end.state() == CoverageState::complete);
    CHECK(d.calls == std::vector<std::string>{"read /etc/nginx/nginx.conf", "read /etc/nginx/a.conf"});
}

TEST_CASE("protocols legs: a read the slice clock cut interrupts the source and changes no coverage",
          "[protocols][legs]") {
    Fake f;
    f.files["/etc/ssh/sshd_config"] = "Include a.conf b.conf c.conf\n";
    f.files["/etc/ssh/a.conf"] = "Ciphers a\n";
    f.files["/etc/ssh/b.conf"] = "MACs b\n";
    f.files["/etc/ssh/c.conf"] = "KexAlgorithms c\n";
    f.file_status["/etc/ssh/b.conf"] = ReadStatus::out_of_time; // the read of the LAST boundary call of the slice
    const auto g = collect(find(plan_linux(), "linux.sshd"), f);
    CHECK(g.end.interrupted);
    CHECK(g.end.state() == CoverageState::complete); // no gap: the source is resumed, not closed
    CHECK(g.end.reason().empty());
    CHECK(f.calls == std::vector<std::string>{"read /etc/ssh/sshd_config", "read /etc/ssh/a.conf", "read /etc/ssh/b.conf"});

    // a single-file source cut mid-read is interrupted too, never `absent` and never a gap
    Fake one;
    one.file_status["/etc/ssh/sshd_config"] = ReadStatus::out_of_time;
    const auto h = collect(find(plan_linux(), "linux.sshd"), one);
    CHECK(h.end.interrupted);
    CHECK(h.end.state() == CoverageState::complete);
    CHECK(h.end.reason().empty());
    CHECK(h.rows.empty());
}

TEST_CASE("protocols legs: a matching link, mount point or special file is a coverage reason, never silence",
          "[protocols][legs]") {
    // Debian and Ubuntu ship nginx sites-enabled as links
    Fake f;
    f.files["/etc/nginx/nginx.conf"] = nginx_with_include("sites-enabled/*");
    f.dirs["/etc/nginx/sites-enabled"] = {"plain"};
    f.files["/etc/nginx/sites-enabled/plain"] = "http { ssl_protocols TLSv1; }\n";
    f.skipped["/etc/nginx/sites-enabled"] = {{"default", reason::link_not_followed}};
    auto g = collect(find(plan_linux(), "linux.nginx"), f);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::link_not_followed);
    CHECK(g.rows.size() == 1); // what could be read still is
    CHECK(std::count(f.calls.begin(), f.calls.end(), "read /etc/nginx/sites-enabled/default") == 0);

    // the other two kinds, and an entry the pattern does not match, which is not a skip at all
    Fake m;
    m.files["/etc/nginx/nginx.conf"] = nginx_with_include("conf.d/*.conf");
    m.dirs["/etc/nginx/conf.d"] = {};
    m.skipped["/etc/nginx/conf.d"] = {{"README", reason::link_not_followed}, {"a.conf", reason::refused_mount}};
    CHECK(collect(find(plan_linux(), "linux.nginx"), m).end.reason() == reason::refused_mount);
    m.skipped["/etc/nginx/conf.d"] = {{"b.conf", reason::not_regular}};
    CHECK(collect(find(plan_linux(), "linux.nginx"), m).end.reason() == reason::not_regular);
    m.skipped["/etc/nginx/conf.d"] = {{"README", reason::link_not_followed}};
    g = collect(find(plan_linux(), "linux.nginx"), m);
    CHECK(g.end.state() == CoverageState::complete);

    // a link in the place of a wildcard directory component (/usr/lib/jvm/<jdk>/...)
    Fake j;
    j.subdirs["/usr/lib/jvm"] = {"java-1.17.0-openjdk-amd64"};
    j.skipped["/usr/lib/jvm"] = {{"java-17-openjdk-amd64", reason::link_not_followed}};
    j.files["/usr/lib/jvm/java-1.17.0-openjdk-amd64/conf/security/java.security"] = "jdk.tls.disabledAlgorithms=SSLv3\n";
    g = collect(find(plan_linux(), "linux.java"), j);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::link_not_followed);
    CHECK(g.rows.size() == 1);

    // a spelling the reader refuses, in an include: a refused path, not an absent file and not `unreadable`
    Fake odd;
    odd.files["/etc/nginx/nginx.conf"] = nginx_with_include("/etc/./x.conf");
    odd.file_status["/etc/./x.conf"] = ReadStatus::invalid;
    g = collect(find(plan_linux(), "linux.nginx"), odd);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::include_path_refused);

    // a single file the reader answers `link` to
    Fake s;
    s.file_status["/etc/ssh/sshd_config"] = ReadStatus::link;
    g = collect(find(plan_linux(), "linux.sshd"), s);
    CHECK(g.end.state() == CoverageState::inaccessible);
    CHECK(g.end.reason() == reason::link_not_followed);
    CHECK(g.rows.empty());
}

TEST_CASE("protocols legs: a directory the typing call refuses ends the source with its own reason", "[protocols][legs]") {
    Fake f;
    f.files["/etc/nginx/nginx.conf"] = nginx_with_include("conf.d/*.conf");
    f.dir_status["/etc/nginx/conf.d"] = ReadStatus::link;
    auto g = collect(find(plan_linux(), "linux.nginx"), f);
    CHECK(g.end.state() == CoverageState::inaccessible);
    CHECK(g.end.reason() == reason::link_not_followed);

    f.dir_status["/etc/nginx/conf.d"] = ReadStatus::invalid; // a spelling the reader refuses: never `absent`
    g = collect(find(plan_linux(), "linux.nginx"), f);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::include_path_refused);

    // an unanswered listing call stops the source: no later include is read or listed
    Fake d;
    d.files["/etc/nginx/nginx.conf"] = nginx_with_include("conf.d/*.conf") + nginx_with_include("b.conf") +
                                       nginx_with_include("sites/*.conf");
    d.files["/etc/nginx/b.conf"] = "http { }\n";
    d.dir_status["/etc/nginx/conf.d"] = ReadStatus::unanswered;
    d.dir_answer["/etc/nginx/conf.d"] = Bounded::Abandoned;
    g = collect(find(plan_linux(), "linux.nginx"), d);
    CHECK(g.end.unanswered == "abandoned_call_pending");
    CHECK(g.end.state() == CoverageState::complete);
    CHECK(d.calls == std::vector<std::string>{"read /etc/nginx/nginx.conf", "list /etc/nginx/conf.d"});
}

TEST_CASE("protocols legs: crypto-policies is three sources of one family and one implementation each",
          "[protocols][legs]") {
    const std::string tls = "linux.crypto_policies", ssh = "linux.crypto_policies_ssh", ipsec = "linux.crypto_policies_ipsec";
    // absent everywhere: each is unsupported, with its own reason and no gap
    for (const auto& id : {tls, ssh, ipsec}) {
        Fake f;
        const auto g = collect(find(plan_linux(), id), f);
        INFO(id);
        CHECK(g.end.state() == CoverageState::unsupported);
        CHECK(g.end.reason() == reason::no_system_policy_file);
    }

    Fake f;
    f.files["/etc/crypto-policies/config"] = "DEFAULT\n";
    f.files["/etc/crypto-policies/back-ends/openssh.config"] = "Ciphers aes256-ctr\n";
    f.files["/etc/crypto-policies/back-ends/opensshserver.config"] = "MACs hmac-sha2-256\n";
    f.files["/etc/crypto-policies/back-ends/libreswan.config"] = "conn %default\n  ike=aes256-sha2\n";
    const auto t = collect(find(plan_linux(), tls), f);
    CHECK(t.end.state() == CoverageState::complete);
    REQUIRE(t.rows.size() == 1); // only TLS rows: the other back-ends are other sources
    CHECK(t.rows[0].starts_with("proto|tls|crypto-policies|both|explicit|linux.crypto_policies|"));

    const auto h = collect(find(plan_linux(), ssh), f);
    CHECK(h.end.state() == CoverageState::complete);
    REQUIRE(h.rows.size() == 2);
    CHECK(h.rows[0].starts_with("proto|ssh|openssh|client|explicit|linux.crypto_policies_ssh|"));
    CHECK(h.rows[0].find("|ciphers|aes256-ctr") != std::string::npos);
    CHECK(h.rows[1].starts_with("proto|ssh|openssh|server|explicit|linux.crypto_policies_ssh|")); // dialect by file name
    CHECK(h.rows[1].find("|macs|hmac-sha2-256") != std::string::npos);

    const auto i = collect(find(plan_linux(), ipsec), f);
    CHECK(i.end.state() == CoverageState::complete);
    REQUIRE(i.rows.size() == 1);
    CHECK(i.rows[0].starts_with("proto|ipsec|libreswan|both|explicit|linux.crypto_policies_ipsec|"));

    // a back-end that is a link is named, per source
    for (const auto& [id, path] : {std::pair{tls, std::string("/etc/crypto-policies/back-ends/gnutls.config")},
                                   std::pair{ssh, std::string("/etc/crypto-policies/back-ends/openssh.config")},
                                   std::pair{ipsec, std::string("/etc/crypto-policies/back-ends/libreswan.config")}}) {
        Fake link;
        link.file_status[path] = ReadStatus::link;
        const auto g = collect(find(plan_linux(), id), link);
        INFO(id);
        CHECK(g.end.state() == CoverageState::inaccessible);
        CHECK(g.end.reason() == reason::link_not_followed);
    }
}

TEST_CASE("protocols legs: the identity check can fail: a row of another family or implementation is refused",
          "[protocols][legs]") {
    const auto& ssh = find(plan_linux(), "linux.sshd");
    Setting own;
    own.family = ssh.family;
    own.implementation = std::string(ssh.implementation);
    CHECK(row_matches_spec(Row{own}, ssh));
    Setting other_family = own;
    other_family.family = Family::ipsec;
    CHECK_FALSE(row_matches_spec(Row{other_family}, ssh)); // the control of collect()'s REQUIRE
    Binding other_impl;
    other_impl.family = ssh.family;
    other_impl.implementation = "openssh";
    CHECK_FALSE(row_matches_spec(Row{other_impl}, ssh));
}

TEST_CASE("protocols legs: permission_denied and changed end a file, a listing and a registry key with their own reason",
          "[protocols][legs]") {
    const auto& sshd = find(plan_linux(), "linux.sshd");
    for (const auto& [status, token] : {std::pair{ReadStatus::permission_denied, reason::permission_denied},
                                        std::pair{ReadStatus::changed, reason::changed}}) {
        INFO(token.view());
        Fake f;
        f.file_status["/etc/ssh/sshd_config"] = status;
        const auto g = collect(sshd, f);
        CHECK(g.end.state() == CoverageState::inaccessible);
        CHECK(g.end.reason() == token);
        CHECK(g.rows.empty());
    }
    Fake whole; // the control: the same source read whole is complete
    whole.files["/etc/ssh/sshd_config"] = "Ciphers aes256-ctr\n";
    CHECK(collect(sshd, whole).end.state() == CoverageState::complete);

    Fake d; // a listing the OS refused to the agent
    d.files["/etc/nginx/nginx.conf"] = nginx_with_include("conf.d/*.conf");
    d.dir_status["/etc/nginx/conf.d"] = ReadStatus::permission_denied;
    auto g = collect(find(plan_linux(), "linux.nginx"), d);
    CHECK(g.end.state() == CoverageState::inaccessible);
    CHECK(g.end.reason() == reason::permission_denied);
    Fake listed; // the control: the listing answers
    listed.files["/etc/nginx/nginx.conf"] = nginx_with_include("conf.d/*.conf");
    listed.dirs["/etc/nginx/conf.d"] = {};
    CHECK(collect(find(plan_linux(), "linux.nginx"), listed).end.state() == CoverageState::complete);

    const std::string ciphers = "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Ciphers";
    Fake r; // a registry KEY the agent may not read
    r.regs[ciphers] = reg_children({});
    r.regs[ciphers].win_error = 5;
    g = collect(find(plan_windows(), "win.schannel.ciphers"), r);
    CHECK(g.end.state() == CoverageState::inaccessible);
    CHECK(g.end.reason() == reason::permission_denied);
    Fake other; // any other error on the key stays unreadable
    other.regs[ciphers] = reg_children({});
    other.regs[ciphers].win_error = 1117;
    CHECK(collect(find(plan_windows(), "win.schannel.ciphers"), other).end.reason() == reason::unreadable);
    Fake ok; // the control: the key reads
    ok.regs[ciphers] = reg_children({child("RC4 128/128", {dword("Enabled", 0)})});
    CHECK(collect(find(plan_windows(), "win.schannel.ciphers"), ok).end.state() == CoverageState::complete);
}

TEST_CASE("protocols legs: an include cycle stops at kMaxSourceRows with partial source_row_cap, and the sink saw exactly the cap",
          "[protocols][legs]") {
    std::string conf = "http {\n";
    for (std::size_t i = 0; i < 6000; ++i)
        conf += "ssl_protocols TLSv1.2;\n";
    conf += "include /etc/nginx/nginx.conf;\n}\n"; // the file includes itself, down to kMaxIncludeDepth
    Fake f;
    f.files["/etc/nginx/nginx.conf"] = conf;
    const auto g = collect(find(plan_linux(), "linux.nginx"), f);
    CHECK(g.rows.size() == kMaxSourceRows);
    CHECK(g.end.rows == kMaxSourceRows);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::source_row_cap);
    CHECK_FALSE(g.end.interrupted); // a final end, not a stop to resume

    // control: one pass of the same file, with no cycle, is under the cap and complete
    Fake once;
    once.files["/etc/nginx/nginx.conf"] = conf.substr(0, conf.find("include ")) + "}\n";
    const auto h = collect(find(plan_linux(), "linux.nginx"), once);
    CHECK(h.rows.size() == 6000);
    CHECK(h.end.state() == CoverageState::complete);
}

TEST_CASE("protocols legs: SourceEnd::rows counts the rows the sink accepted, not the one it refused", "[protocols][legs]") {
    Fake f;
    f.files["/etc/ssh/sshd_config"] = "Ciphers a\nMACs b\nKexAlgorithms c\n";
    const auto b = f.boundaries();
    std::size_t offered = 0;
    const auto end = collect_source(find(plan_linux(), "linux.sshd"), b, [&](const Row&) { return ++offered < 2; });
    CHECK(offered == 2);    // the second row was offered and refused
    CHECK(end.rows == 1);   // only the first was accepted
    CHECK(end.interrupted);
}

TEST_CASE("protocols legs: 64 oversize includes cause at most kMaxOversizeReads oversize reads", "[protocols][legs]") {
    std::string conf = "http {\n";
    Fake f;
    for (int i = 0; i < 64; ++i) {
        const std::string path = "/etc/nginx/big" + std::to_string(i) + ".conf";
        conf += "include " + path + ";\n";
        f.file_status[path] = ReadStatus::over_bound;
    }
    conf += "}\n";
    f.files["/etc/nginx/nginx.conf"] = conf;
    const auto g = collect(find(plan_linux(), "linux.nginx"), f);
    const auto big_reads = std::count_if(f.calls.begin(), f.calls.end(),
                                         [](const std::string& c) { return c.starts_with("read /etc/nginx/big"); });
    CHECK(static_cast<std::size_t>(big_reads) == kMaxOversizeReads);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::config_over_parse_bound);

    // control: the same includes, each a small file, are all read
    Fake small;
    small.files["/etc/nginx/nginx.conf"] = conf;
    for (int i = 0; i < 64; ++i)
        small.files["/etc/nginx/big" + std::to_string(i) + ".conf"] = "ssl_protocols TLSv1.2;\n";
    (void)collect(find(plan_linux(), "linux.nginx"), small);
    CHECK(std::count_if(small.calls.begin(), small.calls.end(),
                        [](const std::string& c) { return c.starts_with("read /etc/nginx/big"); }) == 63); // kMaxSourceFiles less the main read
}

TEST_CASE("protocols legs: plan ids are unique within each OS plan", "[protocols][legs]") {
    for (const auto plan : {plan_windows(), plan_linux(), plan_macos()}) {
        std::vector<std::string_view> ids;
        for (const auto& s : plan)
            ids.push_back(s.id);
        std::sort(ids.begin(), ids.end());
        CHECK(std::adjacent_find(ids.begin(), ids.end()) == ids.end());
    }
}

TEST_CASE("protocols legs: a registry child listing cut at the cap yields registry_child_cap and no default row",
          "[protocols][legs]") {
    const std::string tls10 = "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0";
    Fake f;
    f.regs[tls10] = reg_children({child("Client", {dword("Enabled", 1), dword("DisabledByDefault", 0)})}, true);
    const auto g = collect(find(plan_windows(), "win.schannel.protocols"), f);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::registry_child_cap);
    for (const auto& row : g.rows)
        if (row.find("TLS 1.0") != std::string::npos)
            CHECK(row.find("|server|") == std::string::npos); // no default row invents the Server role
    // control: the same listing uncut says the missing role is the OS default
    Fake uncut;
    uncut.regs[tls10] = reg_children({child("Client", {dword("Enabled", 1), dword("DisabledByDefault", 0)})});
    const auto h = collect(find(plan_windows(), "win.schannel.protocols"), uncut);
    CHECK(std::count_if(h.rows.begin(), h.rows.end(), [](const std::string& r) {
              return r.find("|server|default|") != std::string::npos && r.find("protocol=TLS 1.0") != std::string::npos;
          }) == 1);
}

TEST_CASE("protocols legs: a registry key the agent may not read does not hide the keys read after it", "[protocols][legs]") {
    const std::string base = "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\";
    const auto readable = [&](Fake& f, const char* protocol) {
        f.regs[base + protocol] = reg_children({child("Client", {dword("Enabled", 1), dword("DisabledByDefault", 0)})});
    };
    const auto rows_of = [](const std::vector<std::string>& rows, const char* protocol) {
        return std::count_if(rows.begin(), rows.end(), [&](const std::string& r) {
            return r.find(std::string("protocol=") + protocol) != std::string::npos;
        });
    };
    Fake f; // the first protocol key is refused, the rest read
    f.regs[base + "SSL 2.0"] = reg_children({});
    f.regs[base + "SSL 2.0"].win_error = 5;
    readable(f, "TLS 1.0");
    readable(f, "TLS 1.2");
    const auto g = collect(find(plan_windows(), "win.schannel.protocols"), f);
    CHECK(g.end.state() == CoverageState::inaccessible); // the refusal is told
    CHECK(g.end.reason() == reason::permission_denied);
    CHECK(rows_of(g.rows, "TLS 1.0") > 0);
    CHECK(rows_of(g.rows, "TLS 1.2") > 0);
    CHECK(rows_of(g.rows, "SSL 2.0") == 0);
    Fake whole; // the control: the same keys with no refusal are complete
    readable(whole, "TLS 1.0");
    CHECK(collect(find(plan_windows(), "win.schannel.protocols"), whole).end.state() == CoverageState::complete);

    // a call that did not answer ends every later call of the source: the later keys are neither read nor reported
    Fake dead;
    readable(dead, "TLS 1.0");
    dead.reg_status = Bounded::TimedOut;
    const auto d = collect(find(plan_windows(), "win.schannel.protocols"), dead);
    CHECK(d.end.unanswered == "deadline_exceeded");
    CHECK(d.end.state() == CoverageState::complete); // the miss is no coverage status
    CHECK(rows_of(d.rows, "TLS 1.0") == 0);

    // the suite order keys: a refused policy key does not hide the local one
    const std::string policy = "SOFTWARE\\Policies\\Microsoft\\Cryptography\\Configuration\\SSL\\00010002";
    const std::string local = "SYSTEM\\CurrentControlSet\\Control\\Cryptography\\Configuration\\Local\\SSL\\00010002";
    Fake order;
    order.regs[policy] = reg_children({});
    order.regs[policy].win_error = 5;
    win::RegValue functions;
    functions.name = "Functions";
    functions.present = true;
    functions.type = 1;
    functions.text = "TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256";
    order.regs[local] = reg_children({child("", {functions})});
    const auto o = collect(find(plan_windows(), "win.schannel.suite_order"), order);
    CHECK(o.end.state() == CoverageState::inaccessible);
    CHECK(std::count_if(o.rows.begin(), o.rows.end(), [](const std::string& r) { return r.find("|local|") != std::string::npos; }) > 0);
}

TEST_CASE("protocols legs: every reason a source ends with is in the shared reason table", "[protocols][legs]") {
    CHECK(sc::is_reason("permission_denied"));
    CHECK(sc::is_reason("abandoned_call_pending"));
    CHECK_FALSE(sc::is_reason("made_up"));

    // every plan, over boundaries that fail in each way this file can feed, ends only with a table reason
    for (const auto plan : {plan_linux(), plan_windows(), plan_macos()}) {
        for (const auto status : {ReadStatus::absent, ReadStatus::unreadable, ReadStatus::permission_denied,
                                  ReadStatus::changed, ReadStatus::refused_mount, ReadStatus::link, ReadStatus::over_bound,
                                  ReadStatus::mount_table_unreadable, ReadStatus::invalid}) {
            for (const auto& spec : plan) {
                Fake f;
                Boundaries denied = f.boundaries();
                denied.read_file = [status](const std::string&) {
                    FileRead r;
                    r.status = status;
                    return r;
                };
                const auto end = collect_source(spec, denied, [](const Row&) { return true; });
                INFO(spec.id);
                CHECK((end.reason().empty() || sc::is_reason(end.reason().view())));
            }
        }
    }
}

TEST_CASE("protocols legs: a registry that does not answer, and the 256-child cap, each give their own reason",
          "[protocols][legs]") {
    // an unanswered call names its own cause and stops the source with no coverage status: no second call is made
    const std::pair<Bounded, std::string_view> causes[] = {{Bounded::TimedOut, "deadline_exceeded"},
                                                           {Bounded::Busy, "call_in_progress"},
                                                           {Bounded::Abandoned, "abandoned_call_pending"},
                                                           {Bounded::Rejected, "deadline_exceeded"}};
    for (const auto& [how, token] : causes) {
        Fake f;
        f.reg_status = how;
        const auto u = collect(find(plan_windows(), "win.schannel.protocols"), f);
        INFO(token);
        CHECK(u.end.unanswered == token);
        CHECK(u.end.state() == CoverageState::complete);
        CHECK(u.end.reason().empty());
        CHECK(f.calls.size() == 1);
    }
    Got g;

    Fake c;
    c.regs["SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Ciphers"] =
        reg_children({child("RC4 128/128", {dword("Enabled", 0)})}, true);
    g = collect(find(plan_windows(), "win.schannel.ciphers"), c);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::registry_child_cap);
    REQUIRE(g.rows.size() == 1);
    CHECK(g.rows[0].find("|cipher=RC4 128/128|enabled|no") != std::string::npos);

    // An absent protocol key is one default row per protocol and claims nothing.
    Fake e;
    g = collect(find(plan_windows(), "win.schannel.protocols"), e);
    CHECK(g.end.state() == CoverageState::complete);
    REQUIRE(g.rows.size() == 10);
    CHECK(g.rows[0].find("|default|") != std::string::npos);
    CHECK(g.rows[0].find("os_default") != std::string::npos);
}

TEST_CASE("protocols legs: a registry child or value the reader could not open ends the source inaccessible, never complete",
          "[protocols][legs]") {
    const std::string tls10 = "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0";
    win::RegKeyValues refused = child("Client");
    refused.win_error = 5; // ERROR_ACCESS_DENIED on the child key
    Fake c;
    c.regs[tls10] = reg_children({refused, child("Server", {dword("Enabled", 1), dword("DisabledByDefault", 0)})});
    const auto g = collect(find(plan_windows(), "win.schannel.protocols"), c);
    CHECK(g.end.state() == CoverageState::inaccessible);
    CHECK(g.end.reason() == reason::permission_denied); // ERROR_ACCESS_DENIED names itself
    // a default row of the refused role: scope `protocol=TLS 1.0`, role client, origin default
    const auto client_defaults = [](const Got& got) {
        return std::count_if(got.rows.begin(), got.rows.end(), [](const std::string& row) {
            return row.starts_with("proto|tls|schannel|client|default|") &&
                   row.find("|protocol=TLS 1.0|") != std::string::npos;
        });
    };
    CHECK(client_defaults(g) == 0);
    // the control forces one (the Client key is not listed at all): the same count must see it, so it can fail
    Fake forced;
    forced.regs[tls10] = reg_children({child("Server", {dword("Enabled", 1), dword("DisabledByDefault", 0)})});
    CHECK(client_defaults(collect(find(plan_windows(), "win.schannel.protocols"), forced)) == 1);

    // The same key deleted since it was listed (2) is simply not there: a default row, a complete source.
    win::RegKeyValues gone = child("Client");
    gone.win_error = 2;
    Fake d;
    d.regs[tls10] = reg_children({gone, child("Server", {dword("Enabled", 1), dword("DisabledByDefault", 0)})});
    const auto h = collect(find(plan_windows(), "win.schannel.protocols"), d);
    CHECK(h.end.state() == CoverageState::complete);

    // An RDP value refused: unreadable, no default row.
    win::RegValue denied;
    denied.name = "SecurityLayer";
    denied.win_error = 5;
    Fake r;
    r.regs["SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp"] = reg_children({child("", {denied})});
    const auto q = collect(find(plan_windows(), "win.rdp"), r);
    CHECK(q.end.state() == CoverageState::inaccessible);
    CHECK(q.end.reason() == reason::permission_denied); // a refused value is a refusal, as a refused key is
    REQUIRE(!q.rows.empty());
    CHECK(q.rows[0].find("|rdp-tcp|security_layer|unreadable") != std::string::npos);
    // any other error of the value read stays `unreadable`
    denied.win_error = 1450;
    Fake failed_read;
    failed_read.regs["SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp"] = reg_children({child("", {denied})});
    CHECK(collect(find(plan_windows(), "win.rdp"), failed_read).end.reason() == reason::unreadable);
}

TEST_CASE("protocols legs: registry children are emitted in name order whatever order the reader returns them in",
          "[protocols][legs]") {
    const std::string key = "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Ciphers";
    const auto run = [&](std::vector<win::RegKeyValues> kids) {
        Fake f;
        f.regs[key] = reg_children(std::move(kids));
        return collect(find(plan_windows(), "win.schannel.ciphers"), f).rows;
    };
    const auto a = child("AES 128/128", {dword("Enabled", 1)});
    const auto b = child("NULL", {dword("Enabled", 0)});
    const auto c = child("RC4 128/128", {dword("Enabled", 0)});
    const auto sorted = run({a, b, c});
    REQUIRE(sorted.size() == 3);
    CHECK(sorted[0].find("|cipher=AES 128/128|") != std::string::npos);
    CHECK(sorted[1].find("|cipher=NULL|") != std::string::npos);
    CHECK(sorted[2].find("|cipher=RC4 128/128|") != std::string::npos);
    CHECK(run({c, a, b}) == sorted);
    CHECK(run({b, c, a}) == sorted);
    CHECK(run({c, b, a}) == sorted);
}

TEST_CASE("protocols legs: the SQL Server instance key is host data taken only through valid_sql_instance_key",
          "[protocols][legs]") {
    Fake f;
    f.regs["SOFTWARE\\Microsoft\\Microsoft SQL Server"] =
        reg_children({child("MSSQL16.MSSQLSERVER"), child("Instance Names"), child("MSSQL..x"), child("MSSQL\\evil"),
                      child("150")});
    const std::string key = "SOFTWARE\\Microsoft\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQLServer\\SuperSocketNetLib";
    f.regs[key] = reg_children({child("", {dword("ForceEncryption", 1)})});
    const auto g = collect(find(plan_windows(), "win.sqlserver"), f);
    // the root is listed in both views (the 32-bit one is absent here), then the one valid instance is read
    CHECK(f.calls == std::vector<std::string>{"reg SOFTWARE\\Microsoft\\Microsoft SQL Server",
                                              "reg32 SOFTWARE\\Microsoft\\Microsoft SQL Server", "reg " + key});
    REQUIRE(g.rows.size() == 1);
    CHECK(g.rows[0].find("instance=MSSQL16.MSSQLSERVER|force_encryption|yes") != std::string::npos);
    // Two names the report will not put into a path were refused, and the source says so.
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::malformed_config);
}

TEST_CASE("protocols legs: a refused SQL Server instance name or key is a coverage reason and the next instance is still read",
          "[protocols][legs]") {
    const std::string root = "SOFTWARE\\Microsoft\\Microsoft SQL Server";
    const auto netlib = [&](const std::string& inst) { return root + "\\" + inst + "\\MSSQLServer\\SuperSocketNetLib"; };
    // `MSSQL16.X-Y` (SQL Server allows no `-` in an instance name) beside a name with `#`, which it allows: the
    // allowed one's rows, and a reason.
    Fake a;
    a.regs[root] = reg_children({child("MSSQL16.X-Y"), child("MSSQL16.#X")});
    a.regs[netlib("MSSQL16.#X")] = reg_children({child("", {dword("ForceEncryption", 1)})});
    const auto g = collect(find(plan_windows(), "win.sqlserver"), a);
    REQUIRE(g.rows.size() == 1);
    CHECK(g.rows[0].find("instance=MSSQL16.#X|force_encryption|yes") != std::string::npos);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::malformed_config);

    // An instance key the registry refuses (win_error 5) does not hide the next instance.
    Fake b;
    b.regs[root] = reg_children({child("MSSQL15.A"), child("MSSQL16.B")});
    win::RegRead denied;
    denied.status = Bounded::Completed;
    denied.win_error = 5;
    b.regs[netlib("MSSQL15.A")] = denied;
    b.regs[netlib("MSSQL16.B")] = reg_children({child("", {dword("ForceEncryption", 0)})});
    const auto h = collect(find(plan_windows(), "win.sqlserver"), b);
    REQUIRE(h.rows.size() == 1);
    CHECK(h.rows[0].find("instance=MSSQL16.B|force_encryption|no") != std::string::npos);
    CHECK(h.end.state() == CoverageState::inaccessible);
    CHECK(h.end.reason() == reason::permission_denied);
    CHECK(b.calls == std::vector<std::string>{"reg " + root, "reg32 " + root, "reg " + netlib("MSSQL15.A"),
                                              "reg " + netlib("MSSQL16.B")});

    // Once the slice has ended no further instance call is made.
    Fake c;
    c.regs[root] = reg_children({child("MSSQL15.A"), child("MSSQL16.B")});
    c.out_of_time_after = 3; // the two root listings and the first instance
    const auto k = collect(find(plan_windows(), "win.sqlserver"), c);
    CHECK(k.end.interrupted);
    CHECK(c.calls.size() == 3);
}

TEST_CASE("protocols legs: SQL Server instances are read from both registry views, each from the view that listed it",
          "[protocols][legs]") {
    const std::string root = "SOFTWARE\\Microsoft\\Microsoft SQL Server";
    const auto netlib = [&](const std::string& inst) { return root + "\\" + inst + "\\MSSQLServer\\SuperSocketNetLib"; };
    const auto with_one_value = [](std::uint64_t force) { return reg_children({child("", {dword("ForceEncryption", force)})}); };
    const auto instance_rows = [](const Got& g, const std::string& name) {
        return std::count_if(g.rows.begin(), g.rows.end(),
                             [&](const std::string& row) { return row.find("instance=" + name + "|") != std::string::npos; });
    };

    // the control: a 64-bit-only instance, the 32-bit root absent: complete, read once, from the 64-bit view
    Fake only64;
    only64.regs[root] = reg_children({child("MSSQL16.SIXTYFOUR")});
    only64.regs[netlib("MSSQL16.SIXTYFOUR")] = with_one_value(1);
    const auto a = collect(find(plan_windows(), "win.sqlserver"), only64);
    CHECK(a.end.state() == CoverageState::complete);
    CHECK(instance_rows(a, "MSSQL16.SIXTYFOUR") == 1);
    CHECK(only64.calls == std::vector<std::string>{"reg " + root, "reg32 " + root, "reg " + netlib("MSSQL16.SIXTYFOUR")});

    // a 32-bit-only instance (WOW6432Node) is read, from the 32-bit view, and its locator names where it lives
    Fake only32;
    only32.regs32[root] = reg_children({child("MSSQL12.THIRTYTWO")});
    only32.regs32[netlib("MSSQL12.THIRTYTWO")] = with_one_value(0);
    const auto b = collect(find(plan_windows(), "win.sqlserver"), only32);
    CHECK(b.end.state() == CoverageState::complete);
    REQUIRE(instance_rows(b, "MSSQL12.THIRTYTWO") == 1);
    CHECK(only32.calls == std::vector<std::string>{"reg " + root, "reg32 " + root, "reg32 " + netlib("MSSQL12.THIRTYTWO")});
    const auto row32 = *std::find_if(b.rows.begin(), b.rows.end(), [](const std::string& r) { return r.find("instance=") != std::string::npos; });
    CHECK(row32.find("WOW6432Node") != std::string::npos);

    // an invalid name beside a valid one in the 32-bit listing is refused like one in the 64-bit listing: never
    // read, the valid 32-bit instance still is, and the source says so
    Fake bad32;
    bad32.regs32[root] = reg_children({child("MSSQL12.X-Y"), child("MSSQL12.THIRTYTWO")});
    bad32.regs32[netlib("MSSQL12.THIRTYTWO")] = with_one_value(0);
    const auto g32 = collect(find(plan_windows(), "win.sqlserver"), bad32);
    CHECK(g32.end.state() == CoverageState::partial);
    CHECK(g32.end.reason() == reason::malformed_config);
    CHECK(instance_rows(g32, "MSSQL12.THIRTYTWO") == 1);
    CHECK(bad32.calls == std::vector<std::string>{"reg " + root, "reg32 " + root, "reg32 " + netlib("MSSQL12.THIRTYTWO")});

    // a name in both views (the names differ only in case) is read once, from the 64-bit view
    Fake both;
    both.regs[root] = reg_children({child("MSSQL16.SHARED")});
    both.regs32[root] = reg_children({child("mssql16.shared"), child("MSSQL12.ONLY32")});
    both.regs[netlib("MSSQL16.SHARED")] = with_one_value(1);
    both.regs32[netlib("MSSQL12.ONLY32")] = with_one_value(0);
    const auto c = collect(find(plan_windows(), "win.sqlserver"), both);
    CHECK(c.end.state() == CoverageState::complete);
    CHECK(instance_rows(c, "MSSQL16.SHARED") == 1);
    CHECK(instance_rows(c, "MSSQL12.ONLY32") == 1);
    CHECK(both.calls == std::vector<std::string>{"reg " + root, "reg32 " + root, "reg " + netlib("MSSQL16.SHARED"),
                                                 "reg32 " + netlib("MSSQL12.ONLY32")});

    // a name that begins in lower case, listed by one view and again by the other, is one instance: the prefix test folds
    // case as the merge does, the key is read at the spelling the first view gave it and the row names it so
    Fake lower;
    lower.regs[root] = reg_children({child("mssql16.shared"), child("MsSql15.Mixed")});
    lower.regs32[root] = reg_children({child("MSSQL16.SHARED"), child("Instance Names"), child("mssql")});
    lower.regs[netlib("mssql16.shared")] = with_one_value(1);
    lower.regs[netlib("MsSql15.Mixed")] = with_one_value(0);
    lower.regs32[netlib("mssql")] = with_one_value(1);
    const auto lc = collect(find(plan_windows(), "win.sqlserver"), lower);
    CHECK(lc.end.state() == CoverageState::complete);
    CHECK(instance_rows(lc, "mssql16.shared") == 1);
    CHECK(instance_rows(lc, "MSSQL16.SHARED") == 0);
    CHECK(instance_rows(lc, "MsSql15.Mixed") == 1);
    CHECK(instance_rows(lc, "mssql") == 1);
    CHECK(lower.calls == std::vector<std::string>{"reg " + root, "reg32 " + root, "reg " + netlib("MsSql15.Mixed"),
                                                  "reg " + netlib("mssql16.shared"), "reg32 " + netlib("mssql")}); // byte order

    // a name outside the ASCII range beside a valid one is refused and never read, whatever its first letters
    Fake wide;
    wide.regs[root] = reg_children({child("MSSQL16.\xc3\xa9"), child("MSSQL16.OK")});
    wide.regs[netlib("MSSQL16.OK")] = with_one_value(1);
    const auto wc = collect(find(plan_windows(), "win.sqlserver"), wide);
    CHECK(wc.end.state() == CoverageState::partial);
    CHECK(wc.end.reason() == reason::malformed_config);
    CHECK(instance_rows(wc, "MSSQL16.OK") == 1);
    CHECK(wide.calls == std::vector<std::string>{"reg " + root, "reg32 " + root, "reg " + netlib("MSSQL16.OK")});

    // a 32-bit view the registry refuses ends the source inaccessible, never complete, and the 64-bit rows stay
    Fake denied;
    denied.regs[root] = reg_children({child("MSSQL16.SIXTYFOUR")});
    denied.regs[netlib("MSSQL16.SIXTYFOUR")] = with_one_value(1);
    win::RegRead refused;
    refused.status = Bounded::Completed;
    refused.win_error = 5;
    denied.regs32[root] = refused;
    const auto d = collect(find(plan_windows(), "win.sqlserver"), denied);
    CHECK(d.end.state() == CoverageState::inaccessible);
    CHECK(d.end.reason() == reason::permission_denied);
    CHECK(instance_rows(d, "MSSQL16.SIXTYFOUR") == 1);
}

TEST_CASE("protocols legs: IIS bindings join HTTP.sys through the registry and the file is read at its resolved path",
          "[protocols][legs]") {
    Fake f;
    f.files["C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config"] =
        "<configuration><system.applicationHost><sites><site name=\"S\"><bindings>"
        "<binding protocol=\"https\" bindingInformation=\"*:443:\"/></bindings></site></sites>"
        "</system.applicationHost></configuration>";
    win::RegValue hash;
    hash.name = "SslCertHash";
    hash.present = true;
    hash.type = 3;
    hash.bytes.assign(20, 0xAB);
    f.regs["SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\SslBindingInfo"] = reg_children({child("0.0.0.0:443", {hash})});
    const auto g = collect(find(plan_windows(), "win.iis"), f);
    CHECK(g.end.state() == CoverageState::complete);
    REQUIRE(g.rows.size() == 1);
    CHECK(g.rows[0].find("|sha1|abababababababababababababababababababab|") != std::string::npos);

    Fake none; // the shell resolved no %windir%: the source is not attempted, no call is made
    auto b = none.boundaries();
    b.windir.clear();
    const RowSink sink = [](const Row&) { return true; };
    const auto end = collect_source(find(plan_windows(), "win.iis"), b, sink);
    CHECK(end.state() == CoverageState::not_attempted);
    CHECK(end.reason() == reason::path_unresolved);
    CHECK(none.calls.empty());
}

TEST_CASE("protocols legs: include depth, the file count and a truncated listing are coverage reasons", "[protocols][legs]") {
    // depth: a chain of includes 6 deep
    Fake f;
    f.files["/etc/nginx/nginx.conf"] = nginx_with_include("n1.conf");
    for (int i = 1; i <= 6; ++i)
        f.files["/etc/nginx/n" + std::to_string(i) + ".conf"] = nginx_with_include("n" + std::to_string(i + 1) + ".conf");
    auto g = collect(find(plan_linux(), "linux.nginx"), f);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::include_depth);
    // main + 4 levels of include were read, the fifth was not
    CHECK(std::count_if(f.calls.begin(), f.calls.end(), [](const auto& c) { return c.starts_with("read "); }) == 5);

    // file count: a glob that matches 100 files stops at 64 reads
    Fake many;
    many.files["/etc/nginx/nginx.conf"] = nginx_with_include("conf.d/*.conf");
    for (int i = 0; i < 100; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "c%03d.conf", i);
        many.dirs["/etc/nginx/conf.d"].push_back(name);
        many.files[std::string("/etc/nginx/conf.d/") + name] = "http { }\n";
    }
    g = collect(find(plan_linux(), "linux.nginx"), many);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::include_files);
    // the main file and the glob's listing each took one unit of the bound, so 62 of the matches were read
    CHECK(std::count_if(many.calls.begin(), many.calls.end(), [](const auto& c) { return c.starts_with("read "); }) == 63);

    // file count: 65 includes of files that are not there still stop at 64 reads, not at the clock; each file
    // that is not there is itself a reason, and the first reason of a source is the one it keeps
    Fake absent;
    std::string includes = "http {\n";
    for (int i = 0; i < 65; ++i) {
        char name[24];
        std::snprintf(name, sizeof name, "gone%02d.conf", i);
        includes += std::string(" include ") + name + ";\n";
    }
    absent.files["/etc/nginx/nginx.conf"] = includes + "}\n";
    g = collect(find(plan_linux(), "linux.nginx"), absent);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::named_file_absent);
    CHECK(std::count_if(absent.calls.begin(), absent.calls.end(), [](const auto& c) { return c.starts_with("read "); }) == 64);

    // a listing that was cut
    Fake cut;
    cut.files["/etc/nginx/nginx.conf"] = nginx_with_include("conf.d/*.conf");
    cut.dirs["/etc/nginx/conf.d"] = {"a.conf"};
    cut.truncated_dirs = {"/etc/nginx/conf.d"};
    cut.files["/etc/nginx/conf.d/a.conf"] = "http { }\n";
    g = collect(find(plan_linux(), "linux.nginx"), cut);
    CHECK(g.end.reason() == reason::include_entries);

    // an include the grammar cannot resolve
    Fake odd;
    odd.files["/etc/nginx/nginx.conf"] = nginx_with_include("~/x.conf");
    CHECK(collect(find(plan_linux(), "linux.nginx"), odd).end.reason() == reason::include_unsupported);
}

TEST_CASE("protocols legs: a file a config names, or a listing returned, that is not there is never a complete source",
          "[protocols][legs]") {
    // A single include of an absent file.
    Fake single;
    single.files["/etc/nginx/nginx.conf"] = nginx_with_include("gone.conf");
    auto g = collect(find(plan_linux(), "linux.nginx"), single);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::named_file_absent);

    // A glob match the listing returned and the read then found gone.
    Fake glob;
    glob.files["/etc/nginx/nginx.conf"] = nginx_with_include("conf.d/*.conf");
    glob.dirs["/etc/nginx/conf.d"] = {"a.conf", "b.conf"};
    glob.files["/etc/nginx/conf.d/a.conf"] = "http { }\n"; // b.conf vanished between the listing and its read
    g = collect(find(plan_linux(), "linux.nginx"), glob);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::named_file_absent);

    // A plan candidate whose LEAF is a wildcard came from a listing too.
    Fake leaf;
    leaf.dirs["/etc/wpa_supplicant"] = {"a.conf"}; // listed, then gone
    g = collect(find(plan_linux(), "linux.wpa_supplicant"), leaf);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::named_file_absent);

    // A plan candidate that was never listed may simply be absent, and so may a wildcard in a directory part.
    Fake none;
    g = collect(find(plan_linux(), "linux.nginx"), none);
    CHECK(g.end.state() == CoverageState::complete);
    CHECK(g.end.reason() == reason::absent);
    Fake jvm;
    jvm.subdirs["/usr/lib/jvm"] = {"jdk-17"}; // the tail java.security is fixed, not listed
    g = collect(find(plan_linux(), "linux.java"), jvm);
    CHECK(g.end.state() == CoverageState::complete);
}

TEST_CASE("protocols legs: a listing is matched without regard to ASCII case on macOS and Windows, with it on Linux",
          "[protocols][legs]") {
    // `*.ovpn` against `X.OVPN`: the Windows and macOS volumes are case-insensitive by default.
    Fake w;
    w.dirs["C:\\Program Files\\OpenVPN\\config"] = {"X.OVPN"};
    w.files["C:\\Program Files\\OpenVPN\\config\\X.OVPN"] = "client\ntls-version-min 1.2\n";
    const auto g = collect(find(plan_windows(), "win.openvpn"), w);
    REQUIRE(g.rows.size() == 1);
    CHECK(g.rows[0].find("tls-version-min|1.2") != std::string::npos);
    CHECK(g.rows[0].find("X.OVPN") == std::string::npos); // matched, and the profile's name still reaches no locator

    Fake m;
    m.dirs["/opt/homebrew/etc/openvpn"] = {"X.CONF"};
    m.files["/opt/homebrew/etc/openvpn/X.CONF"] = "client\ntls-version-min 1.2\n";
    CHECK(collect(find(plan_macos(), "mac.openvpn"), m).rows.size() == 1);

    // On Linux the same names are different names: nothing matches, and the source is simply absent.
    Fake l;
    l.dirs["/etc/openvpn"] = {"X.CONF"};
    l.files["/etc/openvpn/X.CONF"] = "client\ntls-version-min 1.2\n";
    const auto lg = collect(find(plan_linux(), "linux.openvpn"), l);
    CHECK(lg.rows.empty());
    CHECK(std::count(l.calls.begin(), l.calls.end(), "read /etc/openvpn/X.CONF") == 0);

    // An include glob folds the same way on Windows (and the listing is the only difference between hosts).
    Fake s;
    s.files["C:\\ProgramData\\ssh\\sshd_config"] = "Include sshd_config.d/*.CONF\n";
    s.dirs["C:/ProgramData/ssh/sshd_config.d"] = {"50-x.conf"}; // an include is spelled with `/` on every OS
    s.files["C:/ProgramData/ssh/sshd_config.d/50-x.conf"] = "Ciphers aes256-ctr\n";
    const auto sg = collect(find(plan_windows(), "win.sshd"), s);
    bool saw = false;
    for (const auto& row : sg.rows)
        saw |= row.find("|ciphers|aes256-ctr") != std::string::npos;
    CHECK(saw);
}

TEST_CASE("protocols legs: every include glob spends the file bound, and a huge glob pattern is refused", "[protocols][legs]") {
    // 70 includes of directories that are not there: the listings stop at the bound, not at the clock.
    Fake f;
    std::string conf = "http {\n";
    for (int i = 0; i < 70; ++i)
        conf += " include /gone/" + std::to_string(i) + "/*.conf;\n";
    f.files["/etc/nginx/nginx.conf"] = conf + "}\n";
    const auto g = collect(find(plan_linux(), "linux.nginx"), f);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::include_files);
    // the main file took one unit, so 63 listings, and the rest made no call
    CHECK(std::count_if(f.calls.begin(), f.calls.end(), [](const auto& c) { return c.starts_with("list "); }) ==
          static_cast<long>(kMaxSourceFiles - 1));

    // A pattern over kMaxGlobLeafBytes is refused before any listing (its match costs pattern x name).
    Fake h;
    h.files["/etc/nginx/nginx.conf"] = nginx_with_include("conf.d/" + std::string(kMaxGlobLeafBytes + 1, 'a') + "*.conf");
    const auto hg = collect(find(plan_linux(), "linux.nginx"), h);
    CHECK(hg.end.state() == CoverageState::partial);
    CHECK(hg.end.reason() == reason::include_unsupported);
    CHECK(std::count_if(h.calls.begin(), h.calls.end(), [](const auto& c) { return c.starts_with("list "); }) == 0);

    // At the cap exactly is still listed.
    Fake k;
    k.files["/etc/nginx/nginx.conf"] = nginx_with_include("conf.d/" + std::string(kMaxGlobLeafBytes - 1, 'a') + "*");
    (void)collect(find(plan_linux(), "linux.nginx"), k);
    CHECK(std::count_if(k.calls.begin(), k.calls.end(), [](const auto& c) { return c.starts_with("list "); }) == 1);
}

TEST_CASE("protocols legs: a UTF-8 mark is stripped, UTF-16 or binary text is refused, and XML decodes itself",
          "[protocols][legs]") {
    const auto utf16le = [](std::string_view ascii) {
        std::string s = "\xFF\xFE";
        for (const char c : ascii) {
            s += c;
            s += '\0';
        }
        return s;
    };
    // A BOM on an .ovpn: the first directive and the role (`client`, on the first line) survive it.
    Fake a;
    a.dirs["/etc/openvpn"] = {"a.conf", "b.conf"};
    a.files["/etc/openvpn/a.conf"] = "\xEF\xBB\xBF" "client\ntls-version-min 1.2\n";
    a.files["/etc/openvpn/b.conf"] = "\xEF\xBB\xBF" "tls-version-min 1.3\nserver\n";
    const auto g = collect(find(plan_linux(), "linux.openvpn"), a);
    REQUIRE(g.rows.size() == 2);
    CHECK(g.rows[0].find("|client|explicit|") != std::string::npos);
    CHECK(g.rows[0].find("|tls-version-min|1.2") != std::string::npos);
    CHECK(g.rows[1].find("|server|explicit|") != std::string::npos); // the first directive was not mangled
    CHECK(g.rows[1].find("|tls-version-min|1.3") != std::string::npos);
    CHECK(g.end.state() == CoverageState::complete);
    // The mark is skipped by view, so what follows it is still judged: a mark and then a NUL byte is binary.
    Fake bn;
    bn.files["/etc/ssh/sshd_config"] = std::string("\xEF\xBB\xBF" "Ciphers a\0b\n", 15);
    CHECK(collect(find(plan_linux(), "linux.sshd"), bn).end.reason() == reason::unsupported_encoding);

    // A UTF-16 sshd_config is not parsed: partial, no rows and no default rows.
    Fake u;
    u.files["/etc/ssh/sshd_config"] = utf16le("Ciphers aes256-ctr\n");
    const auto ug = collect(find(plan_linux(), "linux.sshd"), u);
    CHECK(ug.rows.empty());
    CHECK(ug.end.state() == CoverageState::partial);
    CHECK(ug.end.reason() == reason::unsupported_encoding);
    Fake be;
    be.files["/etc/ssh/sshd_config"] = std::string("\xFE\xFF\0C", 4);
    CHECK(collect(find(plan_linux(), "linux.sshd"), be).end.reason() == reason::unsupported_encoding);
    // ...and so is a file with a NUL byte and no mark.
    Fake n;
    n.files["/etc/ssh/sshd_config"] = std::string("Ciphers a\0b\n", 12);
    const auto ng = collect(find(plan_linux(), "linux.sshd"), n);
    CHECK(ng.rows.empty());
    CHECK(ng.end.reason() == reason::unsupported_encoding);
    // A plain file is unaffected.
    Fake p;
    p.files["/etc/ssh/sshd_config"] = "Ciphers aes256-ctr\n";
    CHECK(collect(find(plan_linux(), "linux.sshd"), p).end.state() == CoverageState::complete);

    // XML sources are exempt: libxml2 reads a UTF-16 profile (with its mark) itself.
    Fake m;
    const std::string wlan = "C:\\ProgramData\\Microsoft\\Wlansvc\\Profiles\\Interfaces";
    m.subdirs[wlan] = {"guid"};
    m.dirs[wlan + "\\guid"] = {"p.xml"};
    m.files[wlan + "\\guid\\p.xml"] = utf16le("<WLANProfile><EapMethod><Type>13</Type></EapMethod></WLANProfile>");
    const auto mg = collect(find(plan_windows(), "win.wlan"), m);
    REQUIRE(mg.rows.size() == 1);
    CHECK(mg.end.state() == CoverageState::complete);
}

namespace {
/// Whether any collected row is a default (origin `default`): a claim that a source does not set a key.
bool has_default(const Got& g) {
    return std::any_of(g.rows.begin(), g.rows.end(), [](const std::string& r) { return r.find("|default|") != std::string::npos; });
}
} // namespace

TEST_CASE("protocols legs: a source that met several reasons ends with each of them, counted, in the order it met them",
          "[protocols][legs]") {
    Fake f;
    f.files["/etc/ssh/sshd_config"] = "Include a.conf b.conf c.conf d.conf\n";
    f.files["/etc/ssh/a.conf"] = "Ciphers aes256-ctr\n";
    f.file_status["/etc/ssh/b.conf"] = ReadStatus::permission_denied;
    f.files["/etc/ssh/c.conf"] = std::string("\xFF\xFE", 2) + std::string("C\0i\0", 4); // UTF-16: not read as text
    f.file_status["/etc/ssh/d.conf"] = ReadStatus::permission_denied;
    const auto g = collect(find(plan_linux(), "linux.sshd"), f);
    CHECK(g.end.state() == CoverageState::inaccessible); // the first gap's state
    CHECK(g.end.reason() == reason::permission_denied);   // the first reason met
    CHECK(g.end.tally.reasons() == "permission_denied*2,unsupported_encoding");
}

TEST_CASE("protocols legs: a default row is claimed only for a source that was read whole", "[protocols][legs]") {
    // `broken` ends the source in `state` for `why` and must yield no default row (that part of the source may
    // set the key); `whole` is the same source fully read, and must still yield one.
    const auto check = [](std::string_view id, std::span<const SourceSpec> plan, Fake& broken, CoverageState state,
                          Reason why, Fake& whole) {
        INFO(id << ": " << why.view());
        const auto b = collect(find(plan, id), broken);
        CHECK(b.end.state() == state);
        CHECK(b.end.reason() == why);
        CHECK_FALSE(has_default(b));
        const auto w = collect(find(plan, id), whole);
        CHECK(w.end.state() == CoverageState::complete);
        CHECK(has_default(w));
    };
    const auto utf16 = [](std::string_view ascii) {
        std::string t = "\xFF\xFE";
        for (const char c : ascii) {
            t += c;
            t += '\0';
        }
        return t;
    };

    // sshd_config: a root-only drop-in the agent cannot read may set Ciphers; so may one refused as UTF-16.
    const auto sshd = [](const std::string& dropin) {
        Fake f;
        f.files["/etc/ssh/sshd_config"] = "Include /etc/ssh/sshd_config.d/*.conf\n";
        f.dirs["/etc/ssh/sshd_config.d"] = {"50-hardening.conf"};
        f.files["/etc/ssh/sshd_config.d/50-hardening.conf"] = dropin;
        return f;
    };
    Fake ssh_unreadable = sshd("Ciphers aes256-gcm@openssh.com\n");
    ssh_unreadable.file_status["/etc/ssh/sshd_config.d/50-hardening.conf"] = ReadStatus::unreadable;
    Fake ssh_whole = sshd("MACs hmac-sha2-256\n");
    check("linux.sshd", plan_linux(), ssh_unreadable, CoverageState::inaccessible, reason::unreadable, ssh_whole);
    Fake ssh_utf16 = sshd(utf16("Ciphers aes256-ctr\n"));
    check("linux.sshd", plan_linux(), ssh_utf16, CoverageState::partial, reason::unsupported_encoding, ssh_whole);

    // nginx: an include the agent cannot read may set ssl_protocols for the TLS server beside it.
    const auto nginx = [] {
        Fake f;
        f.files["/etc/nginx/nginx.conf"] = "http {\n include inc.conf;\n server { listen 443 ssl; }\n}\n";
        f.files["/etc/nginx/inc.conf"] = "# nothing\n";
        return f;
    };
    Fake nginx_broken = nginx();
    nginx_broken.file_status["/etc/nginx/inc.conf"] = ReadStatus::unreadable;
    Fake nginx_whole = nginx();
    check("linux.nginx", plan_linux(), nginx_broken, CoverageState::inaccessible, reason::unreadable, nginx_whole);

    // Apache: the same for SSLProtocol.
    const auto apache = [] {
        Fake f;
        f.files["/etc/apache2/apache2.conf"] = "Include extra.conf\n<VirtualHost *:443>\nSSLEngine on\n</VirtualHost>\n";
        f.files["/etc/apache2/extra.conf"] = "# nothing\n";
        return f;
    };
    Fake apache_broken = apache();
    apache_broken.file_status["/etc/apache2/extra.conf"] = ReadStatus::unreadable;
    Fake apache_whole = apache();
    check("linux.apache", plan_linux(), apache_broken, CoverageState::inaccessible, reason::unreadable, apache_whole);

    // openssl.cnf: an unread `.include` may set MinProtocol.
    const auto openssl = [] {
        Fake f;
        f.files["/etc/ssl/openssl.cnf"] = ".include extra.cnf\n";
        f.files["/etc/ssl/extra.cnf"] = "[x]\nfoo = bar\n";
        return f;
    };
    Fake openssl_broken = openssl();
    openssl_broken.file_status["/etc/ssl/extra.cnf"] = ReadStatus::unreadable;
    Fake openssl_whole = openssl();
    check("linux.openssl", plan_linux(), openssl_broken, CoverageState::inaccessible, reason::unreadable, openssl_whole);

    // java.security: an `include` line is not followed.
    const auto java = [](const std::string& text) {
        Fake f;
        f.subdirs["/usr/lib/jvm"] = {"jdk-17"};
        f.files["/usr/lib/jvm/jdk-17/conf/security/java.security"] = text;
        return f;
    };
    Fake java_broken = java("include more.security\n");
    Fake java_whole = java("# nothing\n");
    check("linux.java", plan_linux(), java_broken, CoverageState::partial, reason::include_unsupported, java_whole);

    // OpenVPN: a `config` line is not followed, and a line with an unterminated quote is dropped.
    const auto ovpn = [](const std::string& text) {
        Fake f;
        f.dirs["/etc/openvpn"] = {"a.conf"};
        f.files["/etc/openvpn/a.conf"] = text;
        return f;
    };
    Fake ovpn_whole = ovpn("client\nremote vpn.example.com 1194\n");
    Fake ovpn_config = ovpn("client\nconfig other.ovpn\n");
    check("linux.openvpn", plan_linux(), ovpn_config, CoverageState::partial, reason::include_unsupported, ovpn_whole);
    Fake ovpn_quote = ovpn("client\ncipher \"AES-256-GCM\n");
    check("linux.openvpn", plan_linux(), ovpn_quote, CoverageState::partial, reason::malformed_config, ovpn_whole);
}

TEST_CASE("protocols legs: a distribution's default link is named link_not_followed and gives no default row (#9495)",
          "[protocols][legs]") {
    // each case: the link ends the source with link_not_followed and says nothing by default; the control makes
    // the same entry a regular file, which is read (and then does yield a default row, so the check can fail)
    const auto linked = [](const SourceSpec& spec, Fake& broken, Fake& regular, std::string_view id) {
        INFO(id);
        const auto b = collect(spec, broken);
        CHECK(b.end.reason() == reason::link_not_followed);
        CHECK(b.end.state() != CoverageState::complete);
        CHECK_FALSE(has_default(b));
        const auto r = collect(spec, regular);
        CHECK(r.end.state() == CoverageState::complete);
        CHECK(r.end.reason() != reason::link_not_followed);
        return r;
    };

    // Debian and Ubuntu: nginx's sites-enabled holds links
    const std::string nginx_conf = "http {\n include /etc/nginx/sites-enabled/*;\n server { listen 443 ssl; }\n}\n";
    Fake nginx_link;
    nginx_link.files["/etc/nginx/nginx.conf"] = nginx_conf;
    nginx_link.dirs["/etc/nginx/sites-enabled"] = {};
    nginx_link.skipped["/etc/nginx/sites-enabled"] = {{"default", reason::link_not_followed}};
    Fake nginx_file;
    nginx_file.files["/etc/nginx/nginx.conf"] = nginx_conf;
    nginx_file.dirs["/etc/nginx/sites-enabled"] = {"default"};
    nginx_file.files["/etc/nginx/sites-enabled/default"] = "# nothing\n";
    CHECK(has_default(linked(find(plan_linux(), "linux.nginx"), nginx_link, nginx_file, "nginx sites-enabled")));

    // Debian and Ubuntu: Apache's sites-enabled holds links
    const std::string apache_conf = "IncludeOptional sites-enabled/*.conf\n<VirtualHost *:443>\nSSLEngine on\n</VirtualHost>\n";
    Fake apache_link;
    apache_link.files["/etc/apache2/apache2.conf"] = apache_conf;
    apache_link.dirs["/etc/apache2/sites-enabled"] = {};
    apache_link.skipped["/etc/apache2/sites-enabled"] = {{"000-default.conf", reason::link_not_followed}};
    Fake apache_file;
    apache_file.files["/etc/apache2/apache2.conf"] = apache_conf;
    apache_file.dirs["/etc/apache2/sites-enabled"] = {"000-default.conf"};
    apache_file.files["/etc/apache2/sites-enabled/000-default.conf"] = "# nothing\n";
    CHECK(has_default(linked(find(plan_linux(), "linux.apache"), apache_link, apache_file, "apache sites-enabled")));

    // RHEL: a crypto-policies back-end is a link into /usr/share/crypto-policies
    Fake rhel_link;
    rhel_link.file_status["/etc/crypto-policies/back-ends/opensslcnf.config"] = ReadStatus::link;
    Fake rhel_file;
    rhel_file.files["/etc/crypto-policies/back-ends/opensslcnf.config"] = "MinProtocol = TLSv1.2\n";
    (void)linked(find(plan_linux(), "linux.crypto_policies"), rhel_link, rhel_file, "crypto-policies back-end");

    // a JDK's conf directory is a link on a packaged JDK
    const auto jdk = [](const std::string& text, bool link) {
        Fake f;
        f.subdirs["/usr/lib/jvm"] = {"jdk-17"};
        if (link)
            f.file_status["/usr/lib/jvm/jdk-17/conf/security/java.security"] = ReadStatus::link;
        else
            f.files["/usr/lib/jvm/jdk-17/conf/security/java.security"] = text;
        return f;
    };
    Fake jdk_link = jdk({}, true);
    Fake jdk_file = jdk("# nothing\n", false);
    CHECK(has_default(linked(find(plan_linux(), "linux.java"), jdk_link, jdk_file, "jdk conf")));
}

TEST_CASE("protocols legs: the crypto-policies java back-end is a fragment and gets no default row", "[protocols][legs]") {
    Fake f;
    f.files["/etc/crypto-policies/back-ends/java.config"] = "jdk.certpath.disabledAlgorithms=MD2\n";
    const auto g = collect(find(plan_linux(), "linux.crypto_policies"), f);
    REQUIRE(g.rows.size() == 1);
    CHECK(g.rows[0].find("|jdk.certpath.disabledalgorithms|MD2") != std::string::npos);
    CHECK(g.rows[0].find("|default|") == std::string::npos);
}

TEST_CASE("protocols legs: a NetworkManager keyfile or an OpenVPN profile named after a person reaches no locator",
          "[protocols][legs]") {
    const std::string nm_dir = "/etc/NetworkManager/system-connections";
    Fake n;
    n.dirs[nm_dir] = {"Zed-CorpWifi-Alice.nmconnection", "Alice Home VPN.nmconnection", "Bob.nmconnection"};
    for (const auto& name : n.dirs[nm_dir])
        n.files[nm_dir + "/" + name] = "[802-1x]\neap=tls\nca-cert=/etc/ssl/ca.pem\nclient-cert=/etc/ssl/client.pem\n";
    const auto g = collect(find(plan_linux(), "linux.networkmanager"), n);
    // byte order of the file names: "Alice Home VPN" #1, "Bob" #2, "Zed-CorpWifi-Alice" #3; each profile gives the
    // eap setting, the CA reference and the certificate reference, all under the directory-plus-ordinal locator
    REQUIRE(g.rows.size() == 9);
    for (std::size_t profile = 0; profile < 3; ++profile)
        for (std::size_t k = 0; k < 3; ++k)
            CHECK(g.rows[profile * 3 + k].find("|" + nm_dir + "/#" + std::to_string(profile + 1) + "|") != std::string::npos);
    CHECK(g.rows[1].starts_with("binding|")); // the CA
    CHECK(g.rows[2].starts_with("binding|")); // the certificate
    for (const auto& row : g.rows)
        for (const auto* name : {"Alice", "Bob", "CorpWifi", "Zed", "Home VPN", ".nmconnection"})
            CHECK(row.find(name) == std::string::npos);

    // OpenVPN: the line number follows the ordinal, a relative ca still resolves against the real directory,
    // and the ordinal counts per directory.
    Fake o;
    o.dirs["/etc/openvpn"] = {"alice-home.conf", "work.conf"};
    o.dirs["/etc/openvpn/client"] = {"bob.conf"};
    o.files["/etc/openvpn/alice-home.conf"] = "client\nca ca.pem\ncert alice-client.pem\ntls-version-min 1.2\n";
    o.files["/etc/openvpn/work.conf"] = "client\ntls-version-min 1.3\n";
    o.files["/etc/openvpn/client/bob.conf"] = "client\ntls-version-min 1.2\n";
    const auto h = collect(find(plan_linux(), "linux.openvpn"), o);
    REQUIRE(h.rows.size() == 5);
    CHECK(h.rows[0].find("|/etc/openvpn/#1:2|") != std::string::npos); // the ca binding, line 2
    CHECK(h.rows[0].find("|/etc/openvpn/ca.pem|") != std::string::npos);
    CHECK(h.rows[1].find("|/etc/openvpn/#1:3|") != std::string::npos); // the certificate binding, line 3
    CHECK(h.rows[1].find("|/etc/openvpn/alice-client.pem|") != std::string::npos);
    CHECK(h.rows[2].find("|/etc/openvpn/#1:4|") != std::string::npos);
    CHECK(h.rows[3].find("|/etc/openvpn/#2:2|") != std::string::npos);
    CHECK(h.rows[4].find("|/etc/openvpn/client/#1:2|") != std::string::npos);
    // a CERTIFICATE'S own name is in its binding's `ref` (it is a path the config names); the PROFILE's name is in no
    // locator and no other field
    for (const auto& row : h.rows)
        for (const auto* name : {"work", "bob", "alice-home", ".conf"})
            CHECK(row.find(name) == std::string::npos);

    // Windows keeps its separator and macOS its alias.
    Fake w;
    w.dirs["C:\\Program Files\\OpenVPN\\config"] = {"Carol Laptop.ovpn"};
    w.files["C:\\Program Files\\OpenVPN\\config\\Carol Laptop.ovpn"] = "client\ntls-version-min 1.2\n";
    const auto wg = collect(find(plan_windows(), "win.openvpn"), w);
    REQUIRE(wg.rows.size() == 1);
    CHECK(wg.rows[0].find("|C:\\Program Files\\OpenVPN\\config\\#1:2|") != std::string::npos);
    CHECK(wg.rows[0].find("Carol") == std::string::npos);
    Fake m;
    m.dirs["/opt/homebrew/etc/openvpn"] = {"dave.conf"};
    m.files["/opt/homebrew/etc/openvpn/dave.conf"] = "client\ntls-version-min 1.2\n";
    const auto mg = collect(find(plan_macos(), "mac.openvpn"), m);
    REQUIRE(mg.rows.size() == 1);
    CHECK(mg.rows[0].find("|/opt/homebrew/etc/openvpn/#1:2|") != std::string::npos);

    // Every other source keeps the file path as its locator.
    Fake s;
    s.files["/etc/ssh/sshd_config"] = "Ciphers aes256-ctr\n";
    CHECK(collect(find(plan_linux(), "linux.sshd"), s).rows[0].find("|/etc/ssh/sshd_config:1|") != std::string::npos);
}

TEST_CASE("protocols legs: a parser that ends its source at a state bound stops the whole source, coverage partial",
          "[protocols][legs]") {
    Fake f;
    std::string deep;
    for (std::size_t i = 0; i <= kMaxBlockDepth; ++i)
        deep += "location /a {\n";
    f.files["/etc/nginx/nginx.conf"] = "http { include big.conf; ssl_protocols TLSv1.3; }\n";
    f.files["/etc/nginx/big.conf"] = deep;
    const auto g = collect(find(plan_linux(), "linux.nginx"), f);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::config_over_parse_bound);
    CHECK_FALSE(g.end.interrupted);
    CHECK(g.rows.empty()); // the line after the include was never read, and no default row was claimed
}

TEST_CASE("protocols legs: an nginx include with a statement over the word bound leaves the rest of the source read",
          "[protocols][legs]") {
    Fake f;
    std::string words = "ssl_protocols";
    for (int i = 0; i < 2000; ++i)
        words += " TLSv1.2";
    f.files["/etc/nginx/nginx.conf"] = "http { include big.conf; ssl_protocols TLSv1.3; }\n";
    f.files["/etc/nginx/big.conf"] = words + ";\n";
    const auto g = collect(find(plan_linux(), "linux.nginx"), f);
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::config_over_parse_bound);
    CHECK_FALSE(g.end.interrupted);
    REQUIRE(g.rows.size() == 1);
    CHECK(g.rows[0].ends_with("|http|ssl_protocols|TLSv1.3"));
}

TEST_CASE("protocols legs: WinRM is unsupported with its closed reason and makes no boundary call", "[protocols][legs]") {
    Fake f;
    f.regs["SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WSMAN\\Listener"] = reg_children({child("*+HTTP")});
    const auto g = collect(find(plan_windows(), "win.winrm"), f);
    CHECK(g.end.state() == CoverageState::unsupported);
    CHECK(g.end.reason() == reason::winrm_listener_format);
    CHECK(g.rows.empty());
    CHECK(f.calls.empty()); // nothing is read for a layout nobody has seen
    CHECK(find(plan_windows(), "win.winrm").source_kind == "unsupported");
}

TEST_CASE("protocols legs: glob_match treats a `[` with no closing `]` as a literal character", "[protocols][legs]") {
    CHECK(glob_match("a[b", "a[b"));
    CHECK_FALSE(glob_match("a[b", "ab"));
    CHECK(glob_match("[abc", "[abc"));
    CHECK_FALSE(glob_match("[abc", "x"));
    CHECK(glob_match("*[x", "foo[x"));
    CHECK(glob_match("[ab]c", "bc")); // a balanced set is still a set
    CHECK_FALSE(glob_match("[ab]c", "[ab]c"));
}

TEST_CASE("protocols legs: a private-key directive is never followed and a dot-dot path is never handed to a reader",
          "[protocols][legs]") {
    Fake f;
    f.files["/etc/nginx/nginx.conf"] =
        "http {\n server {\n listen 443 ssl;\n ssl_certificate /etc/ssl/a.pem;\n ssl_certificate_key /etc/ssl/private/a.key;\n"
        " include ../../shadow;\n include /etc/nginx/../shadow;\n"
        " include ../shadow.d/*.conf;\n include /etc/../x/*;\n }\n}\n"; // the last two are globs: the listing guard
    f.dirs["/etc/shadow.d"] = {"a.conf"};                                  // would list them if the guard were missing
    f.files["/etc/shadow.d/a.conf"] = "http { ssl_protocols TLSv1; }\n";
    const auto g = collect(find(plan_linux(), "linux.nginx"), f);
    for (const auto& c : f.calls) {
        CHECK(c.find(".key") == std::string::npos);
        CHECK(c.find("..") == std::string::npos);
        CHECK(c.find("a.pem") == std::string::npos); // the certificate is a reference: the leg never reads it
    }
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::include_path_refused);
    CHECK(std::count_if(f.calls.begin(), f.calls.end(), [](const auto& c) { return c.starts_with("read "); }) == 1);
    CHECK(std::count_if(f.calls.begin(), f.calls.end(), [](const auto& c) { return c.starts_with("list "); }) == 0);
    CHECK(f.calls == std::vector<std::string>{"read /etc/nginx/nginx.conf"});

    // a glob whose directory alone holds the `..`: refused at the listing guard, the only thing that sees it
    Fake only_glob;
    only_glob.files["/etc/nginx/nginx.conf"] = "http { include ../shadow.d/*.conf; }\n";
    only_glob.dirs["/etc/shadow.d"] = {"a.conf"};
    const auto h = collect(find(plan_linux(), "linux.nginx"), only_glob);
    CHECK(only_glob.calls == std::vector<std::string>{"read /etc/nginx/nginx.conf"});
    CHECK(h.end.state() == CoverageState::partial);
    CHECK(h.end.reason() == reason::include_path_refused);

    Fake s;
    s.files["/etc/ssh/sshd_config"] = "HostKey /etc/ssh/ssh_host_ed25519_key\nInclude ../x.conf\n";
    collect(find(plan_linux(), "linux.sshd"), s);
    CHECK(s.calls == std::vector<std::string>{"read /etc/ssh/sshd_config"});
    CHECK(has_dotdot_component("/a/../b"));
    CHECK(has_dotdot_component("..\\x"));
    CHECK_FALSE(has_dotdot_component("/a/b..c/d"));
}

TEST_CASE("protocols legs: an include that names a secret store is refused before any call, on every component",
          "[protocols][legs]") {
    Fake f;
    f.files["/etc/nginx/nginx.conf"] =
        "http {\n include /etc/ipsec.secrets;\n include /etc/nginx/server.key;\n include /etc/ssl/private/x.conf;\n"
        " include /etc/swanctl/private/x.conf;\n include /etc/ssl/private/*.conf;\n include /etc/ssl/private/sub/y.conf;\n"
        " include /etc/swanctl/private/*;\n include keys.key/y.conf;\n}\n";
    auto g = collect(find(plan_linux(), "linux.nginx"), f);
    CHECK(f.calls == std::vector<std::string>{"read /etc/nginx/nginx.conf"}); // no read, no listing, no typing
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::include_path_refused);

    // The other spellings of a key store: RHEL's and Libreswan's private directories, the swanctl key
    // directories, a host key and a privkey PEM leaf (each a different layout of the same kind of file).
    for (const char* secret : {"/etc/pki/tls/private/x.pem", "/etc/ipsec.d/private/x", "/etc/swanctl/rsa/x.pem",
                               "/etc/swanctl/ecdsa/x.pem", "/etc/swanctl/bliss/x.pem", "/etc/swanctl/pkcs8/x.pem",
                               "/etc/swanctl/pkcs12/x.p12", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_rsa_key",
                               "/etc/letsencrypt/live/x/privkey.pem", "/etc/letsencrypt/archive/x/privkey3.pem"})
        CHECK(names_secret(secret, false));
    // their look-alikes, and the public halves, are not
    for (const char* plain : {"/etc/ssh/ssh_host_ed25519_key.pub", "/etc/ssh/ssh_host_rsa_key-cert.pub",
                              "/etc/letsencrypt/live/x/fullchain.pem", "/etc/letsencrypt/live/x/privkey.txt",
                              "/etc/swanctl/x509/rsa.pem", "/etc/swanctl/rsa2/x", "/etc/pki/tls/certs/x.pem",
                              "/etc/ipsec.d/certs/x.pem", "/etc/privkey/x.conf", "/etc/ssh/ssh_host_notes"})
        CHECK_FALSE(names_secret(plain, false));
    CHECK(names_secret("/etc/PKI/TLS/Private/x", true));
    CHECK_FALSE(names_secret("/etc/pki/tls/Private/x", false));

    // a key-file extension is a secret store wherever it sits, each also in upper case on a case-folded volume; a
    // certificate file beside it is still read
    for (const char* ext : {".p12", ".pfx", ".pkcs12", ".p8", ".jks", ".keystore"}) {
        const std::string lower = std::string("/etc/app/server") + ext;
        std::string upper = lower;
        std::ranges::transform(upper, upper.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
        CHECK(names_secret(lower, false));
        CHECK(names_secret(lower, true));
        CHECK(names_secret(upper, true));
        CHECK_FALSE(names_secret(upper, false)); // a case-sensitive volume: another name
    }
    CHECK_FALSE(names_secret("/etc/app/server.pem", true));
    CHECK_FALSE(names_secret("/etc/app/server.crt", false));
    CHECK_FALSE(names_secret("/etc/app/server.p12.pem", false)); // the extension is the last dot of the component
    CHECK_FALSE(names_secret("/etc/app/keystore", false));       // a name with no extension

    // the plan's own paths and look-alikes are not refused
    CHECK_FALSE(names_secret("/etc/ssl/openssl.cnf", false));
    CHECK_FALSE(names_secret("/etc/ssl/privateer/x", false));
    CHECK_FALSE(names_secret("/etc/ssh/ssh_config.d/key.conf", false));
    CHECK_FALSE(names_secret("/etc/swanctl/conf.d/private.conf", false));
    CHECK_FALSE(names_secret("/etc/ssl/Private/x", false)); // a case-sensitive volume: another directory
    CHECK(names_secret("/etc/ssl/Private/x", true));

    // Windows ignores a component's trailing dots and spaces; elsewhere they are part of the name
    for (const char* spelled : {"C:\\app\\x.key.", "C:\\app\\x.key ", "C:\\ssl\\private.\\x.pem", "C:\\ssl \\private\\x.pem",
                                "C:\\ssh\\ssh_host_rsa_key. ."}) {
        INFO(spelled);
        CHECK(path_refused(spelled, false, true));
        CHECK_FALSE(path_refused(spelled, false, false));
    }
    CHECK_FALSE(path_refused("C:\\app\\x.pem.", false, true));

    // macOS: the /private/etc form, the Homebrew prefix and a case-folded spelling; each include on its own,
    // so that every one is proved refused (and none merely dropped as unsupported)
    for (const char* inc : {"/private/etc/ssl/private/a.conf", "/opt/homebrew/etc/swanctl/private/b.conf",
                            "/etc/SSL/Private/c.conf", "/etc/swanctl/PRIVATE/d.conf", "/etc/ssh/IPSEC.SECRETS"}) {
        Fake m;
        m.files["/private/etc/ssh/sshd_config"] = std::string("Include ") + inc + "\n";
        const auto h = collect(find(plan_macos(), "mac.sshd"), m);
        INFO(inc);
        CHECK(m.calls == std::vector<std::string>{"read /private/etc/ssh/sshd_config"});
        CHECK(h.end.state() == CoverageState::partial);
        CHECK(h.end.reason() == reason::include_path_refused);
    }

    // The other key-store spellings, each through the leg: refused before any call.
    for (const char* inc : {"/etc/pki/tls/private/a.pem", "/etc/ipsec.d/private/b.pem", "/etc/swanctl/rsa/c.pem",
                            "/etc/ssh/ssh_host_ed25519_key", "/etc/letsencrypt/live/x/privkey.pem"}) {
        Fake o;
        o.files["/etc/ssh/sshd_config"] = std::string("Include ") + inc + "\n";
        const auto h = collect(find(plan_linux(), "linux.sshd"), o);
        INFO(inc);
        CHECK(o.calls == std::vector<std::string>{"read /etc/ssh/sshd_config"});
        CHECK(h.end.state() == CoverageState::partial);
        CHECK(h.end.reason() == reason::include_path_refused);
    }

    // Windows: case-insensitive, both separators
    for (const char* inc : {"D:\\keys\\ipsec.SECRETS", "D:/Swanctl/Private/x.conf", "D:/x/SSL/PRIVATE/y.conf", "D:/k/host.KEY"}) {
        Fake w;
        w.files["C:\\ProgramData\\ssh\\sshd_config"] = std::string("Include ") + inc + "\n";
        const auto h = collect(find(plan_windows(), "win.sshd"), w);
        INFO(inc);
        CHECK(w.calls == std::vector<std::string>{"read C:\\ProgramData\\ssh\\sshd_config"});
        CHECK(h.end.state() == CoverageState::partial);
        CHECK(h.end.reason() == reason::include_path_refused);
    }
}

TEST_CASE("protocols legs: a Windows path that is UNC, rooted with no drive or drive-relative is a refused path", "[protocols][legs]") {
    for (const char* path : {"\\\\srv\\share\\x.conf", "//srv/share/x.conf", "\\\\?\\C:\\x.conf", "\\\\.\\C:\\x.conf", "\\ProgramData\\x.conf",
                            "/x.conf", "C:x.conf", "c:", "Z:dir\\x.conf"}) {
        INFO(path);
        CHECK(names_windows_unrooted(path));
        CHECK(path_refused(path, false, true));
        CHECK_FALSE(path_refused(path, false, false)); // POSIX and macOS spellings are judged by their own rules
    }
    for (const char* path : {"C:\\ProgramData\\ssh\\x.conf", "d:/keys/x.conf", "C:/", "x.conf", "conf.d\\x.conf", "", "1:x"}) {
        INFO(path);
        CHECK_FALSE(names_windows_unrooted(path));
    }
    // through the leg: an include of each spelling ends the source as include_path_refused, with no read or listing
    for (const char* inc : {"\\\\srv\\share\\x.conf", "//srv/share/*.conf", "/ProgramData/ssh/x.conf"}) { // (a drive-relative include is include_unsupported before it is a path)
        Fake f;
        f.files["C:\\ProgramData\\ssh\\sshd_config"] = std::string("Include ") + inc + "\n";
        const auto g = collect(find(plan_windows(), "win.sshd"), f);
        INFO(inc);
        CHECK(f.calls == std::vector<std::string>{"read C:\\ProgramData\\ssh\\sshd_config"});
        CHECK(g.end.state() == CoverageState::partial);
        CHECK(g.end.reason() == reason::include_path_refused);
    }
}

TEST_CASE("protocols legs: a Windows include may not name a data stream, and a name past the drive prefix is read as a file",
          "[protocols][legs]") {
    CHECK(names_stream("C:/ProgramData/ssh/x.conf:s"));
    CHECK(names_stream("C:\\ProgramData\\ssh\\x.conf:s:$DATA"));
    CHECK(names_stream("C:/dir:s/x.conf"));
    CHECK(names_stream("/x:y"));
    CHECK_FALSE(names_stream("C:/ProgramData/ssh/x.conf"));
    CHECK_FALSE(names_stream("C:"));
    CHECK_FALSE(names_stream("/etc/ssh/x.conf"));

    Fake f;
    f.files["C:\\ProgramData\\ssh\\sshd_config"] =
        "Include C:/ProgramData/ssh/x.conf:s\nInclude C:/ProgramData/ssh/d:s/*.conf\n";
    auto g = collect(find(plan_windows(), "win.sshd"), f);
    CHECK(f.calls == std::vector<std::string>{"read C:\\ProgramData\\ssh\\sshd_config"}); // no read, no listing
    CHECK(g.end.state() == CoverageState::partial);
    CHECK(g.end.reason() == reason::include_path_refused);

    // the same include without the stream is read at its path
    Fake ok;
    ok.files["C:\\ProgramData\\ssh\\sshd_config"] = "Include C:/ProgramData/ssh/x.conf\n";
    ok.files["C:/ProgramData/ssh/x.conf"] = "Ciphers a\n";
    g = collect(find(plan_windows(), "win.sshd"), ok);
    CHECK(g.end.state() == CoverageState::complete);
    CHECK(ok.calls.back() == "read C:/ProgramData/ssh/x.conf");
    CHECK(std::any_of(g.rows.begin(), g.rows.end(), [](const auto& r) { return r.find("|ciphers|a") != std::string::npos; }));

    // POSIX names may hold a colon: only a Windows source refuses it
    Fake p;
    p.files["/etc/ssh/sshd_config"] = "Include /etc/ssh/a:b.conf\n";
    p.files["/etc/ssh/a:b.conf"] = "Ciphers a\n";
    g = collect(find(plan_linux(), "linux.sshd"), p);
    CHECK(g.end.state() == CoverageState::complete);
    CHECK(std::any_of(g.rows.begin(), g.rows.end(), [](const auto& r) { return r.find("|ciphers|a") != std::string::npos; }));
}

TEST_CASE("protocols legs: include matches of an uncut listing are read in byte order and rows are in the same order on every run",
          "[protocols][legs]") {
    Fake f;
    f.files["/etc/ssh/sshd_config"] = "Include sshd_config.d/*.conf\n";
    f.dirs["/etc/ssh/sshd_config.d"] = {"60-b.conf", "10-a.conf", "50-c.conf", "README", ".hidden.conf"};
    f.files["/etc/ssh/sshd_config.d/10-a.conf"] = "Ciphers a\n";
    f.files["/etc/ssh/sshd_config.d/50-c.conf"] = "MACs c\n";
    f.files["/etc/ssh/sshd_config.d/60-b.conf"] = "KexAlgorithms b\n";
    const auto& s = find(plan_linux(), "linux.sshd");
    const auto first = collect(s, f);
    const auto second = collect(s, f);
    CHECK(first.rows == second.rows);
    REQUIRE(first.rows.size() == 3);
    CHECK(first.rows[0].find("|ciphers|a") != std::string::npos);
    CHECK(first.rows[1].find("|macs|c") != std::string::npos);
    CHECK(first.rows[2].find("|kexalgorithms|b") != std::string::npos);
    std::vector<std::string> reads;
    for (const auto& c : f.calls)
        if (c.starts_with("read /etc/ssh/sshd_config.d"))
            reads.push_back(c);
    CHECK(std::is_sorted(reads.begin(), reads.begin() + 3));
    CHECK(std::count(reads.begin(), reads.end(), "read /etc/ssh/sshd_config.d/README") == 0); // not matched
}

TEST_CASE("protocols legs: a sink that returns false, or a clock that has run out, means no further boundary call",
          "[protocols][legs]") {
    Fake f;
    f.files["/etc/openvpn/a.conf"] = "tls-version-min 1.2\ncipher AES\n";
    f.files["/etc/openvpn/b.conf"] = "tls-version-min 1.2\n";
    f.dirs["/etc/openvpn"] = {"a.conf", "b.conf"};
    const auto& s = find(plan_linux(), "linux.openvpn");
    const auto g = collect(s, f, 1);
    CHECK(g.end.interrupted);
    CHECK(g.rows.size() == 1);
    CHECK(std::count(f.calls.begin(), f.calls.end(), "read /etc/openvpn/b.conf") == 0);

    Fake t;
    t.files["/etc/ssh/sshd_config"] = "Ciphers a\n";
    t.out_of_time_after = 0; // out of time before the first call
    const auto h = collect(find(plan_linux(), "linux.sshd"), t);
    CHECK(h.end.interrupted);
    CHECK(t.calls.empty());

    Fake u;
    u.files["/etc/ssh/sshd_config"] = "Include a.conf b.conf c.conf\n";
    u.files["/etc/ssh/a.conf"] = "Ciphers a\n";
    u.out_of_time_after = 2; // the main read and one include
    const auto k = collect(find(plan_linux(), "linux.sshd"), u);
    CHECK(k.end.interrupted);
    CHECK(u.calls.size() == 2);
}

TEST_CASE("protocols legs: a clock that has run out makes no listing call and no registry call, and a wildcard past the file bound is cut",
          "[protocols][legs]") {
    // Before a listing: an include glob after the main read, and a plan whose first call is a listing.
    Fake g;
    g.files["/etc/nginx/nginx.conf"] = nginx_with_include("conf.d/*.conf");
    g.dirs["/etc/nginx/conf.d"] = {"a.conf"};
    g.out_of_time_after = 1; // the main read only
    const auto a = collect(find(plan_linux(), "linux.nginx"), g);
    CHECK(a.end.interrupted);
    CHECK(g.calls == std::vector<std::string>{"read /etc/nginx/nginx.conf"});
    Fake l;
    l.dirs["/etc/openvpn"] = {"a.conf"};
    l.out_of_time_after = 0;
    CHECK(collect(find(plan_linux(), "linux.openvpn"), l).end.interrupted);
    CHECK(l.calls.empty());

    // Before a registry call: none made at the start, and none after the first.
    Fake r0;
    r0.out_of_time_after = 0;
    CHECK(collect(find(plan_windows(), "win.rdp"), r0).end.interrupted);
    CHECK(r0.calls.empty());
    Fake r1;
    r1.out_of_time_after = 1;
    const auto p = collect(find(plan_windows(), "win.schannel.protocols"), r1);
    CHECK(p.end.interrupted);
    CHECK(r1.calls.size() == 1);

    // IIS between its file read and its registry calls: the file was read, no registry call follows.
    Fake iis;
    iis.files["C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config"] =
        "<configuration><system.applicationHost><sites/></system.applicationHost></configuration>";
    iis.out_of_time_after = 1;
    const auto i = collect(find(plan_windows(), "win.iis"), iis);
    CHECK(i.end.interrupted);
    CHECK(iis.calls == std::vector<std::string>{"read C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config"});

    // A wildcard that expands to 65 candidates is cut at the file bound, with its reason, before any read.
    Fake w;
    for (int n = 0; n < 65; ++n) {
        char name[16];
        std::snprintf(name, sizeof name, "c%02d.conf", n);
        w.dirs["/etc/openvpn"].push_back(name);
        w.files[std::string("/etc/openvpn/") + name] = "tls-version-min 1.2\n";
    }
    const auto c = collect(find(plan_linux(), "linux.openvpn"), w);
    CHECK(c.end.state() == CoverageState::partial);
    CHECK(c.end.reason() == reason::include_files);
    CHECK(std::count_if(w.calls.begin(), w.calls.end(), [](const auto& call) { return call.starts_with("read "); }) ==
          static_cast<long>(kMaxSourceFiles));
}

TEST_CASE("protocols legs: 64 files of maximal allow-listed lines hold one buffer at a time and no row list",
          "[protocols][legs]") {
    Fake f;
    std::string big;
    while (big.size() < 14 * 1024) // 64 files stay under kMaxSourceRows
        big += "tls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384\n";
    for (int i = 0; i < 64; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "f%02d.conf", i);
        f.dirs["/etc/openvpn"].push_back(name);
        f.files[std::string("/etc/openvpn/") + name] = big;
    }
    const auto g = collect(find(plan_linux(), "linux.openvpn"), f);
    CHECK(g.end.state() == CoverageState::complete);
    CHECK(g.end.peak_buffer_bytes == big.size()); // one buffer, never two
    CHECK(g.rows.size() > 64 * 250); // every line of every file was a row
    // rows were delivered before the next file was read: between two reads there is always a row
    bool row_since_read = true;
    for (const char e : f.events) {
        if (e == 'R') {
            CHECK(row_since_read);
            row_since_read = false;
        } else {
            row_since_read = true;
        }
    }

    // nested includes: one buffer per level, at most four
    Fake n;
    std::string pad(50 * 1024, '#');
    n.files["/etc/nginx/nginx.conf"] = "# " + pad + "\ninclude n1.conf;\n";
    for (int i = 1; i <= 3; ++i)
        n.files["/etc/nginx/n" + std::to_string(i) + ".conf"] = "# " + pad + "\ninclude n" + std::to_string(i + 1) + ".conf;\n";
    n.files["/etc/nginx/n4.conf"] = "# " + pad + "\nhttp { ssl_protocols TLSv1; }\n";
    const auto h = collect(find(plan_linux(), "linux.nginx"), n);
    CHECK(h.end.state() == CoverageState::complete);
    CHECK(h.end.peak_buffer_bytes <= 5 * (pad.size() + 64));
    CHECK(h.end.peak_buffer_bytes >= 4 * pad.size());
}

TEST_CASE("protocols legs: macOS reads a config-named path under /etc, /var or /tmp at its /private form",
          "[protocols][legs]") {
    CHECK(macos_private_alias("/etc/ssl/extra.cnf") == "/private/etc/ssl/extra.cnf");
    CHECK(macos_private_alias("/var/db/x") == "/private/var/db/x");
    CHECK(macos_private_alias("/tmp") == "/private/tmp");
    CHECK(macos_private_alias("/etc") == "/private/etc");
    CHECK(macos_private_alias("/etc2/x") == "/etc2/x");
    CHECK(macos_private_alias("/opt/homebrew/etc/x") == "/opt/homebrew/etc/x");
    CHECK(macos_private_alias("/private/etc/x") == "/private/etc/x");
    // a case-insensitive volume resolves the link in any case: the first component is folded to its real spelling
    CHECK(macos_private_alias("/Etc/ssl/extra.cnf") == "/private/etc/ssl/extra.cnf");
    CHECK(macos_private_alias("/VAR/db/x") == "/private/var/db/x");
    CHECK(macos_private_alias("/TMP") == "/private/tmp");
    CHECK(macos_private_alias("/ETC2/x") == "/ETC2/x");
    CHECK(macos_private_alias("/Opt/Etc/x") == "/Opt/Etc/x"); // only the first component
    CHECK(macos_private_alias("/e") == "/e");
    CHECK(macos_private_alias("").empty());

    Fake f;
    f.files["/private/etc/ssl/openssl.cnf"] =
        "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\n.include /etc/ssl/extra.cnf\n";
    f.files["/private/etc/ssl/extra.cnf"] = "MinProtocol = TLSv1.2\n";
    const auto g = collect(find(plan_macos(), "mac.openssl"), f);
    REQUIRE(g.rows.size() == 1);
    CHECK(g.rows[0].find("/private/etc/ssl/extra.cnf:1") != std::string::npos);
    CHECK(std::count(f.calls.begin(), f.calls.end(), "read /etc/ssl/extra.cnf") == 0);
}

TEST_CASE("protocols legs: stock macOS ssh configs are read at the /private form and end at the crypto.conf link",
          "[protocols][legs]") {
    // The files macOS ships (measured on one macOS 27 host): the main file includes /etc/ssh/<kind>_config.d/*, whose
    // 100-macos.conf includes /etc/ssh/crypto.conf, and crypto.conf is itself a link to crypto/apple.conf.
    struct Stock {
        const char* id;
        const char* kind;
        const char* dropin;
    };
    const Stock stock[] = {
        {"mac.sshd", "sshd", "UsePAM yes\nAcceptEnv LANG LC_*\nInclude /etc/ssh/crypto.conf\n"},
        {"mac.ssh", "ssh", "Host *\n  SendEnv LANG LC_*\n  Include /etc/ssh/crypto.conf\n"},
    };
    for (const auto& s : stock) {
        const std::string kind = s.kind;
        const std::string main = "/private/etc/ssh/" + kind + "_config";
        const std::string dir = main + ".d";
        const std::string dropin = dir + "/100-macos.conf";
        const auto make = [&](bool crypto_is_link) {
            Fake f;
            // /etc is a link, so every spelling under it answers `link`: only the /private form is a real file
            f.file_status["/etc/ssh/" + kind + "_config"] = ReadStatus::link;
            f.file_status["/etc/ssh/" + kind + "_config.d/100-macos.conf"] = ReadStatus::link;
            f.file_status["/etc/ssh/crypto.conf"] = ReadStatus::link;
            f.dir_status["/etc/ssh/" + kind + "_config.d"] = ReadStatus::link;
            f.files[main] = "Include /etc/ssh/" + kind + "_config.d/*\n";
            f.dirs[dir] = {"100-macos.conf"};
            f.files[dropin] = s.dropin;
            if (crypto_is_link)
                f.file_status["/private/etc/ssh/crypto.conf"] = ReadStatus::link;
            else
                f.files["/private/etc/ssh/crypto.conf"] =
                    "Ciphers aes128-gcm@openssh.com\nKexAlgorithms ecdh-sha2-nistp256\nMACs hmac-sha2-256\n";
            return f;
        };
        INFO(s.id);

        // The link inside the tree is named and never followed: the source ends inaccessible with no row (an
        // incomplete source states no default), and the listing and every read were made at the /private form.
        auto linked = make(true);
        const auto g = collect(find(plan_macos(), s.id), linked);
        CHECK(g.end.state() == CoverageState::inaccessible);
        CHECK(g.end.reason() == reason::link_not_followed);
        CHECK(g.rows.empty());
        CHECK(linked.calls == std::vector<std::string>{"read " + main, "list " + dir, "read " + dropin,
                                                       "read /private/etc/ssh/crypto.conf"});

        // The control: crypto.conf as a regular file is read, so the source is complete and carries its three
        // keys (this fails if any /etc spelling were read, since each of them answers `link`).
        auto plain = make(false);
        const auto h = collect(find(plan_macos(), s.id), plain);
        CHECK(h.end.state() == CoverageState::complete);
        for (const std::string key : {"|ciphers|", "|kexalgorithms|", "|macs|"}) {
            INFO(key);
            CHECK(std::any_of(h.rows.begin(), h.rows.end(), [&](const std::string& row) {
                return row.find(key) != std::string::npos && row.find("/private/etc/ssh/crypto.conf:") != std::string::npos;
            }));
        }
        CHECK(plain.calls.size() == 4);
    }
}

TEST_CASE("protocols legs: mac.profiles is unsupported and makes no call, and the managed preferences are unsupported too",
          "[protocols][legs]") {
    Fake f;
    const auto g = collect(find(plan_macos(), "mac.profiles"), f);
    CHECK(g.end.state() == CoverageState::unsupported);
    CHECK(g.end.reason() == reason::profiles_not_readable);
    CHECK(find(plan_macos(), "mac.profiles").source_kind == "unsupported");
    CHECK_FALSE(g.end.interrupted);
    CHECK(g.rows.empty());
    CHECK(f.calls.empty()); // no runner exists: the source never touches a boundary

    // Managed preferences are binary property lists as an MDM writes them, and nothing here reads one: the source
    // is unsupported with its closed reason and no file of the directory is listed or opened.
    Fake m;
    m.dirs["/Library/Managed Preferences"] = {"com.example.plist"};
    m.files["/Library/Managed Preferences/com.example.plist"] = "bplist00\x01\x02";
    const auto h = collect(find(plan_macos(), "mac.managed_prefs"), m);
    CHECK(h.end.state() == CoverageState::unsupported);
    CHECK(h.end.reason() == reason::binary_plist_unsupported);
    CHECK(h.rows.empty());
    CHECK(m.calls.empty());
    CHECK(find(plan_macos(), "mac.managed_prefs").source_kind == "unsupported");
}

TEST_CASE("protocols legs: a parser that throws propagates out of the file read, and the text is wiped",
          "[protocols][legs][wipe]") {
    yuzu::test::WipeProbe probe;
    Fake f;
    f.files["/etc/gnutls/config"] = "[priorities]\nSYSTEM=NORMAL\n";
    auto spec = detail::file_source("t.throws", Family::tls, "t", {"/etc/gnutls/config"},
                                    [](Src&, const std::string&, std::string_view) -> bool {
                                        throw std::runtime_error("a parser threw");
                                    });
    CHECK_THROWS_AS(collect(spec, f), std::runtime_error);
    CHECK(f.calls == std::vector<std::string>{"read /etc/gnutls/config"});
    REQUIRE(f.text_blocks.size() == 1);
    CHECK(yuzu::test::WipeProbe::wiped_once(f.text_blocks[0], 27));
}

TEST_CASE("protocols legs: a file with a byte-order mark is parsed from its fourth byte, by view, and the one block is wiped when the parser throws",
          "[protocols][legs][wipe]") {
    yuzu::test::WipeProbe probe;
    Fake f;
    const std::string text = "\xEF\xBB\xBF" "[priorities]\nSYSTEM=NORMAL\n";
    f.files["/etc/gnutls/config"] = text;
    std::string seen;
    const char* seen_at = nullptr;
    auto spec = detail::file_source("t.bom", Family::tls, "t", {"/etc/gnutls/config"},
                                    [&](Src&, const std::string&, std::string_view view) -> bool {
                                        seen = std::string(view);
                                        seen_at = view.data();
                                        throw std::runtime_error("a parser threw");
                                    });
    CHECK_THROWS_AS(collect(spec, f), std::runtime_error);
    CHECK(seen == "[priorities]\nSYSTEM=NORMAL\n"); // the parser starts after the mark
    REQUIRE(f.text_blocks.size() == 1);
    CHECK(seen_at == static_cast<const char*>(f.text_blocks[0]) + 3); // a view into the one block: no copy of the file text
    CHECK(yuzu::test::WipeProbe::wiped_once(f.text_blocks[0], text.size()));
}

TEST_CASE("protocols legs: a certificate file read fills the caller's buffer, and every block is wiped when the read fails or ends",
          "[protocols][legs][wipe]") {
    using yuzu::test::WipeProbe;
    for (const bool good : {true, false}) {
        INFO((good ? "a file that reads" : "a file whose read fails"));
        WipeProbe probe;
        FakeReader r;
        r.bytes.assign(1000, 'x');
        if (!good) {
            r.bytes.assign(600 * 1024, 'x'); // more than one chunk
            r.status = fr::ReadStatus::io;
            r.ok_calls = 1; // a good chunk first (a block is handed out), then the refusal
        }
        const void* kept = nullptr;
        {
            yuzu::shared::SecretBytes out;
            const ReadStatus status = read_cert_object("/etc/ssl/a.pem", std::vector<std::string>{}, kNever, r.fn(), kFrozenClock, out);
            CHECK(status == (good ? ReadStatus::ok : ReadStatus::unreadable));
            if (good) {
                CHECK(out.size() == 1000);
                kept = out.data();
            } else {
                CHECK(out.empty());
            }
        }
        for (const void* b : r.blocks)
            CHECK(WipeProbe::wiped(b)); // every chunk the reader handed out
        if (kept != nullptr)
            CHECK(WipeProbe::wiped(kept)); // and the buffer the caller was given, when its owner ended
        CHECK(WipeProbe::every_record_zero());
        CHECK_FALSE(r.blocks.empty()); // the control: both legs handed out at least one block to wipe
    }
}

TEST_CASE("protocols legs: a file read hands every chunk block and its own block back wiped, whatever answer it maps",
          "[protocols][legs][wipe]") {
    using S = fr::ReadStatus;
    using yuzu::test::WipeProbe;
    struct Exit {
        const char* what;
        std::function<void(FakeReader&)> shape;
        TimePoint deadline;
        ReadStatus status;
    };
    const auto set_bytes = [](std::size_t n) { return [n](FakeReader& r) { r.bytes.assign(n, 'x'); }; };
    const auto failing = [](S s) {
        return [s](FakeReader& r) {
            r.bytes.assign(600 * 1024, 'x');
            r.status = s;
            r.ok_calls = 1; // a good chunk first, then the refusal
        };
    };
    const std::vector<Exit> exits{
        {"a whole file", set_bytes(1000), kNever, ReadStatus::ok},
        {"a file of several chunks", set_bytes(600 * 1024), kNever, ReadStatus::ok},
        {"a file exactly at the bound", set_bytes(kMaxConfigBytes), kNever, ReadStatus::ok},
        {"a file one byte past the bound", set_bytes(kMaxConfigBytes + 1), kNever, ReadStatus::over_bound},
        {"a file that never ends", [](FakeReader& r) { r.endless = true; }, kNever, ReadStatus::over_bound},
        {"a refusal after a good chunk: io", failing(S::io), kNever, ReadStatus::unreadable},
        {"a refusal after a good chunk: changed", failing(S::changed), kNever, ReadStatus::changed},
        {"a refusal after a good chunk: permission_denied", failing(S::permission_denied), kNever,
         ReadStatus::permission_denied},
        {"a refusal after a good chunk: link", failing(S::link), kNever, ReadStatus::link},
        {"a call that is not answered after a good chunk", [](FakeReader& r) {
             r.bytes.assign(600 * 1024, 'x');
             r.call = Bounded::TimedOut;
             r.ok_calls = 1;
         }, kNever, ReadStatus::unanswered},
        {"a deadline that passes between two chunks", set_bytes(600 * 1024), TimePoint{} + std::chrono::seconds(5),
         ReadStatus::out_of_time},
    };
    for (const Exit& e : exits) {
        INFO(e.what);
        WipeProbe probe;
        FakeReader r;
        e.shape(r);
        int asks = 0;
        const Clock ticking = [&] { return asks++ < 2 ? TimePoint{} : TimePoint{} + std::chrono::seconds(10); };
        const void* kept = nullptr;
        {
            const auto got = read_config_file("/etc/ssh/sshd_config", std::vector<std::string>{}, e.deadline, r.fn(),
                                              e.deadline == kNever ? kFrozenClock : ticking);
            CHECK(got.status == e.status);
            if (e.status == ReadStatus::ok)
                kept = got.text.data();
            else
                CHECK(got.text.empty());
        }
        REQUIRE_FALSE(r.blocks.empty());
        for (const void* b : r.blocks)
            CHECK(WipeProbe::wiped(b)); // every chunk the reader handed out
        if (kept != nullptr)
            CHECK(WipeProbe::wiped(kept)); // and the text the caller was given
        CHECK(WipeProbe::every_record_zero());
        CHECK(WipeProbe::count() >= r.blocks.size() + 1); // the control: the assembled block was held too
    }
}

TEST_CASE("protocols legs: a file read maps every reader answer to one leg status", "[protocols][legs][boundary]") {
    using S = fr::ReadStatus;
    const auto read = [](FakeReader& r, TimePoint deadline = kNever, const Clock& now = kFrozenClock) {
        return read_config_file("/etc/ssh/sshd_config", std::vector<std::string>{}, deadline, r.fn(), now);
    };

    FakeReader whole;
    whole.bytes = "Ciphers a\n";
    auto got = read(whole);
    CHECK(got.status == ReadStatus::ok);
    CHECK(got.text == "Ciphers a\n");

    const std::pair<S, ReadStatus> rows[] = {
        {S::not_found, ReadStatus::absent},         {S::mount_refused, ReadStatus::refused_mount},
        {S::link, ReadStatus::link},                {S::permission_denied, ReadStatus::permission_denied},
        {S::placeholder, ReadStatus::unreadable},   {S::refused, ReadStatus::unreadable},
        {S::io, ReadStatus::unreadable},            {S::not_regular, ReadStatus::unreadable},
        {S::busy, ReadStatus::unreadable},
        {S::changed, ReadStatus::changed},          {S::invalid, ReadStatus::invalid},
    };
    for (const auto& [chunk, leg] : rows) {
        FakeReader r;
        r.status = chunk;
        got = read(r);
        INFO(fr::to_token(chunk));
        CHECK(got.status == leg);
        CHECK(got.text.empty());
    }
    // a call that did not complete keeps how it ended, whichever chunk it was
    for (const auto how : {Bounded::TimedOut, Bounded::Busy, Bounded::Abandoned, Bounded::Rejected}) {
        FakeReader first;
        first.call = how;
        got = read(first);
        CHECK(got.status == ReadStatus::unanswered);
        CHECK(got.answer == how);
        FakeReader later; // 600 KiB: the third 256 KiB chunk is the one that is not answered
        later.bytes.assign(600 * 1024, 'x');
        later.call = how;
        later.ok_calls = 2;
        got = read(later);
        CHECK(got.status == ReadStatus::unanswered);
        CHECK(got.answer == how);
        CHECK(got.text.empty());
    }

    // over the bound: by the byte budget, and by a file that ends one byte past it
    FakeReader endless;
    endless.endless = true;
    CHECK(read(endless).status == ReadStatus::over_bound);
    FakeReader exact;
    exact.bytes.assign(kMaxConfigBytes, 'x');
    CHECK(read(exact).status == ReadStatus::ok);
    FakeReader over;
    over.bytes.assign(kMaxConfigBytes + 1, 'x');
    got = read(over);
    CHECK(got.status == ReadStatus::over_bound);
    CHECK(got.text.empty());

    // the slice clock: no byte of a read it cut is kept, before the first chunk or between two
    FakeReader late;
    late.bytes = "Ciphers a\n";
    got = read(late, TimePoint{}); // the deadline has passed before the first chunk
    CHECK(got.status == ReadStatus::out_of_time);
    CHECK(got.text.empty());
    CHECK(late.paths.empty());
    FakeReader mid;
    mid.bytes.assign(600 * 1024, 'x');
    int asks = 0;
    const Clock ticking = [&] { return asks++ < 2 ? TimePoint{} : TimePoint{} + std::chrono::seconds(10); };
    got = read(mid, TimePoint{} + std::chrono::seconds(5), ticking); // out of time before the third chunk
    CHECK(got.status == ReadStatus::out_of_time);
    CHECK(got.text.empty());
    CHECK(mid.paths.size() == 2);
}

TEST_CASE("protocols legs: a directory listing keeps files and directories and names every other entry",
          "[protocols][legs][boundary]") {
    using T = fsw::DirEntry::Type;
    fsw::FsOps ops;
    fsw::ListResult canned;
    std::vector<std::string> listed;
    ops.list = [&](const std::string& dir, std::size_t) {
        listed.push_back(dir);
        return canned;
    };
    FakeReader dir_reader; // the typing call: a directory is `not_regular`
    dir_reader.status = fr::ReadStatus::not_regular;
    const RefusedMounts none = std::vector<std::string>{};

    canned.entries = {entry("a.conf", T::file), entry("sub", T::dir), entry("l.conf", T::link),
                      entry("m", T::network_mount), entry("fifo", T::other)};
    canned.truncated = true;
    auto got = list_config_dir(ops, "/etc/nginx/conf.d", kMaxListEntries, none, dir_reader.fn());
    CHECK(got.status == ReadStatus::ok);
    CHECK(got.truncated);
    CHECK(got.names == std::vector<std::string>{"a.conf"});
    CHECK(got.dirs == std::vector<std::string>{"sub"});
    REQUIRE(got.skipped.size() == 3); // a link, a mount point and a special file are never silent
    CHECK(got.skipped[0].name == "l.conf");
    CHECK(got.skipped[0].why == reason::link_not_followed);
    CHECK(got.skipped[1].name == "m");
    CHECK(got.skipped[1].why == reason::refused_mount);
    CHECK(got.skipped[2].name == "fifo");
    CHECK(got.skipped[2].why == reason::not_regular);

    // a listing that fails AFTER the typing passed is unreadable, never absent
    canned = {};
    canned.error = true;
    for (const auto cause : {fsw::ListError::permission_denied, fsw::ListError::dataless, fsw::ListError::unreadable,
                             fsw::ListError::none}) {
        canned.cause = cause;
        CHECK(list_config_dir(ops, "/etc/x", kMaxListEntries, none, dir_reader.fn()).status == ReadStatus::unreadable);
    }
}

TEST_CASE("protocols legs: a directory is typed by one bounded reader call before it is listed", "[protocols][legs][boundary]") {
    using S = fr::ReadStatus;
    struct Row {
        S typed;
        ReadStatus expect;
        bool listed;
    };
    const Row rows[] = {
        {S::not_found, ReadStatus::absent, false},          // the only way a directory reads absent
        {S::ok, ReadStatus::absent, false},                 // a regular file where a directory should be
        {S::mount_refused, ReadStatus::refused_mount, false},
        {S::link, ReadStatus::link, false},
        {S::invalid, ReadStatus::invalid, false},           // a `.` component, a filesystem root
        {S::permission_denied, ReadStatus::permission_denied, false},
        {S::placeholder, ReadStatus::unreadable, false},
        {S::io, ReadStatus::unreadable, false},
        {S::busy, ReadStatus::unreadable, false},
        {S::changed, ReadStatus::unreadable, false},
        {S::not_regular, ReadStatus::ok, true},             // POSIX: a directory
        {S::refused, ReadStatus::ok, true},                 // Windows: a directory leaf, or a denial the listing then shows
    };
    const RefusedMounts mounts = std::vector<std::string>{"/mnt/nfs"};
    for (const auto& row : rows) {
        fsw::FsOps ops;
        int listed = 0;
        ops.list = [&](const std::string&, std::size_t) {
            ++listed;
            return fsw::ListResult{};
        };
        FakeReader reader;
        reader.status = row.typed;
        reader.bytes = "x"; // what a regular file would answer: its byte is discarded
        const auto got = list_config_dir(ops, "/etc/x.d", kMaxListEntries, mounts, reader.fn());
        INFO(fr::to_token(row.typed));
        CHECK(got.status == row.expect);
        CHECK((listed == 1) == row.listed);
        REQUIRE(reader.asked.size() == 1); // ONE call, one byte, from offset 0, on the path as spelled
        CHECK(reader.asked[0] == std::make_pair(std::uint64_t{0}, std::size_t{1}));
        CHECK(reader.paths[0] == "/etc/x.d");
        CHECK(reader.mounts_seen[0] == *mounts);
    }

    // a call that did not complete is its own answer and the directory is not listed
    for (const auto how : {Bounded::TimedOut, Bounded::Busy, Bounded::Abandoned, Bounded::Rejected}) {
        fsw::FsOps ops;
        int listed = 0;
        ops.list = [&](const std::string&, std::size_t) {
            ++listed;
            return fsw::ListResult{};
        };
        FakeReader reader;
        reader.call = how;
        const auto got = list_config_dir(ops, "/etc/x.d", kMaxListEntries, mounts, reader.fn());
        CHECK(got.status == ReadStatus::unanswered);
        CHECK(got.answer == how);
        CHECK(listed == 0);
    }
}

TEST_CASE("protocols legs: a directory's mount is judged by the reader on the spelling it is given, never by the plugin",
          "[protocols][legs][boundary]") {
    // A reader that judges as the real one does: components, so `//` collapses, and a `.` component is refused.
    const auto judge = [](const std::string& path, const std::vector<std::string>& mounts) {
        std::vector<std::string> parts;
        bool dot = false;
        for (std::size_t i = 0; i <= path.size();) {
            const auto j = path.find('/', i);
            const auto part = path.substr(i, j == std::string::npos ? std::string::npos : j - i);
            dot |= part == ".";
            if (!part.empty())
                parts.push_back(part);
            if (j == std::string::npos)
                break;
            i = j + 1;
        }
        std::string joined;
        for (const auto& p : parts)
            joined += "/" + p;
        fr::ReadStatus s = fr::ReadStatus::not_regular; // a directory
        for (const auto& m : mounts)
            if (joined == m || joined.starts_with(m + "/"))
                s = fr::ReadStatus::mount_refused;
        return dot ? fr::ReadStatus::invalid : s;
    };
    std::vector<std::string> paths_seen;
    const ReaderFn reader = [&](const std::string& path, const std::vector<std::string>& mounts, std::uint64_t, std::size_t) {
        paths_seen.push_back(path);
        ReaderCall c;
        c.call = Bounded::Completed;
        c.chunk.status = judge(path, mounts);
        return c;
    };
    fsw::FsOps ops;
    int listed = 0;
    ops.list = [&](const std::string&, std::size_t) {
        ++listed;
        return fsw::ListResult{};
    };
    const RefusedMounts nfs = std::vector<std::string>{"/mnt/nfs"};

    // `//` under a mount: refused, as the canonical spelling is, and never read as `absent`
    CHECK(list_config_dir(ops, "/mnt/nfs/conf.d", kMaxListEntries, nfs, reader).status == ReadStatus::refused_mount);
    CHECK(list_config_dir(ops, "/mnt//nfs/conf.d", kMaxListEntries, nfs, reader).status == ReadStatus::refused_mount);
    CHECK(list_config_dir(ops, "/mnt/nfsx/conf.d", kMaxListEntries, nfs, reader).status == ReadStatus::ok); // component boundary
    CHECK(listed == 1);
    // a `.` in the middle is a refused spelling, not an absent directory
    CHECK(list_config_dir(ops, "/etc/./conf.d", kMaxListEntries, nfs, reader).status == ReadStatus::invalid);
    CHECK(listed == 1);
    // the spelling reached the reader exactly as the config gave it
    REQUIRE(paths_seen.size() == 4);
    CHECK(paths_seen[1] == "/mnt//nfs/conf.d");
    CHECK(paths_seen[3] == "/etc/./conf.d");

    // through the leg: the spellings end the source as refused_mount and as include_path_refused
    Fake f;
    f.files["/etc/nginx/nginx.conf"] = nginx_with_include("/mnt//nfs/conf.d/*.conf");
    Boundaries b = f.boundaries();
    b.list_dir = [&](const std::string& dir, std::size_t max) { return list_config_dir(ops, dir, max, nfs, reader); };
    const RowSink sink = [](const Row&) { return true; };
    auto end = collect_source(find(plan_linux(), "linux.nginx"), b, sink);
    CHECK(end.state() == CoverageState::inaccessible);
    CHECK(end.reason() == reason::refused_mount);
    f.files["/etc/nginx/nginx.conf"] = nginx_with_include("/etc/./conf.d/*.conf");
    end = collect_source(find(plan_linux(), "linux.nginx"), b, sink);
    CHECK(end.state() == CoverageState::partial);
    CHECK(end.reason() == reason::include_path_refused);
}

#if !defined(_WIN32)
namespace {
// The strict mount read the Linux shell makes (read_strict_network_mounts), over a table served in one read.
[[nodiscard]] RefusedMounts strict_mounts_of(std::string table) {
    return fsw::read_strict_network_mounts_stream(
        [table = std::move(table), pos = std::size_t{0}](char* buf, std::size_t len) mutable -> ssize_t {
            const std::size_t n = std::min(len, table.size() - pos);
            std::memcpy(buf, table.data() + pos, n);
            pos += n;
            return static_cast<ssize_t>(n);
        });
}
} // namespace
#endif

TEST_CASE("protocols legs: a mount table that could not be read refuses every read and listing, with no call",
          "[protocols][legs][boundary]") {
    FakeReader reader;
    reader.bytes = "Ciphers a\n";
    fsw::FsOps ops;
    int listed = 0;
    ops.list = [&](const std::string&, std::size_t) {
        ++listed;
        return fsw::ListResult{};
    };

    // the decision: a table with a row the parser cannot take is no table, and one that names no network mount is an answer
#if !defined(_WIN32)
    const std::string host_row = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
    const RefusedMounts unreadable =
        strict_mounts_of(host_row + "36 22 0:30 / /mnt/nfs rw - nfs4 server:/export rw\nno separator here\n");
    CHECK_FALSE(unreadable.has_value());
    const RefusedMounts empty_host = strict_mounts_of(host_row);
    REQUIRE(empty_host.has_value());
    CHECK(empty_host->empty());
#else
    const RefusedMounts unreadable = std::nullopt;
#endif

    // the read and the listing answer without any OS call
    const auto file = read_config_file("/mnt/nfs/x.conf", unreadable, kNever, reader.fn(), kFrozenClock);
    CHECK(file.status == ReadStatus::mount_table_unreadable);
    CHECK(file.text.empty());
    CHECK(list_config_dir(ops, "/mnt/nfs/conf.d", kMaxListEntries, unreadable, reader.fn()).status ==
          ReadStatus::mount_table_unreadable);
    CHECK(reader.paths.empty());
    CHECK(listed == 0);

    // end to end through the same wiring the shells use: the source is inaccessible, with its own reason
    Boundaries b;
    b.read_file = [&](const std::string& path) {
        return read_config_file(path, unreadable, kNever, reader.fn(), kFrozenClock);
    };
    b.list_dir = [&](const std::string& dir, std::size_t max) {
        return list_config_dir(ops, dir, max, unreadable, reader.fn());
    };
    b.out_of_time = [] { return false; };
    const RowSink sink = [](const Row&) { return true; };
    const auto end = collect_source(find(plan_linux(), "linux.sshd"), b, sink);
    CHECK(end.state() == CoverageState::inaccessible);
    CHECK(end.reason() == reason::mount_table_unreadable);
    CHECK(reader.paths.empty());
    CHECK(listed == 0);
}

#if !defined(_WIN32)
TEST_CASE("protocols legs: the mount table is read strictly and its entries reach the reader", "[protocols][legs][boundary]") {
    const std::string table =
        "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        "36 22 0:30 / /mnt/nfs rw,relatime shared:1 - nfs4 server:/export rw,vers=4.2\n"
        "40 22 0:35 / /mnt/fuse rw - fuse.unknownfs unknown rw\n"
        "41 22 0:36 / /var/lib/overlay rw - overlay overlay rw,lowerdir=/mnt/nfs/lower,upperdir=/var/u,workdir=/var/w\n";
    const RefusedMounts mounts = strict_mounts_of(table);
    REQUIRE(mounts.has_value());
    // strict: the unlisted FUSE client and the overlay over a network mount are refused as well
    CHECK(mounts == std::vector<std::string>{"/mnt/nfs", "/mnt/fuse", "/var/lib/overlay"});

    FakeReader reader;
    reader.bytes = "Ciphers a\n";
    const auto got = read_config_file("/etc/ssh/sshd_config", mounts, kNever, reader.fn(), kFrozenClock);
    CHECK(got.status == ReadStatus::ok);
    REQUIRE_FALSE(reader.mounts_seen.empty());
    for (const auto& seen : reader.mounts_seen)
        CHECK(seen == *mounts); // the reader judges the path and the opened file against exactly these
}
#endif // !_WIN32

TEST_CASE("protocols legs: glob_match follows fnmatch for one component", "[protocols][legs]") {
    CHECK(glob_match("*.conf", "a.conf"));
    CHECK_FALSE(glob_match("*.conf", "a.confx"));
    CHECK_FALSE(glob_match("*.conf", ".hidden.conf"));
    CHECK(glob_match(".*.conf", ".hidden.conf"));
    CHECK(glob_match("a?c", "abc"));
    CHECK(glob_match("[ab]x", "bx"));
    CHECK_FALSE(glob_match("[!ab]x", "bx"));
    CHECK(glob_match("[a-c]x", "cx"));
    CHECK(glob_match("*", "anything"));
    CHECK(glob_match("a*b*c", "aXbYc"));
    CHECK_FALSE(glob_match("a*b*c", "aXbY"));
}

TEST_CASE("protocols legs: a wildcard directory component lists directories, then files, in byte order",
          "[protocols][legs]") {
    Fake f;
    const std::string base = "C:\\ProgramData\\Microsoft\\Wlansvc\\Profiles\\Interfaces";
    f.subdirs[base] = {"{b-guid}", "{a-guid}"};
    f.dirs[base + "\\{a-guid}"] = {"p2.xml", "p1.xml", "note.txt"};
    f.dirs[base + "\\{b-guid}"] = {"p3.xml"};
    const std::string xml = "<WLANProfile><EapMethod><Type>13</Type></EapMethod></WLANProfile>";
    for (const auto& p : {"{a-guid}\\p1.xml", "{a-guid}\\p2.xml", "{b-guid}\\p3.xml"})
        f.files[base + "\\" + p] = xml;
    const auto g = collect(find(plan_windows(), "win.wlan"), f);
    CHECK(g.end.state() == CoverageState::complete);
    CHECK(g.rows.size() == 3);
    std::vector<std::string> reads;
    for (const auto& c : f.calls)
        if (c.starts_with("read "))
            reads.push_back(c);
    REQUIRE(reads.size() == 3);
    CHECK(reads[0] == "read " + base + "\\{a-guid}\\p1.xml");
    CHECK(reads[2] == "read " + base + "\\{b-guid}\\p3.xml");
}

TEST_CASE("protocols legs: candidates that are not there do not spend the file bound", "[protocols][legs]") {
    Fake f;
    for (int i = 0; i < 40; ++i) { // 80 candidate paths (conf and lib forms), one file present
        char name[16];
        std::snprintf(name, sizeof name, "jdk-%02d", i);
        f.subdirs["/usr/lib/jvm"].push_back(name);
    }
    f.files["/usr/lib/jvm/jdk-39/conf/security/java.security"] = "jdk.tls.disabledAlgorithms=SSLv3\n";
    const auto g = collect(find(plan_linux(), "linux.java"), f);
    CHECK(g.end.state() == CoverageState::complete);
    CHECK(g.end.reason().empty());
    REQUIRE(g.rows.size() == 1);
    CHECK(g.rows[0].find("jdk.tls.disabledalgorithms|SSLv3") != std::string::npos);
}

namespace {

/// The shell's path conversion (protocols_win.cpp walk_form): the walk spells every separator `/`.
std::string walk_form(std::string path) {
    std::ranges::replace(path, '\\', '/');
    return path;
}

/// A fake Windows leg for the directory boundary: the listing rule is the real leg's own pure rule
/// (fsw::dir_open_of), over a map of walk directories; a listing holds at most the cap it is asked for and
/// reports `truncated` when the directory holds more. Records the drives it was asked about and the
/// directories it listed.
struct FakeWindowsLeg {
    std::map<std::string, std::vector<fsw::DirEntry>> dirs; ///< walk directory -> its entries
    fsw::DriveClass drive_class = fsw::DriveClass::fixed;
    std::vector<char> asked;
    std::vector<std::string> listed;

    [[nodiscard]] fsw::FsOps ops() {
        fsw::FsOps o;
        o.list = [this](const std::string& dir, std::size_t cap) {
            fsw::ListResult r;
            const fsw::DriveClassTest test = [this](char drive) {
                asked.push_back(drive);
                return drive_class;
            };
            if (fsw::dir_open_of(dir, test) == fsw::DirOpen::refused) {
                r.error = true;
                return r;
            }
            listed.push_back(dir);
            const auto it = dirs.find(dir);
            if (it == dirs.end()) {
                r.error = true;
                return r;
            }
            const auto& all = it->second;
            const auto kept = std::min(cap, all.size());
            r.entries.assign(all.begin(), all.begin() + static_cast<std::ptrdiff_t>(kept));
            r.truncated = all.size() > cap;
            return r;
        };
        return o;
    }

    /// The typing read of list_config_dir as the Windows reader answers it for a bare root and for a
    /// directory leaf: refused for a path that is no walk path (a bare root, as fs_walk_win.hpp
    /// open_for_content answers) and for a directory leaf, which both mean "a directory, list it";
    /// not_found for anything else. The reader's drive check is not modelled: below the root of a drive that
    /// is not fixed the real reader answers mount_refused, and this one answers refused or not_found.
    [[nodiscard]] ReaderFn reader() {
        return [this](const std::string& path, const std::vector<std::string>&, std::uint64_t, std::size_t) {
            ReaderCall c;
            c.call = Bounded::Completed;
            c.chunk.status = (!fsw::native_path_from_walk(path) || dirs.contains(path)) ? fr::ReadStatus::refused
                                                                                       : fr::ReadStatus::not_found;
            return c;
        };
    }
};

/// The boundaries of `f` with the directory listing wired to `leg` the way protocols_win.cpp wires the real
/// one: list_config_dir over the leg's ops, a Windows walk path, no mount table.
[[nodiscard]] Boundaries windows_boundaries(Fake& f, FakeWindowsLeg& leg) {
    Boundaries b = f.boundaries();
    b.list_dir = [ops = leg.ops(), reader = leg.reader()](const std::string& dir, std::size_t max) {
        return list_config_dir(ops, walk_form(dir), max, RefusedMounts{std::vector<std::string>{}}, reader);
    };
    return b;
}

/// collect(), over boundaries the caller has already wired.
Got collect_over(const SourceSpec& spec, const Boundaries& b) {
    Got g;
    const RowSink sink = [&](const Row& r) {
        REQUIRE(row_matches_spec(r, spec));
        g.rows.push_back(format_row(r));
        return true;
    };
    g.end = collect_source(spec, b, sink);
    return g;
}

[[nodiscard]] bool has_row(const Got& g, std::string_view needle) {
    return std::ranges::any_of(g.rows, [&](const std::string& row) { return row.find(needle) != std::string::npos; });
}

[[nodiscard]] bool has_call(const Fake& f, const std::string& call) {
    return std::ranges::find(f.calls, call) != f.calls.end();
}

const std::string kSshdRoot = "C:\\ProgramData\\ssh\\sshd_config";
const std::string kSshRoot = "C:\\ProgramData\\ssh\\ssh_config";
const std::string kIncludeRootSlash = "Include C:/*.conf\n";
const std::string kIncludeRootBackslash = "Include C:\\*.conf\n";
const std::string kIncludeBelowRoot = "Include C:/ProgramData/ssh/conf.d/*.conf\n";
const std::string kCiphers = "Ciphers aes256-ctr\n";

} // namespace

TEST_CASE("protocols legs: on Windows an include at a drive root lists the root of a fixed drive and reads the "
          "file that matches",
          "[protocols][legs][boundary]") {
    for (const std::string& include : {kIncludeRootSlash, kIncludeRootBackslash}) {
        INFO("include: " << include);
        FakeWindowsLeg leg;
        leg.dirs["C:/"] = {entry("a.conf", fsw::DirEntry::Type::file), entry("Users", fsw::DirEntry::Type::dir),
                           entry("b.txt", fsw::DirEntry::Type::file)};
        Fake f;
        f.files[kSshdRoot] = include;
        f.files["C:/a.conf"] = kCiphers;
        const Boundaries b = windows_boundaries(f, leg);
        const auto g = collect_over(find(plan_windows(), "win.sshd"), b);
        CHECK(leg.listed == std::vector<std::string>{"C:/"});
        CHECK(leg.asked == std::vector<char>{'C'});
        CHECK(has_call(f, "read C:/a.conf"));
        CHECK_FALSE(has_call(f, "read C:/b.txt")); // the leaf pattern is matched
        CHECK(has_row(g, "|ciphers|aes256-ctr"));
    }
}

TEST_CASE("protocols legs: an include below a drive root is listed and read through the same fake leg",
          "[protocols][legs][boundary]") {
    FakeWindowsLeg leg;
    leg.dirs["C:/ProgramData/ssh/conf.d"] = {entry("c.conf", fsw::DirEntry::Type::file)};
    Fake f;
    f.files[kSshdRoot] = kIncludeBelowRoot;
    f.files["C:/ProgramData/ssh/conf.d/c.conf"] = kCiphers;
    const Boundaries b = windows_boundaries(f, leg);
    const auto g = collect_over(find(plan_windows(), "win.sshd"), b);
    CHECK(leg.listed == std::vector<std::string>{"C:/ProgramData/ssh/conf.d"});
    CHECK(leg.asked == std::vector<char>{'C'});
    CHECK(has_call(f, "read C:/ProgramData/ssh/conf.d/c.conf"));
    CHECK(has_row(g, "|ciphers|aes256-ctr"));
}

TEST_CASE("protocols legs: an include at a drive root is not listed on a drive that is not fixed or whose type "
          "cannot be told",
          "[protocols][legs][boundary]") {
    for (const fsw::DriveClass c : {fsw::DriveClass::not_fixed, fsw::DriveClass::unknown}) {
        FakeWindowsLeg leg;
        leg.drive_class = c;
        leg.dirs["C:/"] = {entry("a.conf", fsw::DirEntry::Type::file)};
        Fake f;
        f.files[kSshdRoot] = kIncludeRootSlash;
        f.files["C:/a.conf"] = kCiphers;
        const Boundaries b = windows_boundaries(f, leg);
        const auto g = collect_over(find(plan_windows(), "win.sshd"), b);
        CHECK(leg.listed.empty());
        CHECK(leg.asked == std::vector<char>{'C'});
        CHECK_FALSE(has_call(f, "read C:/a.conf"));
        CHECK_FALSE(has_row(g, "|ciphers|aes256-ctr"));
        CHECK(g.end.state() == CoverageState::inaccessible);
        CHECK(g.end.reason() == reason::unreadable);
    }
}

TEST_CASE("protocols legs: a drive root listing is cut at 256 names and a cut root ends include_entries",
          "[protocols][legs][boundary]") {
    // The README and the changelog fragment state 256 names per listing: these literals are theirs, so the
    // README's number is what fails if the bound moves.
    const int names_at_the_cut = 256;
    const int names_past_the_cut = 257;
    // a.conf is first, so it is inside the cut; the rest are names the pattern does not match, so the 64-file
    // bound is not in play.
    const auto root_of = [](int names) {
        FakeWindowsLeg leg;
        auto& root = leg.dirs["C:/"];
        root.push_back(entry("a.conf", fsw::DirEntry::Type::file));
        for (int i = 1; i < names; ++i) {
            char name[16];
            std::snprintf(name, sizeof name, "n%03d", i);
            root.push_back(entry(name, fsw::DirEntry::Type::file));
        }
        Fake f;
        f.files[kSshdRoot] = kIncludeRootSlash;
        f.files["C:/a.conf"] = kCiphers;
        const Boundaries b = windows_boundaries(f, leg);
        Got g = collect_over(find(plan_windows(), "win.sshd"), b);
        return std::pair{std::move(g), has_call(f, "read C:/a.conf")};
    };

    const auto cut = root_of(names_past_the_cut);
    CHECK(cut.second);
    CHECK(has_row(cut.first, "|ciphers|aes256-ctr"));
    CHECK(cut.first.end.state() == CoverageState::partial);
    CHECK(cut.first.end.reason() == reason::include_entries);

    // Control: a root of exactly 256 names is whole.
    const auto whole = root_of(names_at_the_cut);
    CHECK(whole.second);
    CHECK(has_row(whole.first, "|ciphers|aes256-ctr"));
    CHECK_FALSE(whole.first.end.reason() == reason::include_entries);
    CHECK(whole.first.end.state() == CoverageState::complete);
}

TEST_CASE("protocols legs: the Windows client source reads an include at a drive root too",
          "[protocols][legs][boundary]") {
    FakeWindowsLeg leg;
    leg.dirs["C:/"] = {entry("a.conf", fsw::DirEntry::Type::file)};
    Fake f;
    f.files[kSshRoot] = kIncludeRootSlash;
    f.files["C:/a.conf"] = kCiphers;
    const Boundaries b = windows_boundaries(f, leg);
    (void)collect_over(find(plan_windows(), "win.ssh"), b);
    CHECK(has_call(f, "read C:/a.conf"));
}

#if defined(_WIN32)

TEST_CASE("protocols legs: list_config_dir over the real leg lists a real drive root", "[protocols][legs][boundary]") {
    const auto temp = std::filesystem::canonical(std::filesystem::temp_directory_path());
    const std::string walk = fsw::walk_path_from_native(fsw::wtf8_from_utf16(temp.generic_u16string()));
    if (!fsw::drive_of_walk_path(walk))
        SKIP("the temporary directory is not on a lettered drive");
    const std::string root = walk.substr(0, 3);
    const std::string first = fsw::wtf8_from_utf16(temp.relative_path().begin()->generic_u16string());
    const RefusedMounts no_mounts = std::vector<std::string>{};
    FakeReader refused; // the typing read of a root: refused, which list_config_dir takes for a directory
    refused.status = fr::ReadStatus::refused;

    const fsw::FsOps fixed = fsw::make_fs_ops([](char) { return fsw::DriveClass::fixed; });
    const auto got = list_config_dir(fixed, root, 1'000'000, no_mounts, refused.fn());
    REQUIRE(got.status == ReadStatus::ok);
    const auto lower = [](std::string v) {
        std::ranges::transform(v, v.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return v;
    };
    CHECK(std::ranges::any_of(got.dirs, [&](const std::string& d) { return lower(d) == lower(first); }));

    // Control: the same call over a leg whose drive is not fixed.
    const fsw::FsOps not_fixed = fsw::make_fs_ops([](char) { return fsw::DriveClass::not_fixed; });
    CHECK(list_config_dir(not_fixed, root, 1'000'000, no_mounts, refused.fn()).status == ReadStatus::unreadable);
}

#endif // _WIN32

TEST_CASE("protocols legs: a server opened inside a server keeps the outer block and its bindings", "[protocols][legs]") {
    Fake f;
    f.files["/etc/nginx/nginx.conf"] = "http {\n server {\n  listen 443 ssl;\n  ssl_certificate /etc/ssl/outer.pem;\n"
                                       "  server {\n  }\n  ssl_protocols TLSv1.3;\n }\n}\n";
    const auto g = collect(find(plan_linux(), "linux.nginx"), f);
    CHECK(g.end.reason() == reason::malformed_config);
    const auto one_with = [&](std::string_view a, std::string_view b) {
        return std::count_if(g.rows.begin(), g.rows.end(), [&](const std::string& r) {
            return r.find(a) != std::string::npos && r.find(b) != std::string::npos;
        }) == 1;
    };
    // the certificate named before the nested block is bound, and the line after it is still the outer server's
    CHECK(one_with("server:1|443|", "/etc/ssl/outer.pem"));
    CHECK(one_with("server:1|ssl_protocols", "TLSv1.3"));
}

TEST_CASE("protocols legs: an Apache ServerRoot over the name bound is refused, and an open quote keeps its section",
          "[protocols][legs]") {
    Fake big;
    big.files["/etc/apache2/apache2.conf"] = "ServerRoot /" + std::string(kMaxProtoMetaBytes, 'r') + "\nSSLProtocol all\n";
    const auto over = collect(find(plan_linux(), "linux.apache"), big);
    CHECK(over.end.reason() == reason::config_over_parse_bound);
    CHECK(over.rows.empty());

    // the open quote is on the inner section line: its closing tag pops it, so the next line is still the vhost's
    Fake open;
    open.files["/etc/apache2/apache2.conf"] = "<VirtualHost *:443>\n<IfModule \"m>\n</IfModule>\nSSLProtocol all\n</VirtualHost>\n";
    const auto g = collect(find(plan_linux(), "linux.apache"), open);
    CHECK(g.end.reason() == reason::malformed_config);
    CHECK(std::count_if(g.rows.begin(), g.rows.end(), [](const std::string& r) {
              return r.find("vhost:1|sslprotocol|all") != std::string::npos;
          }) == 1);
}

TEST_CASE("protocols legs: Apache virtual hosts are numbered across a source and the default row is written once",
          "[protocols][legs]") {
    const std::string vhost = "<VirtualHost *:443>\nSSLEngine on\nSSLCipherSuite HIGH\n</VirtualHost>\n";
    Fake f;
    f.files["/etc/apache2/apache2.conf"] = vhost;
    f.files["/etc/httpd/conf/httpd.conf"] = vhost;
    const auto g = collect(find(plan_linux(), "linux.apache"), f);
    CHECK(g.end.state() == CoverageState::complete);
    const auto count = [&](std::string_view needle) {
        return std::count_if(g.rows.begin(), g.rows.end(),
                             [&](const std::string& r) { return r.find(needle) != std::string::npos; });
    };
    CHECK(count("|vhost:1|") == 1);
    CHECK(count("|vhost:2|") == 1);
    CHECK(count("|global|sslprotocol|") == 1);
}

TEST_CASE("protocols legs: each Apache main file decides for itself whether its virtual hosts need the default row",
          "[protocols][legs]") {
    const std::string debian = "/etc/apache2/apache2.conf";
    const std::string redhat = "/etc/httpd/conf/httpd.conf";
    const std::string vhost = "<VirtualHost *:443>\nSSLEngine on\n</VirtualHost>\n";
    const std::string global = "SSLProtocol all\n";
    const auto defaults = [&](const std::string& first, const std::string& second) {
        Fake f;
        f.files[debian] = first;
        f.files[redhat] = second;
        const auto g = collect(find(plan_linux(), "linux.apache"), f);
        CHECK(g.end.state() == CoverageState::complete);
        std::vector<std::string> out;
        for (const auto& r : g.rows)
            if (r.find("|global|sslprotocol|implementation_default") != std::string::npos)
                out.push_back(r);
        return out;
    };
    const auto one_at = [](const std::vector<std::string>& rows, const std::string& path) {
        return rows.size() == 1 && rows[0].find(path) != std::string::npos;
    };
    CHECK(one_at(defaults(global + vhost, vhost), redhat));
    CHECK(one_at(defaults(vhost, global + vhost), debian));
    CHECK(one_at(defaults(vhost, vhost), debian));
    CHECK(defaults(global + vhost, global + vhost).empty());
}

TEST_CASE("protocols legs: nginx server blocks are numbered once across a source's main files", "[protocols][legs]") {
    Fake f;
    const std::string server = "server {\n listen 443 ssl;\n ssl_certificate /etc/ssl/a.pem;\n}\n";
    f.files["/opt/homebrew/etc/nginx/nginx.conf"] = server;
    f.files["/usr/local/etc/nginx/nginx.conf"] = server;
    const auto g = collect(find(plan_macos(), "mac.nginx"), f);
    const auto count = [&](std::string_view needle) {
        return std::count_if(g.rows.begin(), g.rows.end(),
                             [&](const std::string& r) { return r.find(needle) != std::string::npos; });
    };
    CHECK(count("|server:1|443|") == 1);
    CHECK(count("|server:2|443|") == 1);
}

TEST_CASE("protocols legs: an absent IncludeOptional target is not a gap, an absent Include target is", "[protocols][legs]") {
    const auto run_one = [](std::string_view directive) {
        Fake f;
        f.files["/etc/apache2/apache2.conf"] = std::string(directive) + " /etc/apache2/missing.conf\nSSLProtocol all\n";
        return collect(find(plan_linux(), "linux.apache"), f);
    };
    const auto optional = run_one("IncludeOptional");
    CHECK(optional.end.state() == CoverageState::complete);
    CHECK(optional.rows.size() == 1);
    const auto required = run_one("Include");
    CHECK(required.end.reason() == reason::named_file_absent);
}

TEST_CASE("protocols legs: an OpenSSL include of a directory reads its configuration files in name order", "[protocols][legs]") {
    const auto make = [](const std::vector<std::string>& names) {
        Fake f;
        f.files["/etc/ssl/openssl.cnf"] = ".include /etc/ssl/conf.d\n";
        f.dirs["/etc/ssl/conf.d"] = names;
        f.subdirs["/etc/ssl/conf.d"] = {"sub.cnf"};
        for (const auto& n : names)
            f.files["/etc/ssl/conf.d/" + n] = "# nothing\n";
        return f;
    };
    const auto reads = [](const Fake& f) {
        std::vector<std::string> out;
        for (const auto& c : f.calls)
            if (c.starts_with("read /etc/ssl/conf.d"))
                out.push_back(c);
        return out;
    };
    Fake two = make({"b.conf", "a.cnf", "notes.txt"});
    CHECK(collect(find(plan_linux(), "linux.openssl"), two).end.state() == CoverageState::complete);
    CHECK(reads(two) == std::vector<std::string>{"read /etc/ssl/conf.d/a.cnf", "read /etc/ssl/conf.d/b.conf"});

    // the root file and the listing spend two units of the file bound, and the second plan candidate is refused at a
    // spent bound: kMaxSourceFiles - 3 files fit, one more does not
    std::vector<std::string> many;
    for (std::size_t i = 0; i < kMaxSourceFiles - 3; ++i)
        many.push_back("f" + std::to_string(100 + i) + ".cnf");
    Fake at = make(many);
    CHECK(collect(find(plan_linux(), "linux.openssl"), at).end.state() == CoverageState::complete);
    many.push_back("g.cnf");
    Fake past = make(many);
    CHECK(collect(find(plan_linux(), "linux.openssl"), past).end.reason() == reason::include_files);

    // once the bound is spent a further directory include asks for no listing
    Fake spent = make(many);
    spent.files["/etc/ssl/openssl.cnf"] = ".include /etc/ssl/conf.d\n.include /etc/ssl/more.d\n";
    CHECK(collect(find(plan_linux(), "linux.openssl"), spent).end.reason() == reason::include_files);
    CHECK(std::count(spent.calls.begin(), spent.calls.end(), std::string("list /etc/ssl/more.d")) == 0);

    // a directory that includes itself stops at the include depth
    Fake deep = make({"a.cnf"});
    deep.files["/etc/ssl/conf.d/a.cnf"] = ".include /etc/ssl/conf.d\n";
    CHECK(collect(find(plan_linux(), "linux.openssl"), deep).end.reason() == reason::include_depth);
    CHECK(reads(deep).size() == kMaxIncludeDepth);
}

TEST_CASE("protocols legs: an OpenSSL include target that is not there is not installed, not a gap", "[protocols][legs]") {
    Fake f;
    f.files["/etc/ssl/openssl.cnf"] = ".include /var/lib/absent/openssl.conf.d\n.include /etc/ssl/absent.cnf\n";
    const auto g = collect(find(plan_linux(), "linux.openssl"), f);
    CHECK(g.end.state() == CoverageState::complete);

    // a file a directory listing returned and the read does not find is still named
    Fake listed;
    listed.files["/etc/ssl/openssl.cnf"] = ".include /etc/ssl/conf.d\n";
    listed.dirs["/etc/ssl/conf.d"] = {"gone.cnf"};
    CHECK(collect(find(plan_linux(), "linux.openssl"), listed).end.reason() == reason::named_file_absent);
}
