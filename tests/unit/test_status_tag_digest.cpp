// test_status_tag_digest.cpp -- pure tests of the ADR-0073 shared status-tag headers:
// common/include/yuzu/status_tag_classes.hpp (D1: tag classes and caps) and
// common/include/yuzu/status_tag_digest.hpp (D3: the v1 state digest).
//
// This ONE file is compiled into BOTH yuzu_agent_tests and yuzu_server_tests (tests/meson.build),
// so the agent (which sends the digest) and the server (which recomputes it) are each checked
// against the same golden vectors, tests/unit/fixtures/status-tags/state_digest_v1.tsv. Those
// vectors were computed by an independent implementation (Python hashlib); a change to the
// canonical form fails both suites.

#include <yuzu/status_tag_classes.hpp>
#include <yuzu/status_tag_digest.hpp>

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstddef>
#include <fstream>
#include <map>
#include <ranges>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#ifndef YUZU_TEST_FIXTURE_DIR
#error "YUZU_TEST_FIXTURE_DIR must be defined by tests/meson.build"
#endif

namespace st = yuzu::status_tags;

namespace {

std::string unhex(std::string_view h) {
    REQUIRE(h.size() % 2 == 0);
    const auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        FAIL("bad hex digit in the golden vectors");
        return 0;
    };
    std::string out;
    for (std::size_t i = 0; i < h.size(); i += 2)
        out.push_back(static_cast<char>((nib(h[i]) << 4) | nib(h[i + 1])));
    return out;
}

std::vector<std::string> split(std::string_view s, char sep) {
    std::vector<std::string> out;
    std::size_t start = 0;
    for (;;) {
        const auto pos = s.find(sep, start);
        out.emplace_back(s.substr(start, pos == std::string_view::npos ? s.npos : pos - start));
        if (pos == std::string_view::npos)
            return out;
        start = pos + 1;
    }
}

struct Vector {
    std::string name;
    std::string digest;
    std::vector<std::pair<std::string, std::string>> pairs; // file order, not canonical order
};

std::vector<Vector> load_vectors() {
    const std::string path =
        std::string{YUZU_TEST_FIXTURE_DIR} + "/status-tags/state_digest_v1.tsv";
    std::ifstream in{path};
    REQUIRE(in.good());
    std::vector<Vector> out;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line.front() == '#')
            continue;
        const auto cols = split(line, '\t');
        REQUIRE(cols.size() == 3);
        Vector v{cols[0], cols[1], {}};
        if (cols[2] != "-") {
            for (const auto& p : split(cols[2], ',')) {
                const auto kv = split(p, ':');
                REQUIRE(kv.size() == 2);
                v.pairs.emplace_back(unhex(kv[0]), unhex(kv[1]));
            }
        }
        out.push_back(std::move(v));
    }
    return out;
}

} // namespace

// ── D3: the v1 state digest ─────────────────────────────────────────────────

TEST_CASE("state_digest_v1 matches every golden vector, whatever the input order or container",
          "[status_tags][digest]") {
    const auto vectors = load_vectors();
    // The file must hold the vectors D3 names: the empty set, one pair, key ordering and a
    // multi-byte UTF-8 value. A smaller file would pass vacuously.
    std::set<std::string> names;
    for (const auto& v : vectors)
        names.insert(v.name);
    for (const auto* required : {"empty_set", "one_pair", "key_order_bytes", "multibyte_utf8_value",
                                 "length_prefix_ab_c", "length_prefix_a_bc", "lengths_over_255"})
        CHECK(names.count(required) == 1);

    for (const auto& v : vectors) {
        INFO("vector " << v.name);
        CHECK(st::is_v1_digest(v.digest));
        // File order (deliberately not canonical for key_order_bytes).
        CHECK(st::state_digest_v1(v.pairs) == v.digest);
        // Reversed order.
        auto reversed = v.pairs;
        std::reverse(reversed.begin(), reversed.end());
        CHECK(st::state_digest_v1(reversed) == v.digest);
        // The two map types the agent and server hold.
        const std::map<std::string, std::string> ordered(v.pairs.begin(), v.pairs.end());
        CHECK(st::state_digest_v1(ordered) == v.digest);
        const std::unordered_map<std::string, std::string> hashed(v.pairs.begin(), v.pairs.end());
        CHECK(st::state_digest_v1(hashed) == v.digest);
    }
}

TEST_CASE("canonical_state_bytes_v1: u32-LE length-prefixed pairs in key byte order",
          "[status_tags][digest]") {
    const std::map<std::string, std::string> one{{"ab", "c"}};
    const std::string expect_one{"\x02\x00\x00\x00"
                                 "ab"
                                 "\x01\x00\x00\x00"
                                 "c",
                                 11};
    CHECK(st::canonical_state_bytes_v1(one) == expect_one);

    // Unsigned byte order: "B" (0x42) < "a" (0x61) < "z" (0x7a) < "\xc3\xa4" (0xc3), even on a
    // platform where `char` is signed.
    const std::vector<std::pair<std::string, std::string>> mixed{
        {"\xc3\xa4", "5"}, {"z", "4"}, {"a", "2"}, {"B", "1"}};
    const auto bytes = st::canonical_state_bytes_v1(mixed);
    CHECK(bytes.find('B') < bytes.find('a'));
    CHECK(bytes.find('a') < bytes.find('z'));
    CHECK(bytes.find('z') < bytes.find('\xc3'));

    CHECK(st::canonical_state_bytes_v1(std::map<std::string, std::string>{}).empty());
}

TEST_CASE("state_digest_v1 separates sets a naive concatenation would confuse",
          "[status_tags][digest]") {
    using M = std::map<std::string, std::string>;
    CHECK(st::state_digest_v1(M{{"ab", "c"}}) != st::state_digest_v1(M{{"a", "bc"}}));
    CHECK(st::state_digest_v1(M{{"k", ""}}) != st::state_digest_v1(M{}));
    CHECK(st::state_digest_v1(M{{"k", "v"}}) != st::state_digest_v1(M{{"k", "w"}}));
    // A removal changes the digest: this is what makes an explicit `removed` list checkable.
    CHECK(st::state_digest_v1(M{{"a", "1"}, {"b", "2"}}) != st::state_digest_v1(M{{"a", "1"}}));
}

TEST_CASE("is_v1_digest: shape only", "[status_tags][digest]") {
    CHECK(st::is_v1_digest("v1:0123456789abcdef0123456789abcdef"));
    CHECK_FALSE(st::is_v1_digest("v1:0123456789ABCDEF0123456789abcdef"));  // uppercase
    CHECK_FALSE(st::is_v1_digest("v2:0123456789abcdef0123456789abcdef"));  // other version
    CHECK_FALSE(st::is_v1_digest("v1:0123456789abcdef0123456789abcde"));   // 31 hex
    CHECK_FALSE(st::is_v1_digest("v1:0123456789abcdef0123456789abcdef0")); // 33 hex
    CHECK_FALSE(st::is_v1_digest("v1:0123456789abcdef0123456789abcdeg"));  // not hex
    CHECK_FALSE(st::is_v1_digest(""));
}

// ── D1: tag classes ─────────────────────────────────────────────────────────

TEST_CASE("classify: the six interval keys, the listed state keys and the declared prefixes",
          "[status_tags][classes]") {
    for (const auto k : st::kIntervalKeys) {
        INFO(k);
        CHECK(st::classify(k).cls == st::TagClass::Interval);
        CHECK(st::classify(k).listed);
    }
    for (const auto k : st::kStateKeys) {
        INFO(k);
        CHECK(st::classify(k).cls == st::TagClass::State);
        CHECK(st::classify(k).listed);
    }
    for (const auto* k : {"yuzu.plugin.echo.db_corruption_total",
                          "yuzu.sync.installed_software.skip_streak", "yuzu.spark_fs_armed"}) {
        INFO(k);
        CHECK(st::classify(k).cls == st::TagClass::State);
        CHECK(st::classify(k).listed);
    }
    // A bare prefix is not a key of its family.
    CHECK_FALSE(st::classify("yuzu.plugin.").listed);
    // The STATE default: unlisted, never interval. A near-miss of an interval key is state.
    for (const auto* k : {"yuzu.not_a_key", "yuzu.perf_cpu_pct2", "yuzu.net_rtt_p50", "", "x"}) {
        INFO(k);
        CHECK(st::classify(k).cls == st::TagClass::State);
        CHECK_FALSE(st::classify(k).listed);
    }
}

TEST_CASE("class table: no duplicates, disjoint classes, state keys in byte order",
          "[status_tags][classes]") {
    std::set<std::string_view> seen;
    for (const auto k : st::kIntervalKeys)
        CHECK(seen.insert(k).second);
    for (const auto k : st::kStateKeys)
        CHECK(seen.insert(k).second);
    CHECK(std::is_sorted(st::kStateKeys.begin(), st::kStateKeys.end()));
    // No interval key falls under a state prefix (so the exact interval match is the only rule
    // that ever makes a key interval).
    for (const auto k : st::kIntervalKeys) {
        for (const auto p : st::kStatePrefixes)
            CHECK_FALSE(k.starts_with(p));
    }
    // Retired keys (ADR-0073 D1, D10, network.md) are not resurrected as listed keys.
    CHECK_FALSE(st::classify("yuzu.net_degraded").listed);
}

// ── D1: tag caps ────────────────────────────────────────────────────────────

TEST_CASE("is_valid_utf8: strict, as a proto3 string parse", "[status_tags][caps]") {
    for (const std::string_view ok :
         {std::string_view{""}, std::string_view{"ascii"}, std::string_view{"\xc3\xa9"},
          std::string_view{"\xe6\x97\xa5"}, std::string_view{"\xf0\x9f\x98\x80"},
          std::string_view{"\xf4\x8f\xbf\xbf"}, std::string_view{"\xed\x9f\xbf"},
          std::string_view{"a\0b", 3}}) {
        CHECK(st::is_valid_utf8(ok));
    }
    for (const std::string_view bad : {std::string_view{"\xc0\x80"},         // overlong NUL
                                       std::string_view{"\xc1\xbf"},         // overlong
                                       std::string_view{"\xe0\x80\xaf"},     // overlong 3-byte
                                       std::string_view{"\xf0\x80\x80\xaf"}, // overlong 4-byte
                                       std::string_view{"\xed\xa0\x80"},     // UTF-16 surrogate
                                       std::string_view{"\xf4\x90\x80\x80"}, // above U+10FFFF
                                       std::string_view{"\xf5\x80\x80\x80"}, // invalid lead
                                       std::string_view{"\x80"},             // lone continuation
                                       std::string_view{"\xc3"},             // truncated
                                       std::string_view{"\xe6\x97"},         // truncated
                                       std::string_view{"\xe6\x41\xa5"}}) {  // bad continuation
        CHECK_FALSE(st::is_valid_utf8(bad));
    }
}

TEST_CASE("drop reasons: the closed D13 label set", "[status_tags][caps]") {
    std::set<std::string_view> labels;
    for (const auto r : st::kDropReasons)
        labels.insert(st::drop_reason_label(r));
    CHECK(labels == std::set<std::string_view>{"key_oversize", "value_oversize", "invalid_utf8",
                                               "count_cap", "total_cap"});
}

TEST_CASE("apply_tag_caps: per-item drops, never truncation", "[status_tags][caps]") {
    std::map<std::string, std::string> tags{
        {"yuzu.os", "linux"},
        {"yuzu.perf_cpu_pct", "12.5"},
        {std::string(st::kMaxItemBytes + 1, 'k'), "v"},
        {"yuzu.big", std::string(st::kMaxItemBytes + 1, 'v')},
        {"yuzu.edge", std::string(st::kMaxItemBytes, 'v')}, // exactly at the cap: kept
        {"yuzu.bad_value", "\xc3"},
        {"yuzu.bad\xff", "1"},
    };
    const auto out = st::apply_tag_caps(tags);
    CHECK(out.interval == std::map<std::string, std::string>{{"yuzu.perf_cpu_pct", "12.5"}});
    CHECK(out.state.size() == 2);
    CHECK(out.state.at("yuzu.os") == "linux");
    CHECK(out.state.at("yuzu.edge").size() == st::kMaxItemBytes);
    std::map<std::string, st::DropReason> dropped;
    for (const auto& d : out.dropped)
        dropped.emplace(d.key, d.reason);
    CHECK(dropped.size() == 4);
    CHECK(dropped.at(std::string(st::kMaxItemBytes + 1, 'k')) == st::DropReason::KeyOversize);
    CHECK(dropped.at("yuzu.big") == st::DropReason::ValueOversize);
    CHECK(dropped.at("yuzu.bad_value") == st::DropReason::InvalidUtf8);
    CHECK(dropped.at("yuzu.bad\xff") == st::DropReason::InvalidUtf8);
}

TEST_CASE("apply_tag_caps: the count cap admits interval keys first, then state in key order",
          "[status_tags][caps]") {
    std::map<std::string, std::string> tags;
    for (int i = 0; i < 600; ++i) {
        std::ostringstream k;
        k << "yuzu.plugin.p.k" << (1000 + i);
        tags.emplace(k.str(), "1");
    }
    for (const auto k : st::kIntervalKeys)
        tags.emplace(std::string{k}, "0");
    const auto out = st::apply_tag_caps(tags);
    CHECK(out.interval.size() == st::kIntervalKeys.size());
    CHECK(out.interval.size() + out.state.size() == st::kMaxTags);
    CHECK(out.dropped.size() == 600 + st::kIntervalKeys.size() - st::kMaxTags);
    for (const auto& d : out.dropped)
        CHECK(d.reason == st::DropReason::CountCap);
    // Key order: the admitted state keys are the lowest ones.
    CHECK(out.state.begin()->first == "yuzu.plugin.p.k1000");
    CHECK(out.state.rbegin()->first < out.dropped.front().key);
}

TEST_CASE("apply_tag_caps: the total cap stops admission; every later key is dropped",
          "[status_tags][caps]") {
    std::map<std::string, std::string> tags;
    // Five 60 KiB values: four fit (about 240 KiB), the fifth would pass 256 KiB.
    for (char c = 'a'; c <= 'e'; ++c)
        tags.emplace(std::string("yuzu.plugin.p.") + c, std::string(60 * 1024, 'v'));
    tags.emplace("yuzu.plugin.p.f", "small"); // would fit alone, but admission has stopped
    const auto out = st::apply_tag_caps(tags);
    CHECK(out.state.size() == 4);
    REQUIRE(out.dropped.size() == 2);
    CHECK(out.dropped[0].key == "yuzu.plugin.p.e");
    CHECK(out.dropped[1].key == "yuzu.plugin.p.f");
    for (const auto& d : out.dropped)
        CHECK(d.reason == st::DropReason::TotalCap);

    // Deterministic: the same input gives the same output, so the digest is reproducible.
    const auto again = st::apply_tag_caps(tags);
    CHECK(again.state == out.state);
    CHECK(st::state_digest_v1(again.state) == st::state_digest_v1(out.state));
}

// ── Governance round 1 (2026-12-05): boundaries, precedence, admission tiers, pins ──

// The caps and the six interval keys are wire contract (ADR-0073 D1): pin the literals, so a
// changed constant fails here rather than passing every symbolic test.
static_assert(st::kMaxTags == 512);
static_assert(st::kMaxItemBytes == 65536);
static_assert(st::kMaxTotalBytes == 262144);
static_assert(st::kIntervalKeys ==
              std::array<std::string_view, 6>{"yuzu.perf_cpu_pct", "yuzu.perf_commit_pct",
                                              "yuzu.perf_disk_lat_ms", "yuzu.net_rtt_p50_ms",
                                              "yuzu.net_retrans_pct", "yuzu.net_throughput_bps"});

namespace {
std::map<std::string, st::DropReason> drops_of(const st::CappedTags& out) {
    std::map<std::string, st::DropReason> m;
    for (const auto& d : out.dropped)
        m.emplace(d.key, d.reason);
    return m;
}
std::map<std::string, std::string> n_plugin_keys(int n) {
    std::map<std::string, std::string> tags;
    for (int i = 0; i < n; ++i) {
        std::ostringstream k;
        k << "yuzu.plugin.p.k" << (10000 + i);
        tags.emplace(k.str(), "1");
    }
    return tags;
}
} // namespace

TEST_CASE("apply_tag_caps: count cap boundary, exactly 512 then 513", "[status_tags][caps]") {
    const auto at = st::apply_tag_caps(n_plugin_keys(512));
    CHECK(at.state.size() == 512);
    CHECK(at.dropped.empty());
    const auto over = st::apply_tag_caps(n_plugin_keys(513));
    CHECK(over.state.size() == 512);
    REQUIRE(over.dropped.size() == 1);
    CHECK(over.dropped[0].key == "yuzu.plugin.p.k10512");
    CHECK(over.dropped[0].reason == st::DropReason::CountCap);
}

TEST_CASE("apply_tag_caps: total cap boundary, exactly 262144 then 262145 bytes",
          "[status_tags][caps]") {
    // Four keys of 16 bytes; values sized so keys + values total exactly 262144.
    const std::string k1 = "yuzu.plugin.p.a1", k2 = "yuzu.plugin.p.a2", k3 = "yuzu.plugin.p.a3",
                      k4 = "yuzu.plugin.p.a4";
    const std::size_t v = (262144 - 4 * 16) / 4; // 65520, under the 65536 item cap
    std::map<std::string, std::string> exact{{k1, std::string(v, 'v')},
                                             {k2, std::string(v, 'v')},
                                             {k3, std::string(v, 'v')},
                                             {k4, std::string(v, 'v')}};
    const auto at = st::apply_tag_caps(exact);
    CHECK(at.state.size() == 4);
    CHECK(at.dropped.empty());

    auto over_in = exact;
    over_in[k4] += "v"; // one byte past the total
    const auto over = st::apply_tag_caps(over_in);
    CHECK(over.state.size() == 3);
    REQUIRE(over.dropped.size() == 1);
    CHECK(over.dropped[0].key == k4);
    CHECK(over.dropped[0].reason == st::DropReason::TotalCap);
}

TEST_CASE("apply_tag_caps: item cap is in bytes, keys at exactly 65536 are kept",
          "[status_tags][caps]") {
    // A 3-byte UTF-8 character: 21845 characters is 65535 bytes, plus one ASCII byte = 65536.
    std::string multibyte_at;
    for (int i = 0; i < 21845; ++i)
        multibyte_at += "\xe6\x97\xa5";
    multibyte_at += "x";
    REQUIRE(multibyte_at.size() == 65536);
    const std::string multibyte_over = multibyte_at + "x";
    std::map<std::string, std::string> tags{{std::string(65536, 'k'), "v"},
                                            {std::string(65537, 'j'), "v"},
                                            {"yuzu.mb_at", multibyte_at},
                                            {"yuzu.mb_over", multibyte_over}};
    const auto out = st::apply_tag_caps(tags);
    const auto d = drops_of(out);
    CHECK(out.state.count(std::string(65536, 'k')) == 1);
    CHECK(out.state.count("yuzu.mb_at") == 1);
    CHECK(d.at(std::string(65537, 'j')) == st::DropReason::KeyOversize);
    CHECK(d.at("yuzu.mb_over") == st::DropReason::ValueOversize);
}

TEST_CASE("apply_tag_caps: drop-reason precedence is key_oversize, value_oversize, invalid_utf8",
          "[status_tags][caps]") {
    const std::string big_bad_key = std::string(65537, 'k') + "\xff";
    std::map<std::string, std::string> tags{
        {big_bad_key, std::string(65537, 'v')},            // key over, value over, invalid key
        {"yuzu.v_over_bad\xff", std::string(65537, 'v')},  // value over, invalid key
        {"yuzu.perf_cpu_pct", "\xc3"},                     // an interval key with a bad value
        {"yuzu.net_rtt_p50_ms", std::string(65537, '1')}}; // an interval key with an oversize value
    const auto d = drops_of(st::apply_tag_caps(tags));
    CHECK(d.at(big_bad_key) == st::DropReason::KeyOversize);
    CHECK(d.at("yuzu.v_over_bad\xff") == st::DropReason::ValueOversize);
    CHECK(d.at("yuzu.perf_cpu_pct") == st::DropReason::InvalidUtf8);
    CHECK(d.at("yuzu.net_rtt_p50_ms") == st::DropReason::ValueOversize);
}

TEST_CASE("apply_tag_caps: interval keys are admitted before state under the total cap",
          "[status_tags][caps]") {
    // Four LISTED state keys that sort BEFORE every interval key ("yuzu.a..." / "yuzu.c..." <
    // "yuzu.net_..."), sized so the four alone fill the total to within 3 bytes. A single
    // byte-order pass (or any order that is not interval-first) would admit all four and drop the
    // interval keys.
    const std::vector<std::string> early{"yuzu.agent_version", "yuzu.arch",
                                         "yuzu.command_pool_busy", "yuzu.command_pool_queued"};
    std::map<std::string, std::string> tags;
    std::size_t key_bytes = 0;
    for (const auto& k : early) {
        REQUIRE(st::is_exact_state_key(k));
        REQUIRE(k < std::string{"yuzu.net_"});
        key_bytes += k.size();
    }
    const std::size_t each = (st::kMaxTotalBytes - key_bytes) / 4;
    for (const auto& k : early)
        tags.emplace(k, std::string(each, 'v'));
    for (const auto k : st::kIntervalKeys)
        tags.emplace(std::string{k}, "1");
    const auto out = st::apply_tag_caps(tags);
    CHECK(out.interval.size() == 6);
    CHECK(out.state.size() == 3);
    const auto d = drops_of(out);
    CHECK(d.at("yuzu.command_pool_queued") == st::DropReason::TotalCap);
}

TEST_CASE("apply_tag_caps: the stop reason is sticky", "[status_tags][caps]") {
    // Total cap stops admission first; later keys that would also pass the count cap keep
    // total_cap, the reason that stopped admission.
    auto tags = n_plugin_keys(600);
    // Five 60000-byte values sort first: four fit (about 240 KiB), the fifth would pass 256 KiB.
    for (char c = '1'; c <= '5'; ++c)
        tags.emplace(std::string("yuzu.plugin.a.huge") + c, std::string(60000, 'v'));
    const auto out = st::apply_tag_caps(tags);
    CHECK(out.state.size() == 4);
    CHECK(out.dropped.size() == 601);
    REQUIRE_FALSE(out.dropped.empty());
    for (const auto& d : out.dropped)
        CHECK(d.reason == st::DropReason::TotalCap);
}

TEST_CASE("apply_tag_caps: core keys outrank plugin facts on overflow (admission tiers)",
          "[status_tags][caps]") {
    // 600 plugin facts sort BEFORE yuzu.plugins_failed, yuzu.spark_* and yuzu.uptime_s in byte
    // order. The tiers (interval, listed state, prefixed state, unlisted state) keep the listed
    // core keys; the overflow drops plugin facts and the unlisted key.
    auto tags = n_plugin_keys(600);
    tags.emplace("yuzu.plugins_failed", "");
    tags.emplace("yuzu.spark_armed_faulted", "1");
    tags.emplace("yuzu.uptime_s", "10");
    tags.emplace("yuzu.perf_cpu_pct", "3.5");
    tags.emplace("yuzu.zz_unlisted", "1");
    REQUIRE_FALSE(st::classify("yuzu.zz_unlisted").listed);
    const auto out = st::apply_tag_caps(tags);
    CHECK(out.interval.count("yuzu.perf_cpu_pct") == 1);
    CHECK(out.state.count("yuzu.plugins_failed") == 1);
    CHECK(out.state.count("yuzu.spark_armed_faulted") == 1);
    CHECK(out.state.count("yuzu.uptime_s") == 1);
    CHECK(out.interval.size() + out.state.size() == st::kMaxTags);
    const auto d = drops_of(out);
    CHECK(d.at("yuzu.zz_unlisted") == st::DropReason::CountCap);
    CHECK(d.count("yuzu.plugin.p.k10599") == 1);
}

TEST_CASE("apply_tag_caps: agent-core prefix families outrank plugin facts",
          "[status_tags][caps]") {
    // yuzu.plugin. sorts before yuzu.spark_ and yuzu.sync.; the server reads the per-mechanism
    // Spark keys and the daily-sync skip keys, so they must survive a plugin-fact overflow.
    auto tags = n_plugin_keys(600);
    tags.emplace("yuzu.spark_file_watch_rejected", "2");
    tags.emplace("yuzu.sync.installed_software.skip_streak", "3");
    const auto out = st::apply_tag_caps(tags);
    CHECK(out.state.count("yuzu.spark_file_watch_rejected") == 1);
    CHECK(out.state.count("yuzu.sync.installed_software.skip_streak") == 1);
    CHECK(out.state.size() == st::kMaxTags);
    for (const auto& d : out.dropped) {
        CHECK(d.key.starts_with(st::kPluginFactPrefix));
        CHECK(d.reason == st::DropReason::CountCap);
    }
}

namespace {
/// A non-conforming input iterator that keeps the current element INSIDE itself and overwrites
/// it on every increment (cs-CS3): a function that kept views into elements would read freed or
/// overwritten data. The digest copies each key and value, so the result must equal a map's.
struct StashingRange {
    std::vector<std::pair<std::string, std::string>> src;
    struct It {
        const std::vector<std::pair<std::string, std::string>>* v;
        std::size_t i;
        std::pair<std::string, std::string> cur;
        const std::pair<std::string, std::string>& operator*() {
            cur = (*v)[i];
            return cur;
        }
        It& operator++() {
            ++i;
            cur = {std::string(64, '#'), std::string(64, '#')};
            return *this;
        }
        bool operator!=(const It& o) const { return i != o.i; }
    };
    It begin() const { return {&src, 0, {}}; }
    It end() const { return {&src, src.size(), {}}; }
};
} // namespace

TEST_CASE("state_digest_v1: owns every key and value, whatever the range yields",
          "[status_tags][digest]") {
    const std::map<std::string, std::string> m{
        {"yuzu.os", "linux"}, {"yuzu.arch", std::string(100, 'x')}, {"yuzu.healthy", "1"}};
    const auto want = st::state_digest_v1(m);
    const std::vector<std::pair<std::string, std::string>> src(m.begin(), m.end());
    // A view that yields pairs BY VALUE (a temporary per element).
    const auto transformed = src | std::views::transform([](const auto& kv) {
                                 return std::pair<std::string, std::string>{kv.first, kv.second};
                             });
    CHECK(st::state_digest_v1(transformed) == want);
    CHECK(st::state_digest_v1(StashingRange{src}) == want);
}
