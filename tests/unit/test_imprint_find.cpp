// imprint_find.hpp / imprint_rows.hpp: the pure core of imprint.find and imprint.status (ADR-3019 D7, D11-D13).
// No store and no filesystem: every case feeds the code a request text or a snapshot.

#include "imprint_find.hpp"
#include "imprint_rows.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <string>
#include <vector>

using namespace yuzu::imprint;

namespace {

/// The hex of a digest whose bytes are all `b`: 64 characters.
std::string hex_of_byte(unsigned b, bool upper = false) {
    static constexpr char kLower[] = "0123456789abcdef";
    static constexpr char kUpper[] = "0123456789ABCDEF";
    const char* digits = upper ? kUpper : kLower;
    std::string out;
    for (int i = 0; i < 32; ++i) {
        out += digits[(b >> 4) & 0xF];
        out += digits[b & 0xF];
    }
    return out;
}

} // namespace

TEST_CASE("imprint find: one digest and sixty-four digests parse, sixty-five are refused", "[imprint][find]") {
    CHECK(kMaxDigests == 64);
    const auto one = parse_find_request(hex_of_byte(0xAB));
    REQUIRE(one);
    CHECK(one->digests.size() == 1);
    CHECK(one->digests[0][0] == 0xAB);

    std::string many;
    for (unsigned i = 0; i < 64; ++i)
        many += hex_of_byte(i);
    const auto sixty_four = parse_find_request(many);
    REQUIRE(sixty_four);
    CHECK(sixty_four->digests.size() == 64);
    CHECK(many.size() == 4096);

    const auto over = parse_find_request(many + hex_of_byte(64));
    REQUIRE_FALSE(over);
    CHECK(over.error() == FindFault::too_many_digests);
}

TEST_CASE("imprint find: an empty request and a length that is not whole digests are refused", "[imprint][find]") {
    CHECK(parse_find_request("").error() == FindFault::no_digests);
    CHECK(parse_find_request(hex_of_byte(1).substr(1)).error() == FindFault::bad_digests);        // 63
    CHECK(parse_find_request(hex_of_byte(1) + "a").error() == FindFault::bad_digests);            // 65
    CHECK(parse_find_request(hex_of_byte(1) + hex_of_byte(2).substr(2)).error() == FindFault::bad_digests);
}

TEST_CASE("imprint find: a character that is not hex is refused before anything is decoded", "[imprint][find]") {
    for (const char bad : {'g', ' ', 'G', '-', '\n', '\0', static_cast<char>(0xC3), static_cast<char>(0xFF)}) {
        auto text = hex_of_byte(0x11);
        text[17] = bad;
        const auto parsed = parse_find_request(std::string_view{text.data(), text.size()});
        REQUIRE_FALSE(parsed);
        CHECK(parsed.error() == FindFault::bad_digests);
    }
}

TEST_CASE("imprint find: upper and lower case name one digest and a repeated digest is read once", "[imprint][find]") {
    const auto lower = parse_find_request(hex_of_byte(0xCD));
    const auto upper = parse_find_request(hex_of_byte(0xCD, true));
    REQUIRE(lower);
    REQUIRE(upper);
    CHECK(lower->digests == upper->digests);

    const auto repeated = parse_find_request(hex_of_byte(0xCD) + hex_of_byte(0x01) + hex_of_byte(0xCD, true));
    REQUIRE(repeated);
    CHECK(repeated->digests.size() == 2);
    CHECK(repeated->digests[0][0] == 0xCD);
    CHECK(repeated->digests[1][0] == 0x01);
}

TEST_CASE("imprint find: a refusal is a closed token that holds no byte of the request", "[imprint][find]") {
    const std::string secret = "zz-the-request-text-zz";
    for (const auto& text : {secret, secret + hex_of_byte(1), std::string{}}) {
        const auto parsed = parse_find_request(text);
        REQUIRE_FALSE(parsed);
        const std::string token = to_string(parsed.error());
        CHECK(token.find("zz") == std::string::npos);
        CHECK(token.find(secret) == std::string::npos);
    }
}

TEST_CASE("imprint find: the bounds are the stated ones and an answer fits its caps", "[imprint][find][rows]") {
    CHECK(kMaxDigests == 64);
    CHECK(kMaxMatchRows == 200);
    CHECK(kMaxVolumeRows == 16);
    CHECK(kMaxGapRows == 24);
    CHECK(kMaxAnswerRows == 244);
    CHECK(kMaxLineBytes == 4096);
    CHECK(kMaxAnswerBytes == 244 * 4097);
}

TEST_CASE("imprint find: row 200 of a kind is kept and row 201 is cut and counted", "[imprint][find][rows]") {
    AnswerBuilder b;
    for (std::size_t i = 0; i < kMaxMatchRows; ++i)
        REQUIRE(b.add(RowKind::match, "match|" + std::to_string(i)));
    CHECK(b.kept(RowKind::match) == 200);
    CHECK_FALSE(b.add(RowKind::match, "match|201"));
    CHECK(b.kept(RowKind::match) == 200);
    CHECK(b.cut(RowKind::match) == 1);
    CHECK(b.rows().size() == 200);
    // another kind is not held to the match cap
    CHECK(b.add(RowKind::volume, "volume|x"));
}

TEST_CASE("imprint find: a line past the limit is cut, a line at the limit is kept", "[imprint][find][rows]") {
    AnswerBuilder b;
    CHECK(b.add(RowKind::gap, std::string(kMaxLineBytes, 'a')));
    CHECK_FALSE(b.add(RowKind::gap, std::string(kMaxLineBytes + 1, 'a')));
    CHECK(b.cut(RowKind::gap) == 1);
}

TEST_CASE("imprint find: a full answer at the line limit stays within one MiB", "[imprint][find][rows]") {
    AnswerBuilder b;
    for (std::size_t i = 0; i < kMaxMatchRows; ++i)
        b.add(RowKind::match, std::string(kMaxLineBytes, 'm'));
    for (std::size_t i = 0; i < kMaxVolumeRows; ++i)
        b.add(RowKind::volume, std::string(kMaxLineBytes, 'v'));
    for (std::size_t i = 0; i < kMaxGapRows; ++i)
        b.add(RowKind::gap, std::string(kMaxLineBytes, 'g'));
    for (std::size_t i = 0; i < 4; ++i)
        b.add(RowKind::fixed, std::string(kMaxLineBytes, 'f'));
    std::size_t bytes = 0;
    for (const auto& row : b.rows())
        bytes += row.size() + 1;
    CHECK(b.rows().size() == kMaxAnswerRows);
    CHECK(bytes <= 1024 * 1024);
}

TEST_CASE("imprint find: a digest reads back as lower-case hex", "[imprint][find][rows]") {
    Sha256Digest d{};
    d[0] = 0xAB;
    d[31] = 0x0F;
    const auto hex = hex_of(d);
    CHECK(hex.size() == 64);
    CHECK(hex.substr(0, 2) == "ab");
    CHECK(hex.substr(62) == "0f");
    CHECK(parse_find_request(hex).value().digests[0] == d);
}

namespace {

VolumeRecord volume_at(std::string mount, int64_t id = 1) {
    VolumeRecord v;
    v.volume_id = id;
    v.mount_path = std::move(mount);
    v.fs_type = "apfs";
    v.state = VolumeState::current;
    v.coverage_generation = 3;
    v.last_reconcile_at = 1000;
    v.state_changed_at = 900;
    return v;
}

std::size_t count_of(const std::string& line, char c) { return static_cast<std::size_t>(std::ranges::count(line, c)); }

} // namespace

TEST_CASE("imprint rows: a volume row holds its state, generation and times in seven columns", "[imprint][find][rows]") {
    CHECK(volume_row(volume_at("/Volumes/data")) == "volume|/Volumes/data|apfs|current|gen=3|reconciled=1000|changed=900");
}

TEST_CASE("imprint rows: a mount holding | newline control bytes or invalid UTF-8 makes one line of seven columns",
          "[imprint][find][rows]") {
    using yuzu::shared::file_search::decode_name;
    for (const std::string& raw : {std::string{"/a|b"}, std::string{"/a\nb"}, std::string{"/a\r\nb"},
                                   std::string{"/a\x01\x1f" "b"}, std::string{"/a%41b"}, std::string{"/a\xff\xfe" "b"},
                                   std::string{"/a\\b"}, std::string{"/find|ok|x"}}) {
        const auto row = volume_row(volume_at(raw));
        INFO(row);
        CHECK(row.find('\n') == std::string::npos);
        CHECK(row.find('\r') == std::string::npos);
        CHECK(count_of(row, '|') == 6);
        const auto mount = row.substr(7, row.find('|', 7) - 7);
        REQUIRE(decode_name(mount));
        CHECK(*decode_name(mount) == raw);
    }
}

TEST_CASE("imprint rows: seventeen volumes show sixteen and drop one; a mount too long for a line is dropped",
          "[imprint][find][rows]") {
    std::vector<VolumeRecord> volumes;
    for (int64_t i = 1; i <= 17; ++i)
        volumes.push_back(volume_at("/v" + std::to_string(i), i));
    auto shown = shown_volumes(volumes);
    CHECK(shown.shown.size() == 16);
    CHECK(shown.dropped == 1);

    volumes.resize(2);
    volumes[0] = volume_at(std::string(kMaxLineBytes, 'x'), 1);
    shown = shown_volumes(volumes);
    REQUIRE(shown.shown.size() == 1);
    CHECK(shown.shown[0] == 1);
    CHECK(shown.dropped == 1);

    AnswerBuilder b;
    add_volume_rows(b, volumes, shown);
    REQUIRE(b.rows().size() == 2);
    CHECK(b.rows()[1] == "volumes_dropped|1");
}

TEST_CASE("imprint rows: coverage reads complete only with nothing left out and names every reason it holds",
          "[imprint][find][rows]") {
    CoverageVerdict v;
    v.complete = true;
    CHECK(coverage_row(v, {}) == "coverage|complete|-");

    for (std::size_t i = 0; i < kReasonCount; ++i) {
        CoverageVerdict one;
        one.counts[i] = 4;
        one.complete = false;
        const auto row = coverage_row(one, {});
        CHECK(row == std::string{"coverage|partial|"} + to_string(static_cast<Reason>(i)) + "=4");
    }
    // the answer's own reasons make a complete verdict partial, each under its own name
    CHECK(coverage_row(v, {.truncated = 2}) == "coverage|partial|truncated=2");
    CHECK(coverage_row(v, {.unverified = 1}) == "coverage|partial|unverified=1");
    CHECK(coverage_row(v, {.off = true}) == "coverage|partial|off=1");
    CHECK(coverage_row(v, {.excluded = 3}) == "coverage|partial|excluded=3");
    CHECK(coverage_row(v, {.truncated = 1, .unverified = 2, .off = true}) ==
          "coverage|partial|truncated=1,unverified=2,off=1");
}

TEST_CASE("imprint rows: a trailer carries its counts and the rows before it", "[imprint][find][rows]") {
    CHECK(trailer_row("find", "ok", "", {{"digests", 2}, {"matches", 5}}, 9) == "find|ok|-|digests=2|matches=5|rows=9");
    CHECK(trailer_row("status", "failed", "store_unavailable", {}, 0) == "status|failed|store_unavailable|rows=0");
}

namespace {

CoverageRow stored(std::string scope, std::string kind = "gap", std::string reason = "entry_unreadable",
                   int64_t entries = 2) {
    CoverageRow r;
    r.scope_path = std::move(scope);
    r.kind = std::move(kind);
    r.reason = std::move(reason);
    r.entries = entries;
    return r;
}

/// One volume per mount, each with the stored rows given, the device holding `pending` files.
AnswerSnapshot snapshot_of(std::vector<std::pair<VolumeRecord, std::vector<CoverageRow>>> vols, int64_t pending = 0) {
    AnswerSnapshot snap;
    for (auto& [v, rows] : vols) {
        VolumeRemainder rem;
        rem.total = static_cast<int64_t>(rows.size());
        rem.rows = std::move(rows);
        snap.volumes.push_back(std::move(v));
        snap.remainders.push_back(std::move(rem));
    }
    snap.facts.add(Reason::pending, pending);
    return snap;
}

VolumeRecord in_state(std::string mount, VolumeState state, int64_t id = 1) {
    auto v = volume_at(std::move(mount), id);
    v.state = state;
    return v;
}

Remainder remainder_of(const AnswerSnapshot& snap) { return remainder_rows(snap, shown_volumes(snap.volumes)); }

} // namespace

TEST_CASE("imprint remainder: a walked volume with nothing left out has no gap row", "[imprint][find][remainder]") {
    const auto r = remainder_of(snapshot_of({{in_state("/a", VolumeState::current), {}}}));
    CHECK(r.rows.empty());
    CHECK(r.dropped == 0);
    CHECK_FALSE(r.whole_device);
}

TEST_CASE("imprint remainder: a pending file anywhere gives every walked shown volume a volume-wide pending row",
          "[imprint][find][remainder]") {
    const auto r = remainder_of(snapshot_of(
        {{in_state("/a", VolumeState::current, 1), {}}, {in_state("/b", VolumeState::capped, 2), {}}}, 5));
    REQUIRE(r.rows.size() == 2);
    CHECK(r.rows[0] == "gap|/a|pending|entries=unknown");
    CHECK(r.rows[1] == "gap|/b|pending|entries=unknown");
}

TEST_CASE("imprint remainder: a building, reconciling or unsupported volume is one volume-wide row of its state",
          "[imprint][find][remainder]") {
    const auto r = remainder_of(snapshot_of({{in_state("/a", VolumeState::building, 1), {stored("/a/x")}},
                                             {in_state("/b", VolumeState::reconciling, 2), {}},
                                             {in_state("/c", VolumeState::unsupported, 3), {}},
                                             {in_state("/d", VolumeState::detached, 4), {stored("/d/x")}}},
                                            9));
    REQUIRE(r.rows.size() == 3);
    CHECK(r.rows[0] == "gap|/a|building|entries=unknown");
    CHECK(r.rows[1] == "gap|/b|reconciling|entries=unknown");
    CHECK(r.rows[2] == "gap|/c|unsupported|entries=unknown");
    CHECK(r.dropped == 0);
}

TEST_CASE("imprint remainder: a walked volume states its stored rows by class and entries", "[imprint][find][remainder]") {
    const auto r = remainder_of(snapshot_of({{in_state("/a", VolumeState::current),
                                              {stored("/a/x", "excluded", "operator_excluded", 0),
                                               stored("/a/y", "evicted", "", 7), stored("/a/z", "failed", "x", 3)}}}));
    REQUIRE(r.rows.size() == 3);
    CHECK(r.rows[0] == "gap|/a/x|excluded|entries=unknown");
    CHECK(r.rows[1] == "gap|/a/y|evicted|entries=7");
    CHECK(r.rows[2] == "gap|/a/z|failed|entries=3");
}

TEST_CASE("imprint remainder: rows past a volume's share fold to one volume-wide row", "[imprint][find][remainder]") {
    std::vector<CoverageRow> many;
    for (int i = 0; i < 25; ++i)
        many.push_back(stored("/a/d" + std::to_string(i)));
    auto snap = snapshot_of({{in_state("/a", VolumeState::current), many}});
    snap.remainders[0].rows.resize(25);
    snap.remainders[0].total = 30; // the store holds more than it read
    auto r = remainder_of(snap);
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "gap|/a|folded|entries=30");
    CHECK(r.dropped == 30);

    // with 16 volumes the share is one row: two stored rows fold, one row stays
    std::vector<std::pair<VolumeRecord, std::vector<CoverageRow>>> vols;
    for (int64_t i = 1; i <= 16; ++i)
        vols.push_back({in_state("/v" + std::to_string(i), VolumeState::current, i),
                        i == 1 ? std::vector<CoverageRow>{stored("/v1/a"), stored("/v1/b")}
                               : std::vector<CoverageRow>{stored("/v" + std::to_string(i) + "/a")}});
    r = remainder_of(snapshot_of(std::move(vols)));
    CHECK(r.rows.size() == 16);
    CHECK(r.rows[0] == "gap|/v1|folded|entries=2");
    CHECK(r.dropped == 2);
}

TEST_CASE("imprint remainder: a scope too long for a line folds to its volume", "[imprint][find][remainder]") {
    const auto r = remainder_of(snapshot_of({{in_state("/a", VolumeState::current), {stored("/a/" + std::string(5000, 'x'))}}}));
    REQUIRE(r.rows.size() == 1);
    CHECK(r.rows[0] == "gap|/a|folded|entries=1");
}

TEST_CASE("imprint remainder: seventeen volumes read as the whole device", "[imprint][find][remainder]") {
    std::vector<std::pair<VolumeRecord, std::vector<CoverageRow>>> vols;
    for (int64_t i = 1; i <= 17; ++i)
        vols.push_back({in_state("/v" + std::to_string(i), VolumeState::current, i), {}});
    const auto snap = snapshot_of(std::move(vols));
    const auto shown = shown_volumes(snap.volumes);
    CHECK(shown.dropped == 1);
    CHECK(remainder_rows(snap, shown).whole_device);
}

TEST_CASE("imprint remainder: every stored scope lies under an emitted scope or the answer reads whole-device",
          "[imprint][find][remainder]") {
    const auto under = [](const std::string& scope, const std::string& base) {
        return scope == base || (scope.size() > base.size() && scope.starts_with(base) && scope[base.size()] == '/');
    };
    for (const std::size_t volume_count : {1u, 3u, 16u, 17u}) {
        for (const std::size_t rows_each : {0u, 1u, 2u, 30u}) {
            for (const int64_t pending : {0, 4}) {
                std::vector<std::pair<VolumeRecord, std::vector<CoverageRow>>> vols;
                for (std::size_t v = 1; v <= volume_count; ++v) {
                    const std::string mount = "/v" + std::to_string(v);
                    std::vector<CoverageRow> rows;
                    for (std::size_t r = 0; r < std::min<std::size_t>(rows_each, 25); ++r)
                        rows.push_back(stored(mount + "/d" + std::to_string(r)));
                    vols.push_back({in_state(mount, VolumeState::current, static_cast<int64_t>(v)), std::move(rows)});
                }
                auto snap = snapshot_of(std::move(vols), pending);
                for (auto& rem : snap.remainders)
                    rem.total = static_cast<int64_t>(rows_each);
                const auto shown = shown_volumes(snap.volumes);
                const auto remainder = remainder_rows(snap, shown);
                REQUIRE(remainder.rows.size() <= kMaxGapRows);
                if (remainder.whole_device)
                    continue;
                for (std::size_t i = 0; i < snap.volumes.size(); ++i) {
                    for (const auto& row : snap.remainders[i].rows) {
                        bool covered = false;
                        for (const auto& emitted : remainder.rows) {
                            const auto scope = emitted.substr(4, emitted.find('|', 4) - 4);
                            covered = covered || under(row.scope_path, scope);
                        }
                        INFO(row.scope_path << " volumes=" << volume_count << " rows=" << rows_each);
                        CHECK(covered);
                    }
                }
            }
        }
    }
}
