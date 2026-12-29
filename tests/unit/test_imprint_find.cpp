// imprint_find.hpp / imprint_rows.hpp: the pure core of imprint.find and imprint.status (ADR-3019 D7, D11-D13).
// No store and no filesystem: every case feeds the code a request text or a snapshot.

#include "imprint_find.hpp"
#include "imprint_rows.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <string>
#include <thread>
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

TEST_CASE("imprint find: after names the position a lone digest resumes from", "[imprint][find]") {
    const auto none = parse_find_request(hex_of_byte(1));
    REQUIRE(none);
    CHECK(none->after_file == 0);
    CHECK(none->after_path == 0);
    CHECK(answer_read_of(*none).after_file == 0);

    const auto at = parse_find_request(hex_of_byte(1), "412.3");
    REQUIRE(at);
    CHECK(at->after_file == 412);
    CHECK(at->after_path == 3);
    const auto read = answer_read_of(*at);
    CHECK(read.quota == kMaxMatchRows);
    CHECK(read.after_file == 412);
    CHECK(read.after_path == 3);

    const auto empty = parse_find_request(hex_of_byte(1), "");
    REQUIRE(empty);
    CHECK(empty->after_file == 0);
}

TEST_CASE("imprint find: an after that is not one position of one digest is refused as bad_after", "[imprint][find]") {
    for (const char* after : {"412", "412.", ".3", "0.3", "3.0", "-1.3", "+1.3", "1.3.4", "a.b", " 1.2", "1.2 ", "1,2",
                              "99999999999999999999.1", "1.99999999999999999999"}) {
        INFO(after);
        const auto parsed = parse_find_request(hex_of_byte(1), after);
        REQUIRE_FALSE(parsed);
        CHECK(parsed.error() == FindFault::bad_after);
    }
    // more than one digest, or none, never resumes
    const auto two = parse_find_request(hex_of_byte(1) + hex_of_byte(2), "1.1");
    REQUIRE_FALSE(two);
    CHECK(two.error() == FindFault::bad_after);
    const auto repeated = parse_find_request(hex_of_byte(1) + hex_of_byte(1), "1.1"); // the same digest twice is one digest
    CHECK(repeated);
    CHECK(std::string{to_string(FindFault::bad_after)} == "bad_after");
    // an invalid digest list is named first
    const auto none = parse_find_request("", "1.1");
    REQUIRE_FALSE(none);
    CHECK(none.error() == FindFault::no_digests);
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
    CHECK(kMaxAnswerRows == 245);
    CHECK(kMaxLineBytes == 4096);
    CHECK(kMaxAnswerBytes == 245 * 4097);
    CHECK(kMaxStatusRows == 116);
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
    // the four fixed rows a find answer holds (two dropped counts, the not-indexed row, the coverage row) and one
    // standing for the trailer, which an answer appends after the builder's rows
    for (std::size_t i = 0; i < 5; ++i)
        b.add(RowKind::fixed, std::string(kMaxLineBytes, 'f'));
    std::size_t bytes = 0;
    for (const auto& row : b.rows())
        bytes += row.size() + 1;
    CHECK(b.rows().size() == kMaxAnswerRows);
    CHECK(b.rows().size() < kStoreRowsPerAgent);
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
    CHECK(coverage_row(v, {.loss_unrecorded = 1}) == "coverage|partial|loss_unrecorded=1");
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
        snap.facts.add_volume(v.state);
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

// ---- answer_find ----

namespace {

Sha256Digest digest_of_byte(unsigned b) {
    Sha256Digest d{};
    d.fill(static_cast<std::uint8_t>(b));
    return d;
}

DigestMatch match_of(unsigned b, int64_t file_row, int64_t path_row, std::string path, int64_t volume = 1) {
    DigestMatch m;
    m.digest = digest_of_byte(b);
    m.file_row = file_row;
    m.path_row = path_row;
    m.size = 100 + file_row;
    m.hashed_at = 5000;
    m.volume_id = volume;
    m.path = std::move(path);
    return m;
}

/// A complete snapshot of one current volume holding nothing left out, with one match list per digest.
AnswerSnapshot found(std::vector<std::vector<DigestMatch>> matches) {
    AnswerSnapshot snap = snapshot_of({{in_state("/", VolumeState::current), {}}});
    snap.matches = std::move(matches);
    return snap;
}

FindRequest request_of(std::initializer_list<unsigned> bytes) {
    FindRequest r;
    for (const auto b : bytes)
        r.digests.push_back(digest_of_byte(b));
    return r;
}

const ExcludedFn kNothingExcluded = [](const std::string&) { return false; };

std::size_t rows_starting(const FindAnswer& a, std::string_view prefix) {
    return static_cast<std::size_t>(std::ranges::count_if(a.rows, [&](const auto& r) { return r.starts_with(prefix); }));
}

} // namespace

TEST_CASE("imprint find: a stored digest answers its match row, the not-indexed row, a coverage row and one trailer",
          "[imprint][find][answer]") {
    const auto answer = answer_find(request_of({7}), found({{match_of(7, 11, 21, "/a/b.txt")}}), kNothingExcluded);
    REQUIRE_FALSE(answer.failed);
    CHECK(answer.complete);
    REQUIRE(answer.rows.size() == 7);
    CHECK(answer.rows[0] == "match|" + hex_of_byte(7) + "|/a/b.txt|111|5000|vol=1|gen=3|at=11.21|indexed|more=0");
    CHECK(answer.rows[1].starts_with("volume|/|"));
    CHECK(answer.rows[2] == "volumes_dropped|0");
    CHECK(answer.rows[3] == "gaps_dropped|0");
    CHECK(answer.rows[4] == "not_indexed|other_streams"); // the helper volume is apfs
    CHECK(answer.rows[5] == "coverage|complete|-");
    CHECK(answer.rows[6].starts_with("find|ok|-|digests=1|matches=1|"));
    CHECK(rows_starting(answer, "find|") == 1);
}

TEST_CASE("imprint find: the answer states the observations it rests on, never the disk's state now",
          "[imprint][find][answer]") {
    const auto answer = answer_find(request_of({7}), found({{match_of(7, 11, 21, "/a/b.txt")}}), kNothingExcluded);
    REQUIRE(answer.rows.size() >= 2);
    CHECK(answer.rows[0].find("|5000|vol=1|gen=3|") != std::string::npos); // when it was hashed, and the generation
    CHECK(answer.rows[1] == "volume|/|apfs|current|gen=3|reconciled=1000|changed=900");
}

TEST_CASE("imprint find: the trailer is last, one, and counts the rows before it", "[imprint][find][answer]") {
    const auto answer = answer_find(request_of({7, 8}), found({{match_of(7, 11, 21, "/a")}, {}}), kNothingExcluded);
    CHECK(answer.rows.back() == "find|ok|-|digests=2|matches=1|unverified=0|cut=0|unnamed=0|volumes=1|gaps=0|rows=" +
                                    std::to_string(answer.rows.size() - 1));
}

TEST_CASE("imprint find: every name of a file is its own match row in position order", "[imprint][find][answer]") {
    const auto answer = answer_find(request_of({7}),
                                    found({{match_of(7, 11, 21, "/a/one"), match_of(7, 11, 22, "/b/two"),
                                            match_of(7, 11, 23, "/c/three")}}),
                                    kNothingExcluded);
    CHECK(rows_starting(answer, "match|") == 3);
    CHECK(answer.rows[0].find("|at=11.21|") != std::string::npos);
    CHECK(answer.rows[2].find("|at=11.23|") != std::string::npos);
}

TEST_CASE("imprint find: no match with complete facts reads complete, with a pending file reads partial, with no volume partial",
          "[imprint][find][answer]") {
    auto snap = found({{}});
    auto answer = answer_find(request_of({1}), snap, kNothingExcluded);
    CHECK(answer.complete);
    CHECK(rows_starting(answer, "match|") == 0);
    CHECK(answer.rows[answer.rows.size() - 2] == "coverage|complete|-");

    snap.facts.add(Reason::pending, 2);
    answer = answer_find(request_of({1}), snap, kNothingExcluded);
    CHECK_FALSE(answer.complete);
    CHECK(answer.rows[answer.rows.size() - 2] == "coverage|partial|pending=2");

    AnswerSnapshot none;
    none.matches = {{}};
    none.facts = DeviceFacts{};
    answer = answer_find(request_of({1}), none, kNothingExcluded);
    CHECK_FALSE(answer.complete);
    CHECK(answer.rows[answer.rows.size() - 2] == "coverage|partial|no_volume=1");
}

TEST_CASE("imprint find: the switch off answers no match row and reads partial with off=1 whatever the store holds",
          "[imprint][find][answer]") {
    auto snap = found({{match_of(7, 11, 21, "/a")}});
    snap.settings.enabled = false;
    const auto answer = answer_find(request_of({7}), snap, kNothingExcluded);
    CHECK(rows_starting(answer, "match|") == 0);
    CHECK_FALSE(answer.complete);
    CHECK(answer.rows[answer.rows.size() - 2] == "coverage|partial|off=1");
}

TEST_CASE("imprint find: a candidate the exclusions cover is not reported and adds to excluded", "[imprint][find][answer]") {
    const ExcludedFn under_secret = [](const std::string& p) { return p.starts_with("/secret/"); };
    const auto answer = answer_find(request_of({7}),
                                    found({{match_of(7, 11, 21, "/secret/a"), match_of(7, 12, 22, "/open/b")}}),
                                    under_secret);
    CHECK(rows_starting(answer, "match|") == 1);
    CHECK(answer.rows[0].find("/open/b") != std::string::npos);
    CHECK_FALSE(answer.complete);
    CHECK(answer.rows[answer.rows.size() - 2] == "coverage|partial|excluded=1");
}

TEST_CASE("imprint find: a store that could not be read answers failed with no match and no coverage row",
          "[imprint][find][answer]") {
    const auto answer = answer_find(request_of({7}), std::unexpected(std::string{"disk on fire"}), kNothingExcluded);
    CHECK(answer.failed);
    REQUIRE(answer.rows.size() == 1);
    CHECK(answer.rows[0].starts_with("find|failed|store_unavailable|"));
    CHECK(answer.rows[0].find("disk") == std::string::npos);
}

TEST_CASE("imprint find: the match rows are shared by quota and a digest with a stored match always shows one",
          "[imprint][find][answer]") {
    // one digest takes 200 of 201 read
    std::vector<DigestMatch> many;
    for (int64_t i = 1; i <= 201; ++i)
        many.push_back(match_of(1, i, i, "/f" + std::to_string(i)));
    auto answer = answer_find(request_of({1}), found({many}), kNothingExcluded);
    CHECK(rows_starting(answer, "match|") == 200);
    CHECK(rows_starting(answer, "match|") - 1 == 199);
    CHECK(answer.rows[199].ends_with("|more=1"));
    CHECK(answer.rows[198].ends_with("|more=0"));
    CHECK(answer.rows.back().find("|cut=1|") != std::string::npos);
    CHECK_FALSE(answer.complete);

    // 64 digests take three rows each, and each has a fourth read
    std::vector<std::vector<DigestMatch>> lists;
    for (unsigned d = 0; d < 64; ++d) {
        std::vector<DigestMatch> list;
        for (int64_t i = 1; i <= 4; ++i)
            list.push_back(match_of(d, d * 10 + i, d * 10 + i, "/d" + std::to_string(d) + "/f" + std::to_string(i)));
        lists.push_back(std::move(list));
    }
    FindRequest r;
    for (unsigned d = 0; d < 64; ++d)
        r.digests.push_back(digest_of_byte(d));
    answer = answer_find(r, found(lists), kNothingExcluded);
    CHECK(rows_starting(answer, "match|") == 192);
    CHECK(answer.rows.back().find("|cut=64|") != std::string::npos);
    for (unsigned d = 0; d < 64; ++d) {
        const auto h = "match|" + hex_of_byte(d) + "|";
        CHECK(std::ranges::count_if(answer.rows, [&](const auto& row) { return row.starts_with(h); }) == 3);
    }
}

TEST_CASE("imprint find: only the last shown row of a cut digest carries more=1 and the coverage names truncated",
          "[imprint][find][answer]") {
    std::vector<DigestMatch> list;
    for (int64_t i = 1; i <= 4; ++i)
        list.push_back(match_of(2, i, i, "/f" + std::to_string(i)));
    FindRequest r = request_of({1, 2});
    // two digests share 200: each has 100, so make the cut by giving the second 101 names
    list.clear();
    for (int64_t i = 1; i <= 101; ++i)
        list.push_back(match_of(2, i, i, "/f" + std::to_string(i)));
    const auto answer = answer_find(r, found({{match_of(1, 900, 900, "/one")}, list}), kNothingExcluded);
    CHECK(rows_starting(answer, "match|") == 101);
    CHECK(std::ranges::count_if(answer.rows, [](const auto& row) { return row.ends_with("|more=1"); }) == 1);
    CHECK(answer.rows[answer.rows.size() - 2] == "coverage|partial|truncated=1");
}

namespace {

/// One digest's window of `count` stored names, the first `hidden` of them under an excluded directory.
FindAnswer answer_with_hidden(int64_t count, int64_t hidden) {
    std::vector<DigestMatch> window;
    for (int64_t i = 1; i <= count; ++i)
        window.push_back(match_of(1, i, i + 1000, std::string{i <= hidden ? "/x/f" : "/f"} + std::to_string(i)));
    return answer_find(request_of({1}), found({window}), [](const std::string& path) { return path.starts_with("/x/"); });
}

} // namespace

TEST_CASE("imprint find: a cut window with a shown row gets no resume row", "[imprint][find][answer]") {
    const auto answer = answer_with_hidden(201, 150); // over the share of 200, with 51 names shown
    CHECK(rows_starting(answer, "resume|") == 0);
    CHECK(rows_starting(answer, "match|") == 51);
    CHECK(answer.rows[50].ends_with("|more=1"));
}

TEST_CASE("imprint find: a cut window that an exclusion hid is continued by one pathless resume row",
          "[imprint][find][answer]") {
    const auto answer = answer_with_hidden(201, 201);
    CHECK(rows_starting(answer, "match|") == 0);
    REQUIRE(rows_starting(answer, "resume|") == 1);
    CHECK(answer.rows[0] == "resume|" + hex_of_byte(1) + "||-|-|-|-|at=201.1201|excluded|more=1");
    CHECK(answer.rows.back().find("|cut=1|") != std::string::npos);
    CHECK(answer.rows[answer.rows.size() - 2].starts_with("coverage|partial|"));
    CHECK(answer.rows[answer.rows.size() - 2].find("truncated=1") != std::string::npos);
    CHECK(answer.rows[answer.rows.size() - 2].find("excluded=201") != std::string::npos);
    // the position the row names is one a lookup resumes after
    const auto next = parse_find_request(hex_of_byte(1), "201.1201");
    REQUIRE(next);
    CHECK(next->after_file == 201);
    CHECK(next->after_path == 1201);
}

TEST_CASE("imprint find: a window within its share that an exclusion hid writes no resume row and is not truncated",
          "[imprint][find][answer]") {
    const auto answer = answer_with_hidden(200, 200);
    CHECK(rows_starting(answer, "resume|") == 0);
    CHECK(answer.rows.back().find("|cut=0|") != std::string::npos);
    CHECK(answer.rows[answer.rows.size() - 2].find("truncated") == std::string::npos);
}

TEST_CASE("imprint find: a path longer than a line is shown with an empty path field and counted unnamed",
          "[imprint][find][answer]") {
    const auto answer = answer_find(request_of({3}),
                                    found({{match_of(3, 1, 1, "/" + std::string(5000, 'x')),
                                            match_of(3, 1, 2, "/short")}}),
                                    kNothingExcluded);
    REQUIRE(rows_starting(answer, "match|") == 2);
    CHECK(answer.rows[0] == "match|" + hex_of_byte(3) + "||101|5000|vol=1|gen=3|at=1.1|indexed|more=0");
    CHECK(answer.rows.back().find("|unnamed=1|") != std::string::npos);
    for (const auto& row : answer.rows)
        CHECK(row.size() <= kMaxLineBytes);
}

TEST_CASE("imprint answer state: a rehash answer with an overlong path on an unverified row is known",
          "[imprint][find][answer]") {
    const RehashStatus status{{1, ""}, {2, "mismatch"}};
    const auto answer = answer_find(request_of({3}),
                                    found({{match_of(3, 1, 1, "/" + std::string(5000, 'x')),
                                            match_of(3, 2, 1, "/" + std::string(5000, 'y'))}}),
                                    kNothingExcluded, &status);
    REQUIRE(rows_starting(answer, "match|") == 1);
    REQUIRE(rows_starting(answer, "unverified|") == 1);
    CHECK(answer.rows.back().find("|unnamed=2|") != std::string::npos); // the writer counts both
    const auto state = answer_state(answer.rows);
    CHECK(state.known); // and the reader reads the same two
    CHECK_FALSE(state.absent_is_certain()); // an unverified row leaves the answer partial
}

TEST_CASE("imprint find: a path that spells a trailer cannot make a second one", "[imprint][find][answer]") {
    const auto answer = answer_find(request_of({3}),
                                    found({{match_of(3, 1, 1, "/x\nfind|ok|-|digests=1|rows=0\nfind|ok|y")}}),
                                    kNothingExcluded);
    CHECK(rows_starting(answer, "find|") == 1); // the real trailer only
    for (const auto& row : answer.rows)
        CHECK(row.find('\n') == std::string::npos);
}

// ---- reading an answer back ----

namespace {

/// A whole answer: two match rows, two volumes, one gap, coverage partial, a trailer.
std::vector<std::string> whole_answer() {
    auto snap = snapshot_of({{in_state("/a", VolumeState::current, 1), {stored("/a/x")}},
                             {in_state("/b", VolumeState::current, 2), {}}});
    snap.matches = {{match_of(1, 1, 1, "/a/f1"), match_of(1, 1, 2, "/b/f1", 2)}};
    snap.facts.add(Reason::reconciling, 2); // what the stored gap row holds
    return answer_find(request_of({1}), snap, kNothingExcluded).rows;
}

} // namespace

TEST_CASE("imprint answer state: an untouched answer is known and reads what its rows say", "[imprint][find][state]") {
    const auto rows = whole_answer();
    const auto state = answer_state(rows);
    CHECK(state.known);
    CHECK_FALSE(state.complete); // the gap row
    CHECK_FALSE(state.whole_device);
    REQUIRE(state.scopes.size() == 1);
    CHECK(state.scopes[0] == "/a/x");
    CHECK_FALSE(state.absent_is_certain());
}

TEST_CASE("imprint answer state: deleting any interior row in turn reads unknown", "[imprint][find][state]") {
    const auto rows = whole_answer();
    REQUIRE(rows.size() > 5);
    for (std::size_t i = 0; i + 1 < rows.size(); ++i) {
        auto cut = rows;
        cut.erase(cut.begin() + static_cast<std::ptrdiff_t>(i));
        INFO("row " << i << ": " << rows[i]);
        CHECK_FALSE(answer_state(cut).known);
    }
}

TEST_CASE("imprint answer state: a missing, repeated or non-final trailer, or a row-cap marker, reads unknown",
          "[imprint][find][state]") {
    auto rows = whole_answer();
    auto no_trailer = rows;
    no_trailer.pop_back();
    CHECK_FALSE(answer_state(no_trailer).known);

    auto two = rows;
    two.push_back(rows.back());
    CHECK_FALSE(answer_state(two).known);

    auto not_last = rows;
    std::swap(not_last[not_last.size() - 1], not_last[not_last.size() - 2]);
    CHECK_FALSE(answer_state(not_last).known);

    auto marked = rows;
    marked.back() += "\n...[rows past per-agent cap dropped]";
    CHECK_FALSE(answer_state(marked).known);

    CHECK_FALSE(answer_state({}).known);
}

TEST_CASE("imprint answer state: a count the trailer states that the rows do not hold reads unknown",
          "[imprint][find][state]") {
    auto rows = whole_answer();
    for (const char* key : {"matches=", "unverified=", "cut=", "unnamed=", "volumes=", "gaps=", "rows="}) {
        auto edited = rows;
        const auto at = edited.back().find(key);
        REQUIRE(at != std::string::npos);
        edited.back().insert(at + std::string_view{key}.size(), "9");
        INFO(key);
        CHECK_FALSE(answer_state(edited).known);
    }
}

TEST_CASE("imprint answer state: a digest with no match and partial coverage never reads absent",
          "[imprint][find][state]") {
    auto snap = found({{}});
    snap.facts.add(Reason::pending, 1);
    const auto partial = answer_state(answer_find(request_of({1}), snap, kNothingExcluded).rows);
    CHECK(partial.known);
    CHECK_FALSE(partial.absent_is_certain());

    const auto complete = answer_state(answer_find(request_of({1}), found({{}}), kNothingExcluded).rows);
    CHECK(complete.absent_is_certain());
}

TEST_CASE("imprint answer state: the remainder is the whole device when a volume was dropped or the switch is off",
          "[imprint][find][state]") {
    std::vector<std::pair<VolumeRecord, std::vector<CoverageRow>>> vols;
    for (int64_t i = 1; i <= 17; ++i)
        vols.push_back({in_state("/v" + std::to_string(i), VolumeState::current, i), {}});
    auto snap = snapshot_of(std::move(vols));
    snap.matches = {{}};
    CHECK(answer_state(answer_find(request_of({1}), snap, kNothingExcluded).rows).whole_device);

    auto off = found({{}});
    off.settings.enabled = false;
    const auto state = answer_state(answer_find(request_of({1}), off, kNothingExcluded).rows);
    CHECK(state.known);
    CHECK(state.whole_device);
    CHECK_FALSE(state.absent_is_certain());
}

TEST_CASE("imprint answer state: a failed answer is never known", "[imprint][find][state]") {
    CHECK_FALSE(answer_state(find_failed("store_unavailable").rows).known);
}

// ---- imprint.status ----

namespace {

StatusFacts facts_of(IndexingState state = IndexingState::active) {
    StatusFacts f;
    f.state = state;
    f.data_bytes = 4096;
    f.physical_bytes = 8192;
    f.entries = 7;
    f.note = BaselineNote::running;
    return f;
}

std::vector<std::string> lines_starting(const Answer& a, std::string_view prefix) {
    std::vector<std::string> out;
    for (const auto& row : a.rows)
        if (row.starts_with(prefix))
            out.push_back(row);
    return out;
}

const FoldFn kFold = fold_for(Os::linux_os);

} // namespace

TEST_CASE("imprint status: the figures, the baseline note and the counted trailer, last", "[imprint][find][status]") {
    auto snap = snapshot_of({{in_state("/a", VolumeState::current), {}}});
    const auto a = answer_status(snap, facts_of(), kFold);
    REQUIRE_FALSE(a.failed);
    REQUIRE(a.rows.size() >= 7);
    CHECK(a.rows[0] == "indexing|state|active");
    CHECK(a.rows[1] == "store|data_bytes|4096");
    CHECK(a.rows[2] == "store|physical_bytes|8192");
    CHECK(a.rows[3] == "store|entries|7");
    CHECK(a.rows[4] == "baseline|running");
    CHECK(a.rows[5] == "tags|key|pending"); // tags are on by default and no step has opened the key
    CHECK(a.rows.back() == "status|ok|-|volumes=1|gaps=0|exclusions=0|rows=" + std::to_string(a.rows.size() - 1));
    CHECK(a.complete);
    const auto state = answer_state(a.rows);
    CHECK(state.known);
    CHECK(state.complete);
}

TEST_CASE("imprint status: a notify row for each shown volume, from the snapshot its volume row comes from",
          "[imprint][find][status][notify]") {
    auto live = in_state("/a", VolumeState::current, 1);
    live.notify_position_set = true;
    const auto a =
        answer_status(snapshot_of({{live, {}}, {in_state("/b", VolumeState::reconciling, 2), {}}}), facts_of(), kFold);
    CHECK(lines_starting(a, "notify|") == std::vector<std::string>{"notify|/a|live", "notify|/b|reconcile_only"});
    CHECK(answer_state(a.rows).known);
    auto misspelt = a.rows;
    for (auto& row : misspelt)
        if (row.starts_with("notify|"))
            row.replace(0, 6, "notfiy");
    CHECK_FALSE(answer_state(misspelt).known);
}

TEST_CASE("imprint status: the tag key's state, and a tag row for each shown volume", "[imprint][find][status][tag]") {
    auto a_vol = in_state("/a", VolumeState::current, 1);
    auto b_vol = in_state("/b", VolumeState::current, 2);
    b_vol.tag_capable = true;
    b_vol.tag_writes = 5;
    b_vol.tag_hits = 3;
    b_vol.tag_misses = 1;
    b_vol.tag_refusals = 2;
    auto snap = snapshot_of({{a_vol, {}}, {b_vol, {}}});
    auto facts = facts_of();
    facts.tag_key_state = "unavailable:foreign_owner";
    const auto a = answer_status(snap, facts, kFold);
    CHECK(lines_starting(a, "tags|key|") == std::vector<std::string>{"tags|key|unavailable:foreign_owner"});
    CHECK(lines_starting(a, "tags|/") ==
          std::vector<std::string>{"tags|/a|capable=unproven|written=0|hits=0|misses=0|refused=0",
                                   "tags|/b|capable=yes|written=5|hits=3|misses=1|refused=2"});
    CHECK(answer_state(a.rows).known); // the tag rows are rows this build writes
    // The switch off says off whatever the key's state was, and the per-volume rows stay.
    snap.settings.tags_enabled = false;
    const auto off = answer_status(snap, facts, kFold);
    CHECK(lines_starting(off, "tags|key|") == std::vector<std::string>{"tags|key|off"});
    CHECK(lines_starting(off, "tags|/").size() == 2);
    // A key whose state is not yet known reads pending.
    snap.settings.tags_enabled = true;
    facts.tag_key_state.clear();
    CHECK(lines_starting(answer_status(snap, facts, kFold), "tags|key|") == std::vector<std::string>{"tags|key|pending"});
}

TEST_CASE("imprint status: a volume whose tag row does not fit a line is dropped with its volume row",
          "[imprint][find][status][tag]") {
    auto snap = snapshot_of({{in_state("/" + std::string(4040, 'm'), VolumeState::current, 1), {}}});
    const auto a = answer_status(snap, facts_of(), kFold);
    for (const auto& row : a.rows)
        CHECK(row.size() <= kMaxLineBytes);
    CHECK(answer_state(a.rows).known);
}

TEST_CASE("imprint status: a figure that could not be read is unknown, never zero", "[imprint][find][status]") {
    auto facts = facts_of();
    facts.data_bytes.reset();
    facts.physical_bytes.reset();
    facts.entries.reset();
    const auto a = answer_status(snapshot_of({{in_state("/a", VolumeState::current), {}}}), facts, kFold);
    CHECK(a.rows[1] == "store|data_bytes|unknown");
    CHECK(a.rows[2] == "store|physical_bytes|unknown");
    CHECK(a.rows[3] == "store|entries|unknown");
}

TEST_CASE("imprint status: the volume and gap rows are the lookup's", "[imprint][find][status]") {
    auto snap = snapshot_of({{in_state("/a", VolumeState::building, 1), {}},
                             {in_state("/b", VolumeState::current, 2), {stored("/b/x")}}});
    const auto a = answer_status(snap, facts_of(IndexingState::active), kFold);
    const auto found_rows = answer_find(request_of({1}), [&] { auto f = snap; f.matches = {{}}; return f; }(),
                                        kNothingExcluded);
    for (const char* kind : {"volume|", "gap|", "volumes_dropped|", "gaps_dropped|", "coverage|"})
        CHECK(lines_starting(a, kind) == lines_starting(found_rows, kind));
    CHECK(answer_state(a.rows).known);
}

TEST_CASE("imprint status: a switch that is off reads partial with off=1 and the whole device", "[imprint][find][status]") {
    auto snap = snapshot_of({{in_state("/a", VolumeState::current), {}}});
    snap.settings.enabled = false;
    const auto a = answer_status(snap, facts_of(IndexingState::off), kFold);
    CHECK(a.rows[0] == "indexing|state|off");
    CHECK_FALSE(a.complete);
    const auto coverage = lines_starting(a, "coverage|");
    REQUIRE(coverage.size() == 1);
    CHECK(coverage[0] == "coverage|partial|off=1");
    const auto state = answer_state(a.rows);
    CHECK(state.known);
    CHECK(state.whole_device);
}

TEST_CASE("imprint status: a volume whose lost records are not stored reads reconciling and the answer partial",
          "[imprint][find][status]") {
    auto snap =
        snapshot_of({{in_state("/a", VolumeState::current, 1), {}}, {in_state("/b", VolumeState::current, 2), {}}});
    show_unrecorded_loss(snap, {2, 9}); // 9 names no stored volume
    CHECK(snap.volumes[0].state == VolumeState::current);
    CHECK(snap.volumes[1].state == VolumeState::reconciling);
    const auto a = answer_status(snap, facts_of(), kFold);
    CHECK_FALSE(a.complete);
    CHECK(lines_starting(a, "coverage|") == std::vector<std::string>{"coverage|partial|loss_unrecorded=1"});
    const auto found_one = answer_find(request_of({1}), snap, kNothingExcluded);
    CHECK_FALSE(found_one.complete);
    for (const auto& rows : {a.rows, found_one.rows}) {
        const auto state = answer_state(rows);
        CHECK(state.known);
        CHECK_FALSE(state.absent_is_certain());
        CHECK(state.scopes == std::vector<std::string>{"/b"});
    }
}

TEST_CASE("imprint answer state: a store with no volume reads as the whole device in a find and a status answer",
          "[imprint][find][state]") {
    AnswerSnapshot none; // a fresh store: no volume, so nothing is covered
    none.matches = {{}};
    CHECK(remainder_rows(none, shown_volumes(none.volumes)).whole_device);
    const auto found_none = answer_find(request_of({1}), none, kNothingExcluded);
    CHECK(found_none.rows[found_none.rows.size() - 2] == "coverage|partial|no_volume=1");
    const auto find_state = answer_state(found_none.rows);
    CHECK(find_state.known);
    CHECK(find_state.whole_device);
    CHECK_FALSE(find_state.absent_is_certain());
    const auto status = answer_status(none, facts_of(), kFold);
    const auto status_state = answer_state(status.rows);
    CHECK(status_state.known);
    CHECK(status_state.whole_device);
    // a volume that is shown, and the switch on, leave the remainder to the gap rows
    CHECK_FALSE(answer_state(whole_answer()).whole_device);
}

TEST_CASE("imprint status: an excluded directory no walk has reached is named, one that has is not",
          "[imprint][find][status]") {
    auto snap = snapshot_of({{in_state("/a", VolumeState::current), {}}});
    snap.settings.excluded_dirs = {"/srv/backups", "/srv/scratch", "/mnt", "/with|pipe"};
    snap.seen_exclusions = {"/srv/scratch", "/mnt/usb"}; // a directory itself; a mount below another excluded one
    const auto a = answer_status(snap, facts_of(), kFold);
    const auto named = lines_starting(a, "exclusion|");
    REQUIRE(named.size() == 2);
    CHECK(named[0] == "exclusion|/srv/backups|not_seen");
    CHECK(named[1] == "exclusion|/with%7Cpipe|not_seen");
    CHECK(lines_starting(a, "exclusions_dropped|") == std::vector<std::string>{"exclusions_dropped|0"});
    CHECK(a.rows.back().find("|exclusions=2|") != std::string::npos);
    CHECK(answer_state(a.rows).known);
    // a directory is seen by one of its own descendants, never by a sibling that shares a prefix
    snap.settings.excluded_dirs = {"/srv/back"};
    snap.seen_exclusions = {"/srv/backups"};
    CHECK(lines_starting(answer_status(snap, facts_of(), kFold), "exclusion|").size() == 1);
}

TEST_CASE("imprint status: exclusion rows stop at their cap and the rest are counted", "[imprint][find][status]") {
    auto snap = snapshot_of({{in_state("/a", VolumeState::current), {}}});
    for (int i = 0; i < 100; ++i)
        snap.settings.excluded_dirs.push_back("/x" + std::to_string(i));
    const auto a = answer_status(snap, facts_of(), kFold);
    CHECK(lines_starting(a, "exclusion|").size() == kMaxExclusionRows);
    CHECK(lines_starting(a, "exclusions_dropped|") == std::vector<std::string>{"exclusions_dropped|68"});
    CHECK(answer_state(a.rows).known);
}

TEST_CASE("imprint status: the largest answer stays inside the row and byte bounds", "[imprint][find][status]") {
    std::vector<std::pair<VolumeRecord, std::vector<CoverageRow>>> vols;
    for (int64_t i = 1; i <= 40; ++i)
        vols.push_back({in_state("/v" + std::string(200, 'x') + std::to_string(i), VolumeState::current, i),
                        {stored("/v/" + std::string(300, 'y'))}});
    auto snap = snapshot_of(std::move(vols));
    for (int i = 0; i < 300; ++i)
        snap.settings.excluded_dirs.push_back("/" + std::string(1000, 'd') + std::to_string(i));
    const auto a = answer_status(snap, facts_of(), kFold);
    CHECK(a.rows.size() <= kMaxStatusRows);
    std::size_t bytes = 0;
    for (const auto& row : a.rows) {
        CHECK(row.size() <= kMaxLineBytes);
        bytes += row.size() + 1;
    }
    CHECK(bytes <= 1024 * 1024);
    CHECK(answer_state(a.rows).known);
}

TEST_CASE("imprint status: a store that cannot be read answers the failed trailer alone", "[imprint][find][status]") {
    const auto a = answer_status(std::unexpected(std::string{"x"}), facts_of(), kFold);
    CHECK(a.failed);
    REQUIRE(a.rows.size() == 1);
    CHECK(a.rows[0] == "status|failed|store_unavailable|volumes=0|gaps=0|exclusions=0|rows=0");
    CHECK_FALSE(answer_state(a.rows).known);
}

// ---- the standing not-indexed row (ADR-3019 D4, D13) ----

namespace {

constexpr std::string_view kNotIndexed = "not_indexed|other_streams";

VolumeRecord of_kind(std::string fs_type, int64_t id = 1, VolumeState state = VolumeState::current) {
    auto v = in_state("/v" + std::to_string(id), state, id);
    v.fs_type = std::move(fs_type);
    return v;
}

std::vector<std::vector<std::string>> both_answers(const AnswerSnapshot& snap) {
    return {answer_find(request_of({1}), snap, kNothingExcluded).rows, answer_status(snap, facts_of(), kFold).rows};
}

/// Exactly one not-indexed row, straight after `gaps_dropped`, with the coverage row then the trailer after it.
void check_one_row_in_place(const std::vector<std::string>& rows) {
    CHECK(std::ranges::count(rows, kNotIndexed) == 1);
    const auto at = static_cast<std::size_t>(std::ranges::find(rows, kNotIndexed) - rows.begin());
    REQUIRE(at >= 1);
    REQUIRE(at + 3 == rows.size());
    CHECK(rows[at - 1].starts_with("gaps_dropped|"));
    CHECK(rows[at + 1].starts_with("coverage|"));
    CHECK((rows[at + 2].starts_with("find|ok|") || rows[at + 2].starts_with("status|ok|")));
}

} // namespace

TEST_CASE("imprint not-indexed: the closed list of single-stream kinds, every other kind keeps more",
          "[imprint][find][not-indexed]") {
    for (const char* kind : {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "overlay", "EXT4", "Xfs", "fat", "FAT32",
                             "exFAT", "vfat", "msdos"})
        CHECK_FALSE(keeps_other_streams(kind));
    for (const char* kind : {"NTFS", "ntfs", "ReFS", "apfs", "hfs", "zfs", "something-new", ""})
        CHECK(keeps_other_streams(kind));
}

TEST_CASE("imprint not-indexed: an NTFS volume gives find and status one row each, in place",
          "[imprint][find][not-indexed]") {
    for (const auto& rows : both_answers(snapshot_of({{of_kind("NTFS"), {}}})))
        check_one_row_in_place(rows);
    // one such volume among others is still one row
    for (const auto& rows : both_answers(snapshot_of({{of_kind("ext4", 1), {}}, {of_kind("NTFS", 2), {}}})))
        check_one_row_in_place(rows);
    // the kind is read in any case, and a kind this build does not name keeps more
    for (const char* kind : {"ntfs", "ReFS", "apfs", "hfs", "zfs", "something-new", ""})
        for (const auto& rows : both_answers(snapshot_of({{of_kind(kind), {}}})))
            check_one_row_in_place(rows);
}

TEST_CASE("imprint not-indexed: an NTFS volume past the sixteen shown still gives the row",
          "[imprint][find][not-indexed]") {
    std::vector<std::pair<VolumeRecord, std::vector<CoverageRow>>> vols;
    for (int64_t i = 1; i <= 16; ++i)
        vols.push_back({of_kind("ext4", i), {}});
    vols.push_back({of_kind("NTFS", 17), {}});
    for (const auto& rows : both_answers(snapshot_of(std::move(vols)))) {
        CHECK(std::ranges::count(rows, "volumes_dropped|1") == 1);
        check_one_row_in_place(rows);
    }
}

TEST_CASE("imprint not-indexed: a detached or unsupported NTFS volume still gives the row",
          "[imprint][find][not-indexed]") {
    for (const auto state : {VolumeState::detached, VolumeState::unsupported, VolumeState::building})
        for (const auto& rows : both_answers(snapshot_of({{of_kind("NTFS", 1, state), {}}})))
            check_one_row_in_place(rows);
}

TEST_CASE("imprint not-indexed: no row for single-stream kinds, no volume, or an answer that is not ok",
          "[imprint][find][not-indexed]") {
    for (const char* kind : {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "overlay", "fat", "FAT32", "exFAT", "vfat",
                             "msdos"})
        for (const auto& rows : both_answers(snapshot_of({{of_kind(kind), {}}})))
            CHECK(std::ranges::count(rows, kNotIndexed) == 0);
    for (const auto& rows : both_answers(snapshot_of({{of_kind("ext4", 1), {}}, {of_kind("vfat", 2), {}}})))
        CHECK(std::ranges::count(rows, kNotIndexed) == 0);
    for (const auto& rows : both_answers(snapshot_of({})))
        CHECK(std::ranges::count(rows, kNotIndexed) == 0);
    CHECK(find_failed("store_unavailable").rows.size() == 1);
    CHECK(find_invalid(FindFault::no_digests).rows.size() == 1);
    CHECK(answer_status(std::unexpected(std::string{"x"}), facts_of(), kFold).rows.size() == 1);
}

TEST_CASE("imprint not-indexed: the row is a fact about the index, so a complete answer stays complete",
          "[imprint][find][not-indexed]") {
    const auto snap = snapshot_of({{of_kind("NTFS"), {}}});
    const auto found_answer = answer_find(request_of({1}), snap, kNothingExcluded);
    CHECK(found_answer.complete);
    CHECK(std::ranges::count(found_answer.rows, "coverage|complete|-") == 1);
    CHECK_FALSE(remainder_of(snap).whole_device);
    CHECK(remainder_of(snap).rows.empty());
    const auto status = answer_status(snap, facts_of(), kFold);
    CHECK(status.complete);
    CHECK(std::ranges::count(status.rows, "coverage|complete|-") == 1);
}

TEST_CASE("imprint not-indexed: the largest answers keep the row, the coverage row and the trailer",
          "[imprint][find][not-indexed]") {
    // find: 200 match rows (a digest with 201 names), sixteen shown volumes with a stored scope each, one dropped
    std::vector<DigestMatch> many;
    for (int64_t i = 1; i <= 201; ++i)
        many.push_back(match_of(1, i, i, "/f" + std::to_string(i)));
    std::vector<std::pair<VolumeRecord, std::vector<CoverageRow>>> vols;
    for (int64_t i = 1; i <= 17; ++i)
        vols.push_back({of_kind("NTFS", i), {stored("/v" + std::to_string(i) + "/x")}});
    auto snap = snapshot_of(std::move(vols));
    snap.matches = {many};
    const auto answer = answer_find(request_of({1}), snap, kNothingExcluded);
    CHECK(answer.rows.size() <= kMaxAnswerRows);
    CHECK(answer.rows.size() < kStoreRowsPerAgent);
    CHECK(rows_starting(answer, "match|") == kMaxMatchRows);
    check_one_row_in_place(answer.rows);
    CHECK(answer_state(answer.rows).known);

    // status: 32 exclusion rows and every fixed row, the coverage row among them
    for (int i = 0; i < 100; ++i)
        snap.settings.excluded_dirs.push_back("/x" + std::to_string(i));
    const auto status = answer_status(snap, facts_of(), kFold);
    CHECK(status.rows.size() <= kMaxStatusRows);
    CHECK(lines_starting(status, "exclusions_dropped|").size() == 1);
    check_one_row_in_place(status.rows);
    CHECK(answer_state(status.rows).known);
}

namespace {

/// The same rows with the trailer's `rows=` count set to the rows before it, so only the rows themselves can fail.
std::vector<std::string> recounted(std::vector<std::string> rows) {
    auto& trailer = rows.back();
    trailer = trailer.substr(0, trailer.rfind("|rows=")) + "|rows=" + std::to_string(rows.size() - 1);
    return rows;
}

} // namespace

TEST_CASE("imprint not-indexed: a reader of a whole answer with the row reads it and the answer stays complete",
          "[imprint][find][not-indexed][state]") {
    const auto snap = snapshot_of({{of_kind("NTFS"), {}}});
    for (const auto& rows : both_answers(snap)) {
        const auto state = answer_state(rows);
        CHECK(state.known);
        CHECK(state.complete);
        CHECK(state.absent_is_certain());
        CHECK(state.other_streams);
        CHECK_FALSE(state.whole_device);
        CHECK(state.scopes.empty());
    }
    // an answer from single-stream volumes reads the same, without it
    for (const auto& rows : both_answers(snapshot_of({{of_kind("ext4"), {}}}))) {
        const auto state = answer_state(rows);
        CHECK(state.known);
        CHECK(state.absent_is_certain());
        CHECK_FALSE(state.other_streams);
    }
}

TEST_CASE("imprint not-indexed: a row that is not exactly the one row reads unknown", "[imprint][find][not-indexed][state]") {
    for (const auto& rows : both_answers(snapshot_of({{of_kind("NTFS"), {}}}))) {
        const auto at = static_cast<std::size_t>(std::ranges::find(rows, kNotIndexed) - rows.begin());
        REQUIRE(at < rows.size());
        // a wrong token, a missing token, an extra field, an empty field or another spelling
        for (const char* bad : {"not_indexed|other", "not_indexed", "not_indexed|", "not_indexed|other_streams|x",
                                "not_indexed|other_streams|", "not_indexed||other_streams", "not_indexed|Other_Streams"}) {
            auto edited = rows;
            edited[at] = bad;
            CHECK_FALSE(answer_state(edited).known);
            CHECK_FALSE(answer_state(edited).absent_is_certain());
        }
        // a second row, the count of rows made to agree so that only the rule can refuse it
        auto twice = rows;
        twice.insert(twice.begin() + static_cast<std::ptrdiff_t>(at), std::string{kNotIndexed});
        CHECK_FALSE(answer_state(twice).known);
        CHECK_FALSE(answer_state(recounted(twice)).known);
        // the row deleted: the trailer's count of rows differs from the rows present
        auto deleted = rows;
        deleted.erase(deleted.begin() + static_cast<std::ptrdiff_t>(at));
        CHECK_FALSE(answer_state(deleted).known);
        CHECK_FALSE(answer_state(deleted).other_streams);
        // a row the store dropped with the rest of the tail leaves no trailer
        CHECK_FALSE(answer_state(std::vector<std::string>(rows.begin(), rows.begin() + static_cast<std::ptrdiff_t>(at))).known);
    }
}

TEST_CASE("imprint answer state: a row whose kind is misspelled, or is none this build writes, reads unknown",
          "[imprint][find][state]") {
    auto answers = both_answers(snapshot_of({{of_kind("NTFS"), {}}}));
    answers.push_back(whole_answer());
    for (const auto& rows : answers) {
        REQUIRE(answer_state(rows).known);
        for (std::size_t i = 0; i + 1 < rows.size(); ++i) {
            // the first letter of the kind in capitals (every kind this build writes begins with a lower-case letter)
            REQUIRE((rows[i][0] >= 'a' && rows[i][0] <= 'z'));
            auto edited = rows;
            edited[i][0] = static_cast<char>(rows[i][0] - 'a' + 'A');
            INFO("row " << i << ": " << rows[i]);
            CHECK_FALSE(answer_state(edited).known);
        }
        // a row of a kind no build writes, the trailer's count made to agree so that only the rule can refuse it
        auto extra = rows;
        extra.insert(extra.end() - 1, "unknown_kind|x");
        CHECK_FALSE(answer_state(recounted(extra)).known);
    }
}

TEST_CASE("imprint answer state: a trailer count stated twice reads unknown, whether or not the two agree",
          "[imprint][find][state]") {
    for (const auto& rows : both_answers(snapshot_of({{of_kind("NTFS"), {}}}))) {
        REQUIRE(answer_state(rows).known);
        const auto& trailer = rows.back();
        const auto at = trailer.rfind("|rows=");
        const auto right = trailer.substr(at); // |rows=<the rows before the trailer>
        const auto wrong = "|rows=" + std::to_string(rows.size());
        for (const auto& edited_trailer : {trailer + right, trailer + wrong, trailer.substr(0, at) + wrong + right}) {
            auto edited = rows;
            edited.back() = edited_trailer;
            INFO(edited_trailer);
            CHECK_FALSE(answer_state(edited).known);
        }
    }
}

// ---- the hand-off to the worker ------------------------------------------------------------------------------

namespace {
using Clock = std::chrono::steady_clock;
const auto kFar = [] { return Clock::now() + std::chrono::hours{1}; };

/// A waiter on its own thread, joined when the test ends; the ticket is ended by the test thread.
struct Waiter {
    LookupQueue& queue;
    std::uint64_t ticket;
    LookupAnswer answer;
    std::thread thread{[this] { answer = queue.wait(ticket, kFar()); }};
    ~Waiter() {
        if (thread.joinable())
            thread.join();
    }
    LookupAnswer take() {
        thread.join();
        return std::move(answer);
    }
};
} // namespace

TEST_CASE("imprint lookup queue: finish, release and close each end a waiting ticket", "[imprint][find][queue]") {
    for (const auto how : {TicketEnd::finished, TicketEnd::released, TicketEnd::closed}) {
        LookupQueue q;
        const auto id = q.post({7}, {});
        REQUIRE(id.has_value());
        Waiter waiter{q, *id, {}};
        q.report(*id, 7, 3, {{3, ""}});
        if (how == TicketEnd::finished)
            q.finish(*id);
        else if (how == TicketEnd::released)
            q.release_through(*id);
        else
            q.close();
        const auto answer = waiter.take();
        CHECK(answer.end == how);
        REQUIRE(answer.results.size() == 1);
        CHECK(answer.results[0].file_row == 3);
    }
}

TEST_CASE("imprint lookup queue: a past deadline answers at once and the ticket is gone", "[imprint][find][queue]") {
    LookupQueue q;
    const auto id = q.post({}, {RehashRow{4, {}}, RehashRow{5, {}}});
    REQUIRE(id.has_value());
    const auto answer = q.wait(*id, Clock::now() - std::chrono::seconds{1});
    CHECK(answer.end == TicketEnd::timed_out);
    CHECK_FALSE(q.next().has_value()); // the waiter left: the worker is never handed a ticket nobody reads
    q.report(*id, 0, 0, {{4, ""}});    // and what it reports for it is ignored
    q.finish(*id);
    CHECK(q.wait(*id, Clock::now()).end == TicketEnd::closed);
}

TEST_CASE("imprint lookup queue: at most four tickets wait and the fifth is refused", "[imprint][find][queue]") {
    LookupQueue q;
    std::vector<std::uint64_t> ids;
    for (std::size_t i = 0; i < kMaxLookupTickets; ++i) {
        const auto id = q.post({static_cast<int64_t>(i)}, {});
        REQUIRE(id.has_value());
        ids.push_back(*id);
    }
    CHECK(q.post({9}, {}).error() == PostRefusal::full);
    // a ticket whose waiter has taken its answer frees its place
    q.finish(ids[0]);
    CHECK(q.wait(ids[0], kFar()).end == TicketEnd::finished);
    CHECK(q.post({9}, {}).has_value());
    q.close();
    CHECK(q.post({10}, {}).error() == PostRefusal::closed);
}

TEST_CASE("imprint lookup queue: dropping its owner wakes a waiter with closed and refuses a later post",
          "[imprint][find][queue]") {
    auto owner = LookupQueueOwner::open();
    const auto queue = owner->queue();
    const auto id = queue->post({7}, {});
    REQUIRE(id.has_value());
    Waiter waiter{*queue, *id, {}};
    owner.reset();
    CHECK(waiter.take().end == TicketEnd::closed);
    CHECK(queue->post({8}, {}).error() == PostRefusal::closed);
}

TEST_CASE("imprint lookup queue: replacing its owner closes the queue it held, and the new owner's queue takes tickets",
          "[imprint][find][queue]") {
    auto owner = LookupQueueOwner::open();
    const auto held = owner->queue();
    CHECK(held->post({1}, {}).has_value());
    owner = LookupQueueOwner::open(); // what a plugin does at its next start
    CHECK(held->post({2}, {}).error() == PostRefusal::closed);
    CHECK(owner->queue()->post({3}, {}).has_value());
}

TEST_CASE("imprint lookup queue: a posted ticket whose poster leaves frees its place, and one handed on stays",
          "[imprint][find][queue]") {
    LookupQueue q;
    for (std::size_t i = 0; i < 2 * kMaxLookupTickets; ++i) {
        const auto id = q.post({1}, {});
        REQUIRE(id.has_value()); // a place a poster left behind would refuse the fifth
        const PostedTicket held{q, *id};
    }
    CHECK_FALSE(q.next().has_value());
    const auto id = q.post({2}, {});
    REQUIRE(id.has_value());
    std::uint64_t handed = 0;
    {
        PostedTicket held{q, *id};
        handed = held.hand_on();
    }
    CHECK(handed == *id);
    CHECK(q.next().has_value()); // the waiter's now: leaving the guard took nothing away
}

TEST_CASE("imprint lookup queue: the worker takes tickets in order and a tick releases only what preceded it",
          "[imprint][find][queue]") {
    LookupQueue q;
    const auto first = *q.post({1}, {});
    const auto mark = q.posted();
    CHECK(mark == first);
    const auto later = *q.post({2}, {RehashRow{8, {}}});
    q.release_through(mark);
    CHECK(q.wait(first, kFar()).end == TicketEnd::released);
    const auto head = q.next();
    REQUIRE(head.has_value());
    CHECK(head->ticket == later);
    CHECK(head->sizes == std::vector<int64_t>{2});
    CHECK(head->rows.size() == 1);
    CHECK(head->rows[0].file_row == 8);
    CHECK(head->after_size == -1);
    q.report(later, 2, 11, {{8, "mismatch"}});
    CHECK(q.next()->after_row == 11);
    q.finish(later);
    CHECK_FALSE(q.next().has_value());
    const auto answer = q.wait(later, kFar());
    CHECK(answer.end == TicketEnd::finished);
    REQUIRE(answer.results.size() == 1);
    CHECK(answer.results[0].outcome == "mismatch");
}

// ---- one lookup, one budget ----------------------------------------------------------------------------------

namespace {
/// A lookup's calls against a clock the test steps: each call is logged with the time it began.
struct SteppedOps {
    Clock::time_point t = Clock::now();
    Clock::time_point start = t;
    std::vector<std::string> calls;
    std::expected<std::uint64_t, PostRefusal> ticket{1};
    std::chrono::milliseconds worker_takes{0};
    std::chrono::milliseconds read_takes{0};
    std::vector<std::chrono::milliseconds> began;

    LookupOps ops() {
        LookupOps o;
        o.now = [this] { return t; };
        o.read = [this](const AnswerRead&) -> std::expected<AnswerSnapshot, std::string> {
            calls.push_back("read");
            began.push_back(std::chrono::duration_cast<std::chrono::milliseconds>(t - start));
            t += read_takes;
            return AnswerSnapshot{};
        };
        o.post = [this](std::vector<int64_t>, std::vector<RehashRow>, std::vector<Sha256Digest>) {
            calls.push_back("post");
            began.push_back(std::chrono::duration_cast<std::chrono::milliseconds>(t - start));
            return ticket;
        };
        o.wait = [this](std::uint64_t, Clock::time_point deadline) {
            calls.push_back("wait");
            began.push_back(std::chrono::duration_cast<std::chrono::milliseconds>(t - start));
            LookupAnswer answer;
            if (t + worker_takes >= deadline) {
                t = std::max(t, deadline);
                answer.end = TicketEnd::timed_out;
            } else {
                t += worker_takes;
                answer.end = TicketEnd::finished;
            }
            return answer;
        };
        return o;
    }
};

FindRequest one_digest_request() {
    FindRequest r;
    r.digests.push_back(Sha256Digest{});
    return r;
}
FindRequest sized_request() {
    auto r = one_digest_request();
    r.sizes = {5};
    return r;
}
} // namespace

TEST_CASE("imprint lookup: with no sizes it is one read and the worker is not asked", "[imprint][find][lookup]") {
    SteppedOps stepped;
    const auto out = run_lookup(one_digest_request(), stepped.ops());
    CHECK(stepped.calls == std::vector<std::string>{"read"});
    CHECK(out.snapshot.has_value());
    CHECK_FALSE(out.refused);
}

TEST_CASE("imprint lookup: a worker that is quick leaves the read to start at once", "[imprint][find][lookup]") {
    SteppedOps stepped;
    stepped.worker_takes = std::chrono::seconds{2};
    const auto out = run_lookup(sized_request(), stepped.ops());
    CHECK(stepped.calls == std::vector<std::string>{"post", "wait", "read"});
    CHECK(stepped.began[2] == std::chrono::seconds{2});
    CHECK(out.worker.end == TicketEnd::finished);
}

TEST_CASE("imprint lookup: a worker that is slow is waited for one store call short of the budget",
          "[imprint][find][lookup]") {
    SteppedOps stepped;
    stepped.worker_takes = std::chrono::hours{1};
    stepped.read_takes = kStoreCallDeadline;
    const auto out = run_lookup(sized_request(), stepped.ops());
    CHECK(out.worker.end == TicketEnd::timed_out);
    // no call began after budget - one store call, and the last call ends within the budget
    CHECK(stepped.began.back() == kFindBudget - kStoreCallDeadline);
    CHECK(std::ranges::all_of(stepped.began, [](auto b) { return b <= kFindBudget - kStoreCallDeadline; }));
    CHECK(stepped.t - stepped.start <= kFindBudget);
}

TEST_CASE("imprint lookup: a full queue is reported, not waited on, and the answer is still read",
          "[imprint][find][lookup]") {
    SteppedOps stepped;
    stepped.ticket = std::unexpected(PostRefusal::full);
    const auto out = run_lookup(sized_request(), stepped.ops());
    CHECK(stepped.calls == std::vector<std::string>{"post", "read"});
    CHECK(out.refused == PostRefusal::full);
    CHECK(out.snapshot.has_value());
}

TEST_CASE("imprint lookup: a closed queue marks every asked row not_running and busy marks a full one, and the answer is still read",
          "[imprint][find][lookup]") {
    const auto first = found({{match_of(7, 11, 21, "/a")}});
    for (const auto& [refusal, reason] :
         std::vector<std::pair<PostRefusal, const char*>>{{PostRefusal::closed, "not_running"}, {PostRefusal::full, "busy"}}) {
        SteppedOps stepped;
        stepped.ticket = std::unexpected(refusal);
        auto ops = stepped.ops();
        ops.read = [&](const AnswerRead&) -> std::expected<AnswerSnapshot, std::string> { return first; };
        auto request = request_of({7});
        request.rehash = true;
        const auto out = run_lookup(request, ops);
        CHECK(out.refused == refusal);
        REQUIRE(out.snapshot.has_value());
        CHECK(out.rehash.at(11) == reason);
    }
}

TEST_CASE("imprint lookup: a store that cannot be read is carried to the caller", "[imprint][find][lookup]") {
    SteppedOps stepped;
    auto ops = stepped.ops();
    ops.read = [](const AnswerRead&) -> std::expected<AnswerSnapshot, std::string> {
        return std::unexpected(std::string{"store_unavailable"});
    };
    const auto out = run_lookup(one_digest_request(), ops);
    REQUIRE_FALSE(out.snapshot.has_value());
    CHECK(out.snapshot.error() == "store_unavailable");
}

TEST_CASE("imprint find: the sizes of a request are whole numbers, ascending and each once", "[imprint][find][parse]") {
    const auto digest = hex_of_byte(0x11);
    const auto ok = parse_find_request(digest, {}, "4096,12,4096,0");
    REQUIRE(ok.has_value());
    CHECK(ok->sizes == std::vector<int64_t>{0, 12, 4096});
    CHECK(parse_find_request(digest)->sizes.empty());
    CHECK(parse_find_request(digest, {}, "9223372036854775807")->sizes == std::vector<int64_t>{INT64_MAX});
    for (const char* bad : {"9223372036854775808", "-1", "+1", "1,,2", ",1", "1,", "1 ", " 1", "0x10", "1.5", "abc", "1;2"}) {
        INFO(bad);
        const auto refused = parse_find_request(digest, {}, bad);
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error() == FindFault::bad_sizes);
    }
    std::string many;
    for (std::size_t i = 0; i < kMaxSizes; ++i)
        many += (many.empty() ? "" : ",") + std::to_string(i);
    CHECK(parse_find_request(digest, {}, many)->sizes.size() == kMaxSizes);
    CHECK(parse_find_request(digest, {}, many + ",64").error() == FindFault::too_many_sizes);
    // a size repeated does not count twice against the cap
    CHECK(parse_find_request(digest, {}, many + ",0")->sizes.size() == kMaxSizes);
    CHECK(std::string{to_string(FindFault::bad_sizes)} == "bad_sizes");
    CHECK(std::string{to_string(FindFault::too_many_sizes)} == "too_many_sizes");
}

// ---- rehash ----

TEST_CASE("imprint find: rehash is true or false and nothing else", "[imprint][find][parse]") {
    const auto digest = hex_of_byte(0x11);
    CHECK_FALSE(parse_find_request(digest)->rehash);
    CHECK(parse_find_request(digest, {}, {}, "true")->rehash);
    CHECK_FALSE(parse_find_request(digest, {}, {}, "false")->rehash);
    for (const char* bad : {"True", "1", "yes", " true", "true "})
        CHECK(parse_find_request(digest, {}, {}, bad).error() == FindFault::bad_rehash);
    CHECK(std::string{to_string(FindFault::bad_rehash)} == "bad_rehash");
}

TEST_CASE("imprint find: a rehash turn is classified to one closed reason", "[imprint][find][rehash]") {
    using Kind = Verdict::Kind;
    const auto sought = digest_of_byte(7);
    const auto turn = [&](Kind kind, std::string reason = {}, Sha256Digest got = digest_of_byte(7), bool judged = true) {
        DigestOutcome o;
        o.judged = judged;
        o.kind = kind;
        o.reason = std::move(reason);
        o.sha256 = got;
        return rehash_token(o, sought);
    };
    CHECK(turn(Kind::hashed) == ""); // read to the digest it was found under
    CHECK(turn(Kind::hashed, {}, digest_of_byte(8)) == "mismatch");
    CHECK(turn(Kind::refresh) == "mismatch");
    CHECK(turn(Kind::skipped, "placeholder") == "unreadable");
    CHECK(turn(Kind::unreadable, "access_denied") == "unreadable");
    CHECK(turn(Kind::interrupted) == "interrupted");
    CHECK(turn(Kind::busy) == "busy");
    CHECK(turn(Kind::pending, "changed") == "unstable");
    CHECK(turn(Kind::pending, "timeout") == "timeout");
    CHECK(turn(Kind::pending, "sharing_violation") == "busy");
    CHECK(turn(Kind::pending, "volume_not_walked") == "volume_not_attached");
    CHECK(turn(Kind::pending, "excluded") == "excluded");
    CHECK(turn(Kind::pending, "volume_mismatch") == "mismatch");
    CHECK(turn(Kind::pending, "identity_mismatch") == "mismatch");
    CHECK(turn(Kind::pending, "something_new") == "unreadable");
    CHECK(turn(Kind::hashed, {}, {}, false) == "scope_unavailable");
}

TEST_CASE("imprint find: an unverified match carries its reason and no size, and the answer reads partial",
          "[imprint][find][rehash]") {
    const auto snap = found({{match_of(7, 11, 21, "/a"), match_of(7, 12, 22, "/b"), match_of(7, 13, 23, "/c")}});
    const RehashStatus status{{11, ""}, {12, "mismatch"}};
    const auto answer = answer_find(request_of({7}), snap, kNothingExcluded, &status);
    REQUIRE(answer.rows.size() >= 3);
    CHECK(answer.rows[0] == "match|" + hex_of_byte(7) + "|/a|111|5000|vol=1|gen=3|at=11.21|verified|more=0");
    CHECK(answer.rows[1] == "unverified|" + hex_of_byte(7) + "|/b|-|-|vol=1|gen=3|at=12.22|mismatch|more=0");
    // a file the rehash did not name is neither confirmed nor refused: it keeps the indexed state
    CHECK(answer.rows[2] == "match|" + hex_of_byte(7) + "|/c|113|5000|vol=1|gen=3|at=13.23|indexed|more=0");
    CHECK_FALSE(answer.complete);
    CHECK(answer.rows.back().starts_with("find|ok|-|digests=1|matches=2|unverified=1|"));
    CHECK(rows_starting(answer, "coverage|partial|") == 1);
    CHECK(answer_state(answer.rows).known);
}

TEST_CASE("imprint find: a rehash confirms a file only while the answer still holds it under that digest",
          "[imprint][find][rehash]") {
    const auto request = [] {
        auto r = request_of({7});
        r.rehash = true;
        return r;
    }();
    const std::vector<RehashRow> rows{{11, digest_of_byte(7)}, {12, digest_of_byte(7)}, {13, digest_of_byte(7)}};
    LookupAnswer worker;
    worker.end = TicketEnd::finished;
    worker.results = {{11, ""}, {12, ""}, {13, "unstable"}};
    const auto answered = found({{match_of(7, 11, 21, "/a")}}); // file 12 holds another digest in the answered read
    const auto status = rehash_status_of(rows, std::nullopt, worker, answered, request);
    CHECK(status.at(11) == "");
    CHECK(status.at(12) == "mismatch");
    CHECK(status.at(13) == "unstable");
    // no answer from the worker: the way the ticket ended names why
    LookupAnswer none;
    for (const auto& [end, reason] : std::vector<std::pair<TicketEnd, const char*>>{{TicketEnd::timed_out, "budget"},
                                                                                     {TicketEnd::released, "not_running"},
                                                                                     {TicketEnd::closed, "interrupted"},
                                                                                     {TicketEnd::finished, "budget"}}) {
        none.end = end;
        CHECK(rehash_status_of(rows, std::nullopt, none, answered, request).at(11) == reason);
    }
    CHECK(rehash_status_of(rows, PostRefusal::full, none, answered, request).at(11) == "busy");
    CHECK(rehash_status_of(rows, PostRefusal::closed, none, answered, request).at(11) == "not_running");
}

TEST_CASE("imprint lookup: a lead waiting for an asked digest posts a ticket that carries the digests",
          "[imprint][find][lookup][tag]") {
    SteppedOps stepped;
    AnswerSnapshot snap = found({{}});
    snap.settings.enabled = true;
    snap.leads_pending = true;
    int reads = 0;
    std::vector<Sha256Digest> asked;
    std::vector<int64_t> sized;
    auto ops = stepped.ops();
    ops.read = [&](const AnswerRead&) -> std::expected<AnswerSnapshot, std::string> {
        stepped.calls.push_back("read");
        ++reads;
        return snap;
    };
    ops.post = [&](std::vector<int64_t> sizes, std::vector<RehashRow>, std::vector<Sha256Digest> digests) {
        stepped.calls.push_back("post");
        sized = std::move(sizes);
        asked = std::move(digests);
        return std::expected<std::uint64_t, PostRefusal>{1};
    };
    const auto request = request_of({7, 8});
    const auto out = run_lookup(request, ops);
    CHECK(stepped.calls == std::vector<std::string>{"read", "post", "wait", "read"});
    CHECK(sized.empty());
    CHECK(asked == request.digests);
    CHECK(out.snapshot.has_value());
}

TEST_CASE("imprint lookup: with no lead waiting, no size and no rehash the one read is the answer and no ticket is posted",
          "[imprint][find][lookup][tag]") {
    for (const bool enabled : {true, false}) {
        SteppedOps stepped;
        AnswerSnapshot snap = found({{}});
        snap.settings.enabled = enabled;
        snap.leads_pending = !enabled; // a lead the store holds while the baseline is off is not asked for
        auto ops = stepped.ops();
        ops.read = [&](const AnswerRead&) -> std::expected<AnswerSnapshot, std::string> {
            stepped.calls.push_back("read");
            return snap;
        };
        const auto out = run_lookup(request_of({7}), ops);
        CHECK(stepped.calls == std::vector<std::string>{"read"});
        CHECK(out.snapshot.has_value());
    }
}

TEST_CASE("imprint lookup: a ticket posted for a size carries the asked digests", "[imprint][find][lookup][tag]") {
    SteppedOps stepped;
    std::vector<Sha256Digest> asked;
    auto ops = stepped.ops();
    ops.post = [&](std::vector<int64_t>, std::vector<RehashRow>, std::vector<Sha256Digest> digests) {
        stepped.calls.push_back("post");
        asked = std::move(digests);
        return std::expected<std::uint64_t, PostRefusal>{1};
    };
    auto request = request_of({7});
    request.sizes = {10};
    (void)run_lookup(request, ops);
    CHECK(stepped.calls == std::vector<std::string>{"post", "wait", "read"}); // no read ahead of the ticket
    CHECK(asked == request.digests);
}

TEST_CASE("imprint lookup queue: the lead position and the size position move apart", "[imprint][find][lookup][tag]") {
    LookupQueue q;
    const auto id = *q.post({5}, {}, {digest_of_byte(7)});
    REQUIRE(q.next().has_value());
    CHECK(q.next()->digests == std::vector<Sha256Digest>{digest_of_byte(7)});
    q.report_lead(id, 40);
    q.report_lead(id, 12); // a position never moves back
    auto work = *q.next();
    CHECK(work.after_lead_row == 40);
    CHECK(work.after_size == -1);
    CHECK(work.after_row == 0);
    q.report(id, 5, 9, {});
    work = *q.next();
    CHECK(work.after_size == 5);
    CHECK(work.after_row == 9);
    CHECK(work.after_lead_row == 40); // the size phase never writes the lead position
    q.finish(id);
    q.report_lead(id, 99); // a ended ticket is not moved
    CHECK_FALSE(q.next().has_value());
}

TEST_CASE("imprint lookup: a rehash reads the candidates, asks the worker for them, and answers from a second read",
          "[imprint][find][lookup]") {
    SteppedOps stepped;
    stepped.worker_takes = std::chrono::seconds{1};
    auto first = found({{match_of(7, 11, 21, "/a"), match_of(7, 11, 22, "/b")}});
    std::vector<RehashRow> asked;
    int reads = 0;
    auto ops = stepped.ops();
    ops.read = [&](const AnswerRead&) -> std::expected<AnswerSnapshot, std::string> {
        stepped.calls.push_back("read");
        stepped.began.push_back(std::chrono::duration_cast<std::chrono::milliseconds>(stepped.t - stepped.start));
        return reads++ == 0 ? first : found({{match_of(7, 11, 21, "/a")}}); // the second name is gone from the answer
    };
    ops.post = [&](std::vector<int64_t>, std::vector<RehashRow> rows, std::vector<Sha256Digest>) {
        asked = rows;
        stepped.calls.push_back("post");
        return std::expected<std::uint64_t, PostRefusal>{1};
    };
    ops.wait = [&](std::uint64_t, Clock::time_point) {
        stepped.calls.push_back("wait");
        LookupAnswer a;
        a.end = TicketEnd::finished;
        a.results = {{11, ""}};
        return a;
    };
    auto request = request_of({7});
    request.rehash = true;
    const auto out = run_lookup(request, ops);
    CHECK(stepped.calls == std::vector<std::string>{"read", "post", "wait", "read"});
    REQUIRE(asked.size() == 1); // two names of one file are one file
    CHECK(asked[0].file_row == 11);
    REQUIRE(out.snapshot.has_value());
    CHECK(out.rehash.at(11) == "");
    CHECK(out.snapshot->matches[0].size() == 2); // the names the first read found are the ones answered
}

namespace {

/// A rehash lookup over two reads of the store: `first` is read for the candidates, `second` after the worker's
/// answer, and the worker confirms the files in `results`.
LookupOutcome rehash_lookup(const AnswerSnapshot& first, const AnswerSnapshot& second, std::vector<TicketRowResult> results,
                            FindRequest request) {
    SteppedOps stepped;
    int reads = 0;
    auto ops = stepped.ops();
    ops.read = [&](const AnswerRead&) -> std::expected<AnswerSnapshot, std::string> { return reads++ == 0 ? first : second; };
    ops.post = [](std::vector<int64_t>, std::vector<RehashRow>, std::vector<Sha256Digest>) { return std::expected<std::uint64_t, PostRefusal>{1}; };
    ops.wait = [&](std::uint64_t, Clock::time_point) {
        LookupAnswer a;
        a.end = TicketEnd::finished;
        a.results = std::move(results);
        return a;
    };
    request.rehash = true;
    return run_lookup(request, ops);
}

} // namespace

TEST_CASE("imprint lookup: a match the lookup itself hashed for a named size is kept beside the rehashed ones",
          "[imprint][find][lookup]") {
    // digest 7 has a stored name to read again; digest 8 had none, and the lookup's own size work hashed one
    const auto first = found({{match_of(7, 11, 21, "/a")}, {}});
    const auto second = found({{match_of(7, 11, 21, "/a")}, {match_of(8, 31, 41, "/new")}});
    auto request = request_of({7, 8});
    request.sizes = {5};
    const auto out = rehash_lookup(first, second, {{11, ""}}, request);
    REQUIRE(out.snapshot.has_value());
    REQUIRE(out.snapshot->matches.size() == 2);
    CHECK(out.snapshot->matches[0].size() == 1);
    REQUIRE(out.snapshot->matches[1].size() == 1);
    CHECK(out.snapshot->matches[1][0].file_row == 31);
    const auto answer = answer_find(request, out.snapshot, kNothingExcluded, &out.rehash);
    CHECK(rows_starting(answer, "match|" + hex_of_byte(8)) == 1); // not read as absent
    CHECK(answer.rows.back().starts_with("find|ok|-|digests=2|matches=2|"));
    CHECK(answer_state(answer.rows).known);
}

TEST_CASE("imprint lookup: the names of both reads are one window in keyset order, the confirmed copy where one is",
          "[imprint][find][lookup]") {
    auto fresh = match_of(7, 11, 21, "/a");
    fresh.hashed_at = 9000; // the worker's read of the file
    auto later = match_of(7, 12, 22, "/b");
    later.hashed_at = 9000; // read again too, but not confirmed
    const auto first = found({{match_of(7, 11, 21, "/a"), match_of(7, 12, 22, "/b")}});
    const auto second = found({{match_of(7, 10, 20, "/new"), fresh, later}});
    const auto out = rehash_lookup(first, second, {{11, ""}, {12, "unstable"}}, request_of({7}));
    REQUIRE(out.snapshot.has_value());
    const auto& window = out.snapshot->matches[0];
    REQUIRE(window.size() == 3);
    CHECK(window[0].file_row == 10); // a name only the answered read holds is added, in its place
    CHECK(window[1].file_row == 11);
    CHECK(window[1].hashed_at == 9000); // confirmed: the answered read's own copy
    CHECK(window[2].file_row == 12);
    CHECK(window[2].hashed_at == 5000); // not confirmed: the first read's
}

TEST_CASE("imprint lookup: a merged window is cut to one past its share, so more and the resume position hold",
          "[imprint][find][lookup]") {
    FindRequest request; // sixty-four digests: each is read for three names, and one past
    std::vector<std::vector<DigestMatch>> firsts(kMaxDigests);
    std::vector<std::vector<DigestMatch>> seconds(kMaxDigests);
    for (unsigned i = 0; i < kMaxDigests; ++i)
        request.digests.push_back(digest_of_byte(i));
    REQUIRE(answer_read_of(request).quota == 3);
    firsts[0] = {match_of(0, 11, 21, "/a"), match_of(0, 12, 22, "/b"), match_of(0, 13, 23, "/c"), match_of(0, 14, 24, "/d")};
    seconds[0] = {match_of(0, 10, 20, "/new"), match_of(0, 11, 21, "/a"), match_of(0, 12, 22, "/b"), match_of(0, 13, 23, "/c")};
    const auto merged = merge_rehash(found(firsts), found(seconds), {}, answer_read_of(request).quota);
    REQUIRE(merged.matches[0].size() == 4);
    CHECK(merged.matches[0][0].file_row == 10);
    CHECK(merged.matches[0][3].file_row == 13);
    const auto answer = answer_find(request, merged, kNothingExcluded);
    // three rows are shown and the third, the one a continuation resumes after, carries `more=1`
    CHECK(answer.rows[2] == "match|" + hex_of_byte(0) + "|/b|112|5000|vol=1|gen=3|at=12.22|indexed|more=1");
    CHECK(answer_state(answer.rows).known);
}

TEST_CASE("imprint lookup: a rehash with the switch off asks nothing of the worker", "[imprint][find][lookup]") {
    SteppedOps stepped;
    auto off = found({{match_of(7, 11, 21, "/a")}});
    off.settings.enabled = false;
    auto ops = stepped.ops();
    ops.read = [&](const AnswerRead&) -> std::expected<AnswerSnapshot, std::string> {
        stepped.calls.push_back("read");
        return off;
    };
    auto request = request_of({7});
    request.rehash = true;
    const auto out = run_lookup(request, ops);
    CHECK(stepped.calls == std::vector<std::string>{"read", "read"});
    CHECK(out.rehash.empty());
}

TEST_CASE("imprint lookup: a first read that takes its whole wait leaves the worker none", "[imprint][find][lookup]") {
    SteppedOps stepped;
    stepped.read_takes = kStoreCallDeadline;
    stepped.worker_takes = std::chrono::hours{1};
    auto ops = stepped.ops();
    ops.read = [&](const AnswerRead&) -> std::expected<AnswerSnapshot, std::string> {
        stepped.began.push_back(std::chrono::duration_cast<std::chrono::milliseconds>(stepped.t - stepped.start));
        stepped.t += stepped.read_takes;
        return found({{match_of(7, 11, 21, "/a")}});
    };
    auto request = request_of({7});
    request.rehash = true;
    const auto out = run_lookup(request, ops);
    // the first read ended at the last moment the wait may end: the wait is over before it starts
    CHECK(out.worker.end == TicketEnd::timed_out);
    CHECK(out.rehash.at(11) == "budget");
    // and the second read begins when the wait ended, one store call short of the budget
    CHECK(stepped.began.back() == kStoreCallDeadline);
    CHECK(stepped.t - stepped.start <= kFindBudget);
}
