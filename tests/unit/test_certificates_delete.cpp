/**
 * test_certificates_delete.cpp -- the pure core of the certificates `delete` action (certificates_delete.hpp): the request,
 * the lookup of an occurrence over scripted sources, and every refusal and answer of the acts over injected boundaries.
 *
 * Pure: scripted sources, in-memory files and recorded calls; no file, store, process, thread or sleep of its own. The
 * POSIX unlink cases run over a TempDir (yuzu_test_ prefix) and are guarded to POSIX.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - request: accepting a short, long, upper-case or non-hex id fails the request case.
 *  - lookup: matching on the object id alone (not the place) fails the twin-store case; a read loop with no cap on reads or
 *    on repeats of one position fails the two cap cases (the test would not end, or counts more reads than the cap); a
 *    source whose read did not answer, was cut, named a gap or failed with a state other than `complete` read as whole fails
 *    the incomplete case, and an absent store read as incomplete fails the absent case.
 */

#include <catch2/catch_test_macros.hpp>

#include <certificates_delete.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace cd = yuzu::certificates_discover;
namespace cx = yuzu::certificates_delete;
namespace sc = yuzu::shared::cert;

namespace {

const std::string kId(64, 'a');

/// An item of `store` at `ordinal` whose object id is `id`: two items of one id in two stores are two occurrences.
cd::Item item_of(const std::string& id, const std::string& store, std::uint64_t ordinal = 0) {
    cd::Item it;
    it.id = id;
    it.kind = sc::Kind::x509;
    it.occ.source_kind = "machine";
    it.occ.source_id = "scripted:" + store;
    it.occ.store_id = store;
    it.occ.store_or_path = store;
    it.occ.discriminator = std::to_string(ordinal);
    return it;
}

std::string occ_of(const cd::Item& it) {
    return sc::occ_id(it.id, it.occ);
}

/// What one read of a scripted source answers; items are described, not held, because an item owns its bytes (move-only)
/// and a read of the same position may be asked again.
struct ChunkSpec {
    struct ItemSpec {
        std::string id;
        std::string store;
        std::uint64_t ordinal = 0;
    };
    std::vector<ItemSpec> items;
    bool ok = true;
    sc::SourceStatus failure;
    bool finished = true;
    std::string end_position;
    bool interrupted = false;
    std::string unanswered;
    std::vector<sc::SourceStatus> gaps;
};

ChunkSpec spec_of(std::vector<ChunkSpec::ItemSpec> items, bool finished, std::string end = {}) {
    ChunkSpec c;
    c.items = std::move(items);
    c.finished = finished;
    c.end_position = std::move(end);
    return c;
}

/// A source that answers `chunks` (the position it is asked at is the index of the chunk) and counts its reads.
struct Script {
    std::vector<ChunkSpec> chunks;
    std::shared_ptr<std::size_t> reads = std::make_shared<std::size_t>(0);

    cx::DeleteTarget target(const std::string& id) {
        cx::DeleteTarget t;
        t.source.id = id;
        t.source.kind = "machine";
        t.source.read = [specs = std::make_shared<std::vector<ChunkSpec>>(std::move(chunks)), reads = reads](
                            const std::string& position, std::size_t, std::size_t) {
            ++*reads;
            const std::size_t at = position.empty() ? 0 : std::stoul(position);
            cd::Chunk c;
            if (at >= specs->size())
                return c;
            const ChunkSpec& spec = (*specs)[at];
            c.ok = spec.ok;
            c.failure = spec.failure;
            c.finished = spec.finished;
            c.end_position = spec.end_position;
            c.interrupted = spec.interrupted;
            c.unanswered = spec.unanswered;
            c.gaps = spec.gaps;
            for (const auto& i : spec.items)
                c.items.push_back(item_of(i.id, i.store, i.ordinal));
            return c;
        };
        return t;
    }
};

} // namespace

TEST_CASE("parse_delete_request takes exactly 32 lowercase hex digits", "[certificates_delete]") {
    const auto parse = [](const std::string& v) {
        return cx::parse_delete_request([&](std::string_view name) { return name == "occurrence" ? v : std::string(); });
    };
    const std::string good = "0123456789abcdef0123456789abcdef";
    CHECK(parse(good).invalid.empty());
    CHECK(parse(good).occurrence == good);
    for (const std::string& bad : {std::string(), good.substr(0, 31), good + "0", std::string("0123456789ABCDEF0123456789abcdef"),
                                   std::string("0123456789abcdeg0123456789abcdef")}) {
        INFO("occurrence " << bad);
        CHECK(parse(bad).invalid == "bad_occurrence");
    }
}

TEST_CASE("find_occurrence returns the item of the second chunk of the second target", "[certificates_delete]") {
    const cd::Item wanted = item_of(kId, "second", 3);
    Script first;
    first.chunks = {spec_of({{std::string(64, 'b'), "first", 0}}, true)};
    Script second;
    second.chunks = {spec_of({{std::string(64, 'c'), "second", 0}}, false, "1"), spec_of({{kId, "second", 3}}, true)};
    const std::vector<cx::DeleteTarget> targets = {first.target("one"), second.target("two")};
    const auto found = cx::find_occurrence(targets, occ_of(wanted), {});
    REQUIRE(found.item.has_value());
    CHECK(found.target == 1);
    CHECK(found.item->id == kId);
    CHECK(found.whole);
    CHECK(found.incomplete_sources == 0);
}

TEST_CASE("find_occurrence tells two stores that hold the same bytes apart", "[certificates_delete]") {
    const cd::Item in_a = item_of(kId, "store_a");
    const cd::Item in_b = item_of(kId, "store_b");
    Script a;
    a.chunks = {spec_of({{kId, "store_a", 0}}, true)};
    Script b;
    b.chunks = {spec_of({{kId, "store_b", 0}}, true)};
    const std::vector<cx::DeleteTarget> targets = {a.target("a"), b.target("b")};
    REQUIRE(occ_of(in_a) != occ_of(in_b));
    const auto found = cx::find_occurrence(targets, occ_of(in_b), {});
    REQUIRE(found.item.has_value());
    CHECK(found.target == 1);
    CHECK(found.item->occ.store_id == "store_b");
}

TEST_CASE("find_occurrence ends a source that never finishes and never advances after the repeat cap", "[certificates_delete]") {
    Script stuck;
    stuck.chunks = {spec_of({}, false, "")}; // asked at "" it answers "" again, unfinished
    const std::vector<cx::DeleteTarget> targets = {stuck.target("stuck")};
    const auto found = cx::find_occurrence(targets, std::string(32, '0'), {});
    CHECK_FALSE(found.item.has_value());
    CHECK_FALSE(found.whole);
    CHECK(found.incomplete_sources == 1);
    CHECK(*stuck.reads == cx::kLookupSamePositionRepeats);
}

TEST_CASE("find_occurrence ends a source that advances for ever at the read cap", "[certificates_delete]") {
    std::vector<ChunkSpec> endless;
    for (std::size_t i = 0; i < cx::kLookupReadsPerSource + 2; ++i)
        endless.push_back(spec_of({}, false, std::to_string(i + 1)));
    Script s;
    s.chunks = std::move(endless);
    const std::vector<cx::DeleteTarget> targets = {s.target("endless")};
    const auto found = cx::find_occurrence(targets, std::string(32, '0'), {});
    CHECK_FALSE(found.item.has_value());
    CHECK_FALSE(found.whole);
    CHECK(found.incomplete_sources == 1);
    CHECK(*s.reads == cx::kLookupReadsPerSource);
}

TEST_CASE("find_occurrence reads nothing when the stop is already true", "[certificates_delete]") {
    Script a;
    a.chunks = {spec_of({{kId, "a", 0}}, true)};
    Script b;
    b.chunks = {spec_of({{kId, "b", 0}}, true)};
    const std::vector<cx::DeleteTarget> targets = {a.target("a"), b.target("b")};
    const auto found = cx::find_occurrence(targets, std::string(32, '0'), [] { return true; });
    CHECK_FALSE(found.item.has_value());
    CHECK_FALSE(found.whole);
    CHECK(found.incomplete_sources == 2); // both sources are unread
    CHECK(*a.reads == 0);
    CHECK(*b.reads == 0);
}

TEST_CASE("find_occurrence marks a source incomplete for each way a read falls short", "[certificates_delete]") {
    const auto lookup_over = [](ChunkSpec c) {
        Script s;
        s.chunks = {std::move(c)};
        const std::vector<cx::DeleteTarget> targets = {s.target("one")};
        return cx::find_occurrence(targets, std::string(32, '0'), {});
    };
    {
        INFO("interrupted");
        ChunkSpec c = spec_of({}, true);
        c.interrupted = true;
        const auto r = lookup_over(std::move(c));
        CHECK_FALSE(r.whole);
        CHECK(r.incomplete_sources == 1);
    }
    {
        INFO("unanswered");
        ChunkSpec c = spec_of({}, false, "0");
        c.unanswered = "deadline_exceeded";
        const auto r = lookup_over(std::move(c));
        CHECK_FALSE(r.whole);
        CHECK(r.incomplete_sources == 1);
    }
    {
        INFO("a gap");
        ChunkSpec c = spec_of({}, true);
        c.gaps.push_back({sc::CoverageState::partial, "unreadable_file"});
        const auto r = lookup_over(std::move(c));
        CHECK_FALSE(r.whole);
        CHECK(r.incomplete_sources == 1);
    }
    for (const auto state : {sc::CoverageState::inaccessible, sc::CoverageState::partial}) {
        INFO("not ok with a failure state that is not complete");
        ChunkSpec c;
        c.ok = false;
        c.failure = {state, "permission_denied"};
        const auto r = lookup_over(std::move(c));
        CHECK_FALSE(r.whole);
        CHECK(r.incomplete_sources == 1);
    }
}

TEST_CASE("find_occurrence reads a place that is not there as whole", "[certificates_delete]") {
    ChunkSpec absent;
    absent.ok = false;
    absent.failure = {sc::CoverageState::complete, "absent"};
    Script s;
    s.chunks = {std::move(absent)};
    const std::vector<cx::DeleteTarget> targets = {s.target("gone")};
    const auto found = cx::find_occurrence(targets, std::string(32, '0'), {});
    CHECK_FALSE(found.item.has_value());
    CHECK(found.whole);
    CHECK(found.incomplete_sources == 0);
}
