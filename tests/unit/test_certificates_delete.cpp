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
 *  - file act: reading a file without the whole-file check (framing it once more) fails the key-block, CRL, request,
 *    text-before and text-after cases; counting the blocks by the object count alone fails the three-certificate case; an
 *    id compared to the item's by prefix, or not at all, fails the other-certificate case; an unlink that runs before a
 *    refusal fails every "no unlink" assertion.
 */

#include <catch2/catch_test_macros.hpp>

#include <certificates_delete.hpp>

#include "certificates_pem_fixtures.hpp"
#include "secret_wipe_probe.hpp"
#include "test_helpers.hpp"

#ifndef _WIN32
#include "certificates_file_leg.hpp"
#endif

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cd = yuzu::certificates_discover;
namespace cx = yuzu::certificates_delete;
namespace sc = yuzu::shared::cert;
namespace rd = yuzu::shared::fs_read;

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
    std::size_t changed_reads = 0; ///< how many of the first reads of this chunk answer as a keyed page that moved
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
        t.source.read = [specs = std::make_shared<std::vector<ChunkSpec>>(std::move(chunks)), reads = reads,
                         served = std::make_shared<std::map<std::size_t, std::size_t>>()](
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
            c.changed = (*served)[at]++ < spec.changed_reads;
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

TEST_CASE("find_occurrence keeps a gap that an earlier read named when a later read is a place that is not there", "[certificates_delete]") {
    ChunkSpec gapped = spec_of({}, false, "1");
    gapped.gaps.push_back({sc::CoverageState::partial, "unreadable_file"});
    ChunkSpec absent;
    absent.ok = false;
    absent.failure = {sc::CoverageState::complete, "absent"};
    Script s;
    s.chunks = {std::move(gapped), std::move(absent)};
    const std::vector<cx::DeleteTarget> targets = {s.target("gapped then gone")};
    const auto found = cx::find_occurrence(targets, std::string(32, '0'), {});
    CHECK_FALSE(found.item.has_value());
    CHECK_FALSE(found.whole);
    CHECK(found.incomplete_sources == 1);
    CHECK(*s.reads == 2);
}

TEST_CASE("find_occurrence reads a keyed page that moved once more and trusts it only when it held still", "[certificates_delete]") {
    const auto lookup_over = [](std::size_t changed_reads, std::string_view wanted) {
        ChunkSpec c = spec_of({{kId, "store", 0}}, true);
        c.changed_reads = changed_reads;
        Script s;
        s.chunks = {std::move(c)};
        const std::vector<cx::DeleteTarget> targets = {s.target("keyed")};
        auto found = cx::find_occurrence(targets, wanted, {});
        return std::pair{std::move(found), *s.reads};
    };
    const std::string other = std::string(32, '0');
    {
        INFO("moved once, then held still: read twice and whole");
        const auto [found, reads] = lookup_over(1, other);
        CHECK_FALSE(found.item.has_value());
        CHECK(found.whole);
        CHECK(found.incomplete_sources == 0);
        CHECK(reads == 2);
    }
    {
        INFO("moved on both reads: read twice, never whole, never an absence");
        const auto [found, reads] = lookup_over(2, other);
        CHECK_FALSE(found.item.has_value());
        CHECK_FALSE(found.whole);
        CHECK(found.incomplete_sources == 1);
        CHECK(reads == 2);
    }
    {
        INFO("an occurrence found in a page that moved twice is still found");
        const auto [found, reads] = lookup_over(2, occ_of(item_of(kId, "store", 0)));
        REQUIRE(found.item.has_value());
        CHECK(found.item->id == kId);
        CHECK(reads == 2);
    }
}

TEST_CASE("find_occurrence counts the second read of a page that moved against the read cap", "[certificates_delete]") {
    std::vector<ChunkSpec> endless;
    for (std::size_t i = 0; i < cx::kLookupReadsPerSource + 2; ++i) {
        ChunkSpec c = spec_of({}, false, std::to_string(i + 1));
        c.changed_reads = 1;
        endless.push_back(std::move(c));
    }
    Script s;
    s.chunks = std::move(endless);
    const std::vector<cx::DeleteTarget> targets = {s.target("endless and moving")};
    const auto found = cx::find_occurrence(targets, std::string(32, '0'), {});
    CHECK_FALSE(found.whole);
    CHECK(found.incomplete_sources == 1);
    CHECK(*s.reads == cx::kLookupReadsPerSource);
}

TEST_CASE("find_occurrence asks the stop before the second read of a page that moved", "[certificates_delete]") {
    ChunkSpec c = spec_of({}, true);
    c.changed_reads = 1;
    Script s;
    s.chunks = {std::move(c)};
    const std::vector<cx::DeleteTarget> targets = {s.target("moved")};
    int asks = 0;
    const auto found = cx::find_occurrence(targets, std::string(32, '0'), [&] { return ++asks > 2; }); // before the source, before its read
    CHECK_FALSE(found.whole);
    CHECK(found.incomplete_sources == 1);
    CHECK(*s.reads == 1); // the read again was not made
}

// ---- a file that holds one certificate and nothing else ----

namespace {

const std::string kReal = kRealSystemDefaultCertPem;
const std::string kExpired = kExpiredCertPem;

/// A PEM block of `label` around filler base64: the framing is what the checks read, never a body of another label.
std::string pem_block(const std::string& label, const std::string& body = std::string(64, 'A')) {
    return "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----\n";
}

/// The id `discover` gives the one certificate in `pem`.
std::string id_of(const std::string& pem) {
    sc::Budget budget = sc::production_budget({});
    const cd::ParsedFile parsed = cd::parse_cert_file("x.pem", pem, budget, false);
    REQUIRE(parsed.objects.size() == 1);
    return sc::object_id(parsed.objects.front().der.view());
}

const rd::FileStamp kStamp = [] {
    rd::FileStamp s;
    s.dev = 1;
    s.id = 2;
    s.mtime_s = 3;
    return s;
}();

/// One in-memory file at `path` (or none), the unlinks asked of it, and the answer the unlink gives.
struct World {
    std::optional<std::string> file;
    rd::ReadStatus read_status = rd::ReadStatus::ok;
    bool stop = false;
    std::vector<std::string> unlinks; // "dir|name"
    std::vector<rd::FileStamp> stamps;
    cx::Answer unlink_answer = cx::kDeleted;
    std::string path = "/etc/ssl/certs/a.pem";

    cx::FileOps ops() {
        cx::FileOps o;
        o.read_chunk = [this](const std::string& at_path, std::uint64_t offset, std::size_t max) {
            rd::Chunk c;
            if (at_path != path || !file) {
                c.status = rd::ReadStatus::not_found;
                return c;
            }
            if (read_status != rd::ReadStatus::ok) {
                c.status = read_status;
                return c;
            }
            const std::size_t at = std::min<std::size_t>(offset, file->size());
            const std::size_t n = std::min(max, file->size() - at);
            c.status = rd::ReadStatus::ok;
            c.bytes = yuzu::shared::SecretBytes(std::string_view(*file).substr(at, n));
            c.stamp = kStamp;
            c.stamp.size = file->size();
            c.eof = at + n >= file->size();
            return c;
        };
        o.unlink_unchanged = [this](const std::string& dir, const std::string& name, const rd::FileStamp& expect) {
            unlinks.push_back(dir + "|" + name);
            stamps.push_back(expect);
            return unlink_answer;
        };
        o.now = [] { return std::chrono::steady_clock::time_point{}; };
        o.stop = [this] { return stop; };
        return o;
    }
};

cd::Item file_item(const std::string& id, const std::string& path) {
    cd::Item it = item_of(id, path, 0);
    it.occ.store_or_path = path;
    return it;
}

cx::Answer act_on(World& w, const std::string& id) {
    return cx::delete_file_object(file_item(id, w.path), w.ops());
}

/// The DER of the one certificate in `pem`, as a file of its own.
std::string der_of(const std::string& pem) {
    sc::Budget budget = sc::production_budget({});
    const cd::ParsedFile parsed = cd::parse_cert_file("x.pem", pem, budget, false);
    REQUIRE(parsed.objects.size() == 1);
    const auto der = parsed.objects.front().der.view();
    return std::string(reinterpret_cast<const char*>(der.data()), der.size());
}

} // namespace

TEST_CASE("beside_one_certificate tells one certificate from a file that holds more", "[certificates_delete]") {
    const auto beside = [](const std::string& bytes, std::function<bool()> stop = {}) {
        sc::Budget budget = sc::production_budget(std::move(stop));
        return cx::beside_one_certificate(bytes, budget);
    };
    CHECK(beside(kReal) == cx::Beside::nothing);
    CHECK(beside("\r\n\n \t\r\n" + kReal + "\r\n \n") == cx::Beside::nothing);
    CHECK(beside(" " + kReal) == cx::Beside::bytes); // a marker that does not start its line frames no block
    CHECK(beside(std::string("\x30\x82\x01\x02", 4)) == cx::Beside::nothing); // no marker: one DER certificate
    CHECK(beside(kReal + kExpired) == cx::Beside::blocks);
    CHECK(beside(kReal + pem_block("X509 CRL")) == cx::Beside::blocks);
    CHECK(beside(kReal + pem_block("CERTIFICATE REQUEST")) == cx::Beside::blocks);
    CHECK(beside("# a note\n" + kReal) == cx::Beside::bytes);
    CHECK(beside(kReal + "trailing words\n") == cx::Beside::bytes);
    CHECK(beside(pem_block("PRIVATE KEY")) == cx::Beside::bytes); // a marker, but not a certificate block
    CHECK(beside(kReal, [] { return true; }) == cx::Beside::cut);
}

TEST_CASE("delete_file_object removes a file that holds that one certificate and nothing else", "[certificates_delete]") {
    std::string crlf; // every line of the PEM ends in CR LF, as a file saved on Windows does
    for (const char c : kReal) {
        if (c == '\n')
            crlf += '\r';
        crlf += c;
    }
    for (const std::string& body : {kReal, "\r\n" + kReal + "\r\n\r\n", kReal.substr(0, kReal.size() - 1) /* no final newline */, crlf}) {
        World w;
        w.file = body;
        const auto answer = act_on(w, id_of(kReal));
        INFO("body of " << body.size() << " bytes");
        CHECK(answer.status == "ok");
        REQUIRE(w.unlinks.size() == 1);
        CHECK(w.unlinks.front() == "/etc/ssl/certs|a.pem");
        CHECK(w.stamps.front().size == body.size());
        CHECK(w.stamps.front().dev == kStamp.dev);
    }
}

TEST_CASE("delete_file_object removes a file that holds one DER certificate", "[certificates_delete]") {
    World w;
    w.file = der_of(kReal);
    CHECK(act_on(w, id_of(kReal)).status == "ok");
    CHECK(w.unlinks.size() == 1);
}

TEST_CASE("delete_file_object refuses a p11-kit file: its attributes are content beside the certificate", "[certificates_delete]") {
    const std::string stanza = "[p11-kit-object-v1]\nlabel: \"A\"\ntrusted: true\n";
    {
        INFO("one object");
        World w;
        w.path = "/usr/share/ca-certificates/trust-source/a.p11-kit";
        w.file = stanza + kReal;
        const auto answer = act_on(w, id_of(kReal));
        CHECK(answer.status == "refused");
        CHECK(answer.reason == "other_content");
        CHECK(w.unlinks.empty());
    }
    {
        INFO("two objects");
        World w;
        w.path = "/usr/share/ca-certificates/trust-source/a.p11-kit";
        w.file = stanza + kReal + stanza + kExpired;
        const auto answer = act_on(w, id_of(kReal));
        CHECK(answer.reason == "multiple_objects");
        CHECK(w.unlinks.empty());
    }
}

TEST_CASE("delete_file_object refuses a file that holds more than the one certificate and leaves it", "[certificates_delete]") {
    struct Case {
        const char* what;
        std::string file;
        std::string_view reason;
    };
    const std::vector<Case> cases = {
        {"two certificates", kReal + kExpired, "multiple_objects"},
        {"two certificates, the one named second", kExpired + kReal, "multiple_objects"},
        {"a certificate block that does not decode", kReal + pem_block("CERTIFICATE", "not base64 !!"), "place_unreadable"},
        {"three certificates", kReal + kExpired + kReal, "multiple_objects"},
        {"a key-labelled block", kReal + pem_block("PRIVATE KEY"), "multiple_objects"},
        {"a CRL", kReal + pem_block("X509 CRL"), "multiple_objects"},
        {"a request", kReal + pem_block("CERTIFICATE REQUEST"), "multiple_objects"},
        {"text before", "# trust anchors\n" + kReal, "other_content"},
        {"text after", kReal + "# end\n", "other_content"},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        World w;
        w.file = c.file;
        const std::string before = *w.file;
        const auto answer = act_on(w, id_of(kReal));
        CHECK(answer.status == "refused");
        CHECK(answer.reason == c.reason);
        CHECK(w.unlinks.empty());
        CHECK(*w.file == before);
    }
}

TEST_CASE("delete_file_object refuses a file that is not the occurrence read now", "[certificates_delete]") {
    struct Case {
        const char* what;
        std::optional<std::string> file; // none: no file at the place
        std::string_view reason;
    };
    const std::vector<Case> cases = {
        {"another certificate in the place", kExpired, "place_changed"},
        {"an empty file", std::string(), "place_changed"},
        {"no file", std::nullopt, "place_changed"},
        {"a block that does not decode", pem_block("CERTIFICATE", "not base64 !!"), "place_unreadable"},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        World w;
        w.file = c.file;
        const auto answer = act_on(w, id_of(kReal));
        CHECK(answer.status == "refused");
        CHECK(answer.reason == c.reason);
        CHECK(w.unlinks.empty());
    }
}

TEST_CASE("delete_file_object refuses a read that did not finish", "[certificates_delete]") {
    for (const auto status : {rd::ReadStatus::io, rd::ReadStatus::changed, rd::ReadStatus::permission_denied,
                              rd::ReadStatus::unanswered, rd::ReadStatus::link}) {
        INFO("read status " << rd::to_token(status));
        World w;
        w.file = kReal;
        w.read_status = status;
        const auto answer = act_on(w, id_of(kReal));
        CHECK(answer.status == "refused");
        CHECK(answer.reason == "place_unreadable");
        CHECK(w.unlinks.empty());
    }
    {
        INFO("a file larger than the window");
        World w;
        w.file = std::string(cd::kFileWindowBytes + 1, ' ');
        CHECK(act_on(w, id_of(kReal)).reason == "place_unreadable");
        CHECK(w.unlinks.empty());
    }
    {
        INFO("the action's stop fired");
        World w;
        w.file = kReal;
        w.stop = true;
        CHECK(act_on(w, id_of(kReal)).reason == "deadline_exceeded");
        CHECK(w.unlinks.empty());
    }
    {
        INFO("a path with no directory");
        World w;
        w.file = kReal;
        const auto answer = cx::delete_file_object(file_item(id_of(kReal), "a.pem"), w.ops());
        CHECK(answer.reason == "place_unreadable");
        CHECK(w.unlinks.empty());
    }
}

TEST_CASE("delete_file_object leaves no unwiped block of the file it read, whatever the answer", "[certificates_delete][wipe]") {
    struct Case {
        const char* what;
        std::string file;
        rd::ReadStatus status;
    };
    const std::vector<Case> cases = {
        {"the act", kReal, rd::ReadStatus::ok},
        {"a refusal after the whole read", kReal + pem_block("PRIVATE KEY"), rd::ReadStatus::ok},
        {"a read that did not finish", kReal, rd::ReadStatus::changed},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        yuzu::test::WipeProbe probe;
        {
            World w;
            w.file = c.file;
            w.read_status = c.status;
            (void)act_on(w, id_of(kReal));
        }
        CHECK(yuzu::test::WipeProbe::every_record_zero());
        if (c.status == rd::ReadStatus::ok)
            CHECK(yuzu::test::WipeProbe::count() > 0); // a read that was made left blocks, all wiped
    }
}

TEST_CASE("delete_file_object carries the answer of the unlink", "[certificates_delete]") {
    World w;
    w.file = kReal;
    w.unlink_answer = {"refused", "place_changed"};
    const auto answer = act_on(w, id_of(kReal));
    CHECK(answer.status == "refused");
    CHECK(answer.reason == "place_changed");
    CHECK(w.unlinks.size() == 1);
}

TEST_CASE("unlink_answer maps every outcome of the confined unlink", "[certificates_delete][unlink_answer]") {
    namespace cfs = yuzu::agent::confined_fs;
    using St = cfs::EntryStatus;
    using Re = cfs::Reason;
    struct Case {
        const char* what;
        cfs::UnlinkOutcome out;
        std::string_view status, reason;
    };
    const std::vector<Case> cases = {
        {"removed", {St::Deleted, Re::None, 0, 10}, "ok", ""},
        {"put back: larger than the file read", {St::Skipped, Re::ByteCap, 0, 0}, "refused", "place_changed"},
        {"put back: not the file stamped", {St::Skipped, Re::StampMismatch, 0, 0}, "refused", "place_changed"},
        {"set aside and not put back", {St::Failed, Re::CaptureOrphaned, EEXIST, 0}, "failed", "capture_orphaned"},
        {"set aside and not put back, no errno", {St::Failed, Re::CaptureOrphaned, 0, 0}, "failed", "capture_orphaned"},
        {"the name is gone", {St::Failed, Re::OsError, ENOENT, 0}, "refused", "place_changed"},
        {"any other error", {St::Failed, Re::OsError, EACCES, 0}, "failed", "delete_failed"},
        {"a name the primitive refuses", {St::Failed, Re::InvalidName, 0, 0}, "failed", "delete_failed"},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        const auto answer = cx::unlink_answer(c.out);
        CHECK(answer.status == c.status);
        CHECK(answer.reason == c.reason);
    }
}

// ---- the System keychain and a Windows system store ----

namespace {

namespace ya = yuzu::agent;

const std::string kKeychain = "/Library/Keychains/System.keychain";
const std::string kRealSha1 = "E363C8FA8D5CC5087456542669F6C633267587F2"; // SHA-1 of the DER of kRealSystemDefaultCertPem

/// A whole keychain item holding the DER of `pem`.
cd::Item keychain_item_of(const std::string& pem) {
    const std::string der = der_of(pem);
    cd::Item it = item_of(id_of(pem), kKeychain, 0);
    it.occ.store_or_path = kKeychain;
    it.bytes = yuzu::shared::SecretOctets();
    it.bytes.assign(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(der.data()), der.size()));
    it.der_len = der.size();
    return it;
}

struct Keychain {
    cx::CommandEnd end{cx::CommandEnd::How::exited, 0};
    std::optional<bool> present = false;
    int commands = 0;
    int reads = 0;
    std::string sha1, path;

    cx::KeychainOps ops() {
        cx::KeychainOps o;
        o.run_delete = [this](const std::string& sha, const std::string& keychain) {
            ++commands;
            sha1 = sha;
            path = keychain;
            return end;
        };
        o.still_present = [this] {
            ++reads;
            return present;
        };
        return o;
    }
};

} // namespace

TEST_CASE("command_end reads every way a command can end", "[certificates_delete][keychain]") {
    using R = ya::TerminationReason;
    using H = cx::CommandEnd::How;
    const auto exited = cx::command_end(R::exited, 3);
    CHECK(exited.how == H::exited);
    CHECK(exited.exit_code == 3);
    CHECK(cx::command_end(R::spawn_error, -1).how == H::not_started);
    for (const R r : {R::signaled, R::deadline, R::cancelled, R::line_limit})
        CHECK(cx::command_end(r, -1).how == H::uncertain);
}

TEST_CASE("presence_in proves absence only from whole reads", "[certificates_delete][keychain]") {
    cx::Lookup found;
    found.item = item_of(kId, "store", 0);
    found.whole = false; // an item that was found is there, whatever else was read
    CHECK(cx::presence_in(found) == std::optional<bool>(true));
    cx::Lookup gone;
    CHECK(cx::presence_in(gone) == std::optional<bool>(false));
    cx::Lookup unknown;
    unknown.whole = false;
    unknown.incomplete_sources = 1;
    CHECK_FALSE(cx::presence_in(unknown).has_value());
}

TEST_CASE("the verify read of a keychain delete proves absence only from a page that did not move", "[certificates_delete][keychain]") {
    struct Case {
        const char* what;
        std::size_t changed_reads;
        std::string_view status, reason;
    };
    const std::vector<Case> cases = {
        {"the page held still", 0, "ok", ""},
        {"the page moved once and then held still", 1, "ok", ""},
        {"the page moved on both reads", 2, "failed", "delete_unverified"},
    };
    const cd::Item item = keychain_item_of(kReal);
    const std::string occ = occ_of(item);
    for (const auto& c : cases) {
        INFO(c.what);
        ChunkSpec page = spec_of({}, true); // the keychain no longer holds the certificate
        page.changed_reads = c.changed_reads;
        Script verify;
        verify.chunks = {std::move(page)};
        const std::vector<cx::DeleteTarget> fresh = {verify.target("keychain")};
        Keychain k;
        cx::KeychainOps ops = k.ops();
        ops.still_present = [&] { return cx::presence_in(cx::find_occurrence(fresh, occ, {})); };
        const auto answer = cx::delete_keychain_item(item, ops);
        CHECK(answer.status == c.status);
        CHECK(answer.reason == c.reason);
        CHECK(k.commands == 1);
    }
}

TEST_CASE("delete_keychain_item asks for the SHA-1 of the item in its own keychain", "[certificates_delete][keychain]") {
    Keychain k;
    const auto answer = cx::delete_keychain_item(keychain_item_of(kReal), k.ops());
    CHECK(answer.status == "ok");
    CHECK(k.commands == 1);
    CHECK(k.reads == 1);
    CHECK(k.sha1 == kRealSha1);
    CHECK(k.path == kKeychain);
}

TEST_CASE("delete_keychain_item answers each end of the command and each verify read", "[certificates_delete][keychain]") {
    using H = cx::CommandEnd::How;
    struct Case {
        const char* what;
        cx::CommandEnd end;
        std::optional<bool> present;
        std::string_view status, reason;
        int reads;
    };
    const std::vector<Case> cases = {
        {"exited 0 and gone", {H::exited, 0}, false, "ok", "", 1},
        {"exited 0 and still there", {H::exited, 0}, true, "failed", "still_present", 1},
        {"exited 0 and the keychain unreadable", {H::exited, 0}, std::nullopt, "failed", "delete_unverified", 1},
        {"exited 1", {H::exited, 1}, std::nullopt, "failed", "delete_failed", 0},
        {"never started", {H::not_started, -1}, std::nullopt, "failed", "delete_failed", 0},
        {"ended in an unknown state", {H::uncertain, -1}, false, "failed", "delete_unverified", 0},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        Keychain k;
        k.end = c.end;
        k.present = c.present;
        const auto answer = cx::delete_keychain_item(keychain_item_of(kReal), k.ops());
        CHECK(answer.status == c.status);
        CHECK(answer.reason == c.reason);
        CHECK(k.commands == 1);
        CHECK(k.reads == c.reads);
    }
}

TEST_CASE("delete_keychain_item refuses an item that is not whole before it runs anything", "[certificates_delete][keychain]") {
    const auto refused = [](cd::Item item) {
        Keychain k;
        const auto answer = cx::delete_keychain_item(item, k.ops());
        CHECK(answer.status == "refused");
        CHECK(answer.reason == "place_unreadable");
        CHECK(k.commands == 0);
    };
    {
        INFO("over the object bound");
        cd::Item it = keychain_item_of(kReal);
        it.over_object_bound = true;
        refused(std::move(it));
    }
    {
        INFO("a piece of a larger object");
        cd::Item it = keychain_item_of(kReal);
        it.der_len = sc::kMaxObjectBytes + 1;
        refused(std::move(it));
    }
    {
        INFO("bytes shorter than the object");
        cd::Item it = keychain_item_of(kReal);
        it.der_len += 1;
        refused(std::move(it));
    }
    {
        INFO("no bytes");
        cd::Item it = keychain_item_of(kReal);
        it.bytes = yuzu::shared::SecretOctets();
        it.der_len = 0;
        refused(std::move(it));
    }
}

TEST_CASE("store_delete_answer maps every shape of the store delete", "[certificates_delete][store]") {
    using BS = ya::BoundedStatus;
    namespace win = ya::win;
    struct Case {
        const char* what;
        win::CertStoreDelete r;
        std::string_view status, reason;
    };
    const auto done = [](auto set) {
        win::CertStoreDelete r;
        r.status = BS::Completed;
        set(r);
        return r;
    };
    const auto with = [](BS s) {
        win::CertStoreDelete r;
        r.status = s;
        return r;
    };
    const std::vector<Case> cases = {
        {"removed", done([](auto& r) { r.found = r.deleted = true; }), "ok", ""},
        {"found, the delete answered an error", done([](auto& r) { r.found = true; r.delete_error = 5; }), "failed", "delete_failed"},
        {"not in the store", done([](auto&) {}), "refused", "place_changed"},
        {"the walk stopped on a fault", done([](auto& r) { r.enum_error = 5; }), "failed", "delete_failed"},
        {"the store is gone", done([](auto& r) { r.open_error = win::kStoreAbsentError; }), "refused", "place_changed"},
        {"the store name refused", done([](auto& r) { r.open_error = win::kStoreNameRefusedError; }), "refused", "place_unreadable"},
        {"the store would not open", done([](auto& r) { r.open_error = 5; }), "failed", "delete_failed"},
        {"timed out", with(BS::TimedOut), "failed", "delete_unverified"},
        {"worker abandoned", with(BS::Abandoned), "failed", "delete_unverified"},
        {"another call in flight", with(BS::Busy), "failed", "delete_failed"},
        {"worker never ran", with(BS::Rejected), "failed", "delete_failed"},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        const auto answer = cx::store_delete_answer(c.r);
        CHECK(answer.status == c.status);
        CHECK(answer.reason == c.reason);
    }
}

// ---- run_delete: one call, one trailer ----

namespace {

/// One call of run_delete over one scripted source holding `kId` in "store", and what it did.
struct Call {
    std::vector<std::string> rows;
    cd::SliceResult result;
    int makes = 0;
    int acts = 0;
    std::optional<cd::Item> acted_on;
};

cx::Request request_of(const std::string& occurrence) {
    return cx::parse_delete_request([&](std::string_view name) { return name == "occurrence" ? occurrence : std::string(); });
}

/// `source`: the chunks the one target reads; `answer`: what its act says; `busy`: the admission's reason.
Call run_call(const std::string& occurrence, std::vector<ChunkSpec> source, cx::Answer answer, std::string_view busy = {},
              bool with_act = true) {
    Call c;
    cx::DeleteEnv env;
    env.busy_reason = [busy] { return busy; };
    env.make_targets = [&] {
        ++c.makes;
        Script s;
        s.chunks = std::move(source);
        std::vector<cx::DeleteTarget> targets;
        targets.push_back(s.target("only"));
        if (with_act)
            targets.back().act = [&c, answer](const cd::Item& item, const std::function<bool()>&) {
                ++c.acts;
                cd::Item copy = item_of(item.id, item.occ.store_or_path, 0);
                c.acted_on = std::move(copy);
                return answer;
            };
        return targets;
    };
    c.result = cx::run_delete(request_of(occurrence), env, [&](std::string_view row) { c.rows.emplace_back(row); });
    return c;
}

const std::string kOneOcc = occ_of(item_of(kId, "store", 0));

std::vector<ChunkSpec> one_item() {
    return {spec_of({{kId, "store", 0}}, true)};
}

} // namespace

TEST_CASE("run_delete answers ok with one trailer when the act removed the occurrence", "[certificates_delete][run]") {
    const Call c = run_call(kOneOcc, one_item(), cx::kDeleted);
    REQUIRE(c.rows.size() == 1);
    CHECK(c.rows.front() == "delete|ok|-|seq=0|q=" + kOneOcc.substr(0, 8) + "|as_of=-|coverage=complete|gaps=0|not_attempted=0");
    CHECK(c.result.exit_code == 0);
    CHECK(c.result.status == "ok");
    CHECK(c.acts == 1);
    REQUIRE(c.acted_on.has_value());
    CHECK(c.acted_on->id == kId);
}

TEST_CASE("run_delete exits non-zero for every answer but ok", "[certificates_delete][run]") {
    for (const cx::Answer a : {cx::Answer{"refused", "other_content"}, cx::Answer{"failed", "delete_failed"},
                               cx::Answer{"failed", "delete_unverified"}, cx::Answer{"refused", "place_changed"}}) {
        INFO(a.status << " " << a.reason);
        const Call c = run_call(kOneOcc, one_item(), a);
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front().starts_with(std::string("delete|") + std::string(a.status) + "|" + std::string(a.reason) + "|"));
        CHECK(c.result.exit_code == 1);
        CHECK(c.result.status == a.status);
        CHECK(c.result.reason == a.reason);
    }
}

TEST_CASE("run_delete is admitted before the request is read and builds no target for a busy call", "[certificates_delete][run]") {
    for (const char* why : {"action_in_progress", "device_busy"}) {
        INFO(why);
        const Call c = run_call("not an occurrence", one_item(), cx::kDeleted, why); // a bad request and a busy call: busy
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front() == std::string("delete|busy|") + why + "|seq=0|q=00000000|as_of=-|coverage=partial|gaps=0|not_attempted=0");
        CHECK(c.result.exit_code == 1);
        CHECK(c.makes == 0);
        CHECK(c.acts == 0);
    }
}

TEST_CASE("run_delete refuses a bad occurrence before it builds any target", "[certificates_delete][run]") {
    for (const std::string& bad : {std::string(), std::string(31, 'a'), std::string(32, 'A')}) {
        const Call c = run_call(bad, one_item(), cx::kDeleted);
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front() == "delete|invalid|bad_occurrence|seq=0|q=00000000|as_of=-|coverage=partial|gaps=0|not_attempted=0");
        CHECK(c.result.exit_code == 1);
        CHECK(c.makes == 0);
    }
}

TEST_CASE("run_delete says whether an occurrence that is not there was looked for in whole sources", "[certificates_delete][run]") {
    const std::string other = std::string(32, '1');
    {
        INFO("every source read to its end");
        const Call c = run_call(other, one_item(), cx::kDeleted);
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front() == "delete|refused|no_deletable_occurrence|seq=0|q=11111111|as_of=-|coverage=complete|gaps=0|not_attempted=0");
        CHECK(c.acts == 0);
    }
    {
        INFO("a source that did not answer");
        ChunkSpec down;
        down.ok = false;
        down.failure = {sc::CoverageState::inaccessible, "permission_denied"};
        const Call c = run_call(other, {down}, cx::kDeleted);
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front() == "delete|refused|lookup_incomplete|seq=0|q=11111111|as_of=-|coverage=partial|gaps=1|not_attempted=0");
        CHECK(c.result.exit_code == 1);
        CHECK(c.acts == 0);
    }
}

TEST_CASE("run_delete answers lookup_incomplete for a gap that a later read hid and for a page that moved twice", "[certificates_delete][run]") {
    const std::string other = std::string(32, '1');
    const std::string_view row_end = "|seq=0|q=11111111|as_of=-|coverage=partial|gaps=1|not_attempted=0";
    {
        INFO("a gap, then a place that is not there");
        ChunkSpec gapped = spec_of({}, false, "1");
        gapped.gaps.push_back({sc::CoverageState::partial, "unreadable_file"});
        ChunkSpec absent;
        absent.ok = false;
        absent.failure = {sc::CoverageState::complete, "absent"};
        const Call c = run_call(other, {std::move(gapped), std::move(absent)}, cx::kDeleted);
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front() == "delete|refused|lookup_incomplete" + std::string(row_end));
        CHECK(c.acts == 0);
    }
    {
        INFO("a keyed page that moved on both reads");
        ChunkSpec moved = spec_of({}, true);
        moved.changed_reads = 2;
        const Call c = run_call(other, {std::move(moved)}, cx::kDeleted);
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front() == "delete|refused|lookup_incomplete" + std::string(row_end));
        CHECK(c.acts == 0);
    }
    {
        INFO("a keyed page that moved once and then held still");
        ChunkSpec moved = spec_of({}, true);
        moved.changed_reads = 1;
        const Call c = run_call(other, {std::move(moved)}, cx::kDeleted);
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front().starts_with("delete|refused|no_deletable_occurrence|"));
    }
}

namespace {

/// Two targets that hold the same certificate in two stores, each with an act that records the store it ran for.
std::vector<cx::DeleteTarget> twin_stores(std::vector<std::string>& acted) {
    std::vector<cx::DeleteTarget> targets;
    for (const std::string store : {"store_a", "store_b"}) {
        Script s;
        s.chunks = {spec_of({{kId, store, 0}}, true)};
        targets.push_back(s.target(store));
        targets.back().act = [&acted, store](const cd::Item&, const std::function<bool()>&) {
            acted.push_back(store);
            return cx::kDeleted;
        };
    }
    return targets;
}

} // namespace

TEST_CASE("run_delete acts on the store the occurrence names and on no other store that holds the same certificate",
          "[certificates_delete][run]") {
    for (const std::string store : {"store_a", "store_b"}) {
        INFO("the occurrence of " << store);
        std::vector<std::string> acted;
        cx::DeleteEnv env;
        env.make_targets = [&] { return twin_stores(acted); };
        std::vector<std::string> rows;
        const auto result = cx::run_delete(request_of(occ_of(item_of(kId, store, 0))), env, [&](std::string_view row) { rows.emplace_back(row); });
        CHECK(result.status == "ok");
        CHECK(acted == std::vector<std::string>{store}); // exactly one act, for that store
        REQUIRE(rows.size() == 1);
    }
}

TEST_CASE("run_delete reads a status-only place beside whole sources and says so in its counts", "[certificates_delete][run]") {
    const auto call = [](cd::SourceStatus status, const std::string& occurrence) {
        Call c;
        cx::DeleteEnv env;
        env.make_targets = [&] {
            ++c.makes;
            std::vector<cx::DeleteTarget> targets;
            cx::DeleteTarget status_target; // a place that could not be listed: no act
            status_target.source = cd::status_source("win:LocalMachine", "machine", status);
            targets.push_back(std::move(status_target));
            Script s;
            s.chunks = one_item();
            targets.push_back(s.target("store"));
            targets.back().act = [&c](const cd::Item&, const std::function<bool()>&) {
                ++c.acts;
                return cx::kDeleted;
            };
            return targets;
        };
        c.result = cx::run_delete(request_of(occurrence), env, [&](std::string_view row) { c.rows.emplace_back(row); });
        return c;
    };
    const std::string other = std::string(32, '1');
    {
        INFO("a location that could not be listed, and an occurrence a whole source holds: found, acted on, counted partial");
        const Call c = call({sc::CoverageState::inaccessible, "permission_denied"}, kOneOcc);
        CHECK(c.acts == 1);
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front() == "delete|ok|-|seq=0|q=" + kOneOcc.substr(0, 8) + "|as_of=-|coverage=partial|gaps=1|not_attempted=0");
    }
    {
        INFO("the same location, and an occurrence nothing holds: the lookup is incomplete, never an absence");
        const Call c = call({sc::CoverageState::inaccessible, "permission_denied"}, other);
        CHECK(c.acts == 0);
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front() == "delete|refused|lookup_incomplete|seq=0|q=11111111|as_of=-|coverage=partial|gaps=1|not_attempted=0");
    }
    {
        INFO("a location that lists no store (complete, absent): the other source is the whole answer");
        const Call c = call({sc::CoverageState::complete, "absent"}, other);
        CHECK(c.acts == 0);
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front() == "delete|refused|no_deletable_occurrence|seq=0|q=11111111|as_of=-|coverage=complete|gaps=0|not_attempted=0");
    }
}

TEST_CASE("run_delete refuses an item that is not a certificate, and a place with nothing to act with", "[certificates_delete][run]") {
    {
        INFO("an item of another kind");
        // the scripted source builds x509 items; the kind check is on the item the lookup returns
        Call c;
        cx::DeleteEnv env;
        env.make_targets = [&] {
            Script s;
            s.chunks = one_item();
            auto t = s.target("only");
            t.source.read = [read = t.source.read](const std::string& position, std::size_t items, std::size_t bytes) {
                cd::Chunk chunk = read(position, items, bytes);
                for (auto& it : chunk.items)
                    it.kind = sc::Kind::crl;
                return chunk;
            };
            t.act = [&c](const cd::Item&, const std::function<bool()>&) {
                ++c.acts;
                return cx::kDeleted;
            };
            std::vector<cx::DeleteTarget> v;
            v.push_back(std::move(t));
            return v;
        };
        c.result = cx::run_delete(request_of(kOneOcc), env, [&](std::string_view row) { c.rows.emplace_back(row); });
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front().starts_with("delete|refused|not_a_certificate|"));
        CHECK(c.acts == 0);
    }
    {
        INFO("a target with no act");
        const Call c = run_call(kOneOcc, one_item(), cx::kDeleted, {}, false);
        REQUIRE(c.rows.size() == 1);
        CHECK(c.rows.front().starts_with("delete|refused|no_deletable_occurrence|"));
    }
}

TEST_CASE("run_delete asks the stop once more right before the act", "[certificates_delete][run]") {
    int asks = 0;
    cx::DeleteEnv env;
    int acts = 0;
    env.make_targets = [&] {
        Script s;
        s.chunks = one_item();
        std::vector<cx::DeleteTarget> v;
        v.push_back(s.target("only"));
        v.back().act = [&acts](const cd::Item&, const std::function<bool()>&) {
            ++acts;
            return cx::kDeleted;
        };
        return v;
    };
    env.stop = [&] { return ++asks > 2; }; // the lookup asks twice (before the source, before its read); the third ask is the last look
    std::vector<std::string> rows;
    const auto result = cx::run_delete(request_of(kOneOcc), env, [&](std::string_view row) { rows.emplace_back(row); });
    REQUIRE(rows.size() == 1);
    CHECK(rows.front().starts_with("delete|refused|deadline_exceeded|"));
    CHECK(result.exit_code == 1);
    CHECK(acts == 0);
}

// ---- the Linux targets ----

TEST_CASE("linux_trust_root_source is true for the thirteen trust roots and for nothing else", "[certificates_delete][linux]") {
    for (const auto root : cd::kLinuxTrustRoots)
        CHECK(cx::linux_trust_root_source("linux:" + std::string(root)));
    for (const std::string id :
         {"linux:/etc/ssl/certs/", "linux:/etc/ssl", "linux:p11kit:/usr/share/ca-certificates/trust-source", "linux:ssh:/etc/ssh",
          "linux:openpgp:/usr/share/keyrings", "linux:", "linux", "/etc/ssl/certs", "mac:/Library/Keychains/System.keychain",
          "win:LocalMachine", "linux:firmware:db"})
        CHECK_FALSE(cx::linux_trust_root_source(id));
}

TEST_CASE("linux_delete_targets keeps exactly the trust roots of the plan, each with the file act", "[certificates_delete][linux]") {
    const auto plan_of = [] {
        return cd::linux_store_plan(std::optional<std::vector<std::string>>(std::vector<std::string>{}),
                                    [](std::vector<std::string>) { return cd::FileLeg{}; });
    };
    const auto whole = plan_of();
    REQUIRE(whole.size() > cd::kLinuxTrustRoots.size()); // the plan also holds p11-kit, SSH and keyring sources
    World w;
    w.file = kReal;
    auto targets = cx::linux_delete_targets(plan_of(), w.ops());
    REQUIRE(targets.size() == cd::kLinuxTrustRoots.size());
    for (std::size_t i = 0; i < targets.size(); ++i) {
        CHECK(targets[i].source.id == "linux:" + std::string(cd::kLinuxTrustRoots[i]));
        CHECK(static_cast<bool>(targets[i].act));
    }
    // the act is the file act, and its stop is the one the action passes, not the one the ops were built with
    CHECK(targets.front().act(file_item(id_of(kReal), w.path), [] { return false; }).status == "ok");
    CHECK(w.unlinks.size() == 1);
    World stopped;
    stopped.file = kReal;
    auto again = cx::linux_delete_targets(plan_of(), stopped.ops());
    CHECK(again.front().act(file_item(id_of(kReal), stopped.path), [] { return true; }).reason == "deadline_exceeded");
    CHECK(stopped.unlinks.empty());
}

TEST_CASE("every reason an answer carries is in kDeleteReasons, and every reason in it is carried", "[certificates_delete][run]") {
    namespace cfs = yuzu::agent::confined_fs;
    namespace win = ya::win;
    std::set<std::string> carried; // owned: a run_delete result's reason dies with the result
    const auto note = [&](std::string_view status, std::string_view reason) {
        if (status != "ok")
            carried.emplace(reason);
    };
    const auto note_answer = [&](const cx::Answer& a) { note(a.status, a.reason); };

    // what the file act answers by itself
    for (const cx::Answer& a : {cx::kMultipleObjects, cx::kOtherContent, cx::kPlaceUnreadable, cx::kPlaceChanged, cx::kDeadlineExceeded})
        note_answer(a);
    // the unlink, the store delete and the keychain delete
    using St = cfs::EntryStatus;
    for (const cfs::UnlinkOutcome& o : {cfs::UnlinkOutcome{St::Skipped, cfs::Reason::ByteCap, 0, 0},
                                        cfs::UnlinkOutcome{St::Failed, cfs::Reason::CaptureOrphaned, 0, 0},
                                        cfs::UnlinkOutcome{St::Failed, cfs::Reason::OsError, EACCES, 0}})
        note_answer(cx::unlink_answer(o));
    for (const auto status : {ya::BoundedStatus::TimedOut, ya::BoundedStatus::Busy, ya::BoundedStatus::Completed}) {
        for (const std::uint32_t open_error : {0u, win::kStoreAbsentError, win::kStoreNameRefusedError, 5u}) {
            for (const bool found : {false, true}) {
                win::CertStoreDelete r;
                r.status = status;
                r.open_error = open_error;
                r.found = found;
                note_answer(cx::store_delete_answer(r));
            }
        }
    }
    using H = cx::CommandEnd::How;
    for (const auto& [end, present] : std::vector<std::pair<cx::CommandEnd, std::optional<bool>>>{
             {{H::exited, 0}, true}, {{H::exited, 0}, std::nullopt}, {{H::exited, 1}, std::nullopt}, {{H::uncertain, -1}, std::nullopt}}) {
        Keychain k;
        k.end = end;
        k.present = present;
        note_answer(cx::delete_keychain_item(keychain_item_of(kReal), k.ops()));
    }
    {
        cd::Item whole_less = keychain_item_of(kReal);
        whole_less.der_len = 0;
        Keychain k;
        note_answer(cx::delete_keychain_item(std::move(whole_less), k.ops()));
    }
    // what run_delete answers by itself
    const std::string other = std::string(32, '1');
    ChunkSpec gapped = spec_of({}, true);
    gapped.gaps.push_back({sc::CoverageState::partial, "unreadable_file"});
    const auto note_call = [&](const Call& c) { note(c.result.status, c.result.reason); };
    note_call(run_call("not hex", one_item(), cx::kDeleted));
    note_call(run_call(other, one_item(), cx::kDeleted));
    note_call(run_call(other, {std::move(gapped)}, cx::kDeleted));
    note_call(run_call(kOneOcc, one_item(), cx::kDeleted, {}, false));
    {
        Call c; // an item of another kind
        cx::DeleteEnv env;
        env.make_targets = [&] {
            Script s;
            s.chunks = one_item();
            auto t = s.target("only");
            t.source.read = [read = t.source.read](const std::string& position, std::size_t items, std::size_t bytes) {
                cd::Chunk chunk = read(position, items, bytes);
                for (auto& it : chunk.items)
                    it.kind = sc::Kind::crl;
                return chunk;
            };
            t.act = [](const cd::Item&, const std::function<bool()>&) { return cx::kDeleted; };
            std::vector<cx::DeleteTarget> v;
            v.push_back(std::move(t));
            return v;
        };
        const auto result = cx::run_delete(request_of(kOneOcc), env, [&](std::string_view) {});
        note(result.status, result.reason);
    }
    {
        int asks = 0; // the stop is asked right before the act
        cx::DeleteEnv env;
        env.make_targets = [&] {
            Script s;
            s.chunks = one_item();
            std::vector<cx::DeleteTarget> v;
            v.push_back(s.target("only"));
            v.back().act = [](const cd::Item&, const std::function<bool()>&) { return cx::kDeleted; };
            return v;
        };
        env.stop = [&] { return ++asks > 2; };
        const auto result = cx::run_delete(request_of(kOneOcc), env, [&](std::string_view) {});
        note(result.status, result.reason);
    }

    const std::set<std::string> vocabulary(cx::kDeleteReasons.begin(), cx::kDeleteReasons.end());
    CHECK(vocabulary.size() == cx::kDeleteReasons.size()); // no reason listed twice
    for (const std::string& reason : carried) {
        INFO("an answer carries " << reason);
        CHECK(vocabulary.contains(reason));
    }
    for (const std::string& reason : vocabulary) {
        INFO("the vocabulary lists " << reason);
        CHECK(carried.contains(reason));
    }
}

#ifndef _WIN32
// ---- the real unlink, over a TempDir ----

namespace {

namespace fs = std::filesystem;

void write_file(const fs::path& p, const std::string& bytes) {
    std::ofstream out(p, std::ios::binary);
    out << bytes;
}

std::string read_whole(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/// The operations of a delete over real files: the plugin's own bounded reader and the real unlink.
cx::FileOps real_ops() {
    cx::FileOps o;
    o.read_chunk = cd::make_posix_file_leg({}, {}).read_chunk;
    o.unlink_unchanged = cx::unlink_unchanged;
    o.now = [] { return std::chrono::steady_clock::now(); };
    return o;
}

/// The stamp a whole read of `path` returns.
rd::FileStamp stamp_of(const fs::path& path) {
    const cx::FileOps ops = real_ops();
    rd::ReadBudget budget;
    budget.max_bytes = cd::kFileWindowBytes;
    budget.chunk_bytes = cd::kFileChunkBytes;
    budget.deadline = ops.now() + cd::kFileReadDeadline;
    const rd::ReadResult r = rd::read_bounded(
        [&](std::uint64_t offset, std::size_t n) { return ops.read_chunk(path.string(), offset, n); }, 0, budget, ops.now);
    REQUIRE(r.stop == rd::ReadStop::complete);
    REQUIRE(r.stamp.has_value());
    return *r.stamp;
}

} // namespace

TEST_CASE("unlink_unchanged removes the file its stamp names and nothing else", "[certificates_delete][unlink]") {
    yuzu::test::TempDir tmp("yuzu_test_certdelunlink_");
    fs::create_directories(tmp.path / "certs");
    const fs::path dir = fs::canonical(tmp.path / "certs");
    write_file(dir / "a.pem", kReal);
    write_file(dir / "b.pem", kExpired);
    const auto answer = cx::unlink_unchanged(dir.string(), "a.pem", stamp_of(dir / "a.pem"));
    CHECK(answer.status == "ok");
    CHECK_FALSE(fs::exists(dir / "a.pem"));
    CHECK(read_whole(dir / "b.pem") == kExpired);
}

TEST_CASE("unlink_unchanged refuses a file that is not the one stamped and leaves it", "[certificates_delete][unlink]") {
    yuzu::test::TempDir tmp("yuzu_test_certdelstale_");
    fs::create_directories(tmp.path / "certs");
    const fs::path dir = fs::canonical(tmp.path / "certs");
    write_file(dir / "a.pem", kReal);
    const rd::FileStamp stamp = stamp_of(dir / "a.pem");
    for (const auto& change : std::vector<std::function<void(rd::FileStamp&)>>{
             [](rd::FileStamp& s) { s.size += 1; }, [](rd::FileStamp& s) { s.id += 1; }, [](rd::FileStamp& s) { s.dev += 1; },
             [](rd::FileStamp& s) { s.mtime_ns += 1; }, [](rd::FileStamp& s) { s.ctime_ns += 1; }}) {
        rd::FileStamp stale = stamp;
        change(stale);
        const auto answer = cx::unlink_unchanged(dir.string(), "a.pem", stale);
        CHECK(answer.status == "refused");
        CHECK(answer.reason == "place_changed");
        CHECK(read_whole(dir / "a.pem") == kReal);
    }
    CHECK(cx::unlink_unchanged(dir.string(), "gone.pem", stamp).reason == "place_changed");
}

namespace {

fs::path g_swap_dir;

/// Puts `swap.tmp` over the entry the unlink has captured aside, while the unlink measures it: the one moment between the
/// caller's check and the removal that a test can reach with no race (the seam is the unlink's own measure call).
int swap_in_the_capture(int dirfd, const char* name, struct stat* st, int flags) {
    for (const auto& e : fs::directory_iterator(g_swap_dir))
        if (e.path().filename().string().rfind(".yuzu_cfs_capture_", 0) == 0)
            fs::rename(g_swap_dir / "swap.tmp", e.path());
    return ::fstatat(dirfd, name, st, flags);
}

struct MeasureSeam {
    explicit MeasureSeam(yuzu::agent::confined_fs::detail::FstatatFn fn) { yuzu::agent::confined_fs::detail::set_fstatat_for_test(fn, true); }
    ~MeasureSeam() { yuzu::agent::confined_fs::detail::set_fstatat_for_test(nullptr, false); }
    MeasureSeam(const MeasureSeam&) = delete;
    MeasureSeam& operator=(const MeasureSeam&) = delete;
};

} // namespace

TEST_CASE("unlink_unchanged puts back an entry that another file replaced after the check", "[certificates_delete][unlink]") {
    struct Case {
        const char* what;
        std::string intruder;
    };
    const std::vector<Case> cases = {
        {"a bundle, larger than the file stamped", kReal + kExpired + kReal},
        {"a file of the size of the one stamped, which the size measure alone lets through", std::string(kReal.size(), 'x')},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        yuzu::test::TempDir tmp("yuzu_test_certdelswap_");
        fs::create_directories(tmp.path / "certs");
        const fs::path dir = fs::canonical(tmp.path / "certs");
        write_file(dir / "a.pem", kReal);
        const rd::FileStamp stamp = stamp_of(dir / "a.pem");
        write_file(dir / "swap.tmp", c.intruder);
        g_swap_dir = dir;
        cx::Answer answer;
        {
            const MeasureSeam seam(swap_in_the_capture);
            answer = cx::unlink_unchanged(dir.string(), "a.pem", stamp);
        }
        CHECK(answer.status == "refused");
        CHECK(answer.reason == "place_changed");
        CHECK(read_whole(dir / "a.pem") == c.intruder); // put back under its name, never removed
        CHECK_FALSE(fs::exists(dir / "swap.tmp"));
        for (const auto& e : fs::directory_iterator(dir))
            CHECK(e.path().filename().string().rfind(".yuzu_cfs_capture_", 0) != 0);
    }
}

TEST_CASE("unlink_unchanged refuses a link in place of the directory or of the file", "[certificates_delete][unlink]") {
    yuzu::test::TempDir tmp("yuzu_test_certdellink_");
    fs::create_directories(tmp.path / "real");
    const fs::path real = fs::canonical(tmp.path / "real");
    write_file(real / "a.pem", kReal);
    const rd::FileStamp stamp = stamp_of(real / "a.pem");
    fs::create_directory_symlink(real, tmp.path / "linked");
    fs::create_symlink(real / "a.pem", real / "alias.pem");
    {
        INFO("a link in place of the directory");
        const auto answer = cx::unlink_unchanged((tmp.path / "linked").string(), "a.pem", stamp);
        CHECK(answer.status == "refused");
        CHECK(answer.reason == "place_unreadable");
    }
    {
        INFO("a link in place of the file");
        const auto answer = cx::unlink_unchanged(real.string(), "alias.pem", stamp);
        CHECK(answer.status == "refused");
        CHECK(answer.reason == "place_changed");
    }
    CHECK(read_whole(real / "a.pem") == kReal);
    CHECK(fs::is_symlink(real / "alias.pem"));
}

TEST_CASE("delete_file_object over real files removes one certificate and leaves a file that holds more", "[certificates_delete][unlink]") {
    yuzu::test::TempDir tmp("yuzu_test_certdelreal_");
    fs::create_directories(tmp.path / "certs");
    const fs::path dir = fs::canonical(tmp.path / "certs");
    const std::string id = id_of(kReal);

    write_file(dir / "one.pem", kReal);
    CHECK(cx::delete_file_object(file_item(id, (dir / "one.pem").string()), real_ops()).status == "ok");
    CHECK_FALSE(fs::exists(dir / "one.pem"));

    struct Case {
        const char* what;
        std::string file;
        std::string_view reason;
    };
    const std::vector<Case> cases = {
        {"three certificates", kReal + kExpired + kReal, "multiple_objects"},
        {"a certificate and a block labelled as a key", kReal + pem_block("PRIVATE KEY"), "multiple_objects"},
        {"a certificate and a note", kReal + "# kept by hand\n", "other_content"},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        write_file(dir / "kept.pem", c.file);
        const auto answer = cx::delete_file_object(file_item(id, (dir / "kept.pem").string()), real_ops());
        CHECK(answer.status == "refused");
        CHECK(answer.reason == c.reason);
        CHECK(read_whole(dir / "kept.pem") == c.file);
    }
}
#endif // !_WIN32
