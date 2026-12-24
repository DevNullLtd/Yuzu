/**
 * test_certificates_discover.cpp -- the pure driver of the certificates `discover` action
 * (agents/plugins/certificates/src/certificates_discover.hpp): the request, the keyed adapter, one slice
 * and the sealed cursor, over fake sources and a fake decoder. No OS call, no file, no process.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - slices: an identity skipped or delivered twice across the cursor loop, a slice over its budget, or a
 *    cursor row missing from a non-final slice fails the thousands case.
 *  - paging inside a group: a pending row that does not rise, a cursor that repeats, a row delivered twice or
 *    skipped, or an object finished in no slice fails the 200,000-SAN case; resuming at the pending row when
 *    another object is at the position (skipping its rows) fails the replaced-object case.
 *  - coverage: the reservation of a coverage row per source, and a coverage row per source touched, fail the
 *    500-empty-sources case; a failed source that changes another's rows or the final coverage fails the
 *    failure case.
 *  - cursor: a token with a bad mac, another query or another key must answer bad_cursor with no source read; a
 *    plan that differs from the one the token was issued over is reported as plan_changed, never refused; a replay
 *    must repeat its slice exactly.
 *  - keyed adapter: `changed` read once more and then reported, a resume inside a run of identical
 *    certificates that re-reads a delivered copy, and a run longer than the page that loops fail the adapter
 *    cases.
 *  - firmware: `firmware` missing from kSourceKinds, a request that refuses it, a source_kinds filter that keeps a
 *    source of another kind or drops a firmware one, a firmware certificate that is not an occurrence of source kind
 *    `firmware` with its variable and owner, or a leg whose firmware sources do not answer as they state (read on
 *    Linux; unsupported with not_supported_here for the two sources of macOS and Windows and for the TPM on every
 *    OS) fails [firmware].
 *  - Linux store plan: a plan that reads a source through the leg of a mount table the strict reader refused (a table that
 *    could not be had in full, or has a row the parser cannot take), or that refuses a source of a table it read, fails
 *    [linux_plan].
 *  - wipe (#9677): an item block the slice stopped before, an over-bound object's DER, the objects a retry drops and the
 *    items of a slice whose sink throws must each be zeroed when their owner ends; an owner that frees a block unzeroed
 *    fails [wipe].
 */

#include <catch2/catch_test_macros.hpp>

#include <base64.hpp>
#include <certificates_contained.hpp>
#include <certificates_discover.hpp>
#include <certificates_discover_linux_plan.hpp>
#include <certificates_firmware.hpp>
#include <certificates_governor.hpp>
#include <certificates_scan.hpp>
#include <certificates_walk.hpp>
#include <protocols_action.hpp>

#include "cert_corpus_fixtures.hpp"
#include "certificates_counting_fakes.hpp"
#include "secret_wipe_probe.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#if !defined(_WIN32)
#include <mount_table_read.hpp>
#endif

namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;
namespace st = yuzu::shared::sealed_token;
namespace fw = yuzu::certificates_firmware;
namespace cp = yuzu::certificates_protocols;
namespace ya = yuzu::agent;

namespace {

st::Key test_key(unsigned char fill = 0x42) {
    st::Key k{};
    for (std::size_t i = 0; i < k.size(); ++i)
        k[i] = static_cast<unsigned char>(fill + i);
    return k;
}

cd::Request request_of(std::map<std::string, std::string> params = {}) {
    return cd::parse_request([&](std::string_view name) {
        const auto it = params.find(std::string(name));
        return it == params.end() ? std::string{} : it->second;
    });
}

/// A decoder over fake bytes: the id is the hash of the bytes, the subject the bytes as text.
sc::ObjectRecord fake_decode(sc::Kind, std::span<const unsigned char> bytes, std::optional<std::int64_t>, sc::Budget&) {
    sc::ObjectRecord rec;
    rec.id = sc::object_id(bytes);
    rec.decode = sc::DecodeStatus::ok;
    rec.walked_as_object = true;
    rec.subject = "CN=" + std::string(bytes.begin(), bytes.end());
    rec.issuer = "CN=fake";
    rec.fields.push_back({"x509.subject_name", sc::FieldType::text, rec.subject, sc::Span{0, bytes.size()}});
    return rec;
}

std::vector<unsigned char> bytes_of(const std::string& s) {
    return {s.begin(), s.end()};
}

/// A keyed source over a fixed set of certificates (by their text), paged like the OS reads page.
struct FakeStore {
    std::vector<std::string> certs;
    int page_calls = 0;
    std::vector<std::string> floors;
    bool fail = false;
    cd::SourceStatus failure{cd::CoverageState::inaccessible, "permission_denied"};
    int changed_answers = 0; // the next N pages answer `changed`

    cd::KeyedPage page(const std::string& floor, std::size_t max_items, std::size_t) {
        ++page_calls;
        floors.push_back(floor);
        cd::KeyedPage p;
        if (fail) {
            p.ok = false;
            p.failure = failure;
            return p;
        }
        std::vector<std::pair<std::string, std::string>> all; // id, text
        for (const auto& c : certs) {
            const auto b = bytes_of(c);
            all.emplace_back(sc::object_id(b), c);
        }
        std::ranges::stable_sort(all, {}, &std::pair<std::string, std::string>::first);
        std::size_t at = 0;
        while (at < all.size() && all[at].first <= floor)
            ++at;
        std::vector<cd::KeyedItem> items;
        while (at < all.size()) {
            std::size_t end = at;
            while (end < all.size() && all[end].first == all[at].first)
                ++end;
            if (items.size() + (end - at) > max_items) {
                p.more = true;
                break;
            }
            for (std::size_t k = at; k < end; ++k) {
                cd::KeyedItem it;
                it.id = all[k].first;
                it.der.assign(bytes_of(all[k].second));
                it.der_len = it.der.size();
                it.dup_index = static_cast<std::uint32_t>(k - at);
                items.push_back(std::move(it));
            }
            at = end;
        }
        p.items = std::move(items);
        if (changed_answers > 0) {
            --changed_answers;
            p.changed = true;
        }
        return p;
    }
};

cd::Source keyed(const std::string& id, const std::string& kind, FakeStore& store) {
    cd::Source s;
    s.id = id;
    s.kind = kind;
    s.read = cd::keyed_reader([&store](const std::string& floor, std::size_t items, std::size_t bytes, const std::string&, std::size_t) {
        auto p = store.page(floor, items, bytes);
        for (auto& it : p.items) {
            it.occ.source_kind = "machine";
            it.occ.source_id = "fake";
            it.occ.store_id = "Fake\\Store";
            it.occ.store_or_path = "Fake\\Store";
            it.occ.discriminator = std::to_string(it.dup_index);
        }
        return p;
    });
    return s;
}

struct Answer {
    std::vector<std::string> rows;
    cd::SliceResult result;
    std::string cursor() const {
        for (const auto& r : rows)
            if (r.starts_with("cursor|"))
                return r.substr(7);
        return {};
    }
    std::string trailer() const { return rows.empty() ? std::string{} : rows.back(); }
    std::size_t count(std::string_view kind) const {
        return static_cast<std::size_t>(std::ranges::count_if(rows, [&](const auto& r) { return r.starts_with(std::string(kind) + "|"); }));
    }
};

cd::SliceEnv env_for(const cd::Request& req, std::vector<cd::Source>* plan, std::size_t slice_bytes = 1u << 20,
                     std::size_t tail = 256u << 10) {
    cd::SliceEnv e;
    e.request = &req;
    e.make_plan = [plan] { return *plan; };
    e.key.value = test_key();
    e.decode = fake_decode;
    e.slice_bytes = slice_bytes;
    e.tail_reserve = tail;
    return e;
}

Answer run(cd::SliceEnv env, const cd::Request& req_with_cursor) {
    Answer a;
    env.request = &req_with_cursor;
    a.result = cd::run_slice(env, [&](std::string_view row) { a.rows.emplace_back(row); });
    return a;
}

/// Runs the cursor loop to its end; every slice's answer is returned.
std::vector<Answer> run_all(const cd::SliceEnv& env, std::map<std::string, std::string> params = {},
                            std::size_t max_slices = 2000) {
    std::vector<Answer> out;
    std::string cursor;
    for (std::size_t i = 0; i < max_slices; ++i) {
        auto p = params;
        if (!cursor.empty())
            p["cursor"] = cursor;
        const cd::Request req = request_of(p);
        out.push_back(run(env, req));
        cursor = out.back().cursor();
        if (cursor.empty())
            break;
    }
    return out;
}

std::vector<std::string> col(const std::string& row) {
    std::vector<std::string> out(1);
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|') {
            out.back() += "\\|";
            ++i;
        } else if (row[i] == '|') {
            out.emplace_back();
        } else {
            out.back() += row[i];
        }
    }
    return out;
}

} // namespace

TEST_CASE("discover request: parameters, convenience filters and the closed refusals", "[certificates_discover]") {
    CHECK(request_of().error.empty());
    CHECK(request_of().predicates.empty());
    const auto r = request_of({{"source_kinds", "trust, machine,machine"}, {"issuer", "Example"}, {"where", "x509.key.bits lt 3000"},
                               {"as_of", "2026-01-01T00:00:00Z"}});
    REQUIRE(r.error.empty());
    CHECK(r.source_kinds == std::vector<std::string>{"machine", "trust"});
    CHECK(r.as_of == std::optional<std::int64_t>{1767225600});
    REQUIRE(r.predicates.size() == 2); // the convenience filter first, then the where items
    CHECK(r.predicates[0].key == "x509.issuer_name");
    CHECK(r.predicates[1].key == "x509.key.bits");
    CHECK(request_of({{"as_of", "1767225600"}}).as_of == std::optional<std::int64_t>{1767225600});

    CHECK(request_of({{"source_kinds", "machine,bogus"}}).error == "bad_source_kinds");
    CHECK(request_of({{"as_of", "yesterday"}}).error == "bad_as_of");
    CHECK(request_of({{"as_of", "2026-13-01T00:00:00Z"}}).error == "bad_as_of");
    CHECK(request_of({{"where", "k near x"}}).error == "unknown_operator");
    CHECK(request_of({{"key_bits_below", "many"}}).error == "bad_value");
    CHECK(request_of({{"expires_within_days", "30"}}).error == "as_of_required");
    CHECK(request_of({{"where", "x509.age_days gt 5"}}).error == "as_of_required");
    CHECK(request_of({{"expires_within_days", "30"}, {"as_of", "1767225600"}}).error.empty());
    std::string many;
    for (int i = 0; i < 15; ++i)
        many += (i ? ";" : "") + std::string("occ.alias exists");
    // 15 where items and two convenience filters are 17 predicates
    CHECK(request_of({{"where", many}, {"issuer", "a"}, {"subject", "b"}}).error == "too_many_predicates");

    // the query hash covers the request, not the cursor, and is stable
    const auto a = request_of({{"issuer", "x"}});
    const auto b = request_of({{"issuer", "x"}, {"cursor", "anything"}});
    const auto c = request_of({{"issuer", "y"}});
    CHECK(a.query_hash == b.query_hash);
    CHECK(a.query_hash != c.query_hash);
    CHECK(a.query_hash != request_of({{"issuer", "x"}, {"source_kinds", "trust"}}).query_hash);
    CHECK(a.query_hash != request_of({{"issuer", "x"}, {"as_of", "1"}}).query_hash);
    // two different requests never share a hash, so a cursor issued for one is bad_cursor under the other:
    // a decoded comma in an `in` element is not a second element, a decoded newline is not a second predicate
    CHECK(request_of({{"where", "occ.alias in a%2Cb"}}).query_hash != request_of({{"where", "occ.alias in a,b"}}).query_hash);
    CHECK(request_of({{"where", "occ.alias eq a%0Aocc.user eq b"}}).query_hash !=
          request_of({{"where", "occ.alias eq a;occ.user eq b"}}).query_hash);
}

namespace {

/// A variable holding one EFI signature list of one X.509 entry (owner 77fa9abd-0359-4d32-bd60-28f4e78f784b) whose
/// payload is `cert`: the framing is tested in test_cert_efi_siglist.cpp, the certificate is opaque here.
std::vector<unsigned char> x509_variable_of(const std::vector<unsigned char>& cert) {
    constexpr std::array<unsigned char, 16> kX509 = {0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a,
                                                     0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72};
    constexpr std::array<unsigned char, 16> kOwner = {0xbd, 0x9a, 0xfa, 0x77, 0x59, 0x03, 0x32, 0x4d,
                                                      0xbd, 0x60, 0x28, 0xf4, 0xe7, 0x8f, 0x78, 0x4b};
    std::vector<unsigned char> entry(kOwner.begin(), kOwner.end());
    entry.insert(entry.end(), cert.begin(), cert.end());
    std::vector<unsigned char> list(kX509.begin(), kX509.end());
    const auto put32 = [&list](std::uint32_t v) {
        for (int i = 0; i < 4; ++i)
            list.push_back(static_cast<unsigned char>(v >> (8 * i)));
    };
    put32(static_cast<std::uint32_t>(28 + entry.size())); // the list's size
    put32(0);                                             // no header
    put32(static_cast<std::uint32_t>(entry.size()));      // the size of one signature
    list.insert(list.end(), entry.begin(), entry.end());
    return list;
}

/// {state, reason, objects} of each coverage row by source id.
std::map<std::string, std::vector<std::string>> coverage_by_source(const Answer& a) {
    std::map<std::string, std::vector<std::string>> out;
    for (const auto& row : a.rows)
        if (row.starts_with("coverage|")) {
            const auto c = col(row);
            out[c[1]] = {c[2], c[3], c[4], c[5]}; // kind, state, reason, objects=n
        }
    return out;
}

} // namespace

namespace {

/// A source that answers at once: finished and clean when `failure` is empty, else a failed read with that status.
cd::Source answering(const std::string& id, std::optional<cd::SourceStatus> failure) {
    cd::Source s;
    s.id = id;
    s.kind = "machine";
    s.read = [failure](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        if (failure) {
            c.ok = false;
            c.failure = *failure;
        }
        return c;
    };
    return s;
}

} // namespace

TEST_CASE("discover trailer: the gap and not-attempted counts are sources, and complete needs both at zero on a finished plan",
          "[certificates_discover][trailer]") {
    const auto trailer_of = [](std::vector<cd::Source> plan) {
        const cd::Request req = request_of({});
        return run(env_for(req, &plan), req).trailer();
    };
    const std::string tail_clean = "|coverage=complete|gaps=0|not_attempted=0";
    CHECK(trailer_of({answering("a", std::nullopt), answering("b", std::nullopt)}).ends_with(tail_clean));
    // a partial and an inaccessible source are gaps; a not-attempted source is the other count
    CHECK(trailer_of({answering("a", std::nullopt), answering("b", cd::SourceStatus{cd::CoverageState::partial, "walk_budget"})})
              .ends_with("|coverage=partial|gaps=1|not_attempted=0"));
    CHECK(trailer_of({answering("a", cd::SourceStatus{cd::CoverageState::inaccessible, "permission_denied"}),
                      answering("b", cd::SourceStatus{cd::CoverageState::partial, "walk_budget"})})
              .ends_with("|coverage=partial|gaps=2|not_attempted=0"));
    CHECK(trailer_of({answering("a", cd::SourceStatus{cd::CoverageState::not_attempted, "user_dir_unmeasured"})})
              .ends_with("|coverage=partial|gaps=0|not_attempted=1"));
    // an unsupported source is neither
    CHECK(trailer_of({answering("a", cd::SourceStatus{cd::CoverageState::unsupported, "not_supported_here"})}).ends_with(tail_clean));
}

TEST_CASE("discover trailer: a source id met twice in a slice is one coverage row, and the counts name that row (G8-10)",
          "[certificates_discover][trailer]") {
    const auto coverage_rows = [](const Answer& a) {
        std::vector<std::vector<std::string>> rows;
        for (const auto& r : a.rows)
            if (r.starts_with("coverage|"))
                rows.push_back(col(r));
        return rows;
    };
    const auto req = request_of({});
    // two gaps on one id: one row with both reasons, and the trailer counts one source, not two
    std::vector<cd::Source> gaps = {answering("walk:disks", cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"}),
                                    answering("walk:disks", cd::SourceStatus{cd::CoverageState::inaccessible, "deadline_exceeded"})};
    const Answer a = run(env_for(req, &gaps), req);
    const auto rows = coverage_rows(a);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0][1] == "walk:disks");
    CHECK(rows[0][3] == "inaccessible");
    CHECK(rows[0][4] == "read_failed,deadline_exceeded");
    CHECK(a.trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
    // a clean run and a not-attempted one: the row reads not_attempted and is counted once
    std::vector<cd::Source> mixed = {answering("walk:disks", std::nullopt),
                                     answering("walk:disks", cd::SourceStatus{cd::CoverageState::not_attempted, "volume_unidentified"})};
    const Answer b = run(env_for(req, &mixed), req);
    REQUIRE(coverage_rows(b).size() == 1);
    CHECK(coverage_rows(b)[0][3] == "not_attempted");
    CHECK(b.trailer().ends_with("|coverage=partial|gaps=0|not_attempted=1"));
    // the control: two ids stay two rows
    std::vector<cd::Source> two = {answering("a", cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"}),
                                   answering("b", cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"})};
    const Answer c = run(env_for(req, &two), req);
    CHECK(coverage_rows(c).size() == 2);
    CHECK(c.trailer().ends_with("|coverage=partial|gaps=2|not_attempted=0"));
}

namespace {

/// A source read in two chunks: the first chunk has no objects and carries `first`, the second carries `second`; the read
/// is finished after the second. The slice that stops between them ends inside the source.
cd::Source two_chunks(const std::string& id, std::vector<cd::SourceStatus> first, std::vector<cd::SourceStatus> second) {
    cd::Source s;
    s.id = id;
    s.kind = "machine";
    s.read = [first = std::move(first), second = std::move(second)](const std::string& position, std::size_t, std::size_t) {
        cd::Chunk c;
        if (position.empty()) {
            c.gaps = first;
            c.end_position = "p2";
            c.finished = false;
        } else {
            c.gaps = second;
        }
        return c;
    };
    return s;
}

/// The trailer without its slice number: what a paged run and an unpaged run must agree on.
std::vector<std::string> verdict_of(const std::string& trailer) {
    auto c = col(trailer);
    c.erase(c.begin() + 3); // seq=
    return c;
}

} // namespace

TEST_CASE("discover trailer: a paged run and an unpaged run end with the same trailer (#9445)", "[certificates_discover][trailer][paged]") {
    const auto make_plan = [] {
        std::vector<cd::Source> plan;
        plan.push_back(answering("a", std::nullopt));
        plan.push_back(answering("b", cd::SourceStatus{cd::CoverageState::partial, "walk_budget"}));
        plan.push_back(answering("c", std::nullopt));
        plan.push_back(answering("d", cd::SourceStatus{cd::CoverageState::not_attempted, "user_dir_unmeasured"}));
        plan.push_back(answering("e", cd::SourceStatus{cd::CoverageState::inaccessible, "permission_denied"}));
        plan.push_back(answering("f", cd::SourceStatus{cd::CoverageState::partial, "unreadable_directory"}));
        return plan;
    };
    std::vector<cd::Source> whole_plan = make_plan();
    const auto req = request_of();
    const Answer whole = run(env_for(req, &whole_plan), req);
    CHECK(whole.cursor().empty());
    CHECK(whole.trailer().ends_with("|coverage=partial|gaps=3|not_attempted=1"));

    // two sources fit a slice, so the plan takes three, and no slice but the last is the end of the plan
    std::vector<cd::Source> paged_plan = make_plan();
    const auto slices = run_all(env_for(req, &paged_plan, 12u << 10, 8u << 10));
    REQUIRE(slices.size() == 3);
    for (std::size_t i = 0; i + 1 < slices.size(); ++i)
        CHECK(slices[i].trailer().contains("|coverage=partial|")); // a slice that leaves a cursor never reads complete
    CHECK(slices[0].trailer().ends_with("|gaps=1|not_attempted=0"));
    CHECK(slices[1].trailer().ends_with("|gaps=1|not_attempted=1"));
    CHECK(verdict_of(slices.back().trailer()) == verdict_of(whole.trailer()));

    // the same plan with no gap: complete only on the slice that finishes it
    std::vector<cd::Source> clean_plan;
    for (const char* id : {"a", "b", "c", "d"})
        clean_plan.push_back(answering(id, std::nullopt));
    const auto clean = run_all(env_for(req, &clean_plan, 12u << 10, 8u << 10));
    REQUIRE(clean.size() == 2);
    CHECK(clean[0].trailer().ends_with("|coverage=partial|gaps=0|not_attempted=0")); // more slices follow
    CHECK(clean[1].trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("discover trailer: a source is counted once however many slices it spans, and slice_gap is its own flag (R6)",
          "[certificates_discover][trailer][paged]") {
    const cd::SourceStatus partial{cd::CoverageState::partial, "walk_budget"};
    const cd::SourceStatus another{cd::CoverageState::partial, "unreadable_file"};
    const auto req = request_of();
    // the slice stops once the first chunk is read, so the source is left half read and the cursor stands inside it
    const auto run_two = [&](std::vector<cd::Source> plan) {
        bool first_read_done = false;
        for (cd::Source& src : plan) {
            auto inner = src.read;
            src.read = [&first_read_done, inner](const std::string& position, std::size_t items, std::size_t bytes) {
                cd::Chunk c = inner(position, items, bytes);
                first_read_done = position.empty();
                return c;
            };
        }
        cd::SliceEnv env = env_for(req, &plan);
        env.stop = [&first_read_done] { return first_read_done; };
        Answer one = run(env, req);
        REQUIRE_FALSE(one.cursor().empty());
        first_read_done = false;
        env.stop = {};
        const cd::Request next = request_of({{"cursor", one.cursor()}});
        Answer two = run(env, next);
        return std::pair{std::move(one), std::move(two)};
    };
    // a gap in the first chunk counts the source; a second gap in the second chunk does not count it again, and the
    // slice that found it is still a gapped slice
    const auto [a1, a2] = run_two({two_chunks("s", {partial}, {another})});
    CHECK(a1.trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
    CHECK(a1.result.slice_gap);
    CHECK(a2.trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
    CHECK(a2.result.slice_gap);
    // a gap that first shows in the second chunk counts the source then
    const auto [b1, b2] = run_two({two_chunks("s", {}, {another})});
    CHECK(b1.trailer().ends_with("|coverage=partial|gaps=0|not_attempted=0"));
    CHECK_FALSE(b1.result.slice_gap);
    CHECK(b2.trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
    CHECK(b2.result.slice_gap);
    // no gap in either chunk: the second slice finishes the plan and is complete
    const auto [c1, c2] = run_two({two_chunks("s", {}, {})});
    CHECK_FALSE(c1.result.slice_gap);
    CHECK_FALSE(c2.result.slice_gap);
    CHECK(c2.trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

namespace {

/// A source read in two chunks, each carrying `note` in its tally as a source that keeps its own tally does (protocols).
cd::Source two_tallies(const std::string& id, const cd::SourceStatus& note) {
    cd::Source s;
    s.id = id;
    s.kind = "machine";
    s.read = [note](const std::string& position, std::size_t, std::size_t) {
        cd::Chunk c;
        c.tally.add(note.state, note.reason);
        if (position.empty()) {
            c.end_position = "p2";
            c.finished = false;
        }
        return c;
    };
    return s;
}

} // namespace

TEST_CASE("discover trailer: a source counted as not attempted is counted once however many slices it spans",
          "[certificates_discover][trailer][paged]") {
    const cd::SourceStatus note{cd::CoverageState::not_attempted, "user_dir_unmeasured"};
    const auto req = request_of();
    std::vector<cd::Source> whole_plan = {two_tallies("s", note)};
    const Answer whole = run(env_for(req, &whole_plan), req);
    CHECK(whole.trailer().ends_with("|coverage=partial|gaps=0|not_attempted=1"));
    // the stop falls between the two reads: the first slice counts the source, the second does not count it again
    std::vector<cd::Source> plan = {two_tallies("s", note)};
    bool first_read_done = false;
    auto inner = plan[0].read;
    plan[0].read = [&first_read_done, inner](const std::string& position, std::size_t items, std::size_t bytes) {
        cd::Chunk c = inner(position, items, bytes);
        first_read_done = position.empty();
        return c;
    };
    cd::SliceEnv env = env_for(req, &plan);
    env.stop = [&first_read_done] { return first_read_done; };
    const Answer one = run(env, req);
    REQUIRE_FALSE(one.cursor().empty());
    CHECK(one.trailer().ends_with("|coverage=partial|gaps=0|not_attempted=1"));
    CHECK(one.result.slice_gap);
    first_read_done = false;
    env.stop = {};
    const Answer two = run(env, request_of({{"cursor", one.cursor()}}));
    CHECK(two.cursor().empty());
    CHECK(verdict_of(two.trailer()) == verdict_of(whole.trailer()));
    CHECK(two.result.slice_gap);
    // a source id met twice in a slice is one row and one count, whichever gap each run met first
    std::vector<cd::Source> twice = {answering("d", cd::SourceStatus{cd::CoverageState::not_attempted, "volume_unidentified"}),
                                     answering("d", cd::SourceStatus{cd::CoverageState::not_attempted, "duplicate_mount"})};
    CHECK(run(env_for(req, &twice), req).trailer().ends_with("|coverage=partial|gaps=0|not_attempted=1"));
}

namespace {

/// A source of text items `text|<n>|xxx`, `rows` of them, read from the index its position names; `unit` rows.
cd::Source text_source(const std::string& id, std::size_t rows, std::size_t row_bytes, std::size_t gap_at = ~std::size_t{0}) {
    cd::Source s;
    s.id = id;
    s.kind = "machine";
    s.unit = "rows";
    s.read = [rows, row_bytes, gap_at](const std::string& position, std::size_t, std::size_t) {
        cd::Chunk c;
        for (std::size_t at = position.empty() ? 0 : std::stoul(position); at < rows; ++at) {
            cd::Item it;
            it.row = "text|" + std::to_string(at) + "|" + std::string(row_bytes, 'x');
            it.position_before = std::to_string(at);
            if (at == gap_at)
                it.gap = cd::SourceStatus{cd::CoverageState::partial, "binding_unresolved"};
            c.items.push_back(std::move(it));
        }
        return c;
    };
    return s;
}

/// The indexes of the text rows of some answers, in the order written.
std::vector<std::size_t> text_indexes(const std::vector<Answer>& answers) {
    std::vector<std::size_t> out;
    for (const auto& a : answers)
        for (const auto& r : a.rows)
            if (r.starts_with("text|"))
                out.push_back(std::stoul(col(r)[1]));
    return out;
}

} // namespace

TEST_CASE("discover text items: a row is charged and written as it is, with no decode and no predicate, and counted in the source's unit",
          "[certificates_discover][text]") {
    std::vector<cd::Source> plan;
    plan.push_back(text_source("t", 3, 20, /*gap_at=*/1));
    // a filter no object could pass: a text item is not tested against it
    const cd::Request req = request_of({{"issuer", "nobody"}});
    const Answer a = run(env_for(req, &plan), req);
    CHECK(a.count("text") == 3);
    const auto cov = coverage_by_source(a);
    REQUIRE(cov.contains("t"));
    CHECK(cov.at("t") == std::vector<std::string>{"machine", "partial", "binding_unresolved", "rows=3"}); // the gap of the one row
    CHECK(a.trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
}

TEST_CASE("discover text items: a slice with no room for the next row ends at it, and the rows come out once each, in order",
          "[certificates_discover][text][paged]") {
    std::vector<cd::Source> plan;
    plan.push_back(text_source("t", 9, 700));
    plan.push_back(text_source("u", 2, 10));
    const auto req = request_of();
    // 4 KiB of room less the 2 KiB a source reserves for its coverage row: two 700 byte rows fit a slice
    const auto answers = run_all(env_for(req, &plan, 12u << 10, 8u << 10));
    REQUIRE(answers.size() > 3);
    const auto indexes = text_indexes(answers);
    CHECK(indexes == std::vector<std::size_t>{0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1}); // the first source then the second, none twice
    std::size_t total = 0;
    for (const auto& a : answers)
        for (const auto& r : a.rows)
            if (r.starts_with("coverage|"))
                total += std::stoul(col(r)[5].substr(col(r)[5].find('=') + 1));
    CHECK(total == 11);
    CHECK(answers.back().trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("discover text items: the rows of a read the stop cut are written before the slice ends at its end position (R1)",
          "[certificates_discover][text][stop]") {
    bool read_returned = false;
    cd::Source src;
    src.id = "t";
    src.kind = "machine";
    src.unit = "rows";
    src.read = [&read_returned](const std::string& position, std::size_t, std::size_t) {
        cd::Chunk c;
        const std::size_t from = position.empty() ? 0 : std::stoul(position);
        const std::size_t to = position.empty() ? 3 : 5;
        for (std::size_t i = from; i < to; ++i) {
            cd::Item it;
            it.row = "text|" + std::to_string(i);
            it.position_before = std::to_string(i);
            c.items.push_back(std::move(it));
        }
        if (position.empty()) { // the clock cut the first read after it collected three rows
            c.interrupted = true;
            c.finished = false;
            c.end_position = "3";
        }
        read_returned = position.empty();
        return c;
    };
    std::vector<cd::Source> plan;
    plan.push_back(std::move(src));
    const auto req = request_of();
    cd::SliceEnv env = env_for(req, &plan);
    env.stop = [&read_returned] { return read_returned; }; // the stop fires once the read has returned
    const Answer one = run(env, req);
    CHECK(text_indexes({one}) == std::vector<std::size_t>{0, 1, 2}); // every row the read gave is written
    REQUIRE_FALSE(one.cursor().empty());                               // and the slice ends there
    CHECK(one.trailer().contains("|coverage=partial|"));
    read_returned = false;
    env.stop = {};
    const cd::Request next = request_of({{"cursor", one.cursor()}});
    const Answer two = run(env, next);
    CHECK(text_indexes({two}) == std::vector<std::size_t>{3, 4});
    CHECK(two.cursor().empty());
    CHECK(two.trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("discover chunk: a source's own tally is folded into its coverage row with its counts",
          "[certificates_discover][tally]") {
    cd::Source s;
    s.id = "t";
    s.kind = "machine";
    s.read = [](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        c.tally.add(cd::CoverageState::partial, cd::reason_of("value_over_bound"));
        c.tally.add(cd::CoverageState::partial, cd::reason_of("value_over_bound"));
        c.tally.add(cd::CoverageState::complete, cd::reason_of("absent"));
        return c;
    };
    std::vector<cd::Source> plan;
    plan.push_back(std::move(s));
    const auto req = request_of();
    const Answer a = run(env_for(req, &plan), req);
    CHECK(coverage_by_source(a).at("t") == std::vector<std::string>{"machine", "partial", "value_over_bound*2,absent", "objects=0"});
    CHECK(a.trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
}

TEST_CASE("discover plan: a call whose plan holds no source answers ok with no_source_here and reads complete",
          "[certificates_discover][empty]") {
    const auto req = request_of();
    std::vector<cd::Source> none;
    const Answer a = run(env_for(req, &none), req);
    REQUIRE(a.rows.size() == 1);
    const std::string t = a.trailer();
    CHECK(t.starts_with("discover|ok|no_source_here|seq=1|q="));
    CHECK(t.ends_with("|as_of=-|coverage=complete|gaps=0|not_attempted=0"));
    CHECK(a.result.status == "ok");
    CHECK(a.result.reason == "no_source_here");
    CHECK_FALSE(a.result.slice_gap);
    // the kind filter can leave nothing too
    std::vector<cd::Source> machine;
    machine.push_back(answering("m", std::nullopt));
    const cd::Request trust_only = request_of({{"source_kinds", "trust"}});
    CHECK(run(env_for(trust_only, &machine), trust_only).trailer().contains("|ok|no_source_here|"));
    // the control: a plan with one source is a plain ok
    CHECK(run(env_for(req, &machine), req).trailer().contains("|ok|-|"));
}

TEST_CASE("discover firmware: the kind is a source kind, selects the firmware sources alone, and each leg's firmware sources answer as they state",
          "[certificates_discover][firmware]") {
    // the vocabulary: `firmware` is the seventh kind, and a name that only starts with it is no kind
    constexpr std::array<std::string_view, 7> kExpected = {"machine", "user", "service", "policy", "enterprise", "trust", "firmware"};
    CHECK(std::ranges::equal(cd::kSourceKinds, kExpected));
    CHECK(request_of({{"source_kinds", "firmware"}}).error.empty());
    CHECK(request_of({{"source_kinds", "trust, firmware"}}).source_kinds == std::vector<std::string>{"firmware", "trust"});
    CHECK(request_of({{"source_kinds", "firmwares"}}).error == "bad_source_kinds");
    CHECK(request_of({{"source_kinds", "firmware"}}).query_hash != request_of({{"source_kinds", "trust"}}).query_hash);

    FakeStore store;
    store.certs = {"machine-cert"};
    const std::vector<unsigned char> pk_cert = {0x30, 0x03, 0x02, 0x01, 0x07};
    const auto run_plan = [&](std::vector<cd::Source> plan, const char* kinds) {
        const cd::Request req = request_of(*kinds ? std::map<std::string, std::string>{{"source_kinds", kinds}} : std::map<std::string, std::string>{});
        return run(env_for(req, &plan), req);
    };

    SECTION("Linux: the variables are read, the TPM source says it is not read") {
        const fw::EfiReadFn read = [&](ya::EfiVar var) {
            if (var == ya::EfiVar::pk)
                return ya::EfiVariableRead{ya::BoundedStatus::Completed, ya::EfiVariableStatus::ok, x509_variable_of(pk_cert)};
            if (var == ya::EfiVar::kek)
                return ya::EfiVariableRead{ya::BoundedStatus::Completed, ya::EfiVariableStatus::permission_denied, {}};
            return ya::EfiVariableRead{ya::BoundedStatus::Completed, ya::EfiVariableStatus::absent, {}};
        };
        const auto make_plan = [&] {
            std::vector<cd::Source> plan;
            plan.push_back(keyed("machine:fake", "machine", store));
            for (cd::Source& s : fw::firmware_sources(read))
                plan.push_back(std::move(s));
            plan.push_back(fw::tpm_source());
            return plan;
        };
        const Answer all = run_plan(make_plan(), "");
        const auto cov = coverage_by_source(all);
        REQUIRE(cov.size() == 4);
        CHECK(cov.at("machine:fake")[1] == "complete");
        // the first gap a source meets is the state of its row, and the certificate it did read is delivered
        CHECK(cov.at("firmware:secure_boot") == std::vector<std::string>{"firmware", "inaccessible", "permission_denied", "objects=1"});
        CHECK(cov.at("firmware:mok") == std::vector<std::string>{"firmware", "complete", "absent", "objects=0"});
        CHECK(cov.at("firmware:tpm_ek") == std::vector<std::string>{"firmware", "unsupported", "not_supported_here", "objects=0"});
        CHECK(all.trailer().find("coverage=partial") != std::string::npos);
        // the certificate of PK is an occurrence of source kind firmware, in the variable it came from, with its owner
        const auto occ = std::ranges::find_if(all.rows, [](const std::string& r) { return r.starts_with("occ|") && r.find("|firmware|") != std::string::npos; });
        REQUIRE(occ != all.rows.end());
        const auto oc = col(*occ);
        CHECK(oc[3] == "firmware");
        CHECK(oc[4] == "firmware:secure_boot");
        CHECK(oc[5] == "efi:PK");
        CHECK(oc[6] == "efi:PK");
        const auto has_prop = [&](const std::string& key, const std::string& value) {
            return std::ranges::any_of(all.rows, [&](const std::string& r) {
                const auto c = col(r);
                return c[0] == "prop" && c.size() > 5 && c[3] == key && c[5] == value;
            });
        };
        CHECK(has_prop("efi.variable", "PK"));
        CHECK(has_prop("efi.owner", "77fa9abd-0359-4d32-bd60-28f4e78f784b"));
        // source_kinds=firmware keeps the three firmware sources and drops the machine one; machine keeps the other
        const auto only = coverage_by_source(run_plan(make_plan(), "firmware"));
        CHECK(only.size() == 3);
        CHECK_FALSE(only.contains("machine:fake"));
        const auto other = coverage_by_source(run_plan(make_plan(), "machine"));
        CHECK(other.size() == 1);
        CHECK(other.contains("machine:fake"));
    }

    SECTION("macOS and Windows: the two firmware sources and the TPM source each say they are unsupported here") {
        const auto make_plan = [&] {
            std::vector<cd::Source> plan;
            plan.push_back(keyed("machine:fake", "machine", store));
            for (cd::Source& s : fw::unsupported_firmware_sources())
                plan.push_back(std::move(s));
            plan.push_back(fw::tpm_source());
            return plan;
        };
        const Answer all = run_plan(make_plan(), "");
        const auto cov = coverage_by_source(all);
        REQUIRE(cov.size() == 4);
        for (const char* id : {"firmware:secure_boot", "firmware:mok", "firmware:tpm_ek"}) {
            INFO(id);
            CHECK(cov.at(id) == std::vector<std::string>{"firmware", "unsupported", "not_supported_here", "objects=0"});
        }
        CHECK(all.trailer().find("coverage=complete") != std::string::npos); // a source this OS does not have is not a gap
        CHECK(run_plan(make_plan(), "firmware").count("occ") == 0); // nothing of them is read
        // the control: a request for the machine kind alone reads no firmware source, and is complete
        const Answer machine = run_plan(make_plan(), "machine");
        CHECK(coverage_by_source(machine).size() == 1);
        CHECK(machine.trailer().find("coverage=complete") != std::string::npos);
    }
}

TEST_CASE("discover cursor: a sealed token round-trips, and a flipped byte, another key or a long token is refused",
          "[certificates_discover]") {
    cd::CursorState c;
    c.query = request_of({{"issuer", "x"}}).query_hash;
    c.done_digest = {1, 2, 3, 4, 5, 6, 7, 8};
    c.plan_digest = {8, 7, 6, 5, 4, 3, 2, 1};
    c.sequence = 77;
    c.generation = 3;
    c.prior_gaps = 5;
    c.prior_not_attempted = 2;
    c.source_counted = true;
    c.key = "win:A";
    c.kind = "machine";
    c.stalls = 2;
    c.position = std::string(300, 'p');
    c.pending_occ = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    c.pending_row = 123456;
    const std::string token = cd::encode_cursor(c, test_key());
    REQUIRE_FALSE(token.empty());
    CHECK(token.starts_with("cd1."));
    CHECK(token.find(std::string(10, 'p')) == std::string::npos); // the position is sealed
    const auto back = cd::decode_cursor(token, test_key());
    REQUIRE(back.has_value());
    CHECK(back->query == c.query);
    CHECK(back->done_digest == c.done_digest);
    CHECK(back->plan_digest == c.plan_digest);
    CHECK(back->sequence == 77);
    CHECK(back->generation == 3);
    CHECK(back->prior_gaps == 5);
    CHECK(back->prior_not_attempted == 2);
    CHECK(back->source_counted);
    CHECK(back->key == "win:A");
    CHECK(back->kind == "machine");
    CHECK(back->stalls == 2);
    CHECK(back->position == c.position);
    CHECK(back->pending_occ == c.pending_occ);
    CHECK(back->pending_row == 123456);
    CHECK_FALSE(cd::decode_cursor(token, test_key(0x77)).has_value());
    for (std::size_t i = 0; i < token.size(); i += 7) {
        std::string bad = token;
        bad[i] = bad[i] == 'A' ? 'B' : 'A';
        CHECK_FALSE(cd::decode_cursor(bad, test_key()).has_value());
    }
    cd::CursorState too_long = c;
    too_long.position = std::string(cd::kMaxPositionBytes + 1, 'x');
    CHECK(cd::encode_cursor(too_long, test_key()).empty());
    CHECK(cd::encode_cursor(c, st::Key{}).empty()); // an unset key seals nothing
    // a stage whose plan was not built has no source to have counted
    cd::CursorState parked;
    parked.query = c.query;
    parked.plan_set = false;
    parked.source_counted = true;
    CHECK_FALSE(cd::decode_cursor(cd::encode_cursor(parked, test_key()), test_key()).has_value());
    parked.source_counted = false;
    CHECK(cd::decode_cursor(cd::encode_cursor(parked, test_key()), test_key()).has_value());
}

TEST_CASE("discover slices: thousands of certificates across slices, every identity once, in order",
          "[certificates_discover]") {
    FakeStore a, b;
    for (int i = 0; i < 3000; ++i)
        a.certs.push_back("machine-cert-" + std::to_string(i));
    for (int i = 0; i < 1000; ++i)
        b.certs.push_back("user-cert-" + std::to_string(i));
    std::vector<cd::Source> plan = {keyed("win:A", "machine", a), keyed("win:B", "user", b)};
    const auto req = request_of();
    const auto env = env_for(req, &plan, 512u << 10, 128u << 10);
    const auto answers = run_all(env);
    REQUIRE(answers.size() > 3);

    std::set<std::string> ids;
    std::set<std::string> cursors;
    std::size_t cert_rows = 0, occ_rows = 0;
    for (std::size_t i = 0; i < answers.size(); ++i) {
        const auto& ans = answers[i];
        CHECK(ans.result.status == "ok");
        std::size_t bytes = 0;
        for (const auto& r : ans.rows)
            bytes += r.size() + 1;
        CHECK(bytes <= 512u << 10); // the slice's own budget
        for (const auto& r : ans.rows) {
            const auto c = col(r);
            if (c[0] == "cert") {
                ++cert_rows;
                CHECK(ids.insert(c[1]).second); // every identity exactly once
            }
            if (c[0] == "occ")
                ++occ_rows;
        }
        if (i + 1 < answers.size()) {
            CHECK_FALSE(ans.cursor().empty());
            CHECK(cursors.insert(ans.cursor()).second);
            CHECK(ans.count("coverage") >= 1);
        } else {
            CHECK(ans.cursor().empty());
        }
    }
    CHECK(cert_rows == 4000);
    CHECK(occ_rows == 4000);
    CHECK(ids.size() == 4000);
    // the final slice states the end of both sources, and a clean search is complete
    const auto& last = answers.back();
    CHECK(last.trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
    CHECK(last.trailer().starts_with("discover|ok|-|seq="));
    std::map<std::string, std::string> final_state;
    for (const auto& ans : answers)
        for (const auto& r : ans.rows)
            if (r.starts_with("coverage|")) {
                const auto c = col(r);
                final_state[c[1]] = c[3] + "/" + c[4];
            }
    CHECK(final_state["win:A"] == "complete/-");
    CHECK(final_state["win:B"] == "complete/-");
    // within one source the identities come in order: the answers deliver exactly the ascending identities of
    // source A, then exactly those of source B. The expected sequence is built from the stores, so a delivery
    // in any other order (or a repeat or a gap) is a different sequence and fails.
    const auto sorted_ids = [](const FakeStore& store) {
        std::vector<std::string> out;
        for (const auto& name : store.certs)
            out.push_back(sc::object_id(bytes_of(name)));
        std::ranges::sort(out);
        return out;
    };
    std::vector<std::string> expected = sorted_ids(a);
    const std::vector<std::string> expected_b = sorted_ids(b);
    expected.insert(expected.end(), expected_b.begin(), expected_b.end());
    std::vector<std::string> delivered;
    for (const auto& ans : answers)
        for (const auto& r : ans.rows)
            if (r.starts_with("cert|"))
                delivered.push_back(col(r)[1]);
    CHECK(delivered == expected);
}

TEST_CASE("discover slices: an object whose row group is several slices pages inside the group, every row once",
          "[certificates_discover]") {
    constexpr std::size_t kSans = 200000, kExts = 20000;
    cd::Source src;
    src.id = "fake:huge";
    src.kind = "file";
    std::string alias = "huge.pem";
    src.read = [&](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        cd::Item item;
        item.id = "unused";
        item.bytes.assign(bytes_of("synthetic"));
        item.der_len = item.bytes.size();
        item.occ.source_kind = "file";
        item.occ.source_id = "fake:huge";
        item.occ.store_or_path = "/tmp/huge.pem";
        item.occ.discriminator = "0";
        item.occ.alias = alias;
        item.position_before = "";
        c.items.push_back(std::move(item));
        c.finished = true;
        return c;
    };
    std::vector<cd::Source> plan = {src};
    const auto req = request_of();
    auto env = env_for(req, &plan, 2u << 20, 512u << 10);
    env.decode = [](sc::Kind, std::span<const unsigned char> bytes, std::optional<std::int64_t>, sc::Budget&) {
        sc::ObjectRecord rec;
        rec.id = sc::object_id(bytes);
        rec.decode = sc::DecodeStatus::ok;
        rec.walked_as_object = true;
        rec.subject = "CN=huge";
        rec.sans.reserve(kSans);
        for (std::size_t i = 0; i < kSans; ++i)
            rec.sans.push_back({"subject", i, "dns", "host" + std::to_string(i) + ".example.com", sc::Span{0, 1}});
        for (std::size_t i = 0; i < kExts; ++i)
            rec.exts.push_back({i, "1.2.3." + std::to_string(i), false, sc::DecodeStatus::raw, sc::Span{0, 0}});
        return rec;
    };
    const auto answers = run_all(env);
    REQUIRE(answers.size() >= 5);

    std::vector<char> san_seen(kSans, 0), ext_seen(kExts, 0);
    std::set<std::string> cursors;
    std::size_t certs = 0, occs = 0;
    for (std::size_t i = 0; i < answers.size(); ++i) {
        const auto& ans = answers[i];
        CHECK(ans.result.status == "ok");
        for (const auto& r : ans.rows) {
            if (r.starts_with("san|")) {
                const std::size_t index = std::stoul(col(r)[3]);
                REQUIRE(index < kSans);
                CHECK(san_seen[index] == 0); // never twice
                san_seen[index] = 1;
            } else if (r.starts_with("ext|")) {
                const std::size_t order = std::stoul(col(r)[2]);
                REQUIRE(order < kExts);
                CHECK(ext_seen[order] == 0);
                ext_seen[order] = 1;
            } else if (r.starts_with("cert|")) {
                ++certs;
            } else if (r.starts_with("occ|")) {
                ++occs;
            }
        }
        if (i + 1 < answers.size()) {
            CHECK(cursors.insert(ans.cursor()).second); // the cursor differs on every slice
            CHECK(ans.rows.size() > 100);               // a slice always writes rows
            const auto dec = cd::decode_cursor(ans.cursor(), test_key());
            REQUIRE(dec.has_value());
            CHECK(dec->pending_row > 0); // inside the group
            CHECK(dec->sequence == i + 1);
        } else {
            CHECK(ans.cursor().empty()); // the last slice finishes the object
        }
    }
    CHECK(std::ranges::count(san_seen, 1) == static_cast<std::ptrdiff_t>(kSans)); // every SAN, none skipped
    CHECK(std::ranges::count(ext_seen, 1) == static_cast<std::ptrdiff_t>(kExts));
    CHECK(certs == 1); // the leading rows are not rebuilt when the group resumes
    CHECK(occs == 1);
    // the pending row strictly rises
    std::uint32_t last_row = 0;
    for (std::size_t i = 0; i + 1 < answers.size(); ++i) {
        const auto dec = cd::decode_cursor(answers[i].cursor(), test_key());
        CHECK(dec->pending_row > last_row);
        last_row = dec->pending_row;
    }
}

TEST_CASE("discover slices: the object replaced between two slices starts at row 0 and skips nothing",
          "[certificates_discover]") {
    // one object whose group (many SANs) needs several slices; between slice 1 and 2 another is there
    std::string which = "first";
    cd::Source src;
    src.id = "fake:swap";
    src.kind = "file";
    src.read = [&](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        cd::Item item;
        item.bytes.assign(bytes_of(which));
        item.id = sc::object_id({item.bytes.data(), item.bytes.size()});
        item.der_len = item.bytes.size();
        item.occ.source_kind = "file";
        item.occ.source_id = "fake:swap";
        item.occ.store_or_path = "/tmp/x.pem";
        item.occ.discriminator = "0";
        c.items.push_back(std::move(item));
        return c;
    };
    std::vector<cd::Source> plan = {src};
    const auto req = request_of();
    auto env = env_for(req, &plan, 600u << 10, 300u << 10);
    env.decode = [](sc::Kind, std::span<const unsigned char> bytes, std::optional<std::int64_t>, sc::Budget&) {
        sc::ObjectRecord rec;
        rec.id = sc::object_id(bytes);
        rec.decode = sc::DecodeStatus::ok;
        rec.walked_as_object = true;
        rec.subject = "CN=" + std::string(bytes.begin(), bytes.end());
        for (std::size_t i = 0; i < 6000; ++i)
            rec.sans.push_back({"subject", i, "dns", std::string(60, 'h') + std::to_string(i), sc::Span{0, 1}});
        return rec;
    };
    const Answer one = run(env, request_of());
    const std::string cursor = one.cursor();
    REQUIRE_FALSE(cursor.empty());
    REQUIRE(cd::decode_cursor(cursor, test_key())->pending_row > 0);

    which = "second"; // another object is at the position now
    const Answer two = run(env, request_of({{"cursor", cursor}}));
    REQUIRE_FALSE(two.rows.empty());
    CHECK(col(two.rows.front())[0] == "occ"); // it starts at row 0, not at the pending row
    CHECK(col(two.rows.front())[1] == sc::object_id(bytes_of("second")));
    CHECK(two.count("cert") == 1);
    // and the group of the new object begins with its own first SANs
    const auto first_san = std::ranges::find_if(two.rows, [](const auto& r) { return r.starts_with("san|"); });
    REQUIRE(first_san != two.rows.end());
    CHECK(col(*first_san)[3] == "0");
}

TEST_CASE("discover slices: 500 empty sources each deliver a coverage row and no slice exceeds its budget",
          "[certificates_discover]") {
    std::vector<cd::Source> plan;
    for (int i = 0; i < 500; ++i) {
        cd::Source s;
        s.id = "empty:" + std::to_string(i);
        s.kind = "machine";
        s.read = [](const std::string&, std::size_t, std::size_t) { return cd::Chunk{}; };
        plan.push_back(std::move(s));
    }
    const auto req = request_of();
    // a small slice: 128 KiB of coverage reservation is 64 sources (each reserves kCoverageRowBytes), so several slices
    const auto env = env_for(req, &plan, 400u << 10, 272u << 10);
    const auto answers = run_all(env);
    REQUIRE(answers.size() > 3);
    std::set<std::string> covered;
    for (const auto& ans : answers) {
        std::size_t bytes = 0, coverage = 0;
        for (const auto& r : ans.rows) {
            bytes += r.size() + 1;
            if (r.starts_with("coverage|")) {
                ++coverage;
                CHECK(covered.insert(col(r)[1]).second); // each exactly once
                CHECK(col(r)[3] == "complete");
            }
        }
        CHECK(bytes <= 400u << 10);
        CHECK(coverage <= (128u << 10) / sc::kCoverageRowBytes); // the reservation bounds what a slice can enter
    }
    CHECK(covered.size() == 500);
    // a slice with room for all 500 reservations takes them in one slice
    const auto whole = run_all(env_for(req, &plan, 2u << 20));
    REQUIRE(whole.size() == 1);
    CHECK(whole[0].count("coverage") == 500);
    CHECK(whole[0].cursor().empty());
}

TEST_CASE("discover slices: a cursor from another query or key is refused before any source is read",
          "[certificates_discover]") {
    FakeStore a;
    for (int i = 0; i < 200; ++i)
        a.certs.push_back("cert-" + std::to_string(i));
    std::vector<cd::Source> plan = {keyed("win:A", "machine", a)};
    const auto req = request_of({{"subject", "cert"}});
    auto env = env_for(req, &plan, 64u << 10, 8u << 10);
    env.decode = fake_decode;
    // a good cursor first
    const Answer first = run(env, req);
    REQUIRE_FALSE(first.cursor().empty());
    const std::string good = first.cursor();
    a.page_calls = 0;

    const auto refused = [&](const cd::Request& r, cd::SliceEnv e) {
        const int before = a.page_calls;
        const Answer ans = run(e, r);
        CHECK(ans.result.exit_code == 1);
        CHECK(ans.result.status == "invalid");
        CHECK(ans.trailer().starts_with("discover|invalid|bad_cursor|"));
        CHECK(ans.count("coverage") == 0);
        CHECK(ans.count("cert") == 0);
        CHECK(a.page_calls == before); // no source was read
    };
    // another process: another key
    auto other_key = env;
    other_key.key.value = test_key(0x11);
    refused(request_of({{"subject", "cert"}, {"cursor", good}}), other_key);
    // another query
    refused(request_of({{"subject", "other"}, {"cursor", good}}), env);
    // a flipped byte, a truncation, garbage
    std::string flipped = good;
    flipped[flipped.size() / 2] = flipped[flipped.size() / 2] == 'A' ? 'B' : 'A';
    refused(request_of({{"subject", "cert"}, {"cursor", flipped}}), env);
    refused(request_of({{"subject", "cert"}, {"cursor", good.substr(0, good.size() - 3)}}), env);
    refused(request_of({{"subject", "cert"}, {"cursor", "cd1.garbage.00000000000000000000000000000000"}}), env);
    refused(request_of({{"subject", "cert"}, {"cursor", std::string(20000, 'a')}}), env);
    // the good one still works
    const Answer ok = run(env, request_of({{"subject", "cert"}, {"cursor", good}}));
    CHECK(ok.result.exit_code == 0);
    CHECK(ok.trailer().starts_with("discover|ok|"));

    // an invalid request answers invalid with its own token, exit code 1, no read
    a.page_calls = 0;
    const Answer bad = run(env, request_of({{"where", "k near x"}}));
    CHECK(bad.trailer().starts_with("discover|invalid|unknown_operator|"));
    CHECK(bad.result.exit_code == 1);
    CHECK(a.page_calls == 0);
    // an unset key is an internal error, not a token anyone could forge
    auto no_key = env;
    no_key.key.value = st::Key{};
    CHECK(run(no_key, req).trailer().starts_with("discover|internal_error|key_unavailable|"));
}

TEST_CASE("discover slices: a token another process's key sealed is bad_cursor for each of the four shapes, with no plan built and no read",
          "[certificates_discover]") {
    struct Shape {
        const char* name;
        cd::CursorShape shape;
    };
    const std::array<Shape, 4> shapes = {{{"discover", cd::CursorShape{}},
                                          {"scan", yuzu::certificates_scan::kScanCursor},
                                          {"walk", yuzu::certificates_walk::kWalkCursor},
                                          {"protocols", cd::CursorShape{.label = yuzu::certificates_protocols::kProtocolsCursorLabel}}}};
    FakeStore a;
    a.certs = {"a-cert-0", "a-cert-1", "a-cert-2"};
    int plans = 0;
    const auto req = request_of();
    for (const Shape& s : shapes) {
        INFO(s.name);
        cd::CursorState state;
        state.query = req.query_hash;
        const std::string foreign = cd::encode_cursor(state, test_key(0x11), s.shape); // another process drew another key
        REQUIRE_FALSE(foreign.empty());
        auto env = env_for(req, nullptr);
        env.cursor = s.shape;
        env.make_plan = [&] {
            ++plans;
            return std::vector<cd::Source>{keyed("win:A", "machine", a)};
        };
        plans = 0;
        const int before = a.page_calls;
        const Answer refused = run(env, request_of({{"cursor", foreign}}));
        CHECK(refused.result.exit_code == 1);
        CHECK(refused.trailer().starts_with("discover|invalid|bad_cursor|"));
        CHECK(refused.rows.size() == 1);
        CHECK(plans == 0);
        CHECK(a.page_calls == before);
        // the control: the key that sealed it is believed
        env.key.value = test_key(0x11);
        CHECK(run(env, request_of({{"cursor", foreign}})).result.exit_code == 0);
    }
}

TEST_CASE("discover slices: a replayed cursor repeats its slice exactly and skips nothing", "[certificates_discover]") {
    FakeStore a;
    for (int i = 0; i < 600; ++i)
        a.certs.push_back("cert-" + std::to_string(i));
    std::vector<cd::Source> plan = {keyed("win:A", "machine", a)};
    const auto req = request_of();
    const auto env = env_for(req, &plan, 128u << 10, 32u << 10);
    const Answer first = run(env, req);
    REQUIRE_FALSE(first.cursor().empty());
    const auto cursor_req = request_of({{"cursor", first.cursor()}});
    const Answer a1 = run(env, cursor_req);
    const Answer a2 = run(env, cursor_req);
    CHECK(a1.rows == a2.rows);
    // the loop from the first cursor, replayed in the middle, still delivers every identity
    std::set<std::string> ids;
    const auto absorb = [&](const Answer& ans) {
        for (const auto& r : ans.rows)
            if (r.starts_with("cert|"))
                ids.insert(col(r)[1]);
    };
    absorb(first);
    std::string cursor = first.cursor();
    int step = 0;
    while (!cursor.empty()) {
        const Answer ans = run(env, request_of({{"cursor", cursor}}));
        absorb(ans);
        if (step++ == 1)
            absorb(run(env, request_of({{"cursor", cursor}}))); // a replay: duplicates, never a skip
        cursor = ans.cursor();
    }
    CHECK(ids.size() == 600);
}

namespace {

namespace cc = yuzu::test::certcount;

/// The rows of every slice of one run, in the order the slices ran.
std::vector<cc::SliceRows> rows_of(const std::vector<Answer>& answers) {
    std::vector<cc::SliceRows> out;
    for (const Answer& a : answers)
        out.push_back(a.rows);
    return out;
}

} // namespace

TEST_CASE("discover slices: one object id on both sides of a slice boundary is scan-equal to the unpaged answer",
          "[certificates_discover][equivalence]") {
    FakeStore store;
    for (int i = 0; i < 200; ++i)
        store.certs.push_back("the-same-certificate"); // one id, two hundred occurrences
    store.certs.push_back("another-certificate");
    std::vector<cd::Source> plan = {keyed("win:A", "machine", store)};
    const auto req = request_of();
    const std::vector<Answer> whole = run_all(env_for(req, &plan));
    REQUIRE(whole.size() == 1);
    const std::vector<Answer> paged = run_all(env_for(req, &plan, 20u << 10, 12u << 10));
    REQUIRE(paged.size() > 2);
    const std::string id = sc::object_id(bytes_of("the-same-certificate"));
    std::size_t slices_with_identity = 0;
    for (const Answer& a : paged)
        slices_with_identity += std::ranges::any_of(a.rows, [&](const std::string& r) { return r.starts_with("cert|" + id + "|"); });
    CHECK(slices_with_identity >= 2); // the identity's rows are written in each slice that holds an occurrence
    CHECK(cc::scan_equal(rows_of(paged), rows_of(whole)));
    // the negative control: a run that lost one occurrence is not equal
    store.certs.pop_back();
    store.certs.pop_back();
    CHECK_FALSE(cc::scan_equal(rows_of(run_all(env_for(req, &plan, 20u << 10, 12u << 10))), rows_of(whole)));
}

TEST_CASE("discover slices: an object split across a slice boundary joins its rows to the unpaged rows",
          "[certificates_discover][equivalence]") {
    constexpr std::size_t kSans = 3000;
    cd::Source src;
    src.id = "fake:split";
    src.kind = "file";
    src.read = [](const std::string& position, std::size_t, std::size_t) {
        cd::Chunk c;
        for (const std::string name : {"first", "second"}) {
            if (position == "second" && name == "first")
                continue; // a read from the second object's position starts at it
            cd::Item item;
            item.id = "unused";
            item.bytes.assign(bytes_of(name));
            item.der_len = item.bytes.size();
            item.occ.source_kind = "file";
            item.occ.source_id = "fake:split";
            item.occ.store_or_path = "/tmp/split.pem";
            item.occ.discriminator = name;
            item.position_before = name == "first" ? "" : "second";
            c.items.push_back(std::move(item));
        }
        return c;
    };
    std::vector<cd::Source> plan = {src};
    const auto req = request_of();
    auto env = env_for(req, &plan, 4u << 20, 512u << 10);
    env.decode = [](sc::Kind, std::span<const unsigned char> bytes, std::optional<std::int64_t>, sc::Budget&) {
        sc::ObjectRecord rec;
        rec.id = sc::object_id(bytes);
        rec.decode = sc::DecodeStatus::ok;
        rec.walked_as_object = true;
        rec.subject = "CN=split";
        if (bytes.size() == 5) // the first object holds the SANs
            for (std::size_t i = 0; i < kSans; ++i)
                rec.sans.push_back({"subject", i, "dns", "host" + std::to_string(i) + ".example.com", sc::Span{0, 1}});
        return rec;
    };
    const std::vector<Answer> whole = run_all(env);
    REQUIRE(whole.size() == 1);
    auto small = env_for(req, &plan, 64u << 10, 16u << 10);
    small.decode = env.decode;
    const std::vector<Answer> paged = run_all(small);
    REQUIRE(paged.size() > 3);
    const auto first_cursor = cd::decode_cursor(paged.front().cursor(), test_key());
    REQUIRE(first_cursor.has_value());
    CHECK(first_cursor->pending_row > 0); // the boundary falls inside the first object's group
    CHECK(cc::scan_equal(rows_of(paged), rows_of(whole)));
}

TEST_CASE("file position: each field is refused over its bound, a guard is fourteen lower-case hex digits exactly when a candidate was passed",
          "[certificates_discover][file_position]") {
    cd::detail::FilePos part;
    part.skip = 3;
    part.stamp = cd::rd::FileStamp{1, 2, 3, 4, 5, 6, 7};
    part.count = 5;
    part.tries = 1;
    part.passed = cd::kBatchCandidates;
    part.guard = std::string(cd::kPosGuardHex, 'a');
    part.passes = cd::kMaxPassSlices - 1;
    part.piece = cd::kCursorPieceBytes;
    const std::string whole = cd::detail::encode_file_pos(part);
    const auto back = cd::detail::decode_file_pos(whole);
    REQUIRE(back.has_value());
    CHECK(back->skip == 3);
    CHECK(back->stamp == part.stamp);
    CHECK(back->count == 5);
    CHECK(back->tries == 1);
    CHECK(back->passed == 999);
    CHECK(back->guard == part.guard);
    CHECK(back->passes == 15);
    CHECK(back->piece == cd::kCursorPieceBytes);
    CHECK(cd::detail::encode_file_pos(*back) == whole);

    const std::string token = whole.substr(0, whole.find('|'));
    const std::string stamp = cd::detail::stamp_text(*part.stamp);
    const std::string hex(cd::kPosGuardHex, 'a');
    const auto decodes = [&](const std::string& skip, const std::string& count, const std::string& tries,
                             const std::string& passed, const std::string& guard, const std::string& passes,
                             const std::string& piece = "0") {
        return cd::detail::decode_file_pos(token + "|" + skip + "|" + stamp + "|" + count + "|" + tries + "|" + passed + "|" +
                                           guard + "|" + passes + "|" + piece)
            .has_value();
    };
    CHECK(decodes("3", "5", "1", "999", hex, "15")); // the control: the spelling is right
    CHECK(decodes("999999", "999999", "2", "999", hex, "15")); // every number at its bound
    CHECK(decodes("0", "0", "0", "0", "", "0"));                  // and at its least
    CHECK_FALSE(decodes("1000000", "5", "1", "999", hex, "15")); // skip over its bound
    CHECK_FALSE(decodes("3", "1000000", "1", "999", hex, "15")); // count over its bound
    CHECK_FALSE(decodes("3", "5", "3", "999", hex, "15"));        // tries at kMaxReadTries
    CHECK_FALSE(decodes("3", "5", "1", "1000", hex, "15"));       // passed over 999
    CHECK_FALSE(decodes("3", "5", "1", "999", hex, "16"));        // passes at kMaxPassSlices
    for (const char* bad : {"", "-1", "+1", " 1", "1 ", "1x", "0x1", "99999999999999999999999"}) {
        CHECK_FALSE(decodes(bad, "5", "1", "999", hex, "15"));
        CHECK_FALSE(decodes("3", bad, "1", "999", hex, "15"));
        CHECK_FALSE(decodes("3", "5", bad, "999", hex, "15"));
        CHECK_FALSE(decodes("3", "5", "1", bad, hex, "15"));
        CHECK_FALSE(decodes("3", "5", "1", "999", hex, bad));
    }
    // the piece is an index: 1 to 4 are the pieces under the 16 MiB ceiling, 5 would start past it
    constexpr std::size_t kLastPiece = cd::kCursorMaxPiecedBytes / cd::kCursorPieceBytes;
    static_assert(kLastPiece == 4 && kLastPiece * cd::kCursorPieceBytes < cd::kCursorMaxPiecedBytes &&
                  (kLastPiece + 1) * cd::kCursorPieceBytes >= cd::kCursorMaxPiecedBytes);
    for (std::size_t i = 1; i <= kLastPiece; ++i)
        CHECK(decodes("3", "5", "1", "999", hex, "15", std::to_string(i)));
    CHECK_FALSE(decodes("3", "5", "1", "999", hex, "15", std::to_string(kLastPiece + 1))); // past the ceiling
    CHECK_FALSE(decodes("3", "5", "1", "999", hex, "15", ""));
    CHECK_FALSE(decodes("3", "5", "1", "999", hex, "15", "-1"));
    CHECK_FALSE(decodes("3", "5", "1", "999", hex, "15", std::to_string(cd::kCursorPieceBytes))); // an offset is not an index
    // the index is judged before it is multiplied: 2^50 pieces of 255 x 2^14 bytes are 255 x 2^64, which is 0 in 64 bits
    CHECK_FALSE(decodes("3", "5", "1", "999", hex, "15", "1125899906842624"));  // 2^50
    CHECK_FALSE(decodes("3", "5", "1", "999", hex, "15", "1125899906842625"));  // 2^50 + 1
    CHECK_FALSE(decodes("3", "5", "1", "999", hex, "15", "18446744073709551615")); // the largest 64-bit number
    // a piece needs the file's stamp and count: it is the place in a file the first piece was read from
    CHECK(cd::detail::decode_file_pos(token + "|0|||0|0||0|0").has_value()); // the control: the same with no piece
    CHECK_FALSE(cd::detail::decode_file_pos(token + "|0|||0|0||0|1").has_value());
    // the guard: exactly fourteen lower-case hex digits, and present exactly when a candidate was passed
    CHECK_FALSE(decodes("3", "5", "1", "999", std::string(cd::kPosGuardHex - 1, 'a'), "15"));
    CHECK_FALSE(decodes("3", "5", "1", "999", std::string(cd::kPosGuardHex + 1, 'a'), "15"));
    CHECK_FALSE(decodes("3", "5", "1", "999", std::string(cd::kPosGuardHex, 'A'), "15"));
    CHECK_FALSE(decodes("3", "5", "1", "999", std::string(cd::kPosGuardHex, 'g'), "15"));
    CHECK_FALSE(decodes("3", "5", "1", "999", "", "15"));  // a candidate passed, nothing to check it by
    CHECK_FALSE(decodes("3", "5", "1", "0", hex, "15"));   // nothing passed, a guard for it
    // the number of fields: eight and ten are refused
    CHECK_FALSE(cd::detail::decode_file_pos(whole.substr(0, whole.rfind('|'))).has_value());
    CHECK_FALSE(cd::detail::decode_file_pos(whole + "|0").has_value());
    // tests/fuzz/corpus/fuzz_cert_cursor/seed-file-position.bin is this text: the fuzz target's feed of a position
    const std::string seed =
        "fs1:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABwAAAAAAAAAJAAAAAAAAAAAAAAAAAAABAwBldGMLAAAAAAAAAAwAAAAAAAAAAAAAAAAAAAUAY2VydHM=|"
        "3|1:2:4096:1700000000:5:1700000001:6|5|1|40|0123456789abcd|2|1";
    const auto seeded = cd::detail::decode_file_pos(seed);
    REQUIRE(seeded.has_value());
    CHECK(seeded->skip == 3);
    CHECK(seeded->count == 5);
    CHECK(seeded->tries == 1);
    CHECK(seeded->passed == 40);
    CHECK(seeded->guard == "0123456789abcd");
    CHECK(seeded->passes == 2);
    CHECK(seeded->piece == cd::kCursorPieceBytes);
    CHECK(cd::detail::encode_file_pos(*seeded) == seed);
    // a position at the start of a walk with nothing passed is the empty text
    CHECK(cd::detail::encode_file_pos({}).empty());
    cd::detail::FilePos kept;
    kept.passes = 2; // a kept pass at the start of a walk is a position
    const std::string kept_text = cd::detail::encode_file_pos(kept);
    CHECK_FALSE(kept_text.empty());
    const auto kept_back = cd::detail::decode_file_pos(kept_text);
    REQUIRE(kept_back.has_value());
    CHECK(kept_back->passes == 2);
    cd::detail::FilePos batch;
    batch.passed = 7;
    batch.guard = hex;
    const auto batch_back = cd::detail::decode_file_pos(cd::detail::encode_file_pos(batch));
    REQUIRE(batch_back.has_value());
    CHECK(batch_back->passed == 7);
    CHECK(batch_back->guard == hex);
}

TEST_CASE("discover cursor key: a source id is its own key to 256 bytes, a longer one is cut and carries a hash of the whole",
          "[certificates_discover]") {
    CHECK(cd::cursor_key("win:A") == "win:A");
    const std::string at_limit(cd::kMaxSourceKeyBytes, 'a');
    CHECK(cd::cursor_key(at_limit) == at_limit);
    const std::string long_x = std::string(300, 'a') + "x";
    const std::string long_y = std::string(300, 'a') + "y";
    const std::string key = cd::cursor_key(long_x);
    CHECK(key.size() == cd::kMaxSourceKeyBytes);
    CHECK(key.starts_with(std::string(cd::kMaxSourceKeyBytes - 17, 'a') + "~"));
    CHECK(key == cd::cursor_key(long_x));
    CHECK(key != cd::cursor_key(long_y)); // the ids agree up to the cut and differ after it: the hash keeps them apart
}

TEST_CASE("discover slices: a plan listed in another order is the same plan, and a bound stage reads in key order",
          "[certificates_discover]") {
    FakeStore a, b, c;
    for (int i = 0; i < 150; ++i) {
        a.certs.push_back("a-cert-" + std::to_string(i));
        b.certs.push_back("b-cert-" + std::to_string(i));
        c.certs.push_back("c-cert-" + std::to_string(i));
    }
    std::vector<cd::Source> listed = {keyed("win:C", "machine", c), keyed("win:A", "machine", a), keyed("win:B", "machine", b)};
    std::vector<cd::Source> reordered = {keyed("win:B", "machine", b), keyed("win:C", "machine", c), keyed("win:A", "machine", a)};
    const auto req = request_of();
    const auto first_env = env_for(req, &listed, 64u << 10, 8u << 10);
    const auto later_env = env_for(req, &reordered, 64u << 10, 8u << 10);
    const Answer first = run(first_env, req);
    REQUIRE_FALSE(first.cursor().empty());
    std::vector<std::string> certs;
    const auto absorb = [&](const Answer& ans) {
        for (const auto& r : ans.rows)
            if (r.starts_with("cert|"))
                certs.push_back(col(r)[1]);
    };
    absorb(first);
    std::string cursor = first.cursor();
    std::vector<std::string> covered; // the source of each coverage row, in the order the slices wrote them
    for (int slices = 0; !cursor.empty() && slices < 100; ++slices) {
        const Answer ans = run(later_env, request_of({{"cursor", cursor}})); // the shell lists the plan in another order
        REQUIRE(ans.result.exit_code == 0);
        absorb(ans);
        for (const auto& r : ans.rows)
            if (r.starts_with("coverage|"))
                covered.push_back(col(r)[1]);
        cursor = ans.cursor();
    }
    CHECK(cursor.empty());
    CHECK(certs.size() == 450); // every certificate once: nothing skipped and nothing read twice
    CHECK(std::set<std::string>(certs.begin(), certs.end()).size() == 450);
    CHECK(std::ranges::is_sorted(covered));
}

TEST_CASE("discover slices: one source failing leaves the others' rows and positions intact and makes coverage partial",
          "[certificates_discover]") {
    FakeStore a, b, c;
    for (int i = 0; i < 5; ++i) {
        a.certs.push_back("a-" + std::to_string(i));
        c.certs.push_back("c-" + std::to_string(i));
    }
    b.certs = {"b-0"};
    b.fail = true;
    std::vector<cd::Source> plan = {keyed("win:A", "machine", a), keyed("win:B", "user", b), keyed("win:C", "machine", c)};
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan));
    REQUIRE(answers.size() == 1);
    const auto& ans = answers[0];
    CHECK(ans.count("cert") == 10); // A and C delivered whole
    std::map<std::string, std::vector<std::string>> cov;
    for (const auto& r : ans.rows)
        if (r.starts_with("coverage|"))
            cov[col(r)[1]] = col(r);
    REQUIRE(cov.size() == 3);
    CHECK(cov["win:A"][3] == "complete");
    CHECK(cov["win:B"][3] == "inaccessible");
    CHECK(cov["win:B"][4] == "permission_denied");
    CHECK(cov["win:C"][3] == "complete");
    CHECK(cov["win:C"][5] == "objects=5");
    CHECK(ans.trailer().contains("|coverage=partial|")); // a search that reported a gap never ends complete
    CHECK(ans.result.exit_code == 0);                    // an answered slice is not an error

    // the gap is cumulative across slices
    FakeStore big;
    for (int i = 0; i < 400; ++i)
        big.certs.push_back("big-" + std::to_string(i));
    FakeStore bad;
    bad.fail = true;
    std::vector<cd::Source> plan2 = {keyed("win:BAD", "user", bad), keyed("win:BIG", "machine", big)};
    const auto many = run_all(env_for(req, &plan2, 96u << 10, 24u << 10));
    REQUIRE(many.size() > 2);
    for (const auto& ans2 : many)
        CHECK(ans2.trailer().contains("|coverage=partial|")); // the first slice's gap is carried by the cursor
    // ... but the counter is per slice: only the slice whose own rows name a gap counts `gapped`
    const auto outcome = [](const cd::SliceResult& r) {
        return yuzu::certificates_governor::outcome_of(r.status, r.reason, r.whole());
    };
    CHECK(outcome(many.front().result) == yuzu::certificates_governor::Outcome::gapped);
    for (std::size_t i = 1; i < many.size(); ++i)
        CHECK(outcome(many[i].result) == yuzu::certificates_governor::Outcome::ok);
}

TEST_CASE("discover slices: a source that met several reasons reports each of them, counted, in the order it met them",
          "[certificates_discover]") {
    cd::Source src;
    src.id = "win:MANY";
    src.kind = "machine";
    src.read = [](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        c.gaps = {{cd::CoverageState::partial, "read_failed"},
                  {cd::CoverageState::inaccessible, "permission_denied"},
                  {cd::CoverageState::partial, "read_failed"}};
        return c;
    };
    std::vector<cd::Source> plan = {src};
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan));
    REQUIRE(answers.size() == 1);
    std::vector<std::string> cov;
    for (const auto& r : answers[0].rows)
        if (r.starts_with("coverage|"))
            cov = col(r);
    REQUIRE(cov.size() == 6);
    CHECK(cov[3] == "partial"); // the first gap's state
    CHECK(cov[4] == "read_failed*2,permission_denied");
}

namespace {
cd::Source gapped_source(std::size_t gaps) {
    cd::Source src;
    src.id = "file:/r";
    src.kind = "file";
    src.read = [gaps](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        for (std::size_t i = 0; i < gaps; ++i)
            c.gaps.push_back({cd::CoverageState::partial, "unreadable_file", "/r/f" + std::to_string(i) + ".pem"});
        c.gaps.push_back({cd::CoverageState::partial, "walk_budget", ""}); // no place: counted, never a gap row
        return c;
    };
    return src;
}
} // namespace

TEST_CASE("discover slices: a gap that names a place is a gap row, at most 32 a source, and the counts stay whole",
          "[certificates_discover]") {
    std::vector<cd::Source> plan = {gapped_source(40)};
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan));
    REQUIRE(answers.size() == 1);
    const auto& ans = answers[0];
    std::vector<std::string> gap_rows, cov;
    for (const auto& r : ans.rows) {
        if (r.starts_with("gap|"))
            gap_rows.push_back(r);
        if (r.starts_with("coverage|"))
            cov = col(r);
    }
    REQUIRE(gap_rows.size() == sc::kMaxGapRowsPerSource);
    CHECK(gap_rows.front() == "gap|file:/r|unreadable_file|/r/f0.pem");
    CHECK(gap_rows.back() == "gap|file:/r|unreadable_file|/r/f31.pem");
    REQUIRE(cov.size() == 6);
    CHECK(cov[4] == "unreadable_file*40,walk_budget"); // every event counted, whatever was named
}

TEST_CASE("discover slices: a source id met twice in a slice shares one cap of gap rows and writes one coverage row",
          "[certificates_discover]") {
    std::vector<cd::Source> plan = {gapped_source(40), gapped_source(40)}; // both are `file:/r`: each names 40 places
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan));
    REQUIRE(answers.size() == 1);
    std::size_t gap_rows = 0, coverage_rows = 0;
    for (const auto& r : answers[0].rows) {
        gap_rows += r.starts_with("gap|") ? 1 : 0;
        coverage_rows += r.starts_with("coverage|") ? 1 : 0;
    }
    CHECK(gap_rows == sc::kMaxGapRowsPerSource);
    CHECK(coverage_rows == 1);
}

TEST_CASE("discover slices: a full slice leaves a gap row out and the coverage row stays", "[certificates_discover]") {
    std::vector<cd::Source> plan = {gapped_source(3)};
    const auto req = request_of();
    // room for the source's coverage reservation and nothing else
    auto env = env_for(req, &plan, sc::kCoverageRowBytes + 4096, 4096);
    const auto answers = run_all(env);
    REQUIRE(answers.size() == 1);
    CHECK(answers[0].count("gap") == 0);
    CHECK(answers[0].count("coverage") == 1);
}

TEST_CASE("discover slices: a resumed stage whose plan an unanswered read changed answers busy with that cause, not bad_cursor",
          "[certificates_discover]") {
    FakeStore big, other;
    for (int i = 0; i < 400; ++i)
        big.certs.push_back("big-" + std::to_string(i));
    other.certs.push_back("other-1");
    // the settled plan, and the plan of a call whose plan read did not answer: the store it names is replaced by one
    // status-only source that carries the cause, so the plan's ids differ
    cd::Source missed;
    missed.id = "scan:users";
    missed.kind = "user";
    missed.unanswered = "deadline_exceeded";
    missed.read = [](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        c.ok = false;
        c.failure = {cd::CoverageState::inaccessible, "deadline_exceeded"};
        return c;
    };
    std::vector<cd::Source> settled = {keyed("win:BIG", "machine", big), keyed("win:OTHER", "machine", other)};
    std::vector<cd::Source> degraded = {settled[0], missed};
    const auto env = [](const cd::Request& r, std::vector<cd::Source>* plan) { return env_for(r, plan, 96u << 10, 24u << 10); };

    const auto settled_req = request_of();
    const Answer settled_first = run(env(settled_req, &settled), settled_req);
    REQUIRE_FALSE(settled_first.cursor().empty());
    const auto settled_next = request_of({{"cursor", settled_first.cursor()}});
    // the read did not answer: the cursor that was sent comes back with busy and the read's cause, and no row is read
    const Answer refused = run(env(settled_next, &degraded), settled_next);
    CHECK(refused.result.exit_code == 0);
    REQUIRE(refused.rows.size() == 2);
    CHECK(refused.cursor() == settled_first.cursor());
    CHECK(refused.trailer().starts_with("discover|busy|deadline_exceeded|seq=1|q="));
    CHECK_FALSE(refused.result.slice_gap);
    // asked again once it answers, the run goes on from where it was
    const Answer after = run(env(settled_next, &settled), settled_next);
    CHECK(after.trailer().starts_with("discover|ok|-|seq=2|"));
    CHECK(after.count("cert") > 0);

    // `source_kinds` drops the status source itself, and the plan is still not the list the cursor was issued over: the read is
    // asked again, and once it answers the run goes on
    const auto kind_req = request_of({{"source_kinds", "machine"}});
    const Answer kind_first = run(env(kind_req, &settled), kind_req);
    REQUIRE_FALSE(kind_first.cursor().empty());
    const auto kind_next = request_of({{"source_kinds", "machine"}, {"cursor", kind_first.cursor()}});
    const Answer kind_busy = run(env(kind_next, &degraded), kind_next);
    CHECK(kind_busy.cursor() == kind_first.cursor());
    CHECK(kind_busy.trailer().starts_with("discover|busy|deadline_exceeded|"));
    const Answer kind_run = run(env(kind_next, &settled), kind_next);
    CHECK(kind_run.trailer().starts_with("discover|ok|"));
    CHECK(kind_run.count("cert") > 0);

    // unanswered on both calls: the plan is the same, so the run goes on
    const auto req = request_of();
    const Answer first = run(env(req, &degraded), req);
    REQUIRE_FALSE(first.cursor().empty());
    const auto next_req = request_of({{"cursor", first.cursor()}});
    CHECK(run(env(next_req, &degraded), next_req).trailer().starts_with("discover|ok|-|seq=2|"));
    // unanswered when the cursor was made and answered afterwards: the plan changed under a settled read, and is reported
    const Answer stale = run(env(next_req, &settled), next_req);
    CHECK(stale.result.exit_code == 0);
    CHECK(stale.trailer().starts_with("discover|ok|"));
    CHECK(coverage_by_source(stale).at("plan")[2] == "plan_changed");
    CHECK(stale.count("cert") > 0);
}

TEST_CASE("discover slices: an empty store and a filter that matches nothing still return coverage and a trailer",
          "[certificates_discover]") {
    FakeStore empty;
    std::vector<cd::Source> plan = {keyed("win:E", "machine", empty)};
    const auto req = request_of();
    const auto a = run_all(env_for(req, &plan));
    REQUIRE(a.size() == 1);
    CHECK(a[0].rows.size() == 2);
    CHECK(a[0].rows[0] == "coverage|win:E|machine|complete|-|objects=0");
    CHECK(a[0].trailer().starts_with("discover|ok|-|seq=1|q="));
    CHECK(a[0].trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));

    FakeStore some;
    for (int i = 0; i < 20; ++i)
        some.certs.push_back("cert-" + std::to_string(i));
    std::vector<cd::Source> plan2 = {keyed("win:S", "machine", some)};
    const auto filtered = request_of({{"where", "x509.subject_name eq CN=nothing-matches-this"}});
    auto env = env_for(filtered, &plan2);
    const auto b = run_all(env, {{"where", "x509.subject_name eq CN=nothing-matches-this"}});
    REQUIRE(b.size() == 1);
    CHECK(b[0].count("cert") == 0);
    CHECK(b[0].count("occ") == 0);
    CHECK(b[0].count("coverage") == 1);
    CHECK(b[0].rows[0].ends_with("|objects=0"));
    // and a filter that matches exactly one object delivers exactly that one
    const auto c = run_all(env, {{"where", "x509.subject_name eq CN=cert-7"}});
    REQUIRE(c.size() == 1);
    CHECK(c[0].count("cert") == 1);
    CHECK(c[0].rows[0].starts_with("occ|"));
}

TEST_CASE("discover slices: an object over the bound is reported, not delivered, and coverage is partial",
          "[certificates_discover]") {
    cd::Source src;
    src.id = "fake:big";
    src.kind = "file";
    src.read = [](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        cd::Item item;
        item.id = std::string(64, 'e');
        item.der_len = 5u << 20;
        item.over_object_bound = true;
        item.occ.source_kind = "file";
        item.occ.source_id = "fake:big";
        item.occ.store_or_path = "/tmp/big.der";
        item.occ.discriminator = "0";
        c.items.push_back(std::move(item));
        return c;
    };
    std::vector<cd::Source> plan = {src};
    const auto req = request_of({{"where", "x509.subject_name eq CN=never"}}); // a filter must not hide it
    const auto a = run_all(env_for(req, &plan), {{"where", "x509.subject_name eq CN=never"}});
    REQUIRE(a.size() == 1);
    CHECK(a[0].count("cert") == 1);
    CHECK(a[0].count("bytes") == 0);
    bool saw_skipped = false;
    for (const auto& r : a[0].rows)
        if (r.starts_with("cert|")) {
            const auto c = col(r);
            saw_skipped = c[3] == "skipped" && c[11] == "over_object_bound";
        }
    CHECK(saw_skipped);
    std::string cov;
    for (const auto& r : a[0].rows)
        if (r.starts_with("coverage|"))
            cov = r;
    CHECK(cov == "coverage|fake:big|file|partial|over_object_bound|objects=1");
    CHECK(a[0].trailer().contains("|coverage=partial|"));
}

TEST_CASE("discover slices: a file whose stamp moved restarts, with generation + 1 and the pending row cleared",
          "[certificates_discover]") {
    int calls = 0;
    cd::Source src;
    src.id = "fake:file";
    src.kind = "file";
    src.read = [&](const std::string& position, std::size_t, std::size_t) {
        cd::Chunk c;
        ++calls;
        cd::Item item;
        item.bytes.assign(bytes_of("a-file-certificate"));
        item.id = sc::object_id({item.bytes.data(), item.bytes.size()});
        item.der_len = item.bytes.size();
        item.occ.source_kind = "file";
        item.occ.source_id = "fake:file";
        item.occ.store_or_path = "/tmp/a.pem";
        item.occ.discriminator = "0";
        item.position_before = position;
        c.restarted = !position.empty(); // the second read finds a moved stamp
        c.items.push_back(std::move(item));
        return c;
    };
    std::vector<cd::Source> plan = {src};
    const auto req = request_of();
    auto env = env_for(req, &plan, 400u << 10, 300u << 10);
    env.decode = [](sc::Kind, std::span<const unsigned char> bytes, std::optional<std::int64_t>, sc::Budget&) {
        sc::ObjectRecord rec;
        rec.id = sc::object_id(bytes);
        rec.decode = sc::DecodeStatus::ok;
        rec.walked_as_object = true;
        for (std::size_t i = 0; i < 3000; ++i)
            rec.sans.push_back({"subject", i, "dns", std::string(60, 'h') + std::to_string(i), sc::Span{0, 1}});
        return rec;
    };
    // slice 1 stops inside the object's group at position "p0" (set as the item's position_before below)
    cd::Source first = src;
    first.read = [&](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c = src.read("", 1, 1);
        c.items[0].position_before = "p0";
        return c;
    };
    std::vector<cd::Source> plan1 = {first};
    auto env1 = env_for(req, &plan1, 400u << 10, 300u << 10);
    env1.decode = env.decode;
    const Answer one = run(env1, req);
    const auto s1 = cd::decode_cursor(one.cursor(), test_key());
    REQUIRE(s1.has_value());
    CHECK(s1->generation == 0);
    CHECK(s1->position == "p0");
    CHECK(s1->pending_row > 0);
    // slice 2 reads from p0 and the source says the stamp moved: generation + 1, and the pending row is dropped
    // (the object starts at row 0 again)
    const Answer two = run(env, request_of({{"cursor", one.cursor()}}));
    REQUIRE_FALSE(two.rows.empty());
    CHECK(col(two.rows.front())[0] == "occ");
    const auto s2 = cd::decode_cursor(two.cursor(), test_key());
    REQUIRE(s2.has_value());
    CHECK(s2->generation == 1);
    CHECK(s2->sequence == 2);
}

TEST_CASE("discover keyed adapter: a changed page is read once more, and a second change makes the source partial",
          "[certificates_discover]") {
    FakeStore store;
    for (int i = 0; i < 10; ++i)
        store.certs.push_back("cert-" + std::to_string(i));
    std::vector<cd::Source> plan = {keyed("win:A", "machine", store)};
    const auto req = request_of();
    const auto env = env_for(req, &plan);

    store.changed_answers = 1; // changed once: the second read is clean
    auto clean = run_all(env);
    REQUIRE(clean.size() == 1);
    CHECK(store.page_calls == 2);
    CHECK(clean[0].count("cert") == 10);
    CHECK(clean[0].trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
    CHECK(store.floors == std::vector<std::string>{"", ""}); // the same floor

    store.page_calls = 0;
    store.floors.clear();
    store.changed_answers = 2; // changed twice: deliver what was copied, partial
    auto twice = run_all(env);
    REQUIRE(twice.size() == 1);
    CHECK(store.page_calls == 2);
    CHECK(twice[0].count("cert") == 10);
    std::string cov;
    for (const auto& r : twice[0].rows)
        if (r.starts_with("coverage|"))
            cov = r;
    CHECK(cov == "coverage|win:A|machine|partial|store_changed_during_read|objects=10");
    CHECK(twice[0].trailer().contains("|coverage=partial|"));
}

TEST_CASE("discover keyed adapter: a resume inside a run never drops a different certificate",
          "[certificates_discover]") {
    // three certificates in identity order: lo < mid < hi (the keyed reads are ordered by hash, not by text)
    std::vector<std::string> names = {"cert-p", "cert-q", "cert-r"};
    std::ranges::sort(names, {}, [](const std::string& n) { return sc::object_id(bytes_of(n)); });
    const std::string &lo = names[0], &mid = names[1], &hi = names[2];
    const std::string mid_id = sc::object_id(bytes_of(mid));
    const auto reader_of = [](FakeStore& st) {
        return cd::keyed_reader([&st](const std::string& f, std::size_t n, std::size_t b, const std::string&, std::size_t) { return st.page(f, n, b); });
    };
    const auto texts = [&](const cd::Chunk& c) { // the certificates of a chunk, by their text
        std::vector<std::string> out;
        for (const auto& it : c.items)
            for (const auto& t : names)
                if (sc::object_id(bytes_of(t)) == it.id) {
                    out.push_back(t);
                    break;
                }
        return out;
    };
    FakeStore before;
    before.certs = {lo, mid, mid, mid, hi};
    auto read_before = reader_of(before);
    const auto first = read_before("", 100, 1u << 20);
    // slice 1 delivered the first copy of mid and ended inside the run: the position of its second copy
    std::string resume_at;
    for (const auto& it : first.items)
        if (resume_at.empty() && it.id == mid_id && it.position_before.find('#') != std::string::npos)
            resume_at = it.position_before;
    REQUIRE(resume_at.find("#1@") != std::string::npos);
    // (1) nothing changed: the second and third copy only, then hi
    CHECK(texts(read_before(resume_at, 100, 1u << 20)) == std::vector<std::string>{mid, mid, hi});
    // (2) the whole run was deleted between the slices: nothing of the next certificate is dropped
    {
        FakeStore after;
        after.certs = {lo, hi, hi};
        auto r = reader_of(after);
        CHECK(texts(r(resume_at, 100, 1u << 20)) == std::vector<std::string>{hi, hi}); // a duplicate, never a skip
    }
    // (3) an earlier copy was removed (two copies left): not the run the position named, so it is delivered
    // whole again rather than losing a copy it never gave
    {
        FakeStore after;
        after.certs = {lo, mid, mid, hi};
        auto r = reader_of(after);
        CHECK(texts(r(resume_at, 100, 1u << 20)) == std::vector<std::string>{mid, mid, hi});
    }
    // (4) the run grew: again delivered whole
    {
        FakeStore after;
        after.certs = {lo, mid, mid, mid, mid, hi};
        auto r = reader_of(after);
        CHECK(texts(r(resume_at, 100, 1u << 20)) == std::vector<std::string>{mid, mid, mid, mid, hi});
    }
    // (5) the run is gone and another run of equal length took its place above the floor
    {
        FakeStore after;
        after.certs = {lo, hi, hi, hi};
        auto r = reader_of(after);
        CHECK(texts(r(resume_at, 100, 1u << 20)) == std::vector<std::string>{hi, hi, hi});
    }
    // a position that does not parse drops nothing
    {
        auto r = reader_of(before);
        CHECK(r("#2", 100, 1u << 20).items.size() == 5);
        CHECK(r("#x@y/z", 100, 1u << 20).items.size() == 5);
    }
}

TEST_CASE("discover list positions: a resume finds its object by identity, and never skips one", "[certificates_discover]") {
    const std::vector<std::string> list = {"id-a", "id-b", "id-c", "id-d"};
    CHECK(cd::indexed_position(2, "id-c") == "2@id-c");
    CHECK(cd::indexed_resume("", list) == 0);                  // the first read
    CHECK(cd::indexed_resume("2@id-c", list) == 2);            // unchanged
    // an earlier certificate was removed: id-c is now at 1, and a count alone would have skipped id-c
    CHECK(cd::indexed_resume("2@id-c", std::vector<std::string>{"id-a", "id-c", "id-d"}) == 1);
    // a certificate was added before it
    CHECK(cd::indexed_resume("2@id-c", std::vector<std::string>{"id-x", "id-a", "id-b", "id-c", "id-d"}) == 3);
    // the recorded certificate is gone: everything is delivered again, nothing is skipped
    CHECK(cd::indexed_resume("2@id-c", std::vector<std::string>{"id-a", "id-b", "id-d"}) == 0);
    // a position that does not parse, a negative index or a missing id start over
    CHECK(cd::indexed_resume("garbage", list) == 0);
    CHECK(cd::indexed_resume("-3@id-c", list) == 0);
    CHECK(cd::indexed_resume("x@id-c", list) == 0);
    CHECK(cd::indexed_resume("9@id-b", list) == 1);            // an index past the end: found by identity
    CHECK(cd::indexed_resume("1@id-b", {}) == 0);
}

namespace {

/// The chunk of a PEM list that holds `ders` in order (one certificate block each), read from `position`.
cd::Chunk pem_list_from(const std::vector<std::string>& ders, std::string_view position) {
    std::string text;
    for (const std::string& der : ders)
        text += "-----BEGIN CERTIFICATE-----\n" + yuzu::shared::base64_encode(der) + "\n-----END CERTIFICATE-----\n";
    sc::Budget budget = sc::production_budget([] { return false; });
    const sc::PemScan scan = sc::scan_pem(text, budget);
    cd::Chunk chunk;
    cd::pem_list_chunk(chunk, scan, text, position, {"user", "mac:login", "/Users/u/login.keychain-db", "u"});
    return chunk;
}

} // namespace

TEST_CASE("discover list positions: two equal objects of a PEM list are two occurrences, each found again after a removal",
          "[certificates_discover]") {
    const auto all = pem_list_from({"cert-A", "cert-X", "cert-X"}, "");
    REQUIRE(all.items.size() == 3);
    CHECK(all.items[1].id == all.items[2].id);
    CHECK(sc::occ_id(all.items[1].id, all.items[1].occ) != sc::occ_id(all.items[2].id, all.items[2].occ));
    CHECK(all.items[1].position_before != all.items[2].position_before);

    // the slice ended before the first X; A was removed before the next one: both X are delivered, none skipped
    const auto after_a = pem_list_from({"cert-X", "cert-X"}, all.items[1].position_before);
    REQUIRE(after_a.items.size() == 2);
    CHECK(after_a.items[0].id == all.items[1].id);

    // the slice ended before the second X: only it is delivered, whatever moved before it
    const auto second = pem_list_from({"cert-X", "cert-X"}, all.items[2].position_before);
    REQUIRE(second.items.size() == 1);
    CHECK(second.items[0].occ.ordinal == 1);

    // the position of an occurrence that left the list starts the list over
    CHECK(pem_list_from({"cert-A", "cert-X"}, all.items[2].position_before).items.size() == 2);
}

TEST_CASE("discover keyed adapter: positions resume strictly above the floor, and inside a run of identical certificates",
          "[certificates_discover]") {
    FakeStore store;
    for (int i = 0; i < 5; ++i)
        store.certs.push_back("cert-" + std::to_string(i));
    store.certs.push_back("cert-2"); // a second copy of one certificate
    store.certs.push_back("cert-2"); // and a third
    auto reader = cd::keyed_reader([&store](const std::string& f, std::size_t n, std::size_t b, const std::string&, std::size_t) { return store.page(f, n, b); });
    const auto all = reader("", 100, 1u << 20);
    REQUIRE(all.ok);
    REQUIRE(all.items.size() == 7);
    CHECK(all.finished);
    // each item's position re-reads it first; the copies of the run name how many of it were already delivered
    std::string run_id;
    for (const auto& it : all.items)
        if (it.id == sc::object_id(bytes_of("cert-2")))
            run_id = it.id;
    std::vector<std::string> positions;
    for (const auto& it : all.items)
        if (it.id == run_id)
            positions.push_back(it.position_before);
    REQUIRE(positions.size() == 3);
    CHECK(positions[1].ends_with("#1@" + run_id + "/3")); // the count, the run's identity and its length
    CHECK(positions[2].ends_with("#2@" + run_id + "/3"));
    // resuming at the second copy yields the second and third, never the first again
    const auto resumed = reader(positions[1], 100, 1u << 20);
    std::size_t copies = 0;
    for (const auto& it : resumed.items)
        if (it.id == run_id)
            ++copies;
    CHECK(copies == 2);
    CHECK(resumed.items.front().id == run_id);
    // the items that remain keep the run's original length in their own positions, so a second resume still
    // recognises the run
    CHECK(resumed.items.front().position_before.ends_with("#1@" + run_id + "/3"));
    // a floor is exclusive
    const auto above = reader(all.items[1].id, 100, 1u << 20);
    CHECK(above.items.size() ==
          static_cast<std::size_t>(std::ranges::count_if(all.items, [&](const auto& it) { return it.id > all.items[1].id; })));
    for (const auto& it : above.items)
        CHECK(it.id > all.items[1].id);

    // a run longer than the page: one coverage reason, not a loop
    FakeStore dups;
    for (int i = 0; i < 4; ++i)
        dups.certs.push_back("same");
    auto r2 = cd::keyed_reader([&dups](const std::string& f, std::size_t n, std::size_t b, const std::string&, std::size_t) { return dups.page(f, n, b); });
    const auto stuck = r2("", 3, 1u << 20);
    CHECK_FALSE(stuck.ok);
    CHECK(stuck.failure.state == cd::CoverageState::partial);
    CHECK(stuck.failure.reason.view() == "duplicate_run_over_page");
    // the failure of the store itself passes through
    FakeStore failing;
    failing.fail = true;
    auto r3 = cd::keyed_reader([&failing](const std::string& f, std::size_t n, std::size_t b, const std::string&, std::size_t) { return failing.page(f, n, b); });
    const auto f = r3("", 10, 1u << 20);
    CHECK_FALSE(f.ok);
    CHECK(f.failure.reason.view() == "permission_denied");
}

TEST_CASE("discover slices: a busy device answers busy with the cursor it was given", "[certificates_discover]") {
    FakeStore a;
    for (int i = 0; i < 300; ++i)
        a.certs.push_back("cert-" + std::to_string(i));
    std::vector<cd::Source> plan = {keyed("win:A", "machine", a)};
    const auto req = request_of();
    auto env = env_for(req, &plan, 64u << 10, 8u << 10);
    const Answer first = run(env, req);
    const std::string cursor = first.cursor();
    REQUIRE_FALSE(cursor.empty());
    a.page_calls = 0;
    int plans_built = 0;
    env.make_plan = [&plans_built, &plan] {
        ++plans_built;
        return plan;
    };
    env.busy_reason = [] { return std::string_view("device_busy"); };
    const Answer busy = run(env, request_of({{"cursor", cursor}}));
    CHECK(busy.result.status == "busy");
    CHECK(busy.result.exit_code == 0);
    CHECK(busy.cursor() == cursor); // the same cursor: the caller retries it
    CHECK(busy.trailer().starts_with("discover|busy|device_busy|"));
    CHECK(busy.result.reason == "device_busy"); // the trailer's reason is what the call's log line carries
    CHECK(busy.count("cert") == 0);
    CHECK(a.page_calls == 0); // nothing was read
    CHECK(plans_built == 0);  // and no plan was built to find that out
    // a first slice that is busy has no cursor to return
    const Answer busy_first = run(env, req);
    CHECK(busy_first.cursor().empty());
    CHECK(busy_first.trailer().starts_with("discover|busy|device_busy|"));
    // the answer says whether it carries a cursor: a later call may continue only one that does
    CHECK(first.result.continues);
    CHECK(busy.result.continues);
    CHECK_FALSE(busy_first.result.continues);
    // a busy answer read nothing, so it never claims the search complete: not with a cursor, not without
    CHECK(busy.trailer().contains("|coverage=partial|"));
    CHECK(busy_first.trailer().contains("|coverage=partial|"));
    CHECK(plans_built == 0);
}

TEST_CASE("discover slices: an object that cannot be decoded is one gap, and the slices after it go on",
          "[certificates_discover]") {
    FakeStore a;
    for (int i = 0; i < 40; ++i)
        a.certs.push_back("cert-" + std::to_string(i));
    a.certs.push_back("poison");
    std::vector<cd::Source> plan = {keyed("win:A", "machine", a), keyed("win:B", "machine", a)};
    const std::string poison_id = sc::object_id(bytes_of("poison"));
    const auto req = request_of();
    // small slices, so the cursor passes the poisoned object: a replay must not meet it again
    auto env = env_for(req, &plan, 24u << 10, 8u << 10);
    env.decode = [&](sc::Kind, std::span<const unsigned char> bytes, std::optional<std::int64_t> as_of, sc::Budget& dbudget) {
        if (std::string(bytes.begin(), bytes.end()) == "poison")
            throw std::runtime_error("a decoder fault on one object");
        return fake_decode(sc::Kind::x509, bytes, as_of, dbudget);
    };
    const auto answers = run_all(env, {}, 200);
    REQUIRE(answers.size() < 200); // finished: no slice repeated for ever
    std::set<std::string> ids;
    std::map<std::string, std::set<std::string>> states; // every coverage row a source had, over the slices
    for (const auto& ans : answers) {
        CHECK(ans.result.exit_code == 0);
        for (const auto& r : ans.rows) {
            const auto c = col(r);
            if (r.starts_with("cert|") && c[1].size() == 64)
                ids.insert(c[1]);
            if (r.starts_with("coverage|"))
                states[c[1]].insert(c[3] + "/" + c[4]);
        }
    }
    CHECK(ids.size() == 40);               // every other object of both sources, once each
    CHECK(ids.count(poison_id) == 0);       // the poisoned one is in no row
    // each source reports it, and the trailer never claims the sweep complete
    CHECK(states["win:A"].count("partial/read_failed") == 1);
    CHECK(states["win:B"].count("partial/read_failed") == 1);
    CHECK(answers.back().trailer().contains("|coverage=partial|"));
    CHECK(answers.back().trailer().starts_with("discover|ok|-|seq="));
}

TEST_CASE("discover slices: a stop that lands inside one object's decode leaves it with no row, and the next slice decodes it",
          "[certificates_discover][budget]") {
    FakeStore a;
    for (int i = 0; i < 5; ++i)
        a.certs.push_back("cert-" + std::to_string(i));
    std::vector<cd::Source> plan = {keyed("win:A", "machine", a)};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    bool stop = false;
    env.stop = [&] { return stop; };
    int decodes = 0;
    std::string cut_object; // the store lists by identity, so the third decode is whichever object that is
    env.decode = [&](sc::Kind, std::span<const unsigned char> bytes, std::optional<std::int64_t> as_of, sc::Budget& dbudget) {
        if (++decodes == 3) {
            cut_object.assign(bytes.begin(), bytes.end());
            stop = true;         // the action's stop lands while this object is decoded
            (void)dbudget.step(); // and the decoder's first nested read sees it
        }
        return fake_decode(sc::Kind::x509, bytes, as_of, dbudget);
    };
    const Answer one = run(env, req);
    std::set<std::string> ids;
    for (const auto& r : one.rows)
        if (r.starts_with("cert|") && col(r)[1].size() == 64)
            ids.insert(col(r)[1]);
    CHECK(ids.size() == 2); // the objects before the cut object only
    CHECK(ids.count(sc::object_id(bytes_of(cut_object))) == 0);
    REQUIRE_FALSE(one.cursor().empty()); // the cut object is read again from the cursor
    stop = false;
    const Answer two = run(env, request_of({{"cursor", one.cursor()}}));
    for (const auto& r : two.rows)
        if (r.starts_with("cert|") && col(r)[1].size() == 64)
            ids.insert(col(r)[1]);
    CHECK(ids.size() == 5); // every object once, the cut one included
    CHECK(ids.count(sc::object_id(bytes_of(cut_object))) == 1);
    CHECK(two.cursor().empty());
    CHECK(decodes == 3 + 3); // the third object decoded again with the two after it
}

TEST_CASE("discover slices: a decode the budget refuses for a cap is the source's partial with the budget's reason, not a malformed object",
          "[certificates_discover][budget]") {
    FakeStore a;
    for (int i = 0; i < 4; ++i)
        a.certs.push_back("cert-" + std::to_string(i));
    std::vector<cd::Source> plan = {keyed("win:A", "machine", a)};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    env.decode = [&](sc::Kind, std::span<const unsigned char> bytes, std::optional<std::int64_t> as_of, sc::Budget& dbudget) {
        if (std::string(bytes.begin(), bytes.end()) == "cert-1")
            (void)dbudget.admit_object(~std::uint64_t{0}); // a byte cap: the one object is over it
        return fake_decode(sc::Kind::x509, bytes, as_of, dbudget);
    };
    const auto answers = run_all(env, {}, 50);
    std::set<std::string> ids;
    std::set<std::string> states;
    for (const auto& ans : answers)
        for (const auto& r : ans.rows) {
            if (r.starts_with("cert|") && col(r)[1].size() == 64)
                ids.insert(col(r)[1]);
            if (r.starts_with("coverage|"))
                states.insert(col(r)[3] + "/" + col(r)[4]);
        }
    CHECK(ids.size() == 3);
    CHECK(ids.count(sc::object_id(bytes_of("cert-1"))) == 0);
    CHECK(states.count("partial/resource_exhausted") == 1);
    CHECK(states.count("partial/read_failed") == 0);
    CHECK(answers.back().trailer().contains("|coverage=partial|"));
}

TEST_CASE("discover slices: a property over its bound makes the source partial, whichever shell produced it",
          "[certificates_discover]") {
    cd::Source src;
    src.id = "fake:props";
    src.kind = "machine";
    src.read = [](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        for (const char* name : {"plain", "over"}) {
            cd::Item item;
            item.bytes.assign(bytes_of(name));
            item.der_len = item.bytes.size();
            item.id = sc::object_id(item.bytes);
            item.occ.source_kind = "machine";
            item.occ.source_id = "fake:props";
            item.occ.store_id = "Fake\\Props";
            item.occ.store_or_path = "Fake\\Props";
            item.occ.discriminator = name;
            item.occ.props.push_back({"win.friendly_name", sc::FieldType::text, "x", 1, false});
            if (std::string(name) == "over")
                item.occ.props.push_back({"win.prop.77", sc::FieldType::bytes, {}, 70000, true});
            c.items.push_back(std::move(item));
        }
        return c;
    };
    std::vector<cd::Source> plan = {src};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    const Answer a = run(env, req);
    CHECK(a.count("cert") == 2);
    CHECK(a.trailer().contains("|coverage=partial|"));
    bool reported = false;
    for (const auto& r : a.rows)
        if (r.starts_with("coverage|")) {
            const auto c = col(r);
            reported = c[3] == "partial" && c[4] == "prop_over_bound" && c[5] == "objects=2";
        }
    CHECK(reported);
    // the same source without the over-bound property stays complete
    cd::Source clean = src;
    clean.read = [](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        cd::Item item;
        item.bytes.assign(bytes_of("plain"));
        item.der_len = item.bytes.size();
        item.id = sc::object_id(item.bytes);
        item.occ.source_kind = "machine";
        item.occ.source_id = "fake:props";
        item.occ.store_id = "Fake\\Props";
        item.occ.store_or_path = "Fake\\Props";
        c.items.push_back(std::move(item));
        return c;
    };
    std::vector<cd::Source> clean_plan = {clean};
    const Answer b = run(env_for(req, &clean_plan), req);
    CHECK(b.trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("discover slices: an object whose decode failed is delivered under a filter on its decoded fields",
          "[certificates_discover]") {
    FakeStore a;
    a.certs = {"readable", "unreadable"};
    std::vector<cd::Source> plan = {keyed("win:A", "machine", a)};
    const auto req = request_of({{"subject", "readable"}});
    auto env = env_for(req, &plan);
    env.decode = [](sc::Kind, std::span<const unsigned char> bytes, std::optional<std::int64_t> as_of, sc::Budget& dbudget) {
        auto rec = fake_decode(sc::Kind::x509, bytes, as_of, dbudget);
        if (std::string(bytes.begin(), bytes.end()) == "unreadable") { // walks as a certificate, libcrypto rejects it
            rec.decode = sc::DecodeStatus::failed;
            rec.fields.clear();
        }
        return rec;
    };
    const Answer ans = run(env, req);
    // `subject=readable` matches the readable one by its field; the unreadable one has no fields to judge, so it is
    // delivered with its decode status rather than silently filtered out
    CHECK(ans.count("cert") == 2);
    bool failed_row = false;
    for (const auto& r : ans.rows)
        if (r.starts_with("cert|") && col(r).size() > 3 && col(r)[3] == "failed")
            failed_row = true;
    CHECK(failed_row);
}

TEST_CASE("discover slices: a deadline ends the slice between two objects with a cursor, and a slice with no time reads nothing new",
          "[certificates_discover]") {
    FakeStore a;
    for (int i = 0; i < 50; ++i)
        a.certs.push_back("cert-" + std::to_string(i));
    std::vector<cd::Source> plan = {keyed("win:A", "machine", a)};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    int budget = 10;
    env.stop = [&] { return budget-- <= 0; };
    const Answer one = run(env, req);
    CHECK(one.count("cert") < 50);
    REQUIRE_FALSE(one.cursor().empty());
    env.stop = {};
    // the rest, from the cursor, with every identity once overall
    std::set<std::string> ids;
    for (const auto& r : one.rows)
        if (r.starts_with("cert|"))
            ids.insert(col(r)[1]);
    const Answer two = run(env, request_of({{"cursor", one.cursor()}}));
    for (const auto& r : two.rows)
        if (r.starts_with("cert|"))
            ids.insert(col(r)[1]);
    CHECK(ids.size() == 50);
    CHECK(two.cursor().empty());
}

TEST_CASE("discover slices: coverage reasons are the closed table, and a reader that throws ends the slice as an internal error",
          "[certificates_discover]") {
    for (const auto r : {"absent", "permission_denied", "root_is_link", "profile_hive_not_loaded", "hku_list_incomplete", "needs_user_session",
                         "user_stores_absent", "store_changed_during_read", "duplicate_run_over_page", "over_object_bound", "deadline_exceeded",
                         "resource_exhausted", "abandoned_call_pending", "call_in_progress", "owner_or_link_refused", ""})
        CHECK(cd::known_reason(r));
    CHECK_FALSE(cd::known_reason("because"));
    CHECK(sc::kReasons.size() == 75);
    CHECK(cd::known_reason("file_busy"));
    for (const auto s : {"complete", "partial", "inaccessible", "unsupported", "not_attempted"})
        CHECK(std::ranges::find(cd::kCoverageStates, std::string_view(s)) != cd::kCoverageStates.end());

    cd::Source thrower;
    thrower.id = "fake:throw";
    thrower.kind = "machine";
    thrower.read = [](const std::string&, std::size_t, std::size_t) -> cd::Chunk { throw std::runtime_error("boom"); };
    std::vector<cd::Source> plan = {thrower};
    const auto req = request_of();
    const auto a = run(env_for(req, &plan), req);
    CHECK(a.trailer().starts_with("discover|internal_error|slice_failed|"));
    CHECK(a.result.exit_code == 0);
}

// ---- the wipe of every exit that drops bytes (#9677) ----

namespace {

/// An item of fake bytes in a block of its own; `blocks` takes the address of the block the item owns.
cd::Item wiped_item(const std::string& text, std::vector<const void*>& blocks) {
    cd::Item item;
    item.id = sc::object_id(bytes_of(text));
    item.bytes.assign(bytes_of(text));
    item.der_len = item.bytes.size();
    item.occ.source_kind = "machine";
    item.occ.source_id = "fake:wipe";
    item.occ.store_or_path = "fake";
    item.occ.discriminator = "0";
    blocks.push_back(item.bytes.data());
    return item;
}

/// A source that answers one chunk of `count` items.
cd::Source wiped_source(std::size_t count, std::vector<const void*>& blocks) {
    cd::Source src;
    src.id = "fake:wipe";
    src.kind = "machine";
    src.read = [count, &blocks](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        for (std::size_t i = 0; i < count; ++i)
            c.items.push_back(wiped_item("wipe-item-" + std::to_string(i), blocks));
        return c;
    };
    return src;
}

/// A file leg over one file of `text`: the listing, the read and the clock are injected, nothing touches the OS.
cd::FileLeg one_file_leg(const std::string& text) {
    cd::FileLeg leg;
    leg.fs.list = [](const std::string&, std::size_t) {
        cd::fsw::ListResult r;
        cd::fsw::DirEntry e;
        e.name = "one.pem";
        e.type = cd::fsw::DirEntry::Type::file;
        r.entries.push_back(std::move(e));
        return r;
    };
    leg.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
    leg.read_chunk = [text](const std::string&, std::uint64_t, std::size_t) {
        cd::rd::Chunk c;
        c.status = cd::rd::ReadStatus::ok;
        c.bytes = yuzu::shared::SecretBytes(std::string_view(text));
        c.eof = true;
        c.stamp.size = text.size();
        return c;
    };
    leg.fs.now = [] { return std::chrono::steady_clock::now(); };
    return leg;
}

/// A root whose parser hands back one object of `der_size` bytes (and `gap`, when set) and records the address of the block
/// that object owns in `der_block`.
cd::FileRoot one_object_root(std::size_t der_size, std::optional<cd::SourceStatus> gap, const void*& der_block) {
    return cd::FileRoot{"test:/certs", "trust", "/certs", "/certs",
                        [der_size, gap, &der_block](const std::string&, std::string_view, yuzu::shared::cert::Budget&) {
                            cd::ParsedFile parsed;
                            cd::FileObject o;
                            const std::vector<unsigned char> der(der_size, 0x5a);
                            o.der.assign(der);
                            der_block = o.der.data();
                            parsed.objects.push_back(std::move(o));
                            if (gap)
                                parsed.gaps.push_back(*gap);
                            return parsed;
                        }};
}

} // namespace

TEST_CASE("discover slices: a stop that ends the slice before the later items leaves every item block wiped",
          "[certificates_discover][wipe]") {
    const yuzu::test::WipeProbe probe;
    std::vector<const void*> blocks;
    std::vector<cd::Source> plan = {wiped_source(3, blocks)};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    int asked = 0;
    env.stop = [&] { return ++asked >= 3; }; // before the read, before item 0: no; before item 1: yes
    const Answer a = run(env, req);
    REQUIRE(blocks.size() == 3);
    CHECK(a.count("cert") == 1); // item 0 was delivered, items 1 and 2 never reached the decoder
    CHECK_FALSE(a.cursor().empty());
    CHECK(yuzu::test::WipeProbe::count() >= blocks.size());
    for (std::size_t i = 0; i < blocks.size(); ++i)
        CHECK(yuzu::test::WipeProbe::wiped_once(blocks[i], bytes_of("wipe-item-" + std::to_string(i)).size()));
    CHECK(yuzu::test::WipeProbe::every_record_zero());
}

TEST_CASE("discover slices: an item whose sink throws mid-slice leaves every item block wiped", "[certificates_discover][wipe]") {
    const yuzu::test::WipeProbe probe;
    std::vector<const void*> blocks;
    std::vector<cd::Source> plan = {wiped_source(3, blocks)};
    const auto req = request_of();
    const auto env = env_for(req, &plan);
    int calls = 0;
    try {
        (void)cd::run_slice(env, [&](std::string_view) {
            if (++calls == 2) // the second row of the slice: inside the first object's group
                throw std::runtime_error("sink");
        });
    } catch (...) { // what the driver does with a sink that throws is not this case's claim: the blocks are
    }
    CHECK(calls >= 2);
    REQUIRE(blocks.size() == 3);
    CHECK(yuzu::test::WipeProbe::count() >= blocks.size());
    for (std::size_t i = 0; i < blocks.size(); ++i)
        CHECK(yuzu::test::WipeProbe::wiped_once(blocks[i], bytes_of("wipe-item-" + std::to_string(i)).size()));
    CHECK(yuzu::test::WipeProbe::every_record_zero());
}

TEST_CASE("discover file source: an object over the ceiling is reported with no bytes and its DER block is wiped",
          "[certificates_discover][wipe]") {
    const yuzu::test::WipeProbe probe;
    const void* der_block = nullptr;
    const std::size_t over = sc::kMaxPiecedObjectBytes + 1;
    const cd::FileRoot root = one_object_root(over, std::nullopt, der_block);
    const cd::Chunk chunk = cd::file_reader(root, one_file_leg("not read by the fake parser"))("", 256, 1u << 24);
    REQUIRE(chunk.items.size() == 1);
    CHECK(chunk.items[0].over_object_bound);
    CHECK(chunk.items[0].der_len == over);
    CHECK(chunk.items[0].bytes.empty()); // an over-bound object's bytes are never handed on
    REQUIRE(der_block != nullptr);
    CHECK(yuzu::test::WipeProbe::wiped_once(der_block, over));
    CHECK(yuzu::test::WipeProbe::every_record_zero());
}

TEST_CASE("discover file source: an object over 4 MiB whose opening is not a certificate gives no item and its blocks are wiped",
          "[certificates_discover][wipe][pieces]") {
    const yuzu::test::WipeProbe probe;
    const void* der_block = nullptr;
    const std::size_t over = sc::kMaxObjectBytes + 1;
    const cd::FileRoot root = one_object_root(over, std::nullopt, der_block);
    const cd::Chunk chunk = cd::file_reader(root, one_file_leg("not read by the fake parser"))("", 256, 1u << 24);
    CHECK(chunk.items.empty()); // the admission refused it: nothing of it leaves
    REQUIRE(chunk.gaps.size() == 1);
    CHECK(chunk.gaps[0].reason == "unreadable_file");
    REQUIRE(der_block != nullptr);
    CHECK(yuzu::test::WipeProbe::wiped_once(der_block, over));
    CHECK(yuzu::test::WipeProbe::every_record_zero());
}

TEST_CASE("discover file source: a read the stop cut, whose parse answers deadline_exceeded, drops the parsed objects wiped",
          "[certificates_discover][wipe]") {
    const yuzu::test::WipeProbe probe;
    const void* der_block = nullptr;
    const cd::FileRoot root = one_object_root(64, cd::SourceStatus{cd::CoverageState::partial, "deadline_exceeded"}, der_block);
    const cd::Chunk chunk = cd::file_reader(root, one_file_leg("not read by the fake parser"))("", 256, 1u << 24);
    CHECK(chunk.interrupted); // the retry: nothing from this read is kept
    CHECK_FALSE(chunk.finished);
    CHECK(chunk.items.empty());
    REQUIRE(der_block != nullptr);
    CHECK(yuzu::test::WipeProbe::wiped_once(der_block, 64));
    CHECK(yuzu::test::WipeProbe::every_record_zero());
}

namespace {

/// A file leg over `names`, and a root whose parser finds an object only in `b.pem`. A read of `b.pem` answers a first chunk,
/// raises `stop_up` and says the file goes on: the slice's time ends while it is read.
struct CutRig {
    std::vector<std::string> names;
    bool stop_up = false;
    bool throwing_stop = false;
    bool b_cut = true; ///< `b.pem` is the file the stop cuts
    bool load_cut = false; ///< the device's load makes the cut: the leg reads as yielding from then on
    bool yield_up = false;
    bool a_delivers = false; ///< `a.pem` holds an object too: a read of it delivers before `b.pem` is reached
    std::function<void()> pace; ///< when set, the leg is paced by it

    [[nodiscard]] cd::FileRoot root() const {
        return cd::FileRoot{"test:/certs", "trust", "/certs", "/certs",
                            [a = a_delivers](const std::string& name, std::string_view, yuzu::shared::cert::Budget&) {
                                cd::ParsedFile parsed;
                                if (name == "b.pem" || (a && name == "a.pem")) {
                                    cd::FileObject o;
                                    const std::vector<unsigned char> der(8, 0x5a);
                                    o.der.assign(der);
                                    parsed.objects.push_back(std::move(o));
                                }
                                return parsed;
                            }};
    }

    [[nodiscard]] cd::FileLeg leg() {
        cd::FileLeg l;
        l.fs.list = [this](const std::string&, std::size_t) {
            cd::fsw::ListResult r;
            for (const std::string& name : names) {
                cd::fsw::DirEntry e;
                e.name = name;
                e.type = cd::fsw::DirEntry::Type::file;
                r.entries.push_back(std::move(e));
            }
            return r;
        };
        l.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
        l.read_chunk = [this](const std::string& path, std::uint64_t, std::size_t) {
            cd::rd::Chunk c;
            c.status = cd::rd::ReadStatus::ok;
            c.bytes = yuzu::shared::SecretBytes(std::string_view("0123456789"));
            c.stamp.size = 1024;
            c.eof = !(b_cut && path.ends_with("/b.pem"));
            if (!c.eof) {
                stop_up = true; // the slice's time ends while this file is read
                yield_up = load_cut;
            }
            return c;
        };
        l.yielding = [this] { return yield_up; };
        l.fs.now = [] { return std::chrono::steady_clock::now(); };
        l.stop = [this] {
            if (throwing_stop)
                throw std::runtime_error("stop hook");
            return stop_up;
        };
        return l;
    }

    /// One slice's read from `position`, with the stop down at its start.
    cd::Chunk slice(const std::string& position) {
        stop_up = false;
        yield_up = false;
        return cd::file_reader(root(), pace ? cd::paced(leg(), pace, {}) : leg())(position, 256, 1u << 24);
    }
};

[[nodiscard]] std::uint32_t tries_at(const cd::Chunk& chunk) {
    const auto pos = cd::detail::decode_file_pos(chunk.end_position);
    REQUIRE(pos.has_value());
    return pos->tries;
}

} // namespace

TEST_CASE("discover file source: a file cut as the slice's first read spends a try, and the third cut consumes it",
          "[certificates_discover]") {
    CutRig rig;
    rig.names = {"b.pem"};
    std::string position;
    for (std::uint32_t expected = 1; expected < cd::kMaxReadTries; ++expected) {
        const cd::Chunk cut = rig.slice(position);
        CHECK(cut.interrupted);
        CHECK(cut.gaps.empty());
        CHECK(tries_at(cut) == expected);
        position = cut.end_position;
    }
    const cd::Chunk third = rig.slice(position);
    REQUIRE(third.gaps.size() == 1);
    CHECK(third.gaps[0].reason == "deadline_exceeded");
}

TEST_CASE("discover file source: a file cut after another file of the slice was read spends no try, and the position moves past "
          "the file read",
          "[certificates_discover]") {
    CutRig rig;
    rig.names = {"a.pem", "b.pem"};
    for (std::uint32_t slice = 0; slice < 2 * cd::kMaxReadTries; ++slice) { // fails without the fix: the third cut is a gap
        const cd::Chunk cut = rig.slice("");
        CHECK(cut.interrupted);
        CHECK_FALSE(cut.finished);
        CHECK(cut.gaps.empty());
        CHECK(cut.items.empty());
        CHECK(tries_at(cut) == 0);
        const auto pos = cd::detail::decode_file_pos(cut.end_position);
        REQUIRE(pos.has_value());
        CHECK(pos->passed == 1); // a.pem is not read again: b.pem is the first read of the next slice
    }
    rig.b_cut = false; // the next slice has the time: the file is read whole
    const cd::Chunk whole = rig.slice("");
    CHECK(whole.items.size() == 1);
    CHECK(whole.gaps.empty());
}

namespace {

/// The tries the file position of an answer's cursor holds.
[[nodiscard]] std::uint32_t cursor_tries(const Answer& answer) {
    const auto cursor = cd::decode_cursor(answer.cursor(), test_key());
    REQUIRE(cursor.has_value());
    const auto pos = cd::detail::decode_file_pos(cursor->position);
    REQUIRE(pos.has_value());
    return pos->tries;
}

} // namespace

TEST_CASE("discover slices: a file cut after a file that delivered in the same slice spends no try, and the third cut at a slice's "
          "start consumes it",
          "[certificates_discover]") {
    CutRig rig;
    rig.names = {"a.pem", "b.pem"};
    rig.a_delivers = true;
    cd::Source files;
    files.id = "test:/certs";
    files.kind = "trust";
    files.read = cd::file_reader(rig.root(), rig.leg());
    std::vector<cd::Source> plan = {files};
    const auto slice = [&](const std::string& cursor) {
        rig.stop_up = false;
        const auto req = cursor.empty() ? request_of() : request_of({{"cursor", cursor}});
        return run(env_for(req, &plan), req);
    };
    const Answer one = slice("");
    REQUIRE_FALSE(one.cursor().empty());
    CHECK(one.count("cert") == 1); // a.pem was delivered, b.pem was cut after it
    CHECK(cursor_tries(one) == 0); // fails without the fix: b.pem's cut is charged
    const Answer two = slice(one.cursor());
    CHECK(cursor_tries(two) == 1); // b.pem is the slice's first read
    const Answer three = slice(two.cursor());
    CHECK(cursor_tries(three) == 2);
    const Answer four = slice(three.cursor());
    CHECK(coverage_by_source(four).at("test:/certs")[2] == "deadline_exceeded"); // the third slice-start cut consumed b.pem
    CHECK(slice(four.cursor()).cursor().empty());
}

TEST_CASE("discover slices: a file cut as the first read of a second source, after the first finished in the slice, spends no try",
          "[certificates_discover]") {
    FakeStore a;
    a.certs = {"a-1", "a-2", "a-3"};
    CutRig rig;
    rig.names = {"b.pem"};
    cd::Source files;
    files.id = "win:F";
    files.kind = "machine";
    files.read = cd::file_reader(rig.root(), rig.leg());
    std::vector<cd::Source> plan = {keyed("win:A", "machine", a), files};
    const auto slice = [&](const std::string& cursor) {
        rig.stop_up = false;
        const auto req = cursor.empty() ? request_of() : request_of({{"cursor", cursor}});
        return run(env_for(req, &plan), req);
    };
    const Answer one = slice("");
    REQUIRE_FALSE(one.cursor().empty());
    CHECK(coverage_by_source(one).at("win:A")[2] == "-");
    CHECK(cd::decode_cursor(one.cursor(), test_key())->key == "win:F");
    CHECK(cursor_tries(one) == 0); // fails without the fix: win:A was read first and the cut is charged
    const Answer two = slice(one.cursor());
    CHECK(cursor_tries(two) == 1); // the slice's first read: it spends a try
}

TEST_CASE("discover file source: a stop hook that throws every call skips no directory and spends no try",
          "[certificates_discover]") {
    CutRig rig;
    rig.names = {"b.pem"};
    rig.throwing_stop = true;
    std::string position;
    for (std::uint32_t slice = 0; slice < 2 * cd::kMaxReadTries; ++slice) { // fails without the fix: the third throw gives the root up
        const cd::Chunk threw = rig.slice(position);
        CHECK(threw.interrupted);
        CHECK_FALSE(threw.finished);
        CHECK(threw.gaps.empty());
        CHECK(threw.items.empty());
        CHECK(tries_at(threw) == 0);
        position = threw.end_position;
    }
    CHECK(position.empty()); // every slice began where the first did
}

TEST_CASE("discover file source: a read the device's load cut as the slice's first read spends no try", "[certificates_discover]") {
    CutRig rig;
    rig.names = {"b.pem"};
    rig.load_cut = true;
    std::string position;
    for (std::uint32_t slice = 0; slice < 2 * cd::kMaxReadTries; ++slice) { // fails without the fix: the third cut is a gap
        const cd::Chunk cut = rig.slice(position);
        CHECK(cut.interrupted);
        CHECK(cut.gaps.empty());
        CHECK(tries_at(cut) == 0);
        position = cut.end_position;
    }
}

TEST_CASE("discover file source: a pace hook that threw reads as the device's load, and spends no try", "[certificates_discover]") {
    CutRig rig;
    rig.names = {"b.pem"};
    rig.pace = [] { throw std::runtime_error("pace hook"); };
    std::string position;
    for (std::uint32_t slice = 0; slice < 2 * cd::kMaxReadTries; ++slice) { // fails without the fix: the third throw gives the root up
        const cd::Chunk cut = rig.slice(position);
        CHECK(cut.interrupted);
        CHECK_FALSE(cut.finished);
        CHECK(cut.gaps.empty());
        CHECK(tries_at(cut) == 0);
        position = cut.end_position;
    }
}

TEST_CASE("discover file source: the action's stop, answering true on any one call of a scan root, loses no file and ends no source "
          "in no_progress",
          "[certificates_discover]") {
    const std::vector<std::string> names = {"a.pem", "b.pem", "c.pem", "d.pem", "e.pem"};
    std::size_t asked = 0; // the stop calls of one run, the driver's and the walker's alike
    std::size_t answer_true_at = 0;
    const auto stop = [&] { return ++asked == answer_true_at; };
    cd::FileLeg leg;
    leg.fs.list = [&names](const std::string&, std::size_t) {
        cd::fsw::ListResult r;
        for (const std::string& name : names) {
            cd::fsw::DirEntry e;
            e.name = name;
            e.type = cd::fsw::DirEntry::Type::file;
            r.entries.push_back(std::move(e));
        }
        return r;
    };
    leg.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
    leg.read_chunk = [](const std::string&, std::uint64_t, std::size_t) {
        cd::rd::Chunk c;
        c.status = cd::rd::ReadStatus::ok;
        c.bytes = yuzu::shared::SecretBytes(std::string_view("one file"));
        c.stamp.size = 8;
        c.eof = true;
        return c;
    };
    leg.fs.now = [] { return std::chrono::steady_clock::now(); };
    leg.stop = stop;
    const cd::FileRoot root{"test:/certs", "trust", "/certs", "/certs",
                            [](const std::string& name, std::string_view, yuzu::shared::cert::Budget&) {
                                cd::ParsedFile parsed; // one object per file, told apart by the file's name
                                cd::FileObject o;
                                o.der.assign(std::vector<unsigned char>(name.begin(), name.end()));
                                parsed.objects.push_back(std::move(o));
                                return parsed;
                            }};
    cd::Source src;
    src.id = "test:/certs";
    src.kind = "trust";
    src.read = cd::file_reader(root, leg);
    std::vector<cd::Source> plan = {src};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    env.stop = stop;
    std::set<std::string> wanted;
    for (const std::string& name : names)
        wanted.insert(sc::object_id({reinterpret_cast<const unsigned char*>(name.data()), name.size()}));

    std::size_t k = 1;
    for (; k < 200; ++k) { // fails when a stop at any call turns a cut read into a gap or ends the source
        asked = 0;
        answer_true_at = k;
        const auto slices = run_all(env);
        std::multiset<std::string> delivered;
        for (const Answer& a : slices)
            for (const std::string& row : a.rows) {
                CHECK(row.find("no_progress") == std::string::npos);
                CHECK(row.find("deadline_exceeded") == std::string::npos);
                if (row.starts_with("cert|"))
                    delivered.insert(col(row)[1]);
            }
        INFO("the stop answered true on call " << k);
        CHECK(delivered.size() == wanted.size()); // every file's object, once
        CHECK(std::set<std::string>(delivered.begin(), delivered.end()) == wanted);
        CHECK(slices.size() <= 3);
        CHECK(slices.back().cursor().empty());
        CHECK(slices.back().trailer().find("coverage=complete") != std::string::npos);
        if (asked < k) // the stop was never asked k times: the sweep has covered every call the run makes
            break;
    }
    CHECK(k > names.size()); // the run asks the stop more than once per file
}

// ---- stages, the cursor shape and the busy hook ----

namespace {

std::vector<cd::Source> one_source(const std::string& id, const std::string& kind, FakeStore& store) {
    return {keyed(id, kind, store)};
}

FakeStore store_of(const std::string& tag, int n) {
    FakeStore s;
    for (int i = 0; i < n; ++i)
        s.certs.push_back(tag + "-cert-" + std::to_string(i));
    return s;
}

std::vector<std::string> coverage_ids(const Answer& a) {
    std::vector<std::string> ids;
    for (const auto& r : a.rows)
        if (r.starts_with("coverage|"))
            ids.push_back(col(r)[1]);
    return ids;
}

} // namespace

TEST_CASE("discover slices: a source the cursor stands in leaving the plan ends with its own plan_changed row, the run reads on at the "
          "next key, and a replay gives the same rows",
          "[certificates_discover]") {
    FakeStore a = store_of("a", 3), b = store_of("b", 3), c = store_of("c", 400), d = store_of("d", 5), e = store_of("e", 5);
    std::vector<cd::Source> settled = {keyed("win:A", "machine", a), keyed("win:B", "machine", b), keyed("win:C", "machine", c),
                                       keyed("win:D", "machine", d), keyed("win:E", "machine", e)};
    // a logoff took the source being read and the two before it
    std::vector<cd::Source> logged_off = {keyed("win:D", "machine", d), keyed("win:E", "machine", e)};
    const auto env = [](const cd::Request& r, std::vector<cd::Source>* plan) { return env_for(r, plan, 96u << 10, 24u << 10); };
    const auto req = request_of();
    const Answer first = run(env(req, &settled), req);
    REQUIRE_FALSE(first.cursor().empty());
    REQUIRE(cd::decode_cursor(first.cursor(), test_key()).has_value());
    CHECK(cd::decode_cursor(first.cursor(), test_key())->key == "win:C"); // inside C, with A and B done

    const auto next = request_of({{"cursor", first.cursor()}});
    d.page_calls = e.page_calls = 0;
    const Answer after = run(env(next, &logged_off), next);
    CHECK(after.result.exit_code == 0);
    // the sources before C changed too (A and B went with it): that is one row of its own, ahead of C's
    CHECK(coverage_ids(after) == std::vector<std::string>{"plan", "win:C", "win:D", "win:E"});
    const auto cov = coverage_by_source(after);
    CHECK(cov.at("plan")[0] == "plan");
    CHECK(cov.at("plan")[1] == "partial");
    CHECK(cov.at("plan")[2] == "plan_changed");
    CHECK(cov.at("plan")[3] == "objects=0");
    CHECK(cov.at("win:C")[0] == "machine");
    CHECK(cov.at("win:C")[1] == "partial");
    CHECK(cov.at("win:C")[2] == "plan_changed");
    CHECK(cov.at("win:C")[3] == "objects=0");
    CHECK(cov.at("win:D")[1] == "complete");
    CHECK(cov.at("win:E")[1] == "complete");
    CHECK(after.count("cert") == 10); // D and E whole, none read twice
    CHECK(after.cursor().empty());
    CHECK(after.result.slice_gap);
    CHECK(after.trailer().ends_with("|coverage=partial|gaps=2|not_attempted=0")); // the vanished source and the plan, once each

    // the same cursor over the same plan answers the same rows and counts
    CHECK(run(env(next, &logged_off), next).rows == after.rows);

    // nothing left above the vanished key: the row is the stage's last, and the run is not complete
    std::vector<cd::Source> only_below = {keyed("win:A", "machine", a), keyed("win:B", "machine", b)};
    const Answer ended = run(env(next, &only_below), next);
    CHECK(coverage_ids(ended) == std::vector<std::string>{"win:C"});
    CHECK(ended.cursor().empty());
    CHECK(ended.trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
}

TEST_CASE("discover slices: a source that left the plan is counted once, however many slices ended in it as a gap",
          "[certificates_discover]") {
    // the first slice ends inside C after C's first item named a gap: C is counted, and the cursor says so
    std::vector<cd::Source> settled = {text_source("win:C", 400, 1000, 0)};
    FakeStore d = store_of("d", 2);
    std::vector<cd::Source> moved_on = {keyed("win:D", "machine", d)};
    const auto env = [](const cd::Request& r, std::vector<cd::Source>* plan) { return env_for(r, plan, 96u << 10, 24u << 10); };
    const auto req = request_of();
    const Answer first = run(env(req, &settled), req);
    REQUIRE_FALSE(first.cursor().empty());
    REQUIRE(cd::decode_cursor(first.cursor(), test_key())->source_counted);
    CHECK(first.trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));

    const auto next = request_of({{"cursor", first.cursor()}});
    const Answer after = run(env(next, &moved_on), next);
    CHECK(coverage_by_source(after).at("win:C")[2] == "plan_changed");
    CHECK(after.trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0")); // not 2: C was already counted
}

TEST_CASE("discover slices: a source missing from a plan whose read did not answer is busy with the cursor given, not a plan change",
          "[certificates_discover]") {
    FakeStore c = store_of("c", 400), d = store_of("d", 5);
    cd::Source missed;
    missed.id = "scan:users";
    missed.kind = "user";
    missed.unanswered = "deadline_exceeded";
    missed.read = [](const std::string&, std::size_t, std::size_t) {
        cd::Chunk ch;
        ch.ok = false;
        ch.failure = {cd::CoverageState::inaccessible, "deadline_exceeded"};
        return ch;
    };
    std::vector<cd::Source> settled = {keyed("win:C", "machine", c), keyed("win:D", "machine", d)};
    std::vector<cd::Source> unanswered = {keyed("win:D", "machine", d), missed}; // C is not in a plan the read did not answer
    std::vector<cd::Source> answered = {keyed("win:D", "machine", d)};           // C is not in a plan every read answered
    const auto env = [](const cd::Request& r, std::vector<cd::Source>* plan) { return env_for(r, plan, 96u << 10, 24u << 10); };
    const auto req = request_of();
    const Answer first = run(env(req, &settled), req);
    REQUIRE_FALSE(first.cursor().empty());
    const auto next = request_of({{"cursor", first.cursor()}});

    d.page_calls = 0;
    const Answer busy = run(env(next, &unanswered), next);
    CHECK(busy.cursor() == first.cursor());
    CHECK(busy.trailer().starts_with("discover|busy|deadline_exceeded|"));
    CHECK(busy.count("coverage") == 0);
    CHECK_FALSE(busy.result.slice_gap);
    CHECK(d.page_calls == 0); // nothing was read

    const Answer changed = run(env(next, &answered), next);
    CHECK(coverage_by_source(changed).at("win:C")[2] == "plan_changed");
    CHECK(changed.trailer().starts_with("discover|ok|"));
    CHECK(d.page_calls > 0);
}

namespace {

/// The slices that follow `cursor` over `plan`, to the end of the run.
std::vector<Answer> finish_over(std::vector<cd::Source>& plan, std::string cursor) {
    std::vector<Answer> out;
    for (int i = 0; !cursor.empty() && i < 200; ++i) {
        const auto req = request_of({{"cursor", cursor}});
        out.push_back(run(env_for(req, &plan, 96u << 10, 24u << 10), req));
        cursor = out.back().cursor();
    }
    return out;
}

/// How many slices wrote a coverage row for `id`, and the certificates they wrote.
std::size_t coverage_rows_of(const std::vector<Answer>& answers, const std::string& id) {
    std::size_t n = 0;
    for (const auto& a : answers)
        n += static_cast<std::size_t>(std::ranges::count(coverage_ids(a), id));
    return n;
}

std::size_t certs_of(const std::vector<Answer>& answers) {
    std::size_t n = 0;
    for (const auto& a : answers)
        n += a.count("cert");
    return n;
}

} // namespace

TEST_CASE("discover slices: a source added below the cursor is reported once, not read, and the run does not end complete",
          "[certificates_discover]") {
    FakeStore a = store_of("a", 3), b = store_of("b", 4), c = store_of("c", 1200), d = store_of("d", 5);
    std::vector<cd::Source> settled = {keyed("win:A", "machine", a), keyed("win:C", "machine", c), keyed("win:D", "machine", d)};
    std::vector<cd::Source> grown = {keyed("win:A", "machine", a), keyed("win:B", "machine", b), keyed("win:C", "machine", c),
                                     keyed("win:D", "machine", d)};
    const auto req = request_of();
    const Answer first = run(env_for(req, &settled, 96u << 10, 24u << 10), req);
    REQUIRE_FALSE(first.cursor().empty());
    REQUIRE(cd::decode_cursor(first.cursor(), test_key())->key == "win:C");

    const auto rest = finish_over(grown, first.cursor());
    REQUIRE(rest.size() > 3); // C alone takes several more slices
    CHECK(coverage_rows_of(rest, "plan") == 1); // the next cursor carries the digest of the grown plan: no later slice counts it again
    CHECK(coverage_rows_of(rest, "win:B") == 0);
    CHECK(b.page_calls == 0); // the new source is reported, not read: a rerun finds it
    CHECK(coverage_by_source(rest.front()).at("plan")[2] == "plan_changed");
    CHECK(rest.back().trailer().starts_with("discover|ok|"));
    CHECK(rest.back().trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0")); // one gap, whatever the slice count
    CHECK(certs_of(rest) > 5); // the rest of C and all of D

    // a replay of the first slice over the grown plan answers the same rows and counts
    const auto again = request_of({{"cursor", first.cursor()}});
    CHECK(run(env_for(again, &grown, 96u << 10, 24u << 10), again).rows == rest.front().rows);
}

TEST_CASE("discover slices: a plan read that did not answer and dropped only a later source is busy, and reads on when the plan is the "
          "cursor's or the read answers",
          "[certificates_discover]") {
    FakeStore c = store_of("c", 400), d = store_of("d", 5);
    cd::Source missed; // sorts after win:D: the cursor's source and every source before it are as they were
    missed.id = "win:users";
    missed.kind = "user";
    missed.unanswered = "deadline_exceeded";
    missed.read = [](const std::string&, std::size_t, std::size_t) {
        cd::Chunk ch;
        ch.ok = false;
        ch.failure = {cd::CoverageState::inaccessible, "deadline_exceeded"};
        return ch;
    };
    std::vector<cd::Source> settled = {keyed("win:C", "machine", c), keyed("win:D", "machine", d)};
    std::vector<cd::Source> unanswered = {keyed("win:C", "machine", c), missed}; // D is not in a plan the read did not answer
    const auto req = request_of();
    const auto env = [](const cd::Request& r, std::vector<cd::Source>* plan) { return env_for(r, plan, 96u << 10, 24u << 10); };

    // issued over the settled plan, resumed over the plan that read did not answer: nothing is read, the cursor comes back
    const Answer first = run(env(req, &settled), req);
    REQUIRE_FALSE(first.cursor().empty());
    REQUIRE(cd::decode_cursor(first.cursor(), test_key())->key == "win:C");
    const auto next = request_of({{"cursor", first.cursor()}});
    c.page_calls = 0;
    const Answer busy = run(env(next, &unanswered), next);
    CHECK(busy.cursor() == first.cursor());
    CHECK(busy.trailer().starts_with("discover|busy|deadline_exceeded|"));
    CHECK(busy.count("coverage") == 0);
    CHECK_FALSE(busy.result.slice_gap);
    CHECK(c.page_calls == 0);

    // the same plan at issue and at resume: the read is not asked again, the source is read on
    const Answer same_first = run(env(req, &unanswered), req);
    REQUIRE_FALSE(same_first.cursor().empty());
    const auto same_next = request_of({{"cursor", same_first.cursor()}});
    c.page_calls = 0;
    const Answer same = run(env(same_next, &unanswered), same_next);
    CHECK(same.trailer().starts_with("discover|ok|"));
    CHECK(c.page_calls > 0);

    // issued over the plan that read did not answer, resumed once it answers: D is above the cursor, so it is read
    const auto rest = finish_over(settled, same_first.cursor());
    REQUIRE_FALSE(rest.empty());
    CHECK(coverage_rows_of(rest, "win:D") == 1);
    CHECK(coverage_rows_of(rest, "plan") == 0);
    CHECK(rest.back().trailer().starts_with("discover|ok|"));
}

TEST_CASE("discover slices: a source added above the cursor is read and the run ends complete", "[certificates_discover]") {
    FakeStore a = store_of("a", 3), c = store_of("c", 400), d = store_of("d", 5), e = store_of("e", 6);
    std::vector<cd::Source> settled = {keyed("win:A", "machine", a), keyed("win:C", "machine", c), keyed("win:D", "machine", d)};
    std::vector<cd::Source> grown = {keyed("win:A", "machine", a), keyed("win:C", "machine", c), keyed("win:D", "machine", d),
                                     keyed("win:E", "machine", e)};
    const auto req = request_of();
    const Answer first = run(env_for(req, &settled, 96u << 10, 24u << 10), req);
    REQUIRE_FALSE(first.cursor().empty());

    const auto rest = finish_over(grown, first.cursor());
    CHECK(coverage_rows_of(rest, "plan") == 0);
    CHECK(coverage_rows_of(rest, "win:E") == 1);
    CHECK(e.page_calls > 0);
    CHECK(rest.back().trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("discover slices: a source done before the cursor leaving the plan is one counted plan_changed row", "[certificates_discover]") {
    FakeStore a = store_of("a", 3), b = store_of("b", 3), c = store_of("c", 400);
    std::vector<cd::Source> settled = {keyed("win:A", "machine", a), keyed("win:B", "machine", b), keyed("win:C", "machine", c)};
    std::vector<cd::Source> shrunk = {keyed("win:B", "machine", b), keyed("win:C", "machine", c)}; // A logged off
    const auto req = request_of();
    const Answer first = run(env_for(req, &settled, 96u << 10, 24u << 10), req);
    REQUIRE_FALSE(first.cursor().empty());

    const auto rest = finish_over(shrunk, first.cursor());
    CHECK(coverage_rows_of(rest, "plan") == 1);
    CHECK(coverage_rows_of(rest, "win:B") == 0); // done before the cursor: not read again
    CHECK(rest.back().trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
}

TEST_CASE("discover slices: a source key the plan holds twice resumes in the twin the cursor stood in", "[certificates_discover]") {
    FakeStore a = store_of("a", 3), c1 = store_of("c1", 3), c2 = store_of("c2", 400), d = store_of("d", 5);
    std::vector<cd::Source> twice = {keyed("win:A", "machine", a), keyed("win:C", "machine", c1), keyed("win:C", "machine", c2),
                                     keyed("win:D", "machine", d)};
    const auto req = request_of();
    const Answer first = run(env_for(req, &twice, 96u << 10, 24u << 10), req);
    REQUIRE_FALSE(first.cursor().empty());
    const auto issued = cd::decode_cursor(first.cursor(), test_key());
    REQUIRE(issued);
    REQUIRE(issued->key == "win:C");
    REQUIRE_FALSE(issued->position.empty()); // the first slice ended inside the second C

    const auto rest = finish_over(twice, first.cursor());
    REQUIRE_FALSE(rest.empty());
    CHECK(first.count("cert") + certs_of(rest) == 3 + 3 + 400 + 5); // every certificate once: the first C was not read again
    CHECK(coverage_rows_of(rest, "plan") == 0);
    CHECK(rest.back().trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("discover slices: a cursor no twin's digest names restarts both twins, counted, and the run ends", "[certificates_discover]") {
    FakeStore a = store_of("a", 3), b = store_of("b", 3), c1 = store_of("c1", 400), c2 = store_of("c2", 7), d = store_of("d", 5);
    std::vector<cd::Source> settled = {keyed("win:A", "machine", a), keyed("win:B", "machine", b), keyed("win:C", "machine", c1),
                                       keyed("win:D", "machine", d)};
    std::vector<cd::Source> twice = {keyed("win:A", "machine", a), keyed("win:C", "machine", c1), keyed("win:C", "machine", c2),
                                     keyed("win:D", "machine", d)}; // B left and a second C arrived
    const auto req = request_of();
    const Answer first = run(env_for(req, &settled, 96u << 10, 24u << 10), req);
    REQUIRE_FALSE(first.cursor().empty());
    const auto issued = cd::decode_cursor(first.cursor(), test_key());
    REQUIRE(issued);
    REQUIRE(issued->key == "win:C");
    REQUIRE_FALSE(issued->position.empty());

    const auto rest = finish_over(twice, first.cursor());
    REQUIRE(rest.size() > 2);
    REQUIRE(rest.size() < 60); // a restart that repeated for ever would fill the loop's 200 slices
    CHECK(certs_of(rest) == 400 + 7 + 5); // both C sources from their start, then D: what the first slice read is read again
    CHECK(coverage_rows_of(rest, "plan") == 1);
    CHECK(rest.back().trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
    const auto next = cd::decode_cursor(rest.front().cursor(), test_key());
    REQUIRE(next);
    CHECK(next->generation == issued->generation + 1); // the restart is counted
}

TEST_CASE("discover slices: a restart of both twins reads each from its start, whatever stall count the cursor carried",
          "[certificates_discover]") {
    FakeStore a = store_of("a", 3), b = store_of("b", 3), c1 = store_of("c1", 400), c2 = store_of("c2", 7), d = store_of("d", 5);
    std::vector<cd::Source> settled = {keyed("win:A", "machine", a), keyed("win:B", "machine", b), keyed("win:C", "machine", c1),
                                       keyed("win:D", "machine", d)};
    std::vector<cd::Source> twice = {keyed("win:A", "machine", a), keyed("win:C", "machine", c1), keyed("win:C", "machine", c2),
                                     keyed("win:D", "machine", d)}; // B left and a second C arrived: no twin's digest is the cursor's
    const auto req = request_of();
    const Answer first = run(env_for(req, &settled, 96u << 10, 24u << 10), req);
    REQUIRE_FALSE(first.cursor().empty());
    auto issued = cd::decode_cursor(first.cursor(), test_key());
    REQUIRE(issued);
    REQUIRE(issued->key == "win:C");
    issued->stalls = cd::kMaxSliceStalls; // the stalls were counted in a source id the plan holds twice
    issued->missed = true;

    const auto rest = finish_over(twice, cd::encode_cursor(*issued, test_key()));
    REQUIRE(rest.size() > 2);
    CHECK(certs_of(rest) == 400 + 7 + 5); // fails without the fix: the first twin ends no_progress before it is read
    const auto next = cd::decode_cursor(rest.front().cursor(), test_key());
    REQUIRE(next);
    CHECK(next->stalls == 0);
    CHECK_FALSE(next->missed);
}

TEST_CASE("discover stages: they run in order and a stage's plan is built only when a slice reaches it",
          "[certificates_discover][stages]") {
    const auto req = request_of();
    std::vector<cd::Source> unused;
    // a short first stage and a stage long enough to end a slice inside it
    FakeStore a = store_of("a", 3), b = store_of("b", 200);
    int built[2] = {0, 0};
    auto env = env_for(req, &unused, 64u << 10, 8u << 10);
    env.stages = {{[&] { ++built[0]; return one_source("win:A", "machine", a); }, true},
                  {[&] { ++built[1]; return one_source("win:B", "user", b); }, true}};

    const Answer first = run(env, req);
    CHECK(coverage_ids(first) == std::vector<std::string>{"win:A", "win:B"});
    REQUIRE_FALSE(first.cursor().empty());
    CHECK(built[0] == 1);
    CHECK(built[1] == 1);
    const auto at = cd::decode_cursor(first.cursor(), test_key());
    REQUIRE(at.has_value());
    CHECK(at->stage == 1);
    CHECK(at->plan_set);

    // a slice that ends inside the first stage builds no later plan
    FakeStore big = store_of("big", 200);
    built[0] = built[1] = 0;
    env.stages[0].make_plan = [&] { ++built[0]; return one_source("win:A", "machine", big); };
    const Answer inside = run(env, req);
    REQUIRE_FALSE(inside.cursor().empty());
    CHECK(built[0] == 1);
    CHECK(built[1] == 0);
    CHECK(cd::decode_cursor(inside.cursor(), test_key())->stage == 0);

    // with no stages, the plan list is one bound stage: its answer is the plain one
    auto plain = env_for(req, &unused);
    std::vector<cd::Source> plan = one_source("win:A", "machine", a);
    plain = env_for(req, &plan);
    const Answer whole = run(plain, req);
    CHECK(whole.count("cert") == 3);
    CHECK(whole.cursor().empty());
}

TEST_CASE("discover stages: a finished stage's plan may change, a source that left the current bound stage is reported, an unbound stage restarts",
          "[certificates_discover][stages]") {
    const auto req = request_of();
    std::vector<cd::Source> unused;
    FakeStore a = store_of("a", 3), b = store_of("b", 200), extra = store_of("x", 1);
    int built[2] = {0, 0};
    auto env = env_for(req, &unused, 64u << 10, 8u << 10);
    env.stages = {{[&] { ++built[0]; return one_source("win:A", "machine", a); }, true},
                  {[&] { ++built[1]; return one_source("win:B", "user", b); }, true}};
    const Answer first = run(env, req);
    REQUIRE_FALSE(first.cursor().empty());
    const auto cursor_req = request_of({{"cursor", first.cursor()}});

    // the finished stage is not built again, so its plan changing is never seen
    built[0] = 0;
    auto changed_first = env;
    changed_first.stages[0].make_plan = [&] { ++built[0]; return one_source("win:A-other", "machine", extra); };
    const Answer resumed = run(changed_first, cursor_req);
    CHECK(resumed.result.exit_code == 0);
    CHECK(built[0] == 0);
    CHECK(resumed.trailer().starts_with("discover|ok|"));

    // the source the current bound stage stands in left the plan: it ends with its own row and the stage reads on at the
    // next key (control: unchanged resumes, above)
    auto changed_current = env;
    changed_current.stages[1].make_plan = [&] { return one_source("win:B-other", "user", b); };
    b.page_calls = 0;
    const Answer reported = run(changed_current, cursor_req);
    CHECK(reported.result.exit_code == 0);
    CHECK(reported.result.slice_gap);
    const auto left = coverage_by_source(reported);
    REQUIRE(left.contains("win:B"));
    CHECK(left.at("win:B")[0] == "user");
    CHECK(left.at("win:B")[1] == "partial");
    CHECK(left.at("win:B")[2] == "plan_changed");
    CHECK(left.contains("win:B-other"));
    CHECK(b.page_calls > 0);

    // an unbound stage resumed mid-list restarts at its first source and never answers bad_cursor
    FakeStore u1 = store_of("u1", 2), u2 = store_of("u2", 200), u3 = store_of("u3", 1);
    std::vector<cd::Source> two_sources = {keyed("note:1", "machine", u1), keyed("note:2", "machine", u2)};
    auto unbound = env_for(req, &unused, 64u << 10, 8u << 10);
    unbound.stages = {{[&] { return two_sources; }, false}};
    const Answer mid = run(unbound, req);
    REQUIRE_FALSE(mid.cursor().empty());
    CHECK(cd::decode_cursor(mid.cursor(), test_key())->key == "note:2");
    two_sources.push_back(keyed("note:3", "machine", u3)); // the unbound list changed under the cursor
    const Answer again = run(unbound, request_of({{"cursor", mid.cursor()}}));
    CHECK(again.result.exit_code == 0);
    CHECK(coverage_ids(again).front() == "note:1");

    // a cursor naming a stage past the list is refused before any plan is built
    cd::CursorState past;
    past.query = req.query_hash;
    past.stage = 2;
    built[0] = built[1] = 0;
    const Answer beyond = run(env, request_of({{"cursor", cd::encode_cursor(past, test_key())}}));
    CHECK(beyond.trailer().starts_with("discover|invalid|bad_cursor|"));
    CHECK(built[0] == 0);
    CHECK(built[1] == 0);
}

TEST_CASE("discover stages: a later plan that throws, or a stop between stages, leaves a cursor with no plan set",
          "[certificates_discover][stages]") {
    const auto req = request_of();
    std::vector<cd::Source> unused;
    FakeStore a = store_of("a", 3), b = store_of("b", 2);
    bool b_throws = true;
    int b_built = 0;
    bool a_done = false; // set by the empty A below when its one read finishes: the next stop() is between the stages
    bool park = true;
    auto env = env_for(req, &unused);
    env.stages = {{[&] { return one_source("win:A", "machine", a); }, true},
                  {[&] {
                       ++b_built;
                       if (b_throws)
                           throw std::runtime_error("plan");
                       return one_source("win:B", "user", b);
                   },
                   true}};

    // the plan of stage 2 throws: A's rows are delivered, the cursor stands at stage 2 with no plan set
    const Answer one = run(env, req);
    CHECK(one.count("cert") == 3);
    CHECK(coverage_ids(one) == std::vector<std::string>{"win:A"});
    REQUIRE_FALSE(one.cursor().empty());
    const auto at = cd::decode_cursor(one.cursor(), test_key());
    REQUIRE(at.has_value());
    CHECK(at->stage == 1);
    CHECK_FALSE(at->plan_set);
    CHECK(at->key.empty());
    CHECK(at->position.empty());

    // the same cursor, the plan throws again: the trailer alone, the cursor that was sent is still the one to send
    const auto resume = request_of({{"cursor", one.cursor()}});
    const int a_pages = a.page_calls;
    const Answer two = run(env, resume);
    CHECK(two.trailer().starts_with("discover|internal_error|plan_failed|"));
    CHECK(two.cursor().empty());
    CHECK(two.result.exit_code == 0);

    // the plan builds: the stage runs from its first source, never bad_cursor, and A is not read again
    b_throws = false;
    const Answer three = run(env, resume);
    CHECK(three.result.exit_code == 0);
    CHECK(three.count("cert") == 2);
    CHECK(three.cursor().empty());
    CHECK(a.page_calls == a_pages);

    // a stop between two stages: the cursor stands at the next stage with no plan set, and the next slice resumes it
    env.stages[0].make_plan = [&] {
        cd::Source empty;
        empty.id = "win:A";
        empty.kind = "machine";
        empty.read = [&](const std::string&, std::size_t, std::size_t) {
            a_done = true;
            return cd::Chunk{};
        };
        return std::vector<cd::Source>{empty};
    };
    env.stop = [&] { return park && a_done; };
    b_built = 0;
    const Answer four = run(env, req);
    CHECK(coverage_ids(four) == std::vector<std::string>{"win:A"});
    CHECK(b_built == 0);
    REQUIRE_FALSE(four.cursor().empty());
    CHECK_FALSE(cd::decode_cursor(four.cursor(), test_key())->plan_set);
    park = false;
    const Answer five = run(env, request_of({{"cursor", four.cursor()}}));
    CHECK(five.count("cert") == 2);
    CHECK(five.cursor().empty());
}

TEST_CASE("discover cursor: a stage with no plan set carries no source, digest, position or pending row",
          "[certificates_discover][cursor]") {
    cd::CursorState c;
    c.query = request_of().query_hash;
    c.stage = 3;
    c.plan_set = false;
    c.sequence = 4;
    const auto back = cd::decode_cursor(cd::encode_cursor(c, test_key()), test_key());
    REQUIRE(back.has_value()); // the control: the zero state is accepted
    CHECK(back->stage == 3);
    CHECK_FALSE(back->plan_set);

    const auto refused = [&](auto edit) {
        cd::CursorState bad = c;
        edit(bad);
        CHECK_FALSE(cd::decode_cursor(cd::encode_cursor(bad, test_key()), test_key()).has_value());
    };
    refused([](cd::CursorState& s) { s.done_digest = {1, 0, 0, 0, 0, 0, 0, 0}; });
    refused([](cd::CursorState& s) { s.plan_digest = {0, 0, 0, 0, 0, 0, 0, 1}; });
    refused([](cd::CursorState& s) { s.key = "win:A"; });
    refused([](cd::CursorState& s) { s.kind = "machine"; });
    refused([](cd::CursorState& s) { s.stalls = 1; });
    refused([](cd::CursorState& s) { s.position = "p"; });
    refused([](cd::CursorState& s) { s.pending_occ[3] = 9; });
    refused([](cd::CursorState& s) { s.pending_row = 1; });
    c.plan_set = true; // the same fields are fine for a stage whose plan was set
    c.key = "win:A";
    CHECK(cd::decode_cursor(cd::encode_cursor(c, test_key()), test_key()).has_value());
}

TEST_CASE("discover cursor: a token opens only under the shape that sealed it, and each shape has its own bounds",
          "[certificates_discover][cursor]") {
    const cd::CursorShape other{"yuzu.certificates.other.cursor", 100, 1024};
    cd::CursorState c;
    c.query = request_of().query_hash;
    c.position = std::string(100, 'p');
    const std::string own = cd::encode_cursor(c, test_key(), other);
    REQUIRE_FALSE(own.empty());
    CHECK(cd::decode_cursor(own, test_key(), other).has_value());
    CHECK_FALSE(cd::decode_cursor(own, test_key()).has_value()); // the issuing action is the control, both ways
    const std::string plain = cd::encode_cursor(c, test_key());
    REQUIRE_FALSE(plain.empty());
    CHECK(cd::decode_cursor(plain, test_key()).has_value());
    CHECK_FALSE(cd::decode_cursor(plain, test_key(), other).has_value());

    c.position = std::string(101, 'p'); // one byte over the shape's position bound
    CHECK(cd::encode_cursor(c, test_key(), other).empty());
    CHECK_FALSE(cd::encode_cursor(c, test_key()).empty());
    c.position = std::string(100, 'p');
    CHECK(cd::encode_cursor(c, test_key(), {other.label, 100, own.size() - 1}).empty()); // a token open() would refuse
    CHECK_FALSE(cd::encode_cursor(c, test_key(), {other.label, 100, own.size()}).empty());

    // through the driver: a position over the bound ends the slice as cursor_unavailable, at the bound it is sealed
    for (const std::size_t length : {std::size_t{100}, std::size_t{101}}) {
        cd::Source s;
        s.id = "fake:long";
        s.kind = "machine";
        s.read = [length](const std::string&, std::size_t, std::size_t) {
            cd::Chunk chunk;
            chunk.finished = false;
            chunk.end_position = std::string(length, 'x');
            return chunk;
        };
        std::vector<cd::Source> plan = {s};
        const auto req = request_of();
        auto env = env_for(req, &plan);
        env.cursor = other;
        int calls = 0;
        env.stop = [&calls] { return ++calls > 1; };
        const Answer ans = run(env, req);
        if (length == 100) {
            CHECK_FALSE(ans.cursor().empty());
            INFO(ans.cursor().size() << " " << ans.trailer());
            const auto sealed = cd::decode_cursor(ans.cursor(), test_key(), other);
            REQUIRE(sealed.has_value());
            CHECK(sealed->position == std::string(100, 'x'));
        } else {
            CHECK(ans.cursor().empty());
            CHECK(ans.trailer().starts_with("discover|internal_error|cursor_unavailable|"));
        }
    }
}

TEST_CASE("discover busy hook: asked after the cursor checks and before any plan; no other check follows the plan",
          "[certificates_discover][busy]") {
    const auto req = request_of();
    std::vector<cd::Source> unused;
    FakeStore a = store_of("a", 3);
    int built = 0;
    int asked = 0;
    std::string_view reason = "action_in_progress";
    auto env = env_for(req, &unused);
    env.stages = {{[&] { ++built; return one_source("win:A", "machine", a); }, true}};
    env.busy_reason = [&] {
        ++asked;
        return reason;
    };

    const Answer none = run(env, req);
    CHECK(none.trailer().starts_with("discover|busy|action_in_progress|"));
    CHECK(built == 0);
    CHECK(a.page_calls == 0);
    CHECK(none.cursor().empty());

    // with a cursor the busy answer carries the cursor it was given
    cd::CursorState good;
    good.query = req.query_hash;
    const std::string token = cd::encode_cursor(good, test_key());
    const Answer held = run(env, request_of({{"cursor", token}}));
    CHECK(held.trailer().starts_with("discover|busy|action_in_progress|"));
    CHECK(held.cursor() == token);
    CHECK(built == 0);

    // a refused cursor answers bad_cursor and the hook is never asked
    asked = 0;
    const Answer bad = run(env, request_of({{"cursor", "cd1.garbage.00000000000000000000000000000000"}}));
    CHECK(bad.trailer().starts_with("discover|invalid|bad_cursor|"));
    CHECK(asked == 0);

    // an empty answer (and an empty function) runs the slice
    reason = {};
    const Answer ran = run(env, req);
    CHECK(ran.count("cert") == 3);
    CHECK(built == 1);

    // an empty function is no check at all: the slice runs, and nothing asks the device after the plan is built
    env.busy_reason = {};
    built = 0;
    const Answer unchecked = run(env, req);
    CHECK(unchecked.count("cert") == 3);
    CHECK(built == 1);
}

TEST_CASE("discover slices: an interrupted chunk ends the slice where it says, and a read that moves nowhere is no_progress",
          "[certificates_discover][interrupted]") {
    int reads = 0;
    cd::Source cut;
    cut.id = "fake:cut";
    cut.kind = "machine";
    cut.read = [&reads](const std::string& position, std::size_t, std::size_t) {
        ++reads;
        cd::Chunk c;
        if (position.empty()) {
            c.finished = false;
            c.interrupted = true; // the action's stop cut the read: the next slice starts at p1
            c.end_position = "p1";
        }
        return c;
    };
    std::vector<cd::Source> plan = {cut};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    const Answer one = run(env, req);
    REQUIRE_FALSE(one.cursor().empty());
    CHECK(reads == 1); // the slice ended at the interrupted chunk: no second read
    CHECK(cd::decode_cursor(one.cursor(), test_key())->position == "p1");
    REQUIRE(one.count("coverage") == 1);
    CHECK(col(one.rows[0])[3] == "continuing");
    CHECK(col(one.rows[0])[4] == "-");
    const Answer two = run(env, request_of({{"cursor", one.cursor()}}));
    CHECK(two.cursor().empty());
    CHECK(col(two.rows[0])[3] == "complete");

    // the control: a read that gives nothing and moves nowhere, with no interrupted flag, is partial|no_progress
    cd::Source stuck;
    stuck.id = "fake:stuck";
    stuck.kind = "machine";
    stuck.read = [](const std::string& position, std::size_t, std::size_t) {
        cd::Chunk c;
        c.finished = false;
        c.end_position = position;
        return c;
    };
    std::vector<cd::Source> stuck_plan = {stuck};
    const Answer none = run(env_for(req, &stuck_plan), req);
    CHECK(col(none.rows[0])[3] == "partial");
    CHECK(col(none.rows[0])[4] == "no_progress");
}

namespace {

/// A source whose read the action's stop always cuts where it began, except at the reads named in `moves`: those end at a
/// position of their own. Every read of it is counted in `reads`.
cd::Source cut_source(int& reads, std::set<int> moves = {}) {
    cd::Source src;
    src.id = "fake:cut";
    src.kind = "machine";
    src.read = [&reads, moves = std::move(moves)](const std::string& position, std::size_t, std::size_t) {
        ++reads;
        cd::Chunk c;
        c.finished = false;
        c.interrupted = true;
        c.end_position = moves.contains(reads) ? "moved-" + std::to_string(reads) : position;
        return c;
    };
    return src;
}

} // namespace

TEST_CASE("discover slices: three slices that move nothing end their source on the fourth, and the next source is read",
          "[certificates_discover][interrupted]") {
    int reads = 0;
    FakeStore b = store_of("b", 2);
    std::vector<cd::Source> plan = {cut_source(reads), keyed("fake:next", "machine", b)};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    std::string cursor;
    for (int call = 1; call <= 3; ++call) { // fails without the stall count: the source is cut for ever
        const Answer a = run(env, request_of(cursor.empty() ? std::map<std::string, std::string>{} : std::map<std::string, std::string>{{"cursor", cursor}}));
        cursor = a.cursor();
        REQUIRE_FALSE(cursor.empty());
        CHECK(a.count("cert") == 0);
        CHECK(reads == call);
        CHECK(cd::decode_cursor(cursor, test_key())->key == "fake:cut");
        CHECK(cd::decode_cursor(cursor, test_key())->stalls == call);
    }
    const Answer fourth = run(env, request_of({{"cursor", cursor}}));
    CHECK(reads == 3); // the fourth slice read nothing of it
    CHECK(fourth.count("cert") == 2); // and read the next source
    const auto cov = coverage_by_source(fourth);
    REQUIRE(cov.contains("fake:cut"));
    CHECK(cov.at("fake:cut")[1] == "partial");
    CHECK(cov.at("fake:cut")[2] == "no_progress");
    CHECK(fourth.cursor().empty());
    CHECK(fourth.result.slice_gap);
}

TEST_CASE("discover slices: a slice that moved the position resets the stall count", "[certificates_discover][interrupted]") {
    int reads = 0;
    std::vector<cd::Source> plan = {cut_source(reads, {3})}; // the third read ends at a position of its own
    const auto req = request_of();
    auto env = env_for(req, &plan);
    std::string cursor;
    std::vector<int> stalls;
    for (int call = 1; call <= 6; ++call) {
        const Answer a = run(env, request_of(cursor.empty() ? std::map<std::string, std::string>{} : std::map<std::string, std::string>{{"cursor", cursor}}));
        cursor = a.cursor();
        REQUIRE_FALSE(cursor.empty());
        stalls.push_back(cd::decode_cursor(cursor, test_key())->stalls);
    }
    CHECK(stalls == std::vector<int>{1, 2, 0, 1, 2, 3}); // the moved read is the third
    const Answer last = run(env, request_of({{"cursor", cursor}}));
    CHECK(reads == 6);
    CHECK(coverage_by_source(last).at("fake:cut")[2] == "no_progress");
}

TEST_CASE("discover slices: a slice with no time counts as one that moved nothing", "[certificates_discover][interrupted]") {
    int reads = 0;
    FakeStore b = store_of("b", 1);
    std::vector<cd::Source> plan = {cut_source(reads), keyed("fake:next", "machine", b)};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    env.stop = [] { return true; }; // no slice has any time: nothing is read
    std::string cursor;
    for (int call = 1; call <= 3; ++call) {
        const Answer a = run(env, request_of(cursor.empty() ? std::map<std::string, std::string>{} : std::map<std::string, std::string>{{"cursor", cursor}}));
        cursor = a.cursor();
        REQUIRE_FALSE(cursor.empty());
        CHECK(cd::decode_cursor(cursor, test_key())->stalls == call);
    }
    const Answer fourth = run(env, request_of({{"cursor", cursor}}));
    CHECK(reads == 0);
    const auto cov = coverage_by_source(fourth);
    REQUIRE(cov.contains("fake:cut"));
    CHECK(cov.at("fake:cut")[2] == "no_progress");
    REQUIRE_FALSE(fourth.cursor().empty()); // still no time: the cursor stands in the next source, with nothing counted
    const auto stands = cd::decode_cursor(fourth.cursor(), test_key());
    CHECK(stands->key == "fake:next");
    CHECK(stands->stalls == 0);
}

namespace {

/// A source the device's load cuts at position `x` while `load` is up, and which finishes when it is down.
cd::Source loaded_source(const bool& load) {
    cd::Source src;
    src.id = "fake:loaded";
    src.kind = "machine";
    src.read = [&load](const std::string& position, std::size_t, std::size_t) {
        cd::Chunk c;
        if (load) {
            c.finished = false;
            c.interrupted = true;
            c.end_position = position.empty() ? "x" : position;
        }
        return c;
    };
    return src;
}

} // namespace

TEST_CASE("discover slices: a slice the load cut before it moved answers busy with the cursor it was given, counts no stall, and the "
          "next one with the load gone reads on",
          "[certificates_discover][interrupted]") {
    bool load = false;
    std::vector<cd::Source> plan = {loaded_source(load)};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    env.yield_reason = [&load]() -> std::string_view { return load ? "device_busy" : std::string_view{}; };
    load = true;
    const Answer first = run(env, req); // moved: the read ended at x
    const std::string cursor = first.cursor();
    REQUIRE_FALSE(cursor.empty());
    for (int call = 0; call < 5; ++call) { // fails without the busy answer: the third is a stall and the fifth ends the source
        const Answer cut = run(env, request_of({{"cursor", cursor}}));
        CHECK(cut.trailer().starts_with("discover|busy|device_busy|seq=1|"));
        CHECK(cut.rows.front() == "cursor|" + cursor); // the cursor it was given, as it was
        CHECK(cut.count("coverage") == 0);
    }
    CHECK(cd::decode_cursor(cursor, test_key())->stalls == 0);
    load = false;
    const Answer read_on = run(env, request_of({{"cursor", cursor}}));
    CHECK(read_on.cursor().empty());
    CHECK(coverage_by_source(read_on).at("fake:loaded")[1] == "complete");
}

TEST_CASE("discover slices: a first call the load cut before it moved answers busy with no cursor row", "[certificates_discover][interrupted]") {
    int reads = 0;
    std::vector<cd::Source> plan = {cut_source(reads)}; // cut where it began
    const auto req = request_of();
    auto env = env_for(req, &plan);
    env.yield_reason = []() -> std::string_view { return "device_busy"; };
    const Answer cut = run(env, req);
    REQUIRE(cut.rows.size() == 1);
    CHECK(cut.rows[0].starts_with("discover|busy|device_busy|seq=0|"));
    CHECK(cut.cursor().empty());
}

TEST_CASE("run_contained: a throwing run writes one trailer, sets the status and returns 1; a throwing trailer or status step changes neither",
          "[certificates_discover]") {
    int trailers = 0, statuses = 0;
    const auto count_trailer = [&] { ++trailers; };
    const auto count_status = [&] { ++statuses; };

    // a throwing run: exactly one trailer, the status call, exit code 1
    const int thrown = yuzu::certificates::run_contained([]() -> int { throw std::runtime_error("boom"); }, count_trailer,
                                                         count_status, "test");
    CHECK(thrown == 1);
    CHECK(trailers == 1);
    CHECK(statuses == 1);

    // a throwing allocation is contained the same way
    trailers = statuses = 0;
    CHECK(yuzu::certificates::run_contained([]() -> int { throw std::bad_alloc(); }, count_trailer, count_status, "test") == 1);
    CHECK(trailers == 1);

    // a trailer writer that throws too: exit code 1, no row written, and the status step still runs
    trailers = statuses = 0;
    int attempted = 0;
    const int both = yuzu::certificates::run_contained(
        []() -> int { throw std::runtime_error("boom"); },
        [&] {
            ++attempted; // counted before it throws, so "no row" is observed, not assumed
            throw std::runtime_error("the output callback threw");
        },
        count_status, "test");
    CHECK(both == 1);
    CHECK(attempted == 1);
    CHECK(statuses == 1);

    // a status step that throws: the trailer was already written, the exit code is still 1, nothing escapes
    trailers = 0;
    int status_attempts = 0;
    const int status_threw = yuzu::certificates::run_contained(
        []() -> int { throw std::runtime_error("boom"); }, count_trailer,
        [&] {
            ++status_attempts;
            throw std::runtime_error("the status call threw");
        },
        "test");
    CHECK(status_threw == 1);
    CHECK(trailers == 1);
    CHECK(status_attempts == 1);

    // a clean run returns its own code untouched, whatever it is, and writes nothing
    trailers = statuses = 0;
    CHECK(yuzu::certificates::run_contained([] { return 0; }, count_trailer, count_status, "test") == 0);
    CHECK(yuzu::certificates::run_contained([] { return 1; }, count_trailer, count_status, "test") == 1); // `invalid`
    CHECK(yuzu::certificates::run_contained([] { return 7; }, count_trailer, count_status, "test") == 7);
    CHECK(trailers == 0);
    CHECK(statuses == 0);
}

namespace {

/// What the one containment route of a paged action left behind: the rows it wrote, how often the plugin's failure
/// counter ran, every status the setter was given and the exit code.
struct Contained {
    std::vector<std::string> rows;
    int failures = 0;
    std::vector<std::string> statuses;
    int exit_code = -1;
    [[nodiscard]] std::size_t count(std::string_view prefix) const {
        return static_cast<std::size_t>(std::ranges::count_if(rows, [&](const auto& r) { return r.starts_with(prefix); }));
    }
};

/// `body(write)` under `run_action_contained`, the template the plugin's `run_action` calls for all four actions. The
/// writer throws once, on the first row that starts with `throw_on` (never, when it is empty); the recovery writes its
/// trailer through the same writer.
template <class Body>
Contained contained_run(std::string_view action, std::string_view trailer_kind, std::string_view throw_on, Body body) {
    Contained c;
    bool thrown = false;
    const cd::RowWriter write = [&](std::string_view row) {
        if (!thrown && !throw_on.empty() && row.starts_with(throw_on)) {
            thrown = true;
            throw std::runtime_error("the output callback threw");
        }
        c.rows.emplace_back(row);
    };
    c.exit_code = yuzu::certificates::run_action_contained(
        action, trailer_kind, write, [&] { ++c.failures; }, [&](const std::string& text) { c.statuses.push_back(text); },
        [&] { return body(write); });
    return c;
}

/// One text row of protocols (a setting), the smallest row a source of that action delivers.
cp::Row one_setting_row() {
    cp::Setting x;
    x.family = cp::Family::tls;
    x.implementation = "x";
    x.role = cp::Role::both;
    x.origin = cp::Origin::explicit_;
    x.source_id = "s";
    x.locator = "/p";
    x.scope = "g";
    x.key = "k";
    x.value = "v";
    return x;
}

/// The four paged actions, each as the body its plugin function builds: the driver over a fake plan (discover, scan and
/// walk differ from one another only by the plan and the request kinds, none of which the route reads), and protocols
/// over its adapter with a scripted source and fake boundaries.
struct PagedActionBody {
    std::string action, trailer_kind;
    std::function<Contained(std::string_view throw_on)> run;
};

std::vector<PagedActionBody> paged_action_bodies() {
    std::vector<PagedActionBody> out;
    for (const char* action : {"discover", "scan", "walk"})
        out.push_back({action, "discover", [action](std::string_view throw_on) {
                           FakeStore store;
                           store.certs = {"alpha", "beta"};
                           std::vector<cd::Source> plan = {keyed("store", "machine", store)};
                           const cd::Request req = request_of({});
                           const cd::SliceEnv env = env_for(req, &plan);
                           return contained_run(action, "discover", throw_on,
                                                [&](const cd::RowWriter& w) { return cd::run_slice(env, w).exit_code; });
                       }});
    out.push_back({"protocols", "protocols", [](std::string_view throw_on) {
                       static const std::array<cp::SourceSpec, 1> plan = {[] {
                           cp::SourceSpec spec;
                           spec.id = "t.one";
                           spec.family = cp::Family::tls;
                           spec.implementation = "alpha";
                           spec.source_kind = "file";
                           spec.collect = [](const cp::Boundaries&, const cp::RowSink& sink) {
                               cp::SourceEnd e;
                               e.interrupted = !sink(one_setting_row());
                               return e;
                           };
                           return spec;
                       }()};
                       const cp::ProtoRequest req = cp::parse_protocols_request([](std::string_view) { return std::string{}; });
                       cp::ProtoEnv env;
                       env.request = &req;
                       env.plan = plan;
                       env.key.value = test_key();
                       env.make_boundaries = [](std::chrono::steady_clock::time_point) {
                           cp::Boundaries b;
                           b.out_of_time = [] { return false; };
                           return b;
                       };
                       env.clock = [] { return std::chrono::steady_clock::time_point{}; };
                       return contained_run("protocols", "protocols", throw_on, [&](const cd::RowWriter& w) {
                           return cd::run_slice(cp::protocols_slice_env(env), w).exit_code;
                       });
                   }});
    return out;
}

} // namespace

TEST_CASE("run_action_contained: a writer that throws on the coverage row ends each paged action with one internal_error trailer",
          "[certificates_discover][contained]") {
    for (const auto& action : paged_action_bodies()) {
        INFO(action.action);
        const Contained clean = action.run({}); // the rows the same body writes with no throw, for the comparison
        REQUIRE(clean.exit_code == 0);
        const std::size_t first_coverage = static_cast<std::size_t>(
            std::ranges::find_if(clean.rows, [](const auto& r) { return r.starts_with("coverage|"); }) - clean.rows.begin());
        REQUIRE(first_coverage > 0); // there is a row before the coverage row, so a row is there to be kept
        REQUIRE(first_coverage < clean.rows.size());

        const Contained c = action.run("coverage|");
        CHECK(c.exit_code == 1);
        CHECK(c.failures == 1);
        // the rows written before the throw stay, in order, and the trailer follows them
        REQUIRE(c.rows.size() == first_coverage + 1);
        CHECK(std::equal(clean.rows.begin(), clean.rows.begin() + static_cast<std::ptrdiff_t>(first_coverage), c.rows.begin()));
        CHECK(c.count(action.trailer_kind + "|") == 1);
        CHECK(c.rows.back().starts_with(action.trailer_kind + "|internal_error|action_failed|seq=0|q=00000000|"));
        CHECK(c.count("coverage|") == 0); // the row the writer refused is not written
        CHECK(c.count("cursor|") == 0);
        CHECK(c.statuses == std::vector<std::string>{"certificates:" + action.action + ":internal_error"});
    }
}

TEST_CASE("run_action_contained: a writer that throws on an object row is that object's read_failed gap and the slice answers",
          "[certificates_discover][contained]") {
    const auto bodies = paged_action_bodies();
    const Contained c = bodies.front().run("cert|"); // the driver actions share one per-object catch
    CHECK(c.exit_code == 0);
    CHECK(c.failures == 0);
    CHECK(c.statuses.empty());
    CHECK(c.count("discover|ok|") == 1);
    CHECK(c.count("discover|internal_error|") == 0);
    bool read_failed = false;
    for (const auto& r : c.rows)
        if (r.starts_with("coverage|"))
            read_failed = read_failed || col(r)[3] == "partial";
    CHECK(read_failed);
    CHECK(c.rows.back().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
}

namespace {

/// A source that delivers one item of each given kind, in one chunk (the kinds are the point, not the bytes).
cd::Source kinds_source(const std::vector<sc::Kind>& kinds, std::size_t over_bound_at = static_cast<std::size_t>(-1)) {
    cd::Source src;
    src.id = "fake:kinds";
    src.kind = "file";
    src.read = [kinds, over_bound_at](const std::string&, std::size_t, std::size_t) {
        cd::Chunk c;
        for (std::size_t i = 0; i < kinds.size(); ++i) {
            cd::Item item;
            item.kind = kinds[i];
            item.bytes.assign(bytes_of("object-" + std::to_string(i)));
            item.der_len = item.bytes.size();
            item.id = sc::object_id(item.bytes);
            item.over_object_bound = i == over_bound_at;
            if (item.over_object_bound)
                item.bytes.clear();
            item.occ.source_kind = "file";
            item.occ.source_id = "fake:kinds";
            item.occ.store_or_path = "/tmp/kinds-" + std::to_string(i);
            item.occ.discriminator = "0";
            c.items.push_back(std::move(item));
        }
        c.finished = true;
        return c;
    };
    return src;
}

} // namespace

TEST_CASE("discover slices: the driver hands each object's kind to the decoder", "[certificates_discover]") {
    std::vector<cd::Source> plan = {kinds_source({sc::Kind::x509, sc::Kind::ssh_cert, sc::Kind::ssh_key, sc::Kind::openpgp})};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    std::vector<sc::Kind> seen;
    env.decode = [&seen](sc::Kind kind, std::span<const unsigned char> bytes, std::optional<std::int64_t> as_of, sc::Budget& dbudget) {
        seen.push_back(kind);
        auto rec = fake_decode(kind, bytes, as_of, dbudget);
        rec.kind = kind;
        return rec;
    };
    const auto answers = run_all(env);
    REQUIRE(answers.size() == 1);
    CHECK(seen == std::vector<sc::Kind>{sc::Kind::x509, sc::Kind::ssh_cert, sc::Kind::ssh_key, sc::Kind::openpgp});
    // the cert row of each says what the object is
    std::vector<std::string> kinds;
    for (const auto& r : answers[0].rows)
        if (r.starts_with("cert|"))
            kinds.push_back(col(r)[2]);
    CHECK(kinds == std::vector<std::string>{"x509", "ssh_cert", "ssh_key", "openpgp"});
}

TEST_CASE("discover slices: an over-bound object keeps its kind on the cert row and is not decoded", "[certificates_discover]") {
    std::vector<cd::Source> plan = {kinds_source({sc::Kind::openpgp}, 0)};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    int decodes = 0;
    env.decode = [&decodes](sc::Kind kind, std::span<const unsigned char> bytes, std::optional<std::int64_t> as_of, sc::Budget& dbudget) {
        ++decodes;
        return fake_decode(kind, bytes, as_of, dbudget);
    };
    const auto answers = run_all(env);
    REQUIRE(answers.size() == 1);
    CHECK(decodes == 0);
    const auto cert_row = std::ranges::find_if(answers[0].rows, [](const auto& r) { return r.starts_with("cert|"); });
    REQUIRE(cert_row != answers[0].rows.end());
    CHECK(col(*cert_row)[2] == "openpgp");
    CHECK(col(*cert_row)[3] == "skipped");
}

TEST_CASE("discover slices: an SSH blob its decoder refuses is not delivered and its source is partial", "[certificates_discover]") {
    std::vector<cd::Source> plan = {kinds_source({sc::Kind::ssh_key, sc::Kind::ssh_cert})};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    env.decode = [](sc::Kind kind, std::span<const unsigned char> bytes, std::optional<std::int64_t> as_of, sc::Budget& dbudget) {
        auto rec = fake_decode(kind, bytes, as_of, dbudget);
        rec.kind = kind;
        if (kind == sc::Kind::ssh_key) { // the decoder refused it: failed, and not an object of its kind
            rec.decode = sc::DecodeStatus::failed;
            rec.walked_as_object = false;
        }
        return rec;
    };
    const auto answers = run_all(env);
    REQUIRE(answers.size() == 1);
    CHECK(answers[0].count("cert") == 1); // the certificate; none of the refused key's rows
    const auto coverage = std::ranges::find_if(answers[0].rows, [](const auto& r) { return r.starts_with("coverage|"); });
    REQUIRE(coverage != answers[0].rows.end());
    CHECK(col(*coverage)[3] == "partial");
    CHECK(col(*coverage)[4] == "unreadable_file");
}

// ---- the per-directory rule of a file source (FileRoot::dir_rule) ----

namespace {

/// A file source over an injected tree: path -> bytes, each file's stamp owner and link count, each directory's listed owner.
struct DirRuleTree {
    std::map<std::string, std::string> files;
    std::map<std::string, std::uint64_t> file_owner;
    std::map<std::string, std::uint64_t> links;
    std::map<std::string, std::uint64_t> dir_owner;
    std::set<std::string> opened;
    std::map<std::string, std::string_view> unanswered; ///< path -> the cause its reads answer `unanswered` with
    std::vector<std::string> read_log;                   ///< the path of every chunk call, in order

    [[nodiscard]] cd::FileLeg leg() {
        cd::FileLeg l;
        l.fs.list = [this](const std::string& dir, std::size_t) {
            cd::fsw::ListResult r;
            std::set<std::string> dirs;
            for (const auto& [path, bytes] : files) {
                if (!path.starts_with(dir + "/"))
                    continue;
                const std::string rest = path.substr(dir.size() + 1);
                cd::fsw::DirEntry e;
                if (const auto slash = rest.find('/'); slash != std::string::npos) {
                    if (!dirs.insert(rest.substr(0, slash)).second)
                        continue;
                    e.name = rest.substr(0, slash);
                    e.type = cd::fsw::DirEntry::Type::dir;
                } else {
                    e.name = rest;
                    e.type = cd::fsw::DirEntry::Type::file;
                }
                r.entries.push_back(std::move(e));
            }
            if (const auto o = dir_owner.find(dir); o != dir_owner.end())
                r.owner = o->second;
            return r;
        };
        l.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
        l.read_chunk = [this](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
            cd::rd::Chunk c;
            read_log.push_back(path);
            const auto it = files.find(path);
            if (it == files.end()) {
                c.status = cd::rd::ReadStatus::not_found;
                return c;
            }
            if (const auto u = unanswered.find(path); u != unanswered.end()) {
                c.status = cd::rd::ReadStatus::unanswered;
                c.cause = u->second;
                return c;
            }
            opened.insert(path);
            const std::size_t at = static_cast<std::size_t>(std::min<std::uint64_t>(offset, it->second.size()));
            const std::size_t n = std::min(max_bytes, it->second.size() - at);
            c.status = cd::rd::ReadStatus::ok;
            c.bytes = yuzu::shared::SecretBytes(std::string_view(it->second.substr(at, n)));
            c.eof = n < max_bytes;
            c.stamp.size = it->second.size();
            c.stamp.mtime_s = 1;
            if (const auto o = file_owner.find(path); o != file_owner.end())
                c.stamp.owner = o->second;
            if (const auto k = links.find(path); k != links.end())
                c.stamp.links = k->second;
            return c;
        };
        l.fs.now = [] { return std::chrono::steady_clock::now(); };
        return l;
    }
};

cd::FileObject object_with_der(std::initializer_list<unsigned char> der) {
    cd::FileObject o;
    const std::vector<unsigned char> bytes(der);
    o.der.assign(bytes);
    return o;
}

/// A root whose parser delivers one object for every file it is handed, so a file that was opened and parsed is one item.
cd::FileRoot one_object_root(const std::string& root) {
    cd::FileRoot r;
    r.id = "test:" + root;
    r.kind = "file";
    r.root = root;
    r.store_id = root;
    r.parse = [](const std::string&, std::string_view, yuzu::shared::cert::Budget&) {
        cd::ParsedFile parsed;
        parsed.objects.push_back(object_with_der({0x30, 0x00}));
        return parsed;
    };
    return r;
}

struct DirRuleRun {
    std::vector<std::string> paths;
    std::vector<cd::SourceStatus> gaps;
};

DirRuleRun run_to_end(cd::FileRoot root, DirRuleTree& tree) {
    DirRuleRun out;
    const cd::ReadFn read = cd::file_reader(std::move(root), tree.leg());
    std::string position;
    for (int guard = 0; guard < 100; ++guard) {
        cd::Chunk c = read(position, 256, 1u << 24);
        REQUIRE(c.ok);
        for (const auto& item : c.items)
            out.paths.push_back(item.occ.store_or_path);
        for (const auto& gap : c.gaps)
            out.gaps.push_back(gap);
        if (c.finished)
            return out;
        position = c.end_position;
    }
    FAIL("the walk did not finish");
    return out;
}

}  // namespace

TEST_CASE("file source dir_rule: a skipped directory is neither opened nor reported, its siblings are read",
          "[certificates_discover][dir_rule]") {
    DirRuleTree tree;
    tree.files = {{"/r/a.pem", "a"}, {"/r/other/b.pem", "b"}, {"/r/other/deep/c.pem", "c"}, {"/r/kept/d.pem", "d"}};
    cd::DirRule skip;
    skip.skip = true;
    cd::FileRoot root = one_object_root("/r");
    root.depth = 4;
    root.dir_rule = [&skip](std::string_view dir) { return dir.starts_with("/r/other") ? &skip : nullptr; };
    const DirRuleRun run = run_to_end(root, tree);
    CHECK(std::ranges::is_sorted(run.paths));
    CHECK(run.paths == std::vector<std::string>{"/r/a.pem", "/r/kept/d.pem"});
    CHECK(run.gaps.empty()); // a skipped directory is another source's, not a gap
    CHECK_FALSE(tree.opened.contains("/r/other/b.pem"));
    CHECK_FALSE(tree.opened.contains("/r/other/deep/c.pem"));
    // the control: the same root with no rule reads all four
    DirRuleTree open;
    open.files = tree.files;
    root.dir_rule = {};
    CHECK(run_to_end(root, open).paths.size() == 4);
}

TEST_CASE("file source: a read the content reader did not answer ends its chunk at the file with the cause, and what came before stands",
          "[certificates_discover][unanswered]") {
    for (const std::string_view cause : {"deadline_exceeded", "call_in_progress", "abandoned_call_pending"}) {
        DirRuleTree tree;
        tree.files = {{"/r/a.pem", "a"}, {"/r/b.pem", "b"}, {"/r/c.pem", "c"}, {"/r/sub/d.pem", "d"}};
        tree.unanswered["/r/b.pem"] = cause;
        cd::FileRoot root = one_object_root("/r");
        root.depth = 2;
        const cd::ReadFn read = cd::file_reader(root, tree.leg());
        const cd::Chunk first = read("", 256, 1u << 24);
        REQUIRE(first.ok);
        CHECK(first.items.size() == 1);   // /r/a.pem: the file before the one that did not answer stands
        CHECK(first.unanswered == cause); // and the read of /r/b.pem is asked again at that file
        const cd::Chunk miss = read(first.end_position, 256, 1u << 24);
        REQUIRE(miss.ok);
        CHECK(miss.unanswered == cause);
        CHECK(cd::known_reason(miss.unanswered));
        CHECK(miss.items.empty());
        CHECK(miss.gaps.empty()); // no verdict on the file: the read is asked again, never a gap
        CHECK_FALSE(miss.finished);
        CHECK(miss.end_position == first.end_position); // the same position, so the same file is read next
        // asked again at that position it answers the same, and no file after it is asked for
        CHECK(read(miss.end_position, 256, 1u << 24).unanswered == cause);
        CHECK(tree.read_log == std::vector<std::string>{"/r/a.pem", "/r/b.pem", "/r/b.pem", "/r/b.pem"});
        // the reader answers: the walk goes past the file, and every file after it is read
        tree.unanswered.clear();
        std::size_t objects = 0;
        std::string position = miss.end_position;
        for (int guard = 0; guard < 20; ++guard) {
            const cd::Chunk c = read(position, 256, 1u << 24);
            REQUIRE(c.ok);
            CHECK(c.unanswered.empty());
            objects += c.items.size();
            if (c.finished)
                break;
            position = c.end_position;
        }
        CHECK(objects == 3); // b, c and sub/d
    }
}

TEST_CASE("discover slice: a read that did not answer ends the slice at its source, and a second miss moves the cursor one source on",
          "[certificates_discover][unanswered]") {
    for (const std::string_view cause : {"deadline_exceeded", "call_in_progress", "abandoned_call_pending"}) {
        DirRuleTree tree;
        tree.files = {{"/a/x.pem", "x"}, {"/b/y.pem", "y"}, {"/c/z.pem", "z"}};
        tree.unanswered["/a/x.pem"] = cause;
        FakeStore store;
        store.certs = {"store cert"};
        const cd::FileLeg leg = tree.leg();
        std::vector<cd::Source> plan;
        for (const char* root : {"/a", "/b", "/c"}) {
            cd::Source s;
            s.id = std::string("file:") + root;
            s.kind = "file";
            s.read = cd::file_reader(one_object_root(root), leg);
            plan.push_back(std::move(s));
        }
        plan.push_back(keyed("store:one", "machine", store));
        const auto req = request_of();
        const auto env = env_for(req, &plan);
        const auto coverage_of = [](const Answer& a) {
            std::map<std::string, std::vector<std::string>> rows; // source id -> its coverage row's columns
            for (const auto& row : a.rows)
                if (row.starts_with("coverage|"))
                    rows[col(row)[1]] = col(row);
            return rows;
        };
        const auto answers = run_all(env);
        REQUIRE(answers.size() == 2);
        // slice 1: the first read of /a did not answer: nothing after it is read, the source is `continuing`, no gap
        auto rows = coverage_of(answers[0]);
        REQUIRE(rows.size() == 1);
        CHECK(rows["file:/a"][3] == "continuing");
        CHECK(rows["file:/a"][4] == "-");
        CHECK(answers[0].trailer().ends_with("|coverage=partial|gaps=0|not_attempted=0"));
        CHECK_FALSE(answers[0].result.slice_gap);
        CHECK(answers[0].result.unanswered == cause);
        // the counter: no gap yet, but the slice did not read what it was given, so it is `gapped`
        CHECK_FALSE(answers[0].result.whole());
        CHECK(yuzu::certificates_governor::outcome_of(answers[0].result.status, answers[0].result.reason, answers[0].result.whole()) ==
              yuzu::certificates_governor::Outcome::gapped);
        CHECK_FALSE(answers[0].cursor().empty());
        // slice 2: the same first read did not answer again: /a is `inaccessible` with the cause, and the rest is read
        rows = coverage_of(answers[1]);
        REQUIRE(rows.size() == 4);
        CHECK(rows["file:/a"][3] == "inaccessible");
        CHECK(rows["file:/a"][4] == cause);
        for (const char* id : {"file:/b", "file:/c", "store:one"})
            CHECK(rows[id][3] == "complete");
        CHECK(answers[1].trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
        CHECK(answers[1].result.slice_gap);
        CHECK(tree.read_log == std::vector<std::string>{"/a/x.pem", "/a/x.pem", "/b/y.pem", "/c/z.pem"}); // one retry, no blanket mark
        CHECK(store.page_calls >= 1);
    }
}

TEST_CASE("discover slice: a read that did not answer and answers at the next slice leaves a complete source and no gap",
          "[certificates_discover][unanswered]") {
    DirRuleTree tree;
    tree.files = {{"/a/x.pem", "x"}, {"/b/y.pem", "y"}};
    tree.unanswered["/a/x.pem"] = "abandoned_call_pending";
    std::vector<cd::Source> plan;
    for (const char* root : {"/a", "/b"}) {
        cd::Source s;
        s.id = std::string("file:") + root;
        s.kind = "file";
        s.read = cd::file_reader(one_object_root(root), tree.leg());
        plan.push_back(std::move(s));
    }
    const auto req = request_of();
    const auto env = env_for(req, &plan);
    const Answer first = run(env, req);
    REQUIRE_FALSE(first.cursor().empty());
    tree.unanswered.clear(); // the reader recovered
    const Answer next = run(env, request_of({{"cursor", first.cursor()}}));
    CHECK(next.cursor().empty());
    CHECK(next.trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
    CHECK_FALSE(next.result.slice_gap);
    CHECK(next.result.unanswered.empty());
    CHECK(next.result.whole());
    CHECK_FALSE(first.result.whole()); // the slice that missed is the one counted `gapped`
    for (const auto& row : next.rows)
        if (row.starts_with("coverage|"))
            CHECK(col(row)[3] == "complete");
}

namespace {

/// How one read of a scripted source ends: it did not answer (asked again at the same place), the action's stop cut it
/// (it moves to "p2"), or it finished.
enum class Read { missed, cut, done };

/// A source that answers from a script, one entry per read in order, the last one repeating. The read count is shared by
/// the copies of the source the plan hands out, so the script runs on across slices. `done_flag` is set by the first
/// `done` read.
cd::Source scripted(const std::string& id, std::vector<Read> script, bool* done_flag = nullptr) {
    cd::Source s;
    s.id = id;
    s.kind = "machine";
    const auto reads = std::make_shared<std::size_t>(0);
    s.read = [script = std::move(script), reads, done_flag](const std::string& position, std::size_t, std::size_t) {
        cd::Chunk c;
        switch (script[std::min((*reads)++, script.size() - 1)]) {
        case Read::missed:
            c.finished = false;
            c.end_position = position;
            c.unanswered = "deadline_exceeded";
            break;
        case Read::cut:
            c.finished = false;
            c.interrupted = true;
            c.end_position = "p2";
            break;
        case Read::done:
            if (done_flag)
                *done_flag = true;
            break;
        }
        return c;
    };
    return s;
}

} // namespace

TEST_CASE("discover slice: a recovered miss is not carried to the next source, which keeps its own retry",
          "[certificates_discover][unanswered]") {
    // A misses once and recovers; the slice that finishes A ends inside B on an answered read; B then misses twice
    std::vector<cd::Source> plan = {scripted("a", {Read::missed, Read::done}), scripted("b", {Read::cut, Read::missed})};
    const auto req = request_of();
    const auto slices = run_all(env_for(req, &plan));
    REQUIRE(slices.size() == 4);
    // slice 2 left the cursor in B with no miss owed: the first miss of B is continuing, not inaccessible
    const auto in_b = cd::decode_cursor(slices[1].cursor(), test_key());
    REQUIRE(in_b.has_value());
    CHECK_FALSE(in_b->missed);
    CHECK(coverage_by_source(slices[2]).at("b")[1] == "continuing");
    CHECK(slices[2].trailer().ends_with("|coverage=partial|gaps=0|not_attempted=0"));
    // the slice after, B's retry did not answer either: B is inaccessible with the cause and the plan is done
    const auto last = coverage_by_source(slices[3]);
    CHECK(last.at("b")[1] == "inaccessible");
    CHECK(last.at("b")[2] == "deadline_exceeded");
    CHECK(slices[3].trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
    CHECK(slices[3].cursor().empty());
}

TEST_CASE("discover slice: a recovered miss followed by a stop between two stages issues a cursor the next slice accepts",
          "[certificates_discover][unanswered][stages]") {
    const auto req = request_of();
    bool a_done = false; // set by A's finishing read: the next stop() is between the stages
    bool park = true;
    std::vector<cd::Source> unused;
    auto env = env_for(req, &unused);
    const cd::Source a = scripted("a", {Read::missed, Read::done}, &a_done); // one read count across the slices
    env.stages = {{[&] { return std::vector<cd::Source>{a}; }, true},
                  {[] { return std::vector<cd::Source>{answering("b", std::nullopt)}; }, true}};
    env.stop = [&] { return park && a_done; };
    const Answer one = run(env, req);
    REQUIRE_FALSE(one.cursor().empty());
    CHECK(cd::decode_cursor(one.cursor(), test_key())->missed); // the miss is owed to A
    const Answer two = run(env, request_of({{"cursor", one.cursor()}}));
    CHECK(two.result.status == "ok"); // never bad_cursor
    REQUIRE_FALSE(two.cursor().empty());
    const auto between = cd::decode_cursor(two.cursor(), test_key());
    REQUIRE(between.has_value());
    CHECK_FALSE(between->plan_set);
    CHECK_FALSE(between->missed);
    park = false;
    const Answer three = run(env, request_of({{"cursor", two.cursor()}}));
    CHECK(three.cursor().empty());
    CHECK(three.trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("discover slice: a slice that makes no read of a missed source keeps the retry the cursor owes",
          "[certificates_discover][unanswered]") {
    std::vector<cd::Source> plan = {scripted("a", {Read::missed})};
    const auto req = request_of();
    auto env = env_for(req, &plan);
    const Answer one = run(env, req);
    REQUIRE_FALSE(one.cursor().empty());
    CHECK(coverage_by_source(one).at("a")[1] == "continuing");
    const auto sent = request_of({{"cursor", one.cursor()}});
    // the stop fires before the source's first read of the slice, and a slice with no room for its coverage row ends at it:
    // neither made a read, and both seal the retry again
    auto stopped = env;
    stopped.stop = [] { return true; };
    auto no_room = env;
    no_room.slice_bytes = no_room.tail_reserve + 1000;
    for (const cd::SliceEnv& skipped : {stopped, no_room}) {
        const Answer two = run(skipped, sent);
        REQUIRE_FALSE(two.cursor().empty());
        const auto kept = cd::decode_cursor(two.cursor(), test_key());
        REQUIRE(kept.has_value());
        CHECK(kept->missed);
        // so the first read that does not answer afterwards is the second miss
        const Answer three = run(env, request_of({{"cursor", two.cursor()}}));
        CHECK(coverage_by_source(three).at("a")[1] == "inaccessible");
        CHECK(three.cursor().empty());
    }
}

TEST_CASE("discover slice: a cursor that stands on a missed read is sealed with it, and no other cursor holds it",
          "[certificates_discover][unanswered]") {
    cd::CursorState c;
    c.source_counted = true;
    c.missed = true;
    const auto round = cd::decode_cursor(cd::encode_cursor(c, test_key()), test_key());
    REQUIRE(round.has_value());
    CHECK(round->missed);
    CHECK(round->source_counted);
    c.source_counted = false;
    const auto only = cd::decode_cursor(cd::encode_cursor(c, test_key()), test_key());
    REQUIRE(only.has_value());
    CHECK(only->missed);
    CHECK_FALSE(only->source_counted);
    cd::CursorState between; // a cursor between two stages names no source, so none can have missed
    between.plan_set = false;
    between.missed = true;
    CHECK_FALSE(cd::decode_cursor(cd::encode_cursor(between, test_key()), test_key()).has_value());
}

TEST_CASE("file source: the reader of an image's ranges keeps the cause of a read that went unanswered",
          "[certificates_discover][unanswered]") {
    for (const std::string_view cause : {"deadline_exceeded", "call_in_progress", "abandoned_call_pending"}) {
        std::size_t calls = 0;
        cd::FileLeg leg;
        leg.fs.now = [] { return std::chrono::steady_clock::now(); };
        leg.read_chunk = [&](const std::string&, std::uint64_t, std::size_t) {
            ++calls;
            cd::rd::Chunk c;
            c.status = cd::rd::ReadStatus::unanswered;
            c.cause = cause;
            return c;
        };
        const std::string path = "/r/image.exe";
        cd::rd::FileStamp stamp;
        stamp.size = 4096;
        cd::detail::RangeReader ranges(leg, path, stamp, leg.fs.now() + std::chrono::seconds(60));
        CHECK_FALSE(ranges.read(0, 16).has_value());
        CHECK(ranges.stop() == cd::detail::RangeStop::failed);
        CHECK(ranges.status() == cd::rd::ReadStatus::unanswered);
        CHECK(ranges.cause() == cause);
        const cd::SourceStatus gap = cd::detail::range_gap(ranges);
        CHECK(gap.state == cd::CoverageState::inaccessible);
        CHECK(gap.reason.view() == cause);
        CHECK_FALSE(ranges.read(16, 16).has_value()); // the first end is kept: no second call is made
        CHECK(calls == 1);
    }
    // a failed read that gave no cause, or one outside the closed table, is the file's unreadable_file gap
    for (const std::string_view cause : {std::string_view{}, std::string_view{"made_up"}}) {
        const auto gap = cd::detail::read_gap(cd::rd::ReadStatus::unanswered, cause);
        REQUIRE(gap.has_value());
        CHECK(gap->state == cd::CoverageState::partial);
        CHECK(gap->reason.view() == "unreadable_file");
    }
    // a busy read, an I/O failure, a refusal and a refused mount are each partial with a reason of their own
    struct Gap {
        cd::rd::ReadStatus status;
        const char* reason;
    };
    for (const Gap& g : {Gap{cd::rd::ReadStatus::busy, "file_busy"}, Gap{cd::rd::ReadStatus::io, "unreadable_file"},
                         Gap{cd::rd::ReadStatus::permission_denied, "permission_denied"},
                         Gap{cd::rd::ReadStatus::mount_refused, "network_mount"}}) {
        const auto gap = cd::detail::read_gap(g.status);
        REQUIRE(gap.has_value());
        CHECK(gap->state == cd::CoverageState::partial);
        CHECK(gap->reason.view() == g.reason);
    }
}

TEST_CASE("bounded_gap: a bounded call that did not answer is inaccessible with its own cause, and one that did is no gap",
          "[certificates_discover][unanswered]") {
    CHECK_FALSE(cd::bounded_gap(ya::BoundedStatus::Completed).has_value());
    struct Row {
        ya::BoundedStatus status;
        const char* cause;
    };
    for (const Row& r : {Row{ya::BoundedStatus::TimedOut, "deadline_exceeded"}, Row{ya::BoundedStatus::Rejected, "deadline_exceeded"},
                         Row{ya::BoundedStatus::Busy, "call_in_progress"},
                         Row{ya::BoundedStatus::Abandoned, "abandoned_call_pending"}}) {
        const auto gap = cd::bounded_gap(r.status);
        REQUIRE(gap.has_value());
        CHECK(gap->state == cd::CoverageState::inaccessible);
        CHECK(gap->reason.view() == r.cause);
        CHECK(cd::known_reason(gap->reason.view())); // a reason the coverage table carries, never one the driver rewrites
    }
}

TEST_CASE("file source dir_rule: the rule's names, parser and owner rule replace the root's for its directory only",
          "[certificates_discover][dir_rule]") {
    DirRuleTree tree;
    tree.files = {{"/r/plain.pem", "p"}, {"/r/k/ok.pem", "k"}, {"/r/k/foreign.pem", "k"}, {"/r/k/second_link.pem", "k"},
                  {"/r/k/skipme.txt", "k"}};
    tree.dir_owner["/r/k"] = 1000;
    for (const char* path : {"/r/k/ok.pem", "/r/k/second_link.pem"})
        tree.file_owner[path] = 1000;
    tree.file_owner["/r/k/foreign.pem"] = 2000;
    for (const char* path : {"/r/k/ok.pem", "/r/k/foreign.pem"})
        tree.links[path] = 1;
    tree.links["/r/k/second_link.pem"] = 2;
    int rule_parses = 0;
    cd::DirRule rule;
    rule.dir_owner = true;
    rule.admit = [](const std::string& name) { return name.ends_with(".pem") ? cd::Admit::read : cd::Admit::skip; };
    rule.parse = [&rule_parses](const std::string&, std::string_view, yuzu::shared::cert::Budget&) {
        ++rule_parses;
        cd::ParsedFile parsed;
        parsed.objects.push_back(object_with_der({0x30, 0x00}));
        return parsed;
    };
    cd::FileRoot root = one_object_root("/r");
    root.depth = 2;
    root.dir_rule = [&rule](std::string_view dir) { return dir == "/r/k" ? &rule : nullptr; };
    const DirRuleRun run = run_to_end(root, tree);
    // root or the containing directory's owner, and one link: the foreign owner and the second link are refused, never parsed
    CHECK(run.paths == std::vector<std::string>{"/r/k/ok.pem", "/r/plain.pem"});
    CHECK(rule_parses == 1);
    CHECK(std::ranges::count_if(run.gaps, [](const cd::SourceStatus& g) { return g.reason.view() == "owner_or_link_refused"; }) == 2);
    CHECK_FALSE(tree.opened.contains("/r/k/skipme.txt")); // the rule's admit, not the root's, judged the name
    // a directory whose owner the listing does not say refuses every file in it before any read
    DirRuleTree unknown;
    unknown.files = {{"/r/k/ok.pem", "k"}};
    unknown.file_owner["/r/k/ok.pem"] = 1000;
    unknown.links["/r/k/ok.pem"] = 1;
    const DirRuleRun refused = run_to_end(root, unknown);
    CHECK(refused.paths.empty());
    REQUIRE(refused.gaps.size() == 1);
    CHECK(refused.gaps[0].reason.view() == "owner_or_link_refused");
    CHECK(unknown.opened.empty());
}

// ---- the Linux store plan (ADR-3010 D10a): the mount table the shell read decides every source ----

namespace {

/// What one run of linux_store_plan did: the ids it planned, how many sources answered `inaccessible` / `read_failed`
/// and how many read through the leg, the network mounts the leg was built from, and how often the leg was used.
struct StorePlanRun {
    std::vector<std::string> ids;
    std::size_t refused = 0;
    std::size_t read_ok = 0;
    int leg_uses = 0;
    std::vector<std::vector<std::string>> mounts_seen;
};

StorePlanRun run_store_plan(const std::optional<std::vector<std::string>>& network_mounts) {
    StorePlanRun out;
    DirRuleTree tree; // no file: a source that reads finishes with nothing, a refused one answers a failed chunk
    const auto make_leg = [&](std::vector<std::string> mounts) {
        out.mounts_seen.push_back(std::move(mounts));
        cd::FileLeg leg = tree.leg();
        leg.root_state = [&out](const std::string&) {
            ++out.leg_uses;
            return cd::fsw::RootState::ok;
        };
        return leg;
    };
    for (const cd::Source& s : cd::linux_store_plan(network_mounts, make_leg)) {
        out.ids.push_back(s.id);
        const cd::Chunk c = s.read("", 256, 1u << 20);
        if (c.ok)
            ++out.read_ok;
        else if (c.failure.state == cd::CoverageState::inaccessible && c.failure.reason.view() == "read_failed")
            ++out.refused;
    }
    return out;
}

#if !defined(_WIN32)
// The strict mount read the Linux shell makes (read_strict_network_mounts), over a table served in one read.
[[nodiscard]] std::optional<std::vector<std::string>> strict_mounts_of(std::string table) {
    return yuzu::shared::fs_walk::read_strict_network_mounts_stream(
        [table = std::move(table), pos = std::size_t{0}](char* buf, std::size_t len) mutable -> ssize_t {
            const std::size_t n = std::min(len, table.size() - pos);
            std::memcpy(buf, table.data() + pos, n);
            pos += n;
            return static_cast<ssize_t>(n);
        });
}
#endif

} // namespace

TEST_CASE("linux store plan: a table that was not read refuses every source and no source reads through the leg",
          "[certificates_discover][linux_plan][mount_table]") {
    const StorePlanRun run = run_store_plan(std::nullopt);
    // 13 trust roots, 4 p11-kit directories, the SSH directory and 3 keyrings
    CHECK(run.ids.size() == 21);
    CHECK(run.refused == run.ids.size());
    CHECK(run.read_ok == 0);
    CHECK(run.leg_uses == 0);
    REQUIRE(run.mounts_seen.size() == 1);
    CHECK(run.mounts_seen[0].empty()); // never read as "no network mounts" by a leg that is then used
}

TEST_CASE("linux store plan: a table that was read gives every source the leg built from its network mounts",
          "[certificates_discover][linux_plan][mount_table]") {
    const StorePlanRun run = run_store_plan(std::vector<std::string>{"/mnt/nfs"});
    CHECK(run.ids.size() == 21);
    CHECK(run.refused == 0);
    CHECK(run.read_ok == run.ids.size());
    CHECK(run.leg_uses > 0);
    REQUIRE(run.mounts_seen.size() == 1);
    CHECK(run.mounts_seen[0] == std::vector<std::string>{"/mnt/nfs"});
    // a cursor names the plan: the ids are the same whether the table was read or not
    CHECK(run.ids == run_store_plan(std::nullopt).ids);
    CHECK(run.ids.front() == "linux:/etc/ssl/certs");
    CHECK(std::ranges::count(run.ids, "linux:p11kit:/etc/pki/ca-trust/source") == 1);
    CHECK(std::ranges::count(run.ids, "linux:ssh:/etc/ssh") == 1);
    CHECK(std::ranges::count(run.ids, "linux:openpgp:/usr/share/keyrings") == 1);
}

namespace {

/// Directories of links for the Linux store plan: each directory lists its entries as links, and each link answers its text.
struct LinkedDirs {
    std::map<std::string, std::vector<std::string>> dirs; ///< directory -> the names of the links in it
    std::map<std::string, std::string> text;              ///< link path -> its text

    [[nodiscard]] cd::FileLeg leg() const {
        cd::FileLeg l;
        l.fs.list = [this](const std::string& dir, std::size_t) {
            cd::fsw::ListResult r;
            if (const auto it = dirs.find(dir); it != dirs.end())
                for (const std::string& name : it->second) {
                    cd::fsw::DirEntry e;
                    e.name = name;
                    e.type = cd::fsw::DirEntry::Type::link;
                    r.entries.push_back(std::move(e));
                }
            return r;
        };
        l.fs.read_link = [this](const std::string& dir, const std::string& name) -> std::optional<std::string> {
            const auto it = text.find(dir + "/" + name);
            return it == text.end() ? std::nullopt : std::optional<std::string>(it->second);
        };
        l.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
        l.fs.now = [] { return std::chrono::steady_clock::now(); };
        return l;
    }
};

/// The links the Linux store plan names as gaps, by the id of the source that named them.
std::map<std::string, std::set<std::string>> store_plan_link_gaps(const LinkedDirs& tree) {
    std::map<std::string, std::set<std::string>> out;
    for (const cd::Source& s : cd::linux_store_plan(std::vector<std::string>{}, [&](std::vector<std::string>) { return tree.leg(); })) {
        const cd::Chunk c = s.read("", 256, 1u << 20);
        REQUIRE(c.ok);
        CHECK(c.finished);
        for (const cd::SourceStatus& g : c.gaps) {
            CHECK(g.state == cd::CoverageState::partial);
            CHECK(g.reason.view() == "link_not_followed");
            out[s.id].insert(g.at);
        }
    }
    return out;
}

} // namespace

TEST_CASE("linux store plan: a link is read only by a root of its own kind that reads the file it names",
          "[certificates_discover][linux_plan][links]") {
    using Gaps = std::map<std::string, std::set<std::string>>;
    // an SSH public key linked into the keyring directory, or into a trust directory that reads every name: those roots are
    // another kind of source, so nothing of the machine kind reads what the link names
    LinkedDirs ssh;
    ssh.dirs["/etc/ssh"] = {"ssh_host_ed25519_key.pub", "ssh_host_rsa_key.pub"};
    ssh.text["/etc/ssh/ssh_host_ed25519_key.pub"] = "/usr/share/keyrings/ssh_host_ed25519_key.pub";
    ssh.text["/etc/ssh/ssh_host_rsa_key.pub"] = "/etc/ssl/certs/ssh_host_rsa_key.pub";
    CHECK(store_plan_link_gaps(ssh) ==
          Gaps{{"linux:ssh:/etc/ssh", {"/etc/ssh/ssh_host_ed25519_key.pub", "/etc/ssh/ssh_host_rsa_key.pub"}}});
    // the control: a link to a key file the SSH directory itself reads is read there
    ssh.text["/etc/ssh/ssh_host_ed25519_key.pub"] = "ssh_host_rsa_key.pub";
    ssh.text["/etc/ssh/ssh_host_rsa_key.pub"] = "ssh_host_ed25519_key.pub";
    CHECK(store_plan_link_gaps(ssh).empty());

    // a keyring link is read in another keyring directory only for a name that directory admits, and only within its depth
    LinkedDirs keyrings;
    keyrings.dirs["/etc/apt"] = {"a.gpg", "b.gpg", "c.gpg", "d.gpg"};
    keyrings.text["/etc/apt/a.gpg"] = "/usr/share/keyrings/a.gpg";           // admitted: read there
    keyrings.text["/etc/apt/b.gpg"] = "/usr/share/keyrings/b.txt";           // a name that root skips
    keyrings.text["/etc/apt/c.gpg"] = "/usr/share/keyrings/sub/c.gpg";       // one level below the root: walked
    keyrings.text["/etc/apt/d.gpg"] = "/usr/share/keyrings/sub/deeper/d.gpg"; // one level past the depth the root walks
    CHECK(store_plan_link_gaps(keyrings) ==
          Gaps{{"linux:openpgp:/etc/apt", {"/etc/apt/b.gpg", "/etc/apt/d.gpg"}}});

    // a trust link into a p11-kit directory is read there only as a `.p11-kit` file; into a trust root, whatever its name
    LinkedDirs trust;
    trust.dirs["/etc/ssl/certs"] = {"legacy.pem", "mozilla.pem", "source.pem"};
    trust.text["/etc/ssl/certs/legacy.pem"] = "/usr/share/pki/ca-trust-source/legacy.pem";      // no trust root contains it
    trust.text["/etc/ssl/certs/mozilla.pem"] = "/usr/share/ca-certificates/mozilla/a.crt";      // a trust root reads it
    trust.text["/etc/ssl/certs/source.pem"] = "/usr/share/pki/ca-trust-source/legacy.p11-kit"; // the p11-kit root reads it
    CHECK(store_plan_link_gaps(trust) == Gaps{{"linux:/etc/ssl/certs", {"/etc/ssl/certs/legacy.pem"}}});

    // a keyring root and a trust root share the trust kind but not a decoder: a keyring link into a trust root that reads
    // every name, and a trust link to a keyring file, are each read by no decoder of their own family, so both are gaps
    LinkedDirs cross;
    cross.dirs["/etc/apt"] = {"k.gpg"};
    cross.dirs["/etc/ssl/certs"] = {"r.pem"};
    cross.text["/etc/apt/k.gpg"] = "/etc/ssl/certs/k.gpg";
    cross.text["/etc/ssl/certs/r.pem"] = "/usr/share/keyrings/r.gpg";
    CHECK(store_plan_link_gaps(cross) ==
          Gaps{{"linux:openpgp:/etc/apt", {"/etc/apt/k.gpg"}}, {"linux:/etc/ssl/certs", {"/etc/ssl/certs/r.pem"}}});
}

#if !defined(_WIN32)
TEST_CASE("linux store plan: a table served through the strict reader, a row that does not parse refuses every source and "
          "the rest of it hands the leg its network mounts",
          "[certificates_discover][linux_plan][mount_table]") {
    const std::string table = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
                              "36 22 0:30 / /mnt/nfs rw - nfs4 srv:/x rw\n"
                              "40 22 0:35 / /mnt/fuse rw - fuse.unknownfs unknown rw\n"
                              "41 22 0:36 / /var/lib/overlay rw - overlay overlay rw,lowerdir=/mnt/nfs/lower,upperdir=/var/u,"
                              "workdir=/var/w\n";
    const StorePlanRun refused = run_store_plan(strict_mounts_of(table + "no separator here\n"));
    CHECK(refused.refused == refused.ids.size());
    CHECK(refused.read_ok == 0);
    CHECK(refused.leg_uses == 0);
    REQUIRE(refused.mounts_seen.size() == 1);
    CHECK(refused.mounts_seen[0].empty());
    const StorePlanRun read = run_store_plan(strict_mounts_of(table));
    CHECK(read.refused == 0);
    CHECK(read.read_ok == read.ids.size());
    REQUIRE(read.mounts_seen.size() == 1);
    CHECK(read.mounts_seen[0] == std::vector<std::string>{"/mnt/nfs", "/mnt/fuse", "/var/lib/overlay"});
}
#endif

// ---- the restarts of a file source are capped ----

namespace {

/// A file source over a tree the test changes between slices. Every slice writes one row and ends there (a stop the sink raises
/// once a row is written). With chunks of one item the cursor of each slice stands where the walk stands and a change made
/// between two slices is what the next resume meets; with more, the slice ends between the items of one read.
struct RestartRig {
    cc::CountingFs tree;
    unsigned max_restarts = 3;
    std::size_t chunk_items = 1; ///< what one read of the file source may hold
    std::size_t stop_rows = 1;   ///< rows a slice writes before its stop is raised (checked between items, never inside one)
    std::size_t written = 0;

    [[nodiscard]] static std::string pem(std::size_t seed) {
        const std::string b64 = yuzu::shared::base64_encode("certificate-" + std::to_string(seed));
        return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n";
    }

    struct Out {
        Answer answer;
        std::uint32_t generation = 0; ///< what the cursor of the slice carries
        bool has_cursor = false;
    };

    Out slice(const std::string& cursor) {
        written = 0;
        const cd::Request req = request_of(cursor.empty() ? std::map<std::string, std::string>{}
                                                          : std::map<std::string, std::string>{{"cursor", cursor}});
        cd::SliceEnv env;
        env.request = &req;
        env.make_plan = [this] { // the reader of a slice is made again: it lists the tree as it is
            std::vector<cd::Source> plan;
            cd::Source source;
            source.id = "test:/r";
            source.kind = "file";
            source.read = cd::file_reader(cc::counting_root("/r"), tree.leg());
            plan.push_back(std::move(source));
            return plan;
        };
        env.key.value = test_key();
        env.decode = fake_decode;
        env.chunk_items = chunk_items;
        env.max_restarts = max_restarts;
        env.stop = [this] { return written >= stop_rows; };
        Out out;
        out.answer.result = cd::run_slice(env, [&](std::string_view row) {
            out.answer.rows.emplace_back(row);
            ++written;
        });
        const std::string token = out.answer.cursor();
        if (!token.empty()) {
            const auto decoded = cd::decode_cursor(token, test_key());
            REQUIRE(decoded.has_value());
            out.generation = decoded->generation;
            out.has_cursor = true;
        }
        return out;
    }
};

RestartRig nested_tree() {
    RestartRig rig;
    std::size_t seed = 0;
    for (const char* path : {"/r/a/x/f1.pem", "/r/a/x/f2.pem", "/r/a/x/f3.pem", "/r/a/y/g.pem", "/r/b/h.pem"})
        rig.tree.add(path, RestartRig::pem(++seed));
    return rig;
}

bool has_gap_row(const RestartRig::Out& out, std::string_view place) {
    return std::ranges::any_of(out.answer.rows, [&](const std::string& r) {
        return r.starts_with("gap|") && r.find("walk_budget") != std::string::npos && r.find(place) != std::string::npos;
    });
}

} // namespace

TEST_CASE("a directory replaced before every slice is given up at the third restart, and the source goes on past it",
          "[certificates_discover][restart_cap]") {
    RestartRig rig = nested_tree();
    RestartRig::Out out = rig.slice({}); // stands in /r/a/x after the first file
    REQUIRE(out.has_cursor);
    CHECK(out.generation == 0);
    std::vector<std::uint32_t> generations;
    std::size_t gave_up_in = 0;
    for (std::size_t n = 1; n <= 12 && out.has_cursor; ++n) {
        if (n <= 3)
            rig.tree.replace_dir("/r/a/x"); // made again between slices, on each of the first three resumes
        const std::string cursor = out.answer.cursor();
        out = rig.slice(cursor);
        generations.push_back(out.generation);
        if (has_gap_row(out, "/r/a/x")) {
            gave_up_in = n;
            CHECK(out.generation == 0); // the count starts again past the place
        }
    }
    CHECK(gave_up_in == 3); // the first two restarts are read again; the third is one too many
    REQUIRE(generations.size() >= 3);
    CHECK(generations[0] == 1);
    CHECK(generations[1] == 2);
    CHECK_FALSE(out.has_cursor); // the source ended: the rest of the tree was read past the replaced directory
}

TEST_CASE("a slice that restarts nothing ends the run of restarts the cursor counted", "[certificates_discover][restart_cap]") {
    RestartRig rig = nested_tree();
    RestartRig::Out out = rig.slice({});
    REQUIRE(out.has_cursor);
    for (int round = 0; round < 4; ++round) {
        rig.tree.replace_dir("/r/a/x");
        out = rig.slice(out.answer.cursor());
        REQUIRE(out.has_cursor);
        CHECK(out.generation == 1); // one restart
        CHECK_FALSE(has_gap_row(out, "/r/a/x"));
        // the next slice reads on from where the restart stands, the directory unchanged: the count is cleared
        out = rig.slice(out.answer.cursor());
        if (!out.has_cursor)
            break;
        CHECK(out.generation == 0);
    }
}

TEST_CASE("a root replaced before every slice ends the source at the third restart", "[certificates_discover][restart_cap]") {
    RestartRig rig = nested_tree();
    RestartRig::Out out = rig.slice({});
    REQUIRE(out.has_cursor);
    for (int n = 1; n <= 3; ++n) {
        rig.tree.replace_dir("/r");
        out = rig.slice(out.answer.cursor());
        if (n < 3) {
            REQUIRE(out.has_cursor);
            CHECK(out.generation == static_cast<std::uint32_t>(n));
        }
    }
    CHECK_FALSE(out.has_cursor);
    CHECK(has_gap_row(out, "/r"));
    const auto coverage = std::ranges::find_if(out.answer.rows, [](const std::string& r) { return r.starts_with("coverage|"); });
    REQUIRE(coverage != out.answer.rows.end());
    CHECK(coverage->find("partial") != std::string::npos);
    CHECK(coverage->find("walk_budget") != std::string::npos);
}

TEST_CASE("the restarts a source may make in a row are the environment's", "[certificates_discover][restart_cap]") {
    RestartRig rig = nested_tree();
    rig.max_restarts = 1;
    RestartRig::Out out = rig.slice({});
    REQUIRE(out.has_cursor);
    rig.tree.replace_dir("/r/a/x");
    out = rig.slice(out.answer.cursor());
    CHECK(has_gap_row(out, "/r/a/x")); // the first restart is the one too many
}

TEST_CASE("a directory replaced once is restarted once, though each slice ends between the files of one read",
          "[certificates_discover][restart_cap]") {
    for (const char* replaced : {"/r/a/x", "/r"}) {
        CAPTURE(replaced);
        RestartRig rig = nested_tree();
        RestartRig::Out out = rig.slice({}); // reads of one file: the cursor stands in /r/a/x after the first
        REQUIRE(out.has_cursor);
        std::set<std::size_t> seen;
        const auto note_seen = [&](const RestartRig::Out& slice) {
            for (const std::string& row : slice.answer.rows)
                for (std::size_t seed = 1; seed <= 5; ++seed)
                    if (row.starts_with("cert|") && row.find("certificate-" + std::to_string(seed)) != std::string::npos)
                        seen.insert(seed);
        };
        note_seen(out);
        rig.chunk_items = 4;            // from here a read holds four files and a slice is cut after the first of them
        rig.tree.replace_dir(replaced); // made again once, between two slices
        std::vector<std::uint32_t> generations;
        for (int n = 0; n < 12 && out.has_cursor; ++n) {
            out = rig.slice(out.answer.cursor());
            generations.push_back(out.generation);
            CHECK_FALSE(has_gap_row(out, "/r"));
            note_seen(out);
        }
        REQUIRE_FALSE(out.has_cursor); // the source ended
        REQUIRE(generations.size() >= 3);
        CHECK(generations.front() == 1); // the one restart
        for (std::size_t i = 1; i < generations.size(); ++i)
            CHECK(generations[i] == 0); // no later slice restarts anything
        CHECK(seen == std::set<std::size_t>{1, 2, 3, 4, 5});
    }
}

// ---- the carried tail of a read (certificates_carry.hpp) ----

namespace {

cd::Item carry_item(const std::string& name, std::size_t bytes = 4, std::size_t path = 0) {
    cd::Item item;
    item.id = name;
    item.bytes.assign(std::vector<unsigned char>(bytes, 'x'));
    item.position_before = "pos-" + name;
    item.occ.store_or_path = std::string(path, 'p');
    return item;
}

cd::Chunk carry_chunk(std::size_t n, std::size_t bytes = 4, std::size_t path = 0) {
    cd::Chunk chunk;
    for (std::size_t i = 0; i < n; ++i)
        chunk.items.push_back(carry_item("i" + std::to_string(i), bytes, path));
    chunk.end_position = "end";
    return chunk;
}

} // namespace

TEST_CASE("carry: an item is charged for what it holds and for its own size", "[certificates_discover][carry]") {
    const cd::Item bare = carry_item("a", 0);
    const std::size_t base = cd::carry_charge(bare);
    CHECK(base >= sizeof(cd::Item) + bare.id.capacity() + bare.position_before.capacity());
    // what is allocated is what is charged: a buffer or a string past its length counts at its capacity
    const cd::Item bytes = carry_item("a", 1000);
    CHECK(cd::carry_charge(bytes) == base + bytes.bytes.capacity());
    CHECK(bytes.bytes.capacity() >= 1000);
    const cd::Item path = carry_item("a", 0, 500);
    CHECK(cd::carry_charge(path) == base + path.occ.store_or_path.capacity() - bare.occ.store_or_path.capacity());
    CHECK(cd::carry_charge(path) >= base + 500 - bare.occ.store_or_path.capacity());
    cd::Item text = carry_item("a", 0);
    text.row = std::string(300, 'r');
    CHECK(cd::carry_charge(text) == base + text.row.capacity() - bare.row.capacity());
    CHECK(text.row.capacity() >= 300);
    cd::Item props = carry_item("a", 0);
    props.occ.props.push_back({"key", sc::FieldType::text, std::string(200, 'v'), 200, false});
    const sc::Prop& p = props.occ.props.front();
    CHECK(cd::carry_charge(props) == base + props.occ.props.capacity() * sizeof(sc::Prop) + p.key.capacity() + p.value.capacity());
    cd::Item gapped = carry_item("a", 0);
    gapped.gap = cd::SourceStatus{cd::CoverageState::partial, "unreadable_file", std::string(400, 'g')};
    CHECK(cd::carry_charge(gapped) == base + gapped.gap->at.capacity());
}

TEST_CASE("carry: the leading run that fits is bounded by items and by bytes", "[certificates_discover][carry]") {
    const cd::Chunk few = carry_chunk(10);
    CHECK(cd::carry_run(few.items, 0) == 10);
    CHECK(cd::carry_run(few.items, 7) == 3);
    CHECK(cd::carry_run(few.items, 10) == 0);

    const cd::Chunk many = carry_chunk(cd::kMaxCarryItems + 5);
    CHECK(cd::carry_run(many.items, 0) == cd::kMaxCarryItems); // the item bound
    CHECK(cd::carry_run(many.items, 5) == cd::kMaxCarryItems);

    // items that hold no bytes and a long path: the bound is on what they hold, not on their object bytes
    const std::size_t path = 1u << 20;
    const cd::Chunk heavy = carry_chunk(40, 0, path);
    const std::size_t each = cd::carry_charge(heavy.items[0]);
    const std::size_t fit = cd::carry_run(heavy.items, 0);
    CHECK(fit == cd::kMaxCarryBytes / each);
    CHECK(fit < 40);
    CHECK(fit * each <= cd::kMaxCarryBytes);
    CHECK((fit + 1) * each > cd::kMaxCarryBytes);

    // one item over the byte bound: no run
    const cd::Chunk huge = carry_chunk(1, 0, cd::kMaxCarryBytes);
    CHECK(cd::carry_run(huge.items, 0) == 0);

    // the gap entries a carry holds are counted before its first item: each takes the room of its own struct
    const std::size_t entries = cd::kMaxCarryBytes / sizeof(cd::SourceStatus) / 2; // half the bound
    const std::size_t with_gaps = cd::carry_run(heavy.items, 0, entries);
    CHECK(with_gaps == (cd::kMaxCarryBytes - entries * sizeof(cd::SourceStatus)) / each);
    CHECK(with_gaps < fit);
    CHECK(cd::carry_run(few.items, 0, cd::kMaxCarryBytes / sizeof(cd::SourceStatus) + 1) == 0); // gaps alone over it: nothing is kept
}

TEST_CASE("carry: a tail that fits is kept whole with what the read said of the source", "[certificates_discover][carry]") {
    cd::Chunk chunk = carry_chunk(6);
    chunk.finished = false; // a read the clock cut, or a call that did not answer: the source goes on at `end`
    chunk.interrupted = true;
    chunk.unanswered = "deadline_exceeded";
    chunk.complete_reason = cd::Reason{"absent"};
    chunk.gaps.push_back({cd::CoverageState::partial, "unreadable_file", "/x"});
    chunk.tally.add(cd::CoverageState::partial, "prop_over_bound");

    auto carried = cd::carry_of(chunk, 2);
    REQUIRE(carried.has_value());
    REQUIRE(carried->items.size() == 4);
    CHECK(carried->items.front().id == "i2"); // the item the cursor names
    CHECK(carried->items.back().id == "i5");
    CHECK(carried->items.front().position_before == "pos-i2");
    CHECK(carried->end_position == "end");
    CHECK_FALSE(carried->finished);
    REQUIRE(carried->gaps.size() == 1);
    CHECK(carried->gaps.front().state == cd::CoverageState::partial); // the state and the reason go with the tail ...
    CHECK(carried->gaps.front().reason.view() == "unreadable_file");
    CHECK(carried->gaps.front().at.empty()); // ... the place stays with the row the read's own slice wrote
    CHECK(carried->tally.state() == cd::CoverageState::partial);

    const cd::Chunk again = cd::chunk_from_carry(std::move(*carried));
    CHECK(again.ok);
    CHECK(again.items.size() == 4);
    CHECK(again.end_position == "end");
    CHECK_FALSE(again.finished);
    CHECK_FALSE(again.interrupted); // the read this tail stood for was cut: the slice that serves it reads on, it is not cut again
    CHECK(again.unanswered.empty());
    CHECK(again.gaps.size() == 1);
    CHECK_FALSE(again.restarted);
    CHECK_FALSE(again.charged);
    CHECK_FALSE(again.changed);
    CHECK_FALSE(again.give_up.has_value());

    cd::Chunk done = carry_chunk(3); // a read that finished: its tail finishes the source
    done.finished = true;
    done.complete_reason = cd::Reason{"absent"};
    const auto last = cd::carry_of(done, 1);
    REQUIRE(last.has_value());
    CHECK(last->finished);
    CHECK(last->complete_reason.view() == "absent");
}

TEST_CASE("carry: a tail that does not fit ends at the first item left out, and the source goes on from it",
          "[certificates_discover][carry]") {
    const std::size_t path = 1u << 20;
    cd::Chunk chunk = carry_chunk(40, 0, path);
    chunk.finished = true;
    chunk.complete_reason = cd::Reason{"absent"};
    const std::size_t fit = cd::carry_run(chunk.items, 3);
    REQUIRE(fit > 0);
    REQUIRE(3 + fit < 40);
    const std::string first_out = chunk.items[3 + fit].position_before;

    const auto carried = cd::carry_of(chunk, 3);
    REQUIRE(carried.has_value());
    CHECK(carried->items.size() == fit);
    CHECK(carried->end_position == first_out); // not the chunk's end
    CHECK_FALSE(carried->finished);
    CHECK(carried->complete_reason.empty()); // the source is not finished where the tail ends
    CHECK(carried->items.front().id == "i3");

    // the gaps of the chunk take room of their own: enough of them push the last item that fitted out of the tail
    cd::Chunk gapped = carry_chunk(40, 0, path);
    const std::size_t whole = cd::carry_run(gapped.items, 0);
    REQUIRE(whole > 1);
    const std::size_t entries = (cd::kMaxCarryBytes - cd::carry_run(gapped.items, 0) * cd::carry_charge(gapped.items[0])) / sizeof(cd::SourceStatus) + 1;
    gapped.gaps.assign(entries, cd::SourceStatus{cd::CoverageState::partial, "unreadable_file", {}});
    const auto with_gaps = cd::carry_of(gapped, 0);
    REQUIRE(with_gaps.has_value());
    CHECK(with_gaps->items.size() == whole - 1);
    CHECK(with_gaps->gaps.size() == entries);

    // nothing fits: nothing is kept
    cd::Chunk huge = carry_chunk(2, 0, cd::kMaxCarryBytes);
    CHECK_FALSE(cd::carry_of(huge, 0).has_value());
    cd::Chunk done = carry_chunk(3);
    CHECK_FALSE(cd::carry_of(done, 3).has_value());
}

TEST_CASE("carry: the key is the digest of the token, and two tokens never share one", "[certificates_discover][carry]") {
    const std::string a = cd::carry_key("cursor-token-a");
    CHECK(a.size() == 32);
    CHECK(a == cd::carry_key("cursor-token-a"));
    CHECK(a != cd::carry_key("cursor-token-b"));
    CHECK(a != cd::carry_key("cursor-token-a "));
    CHECK(cd::carry_key("").size() == 32);
}

// ---- the driver continues from the tail the last slice ended inside of ----

namespace {

/// One scan of a keyed store of `certs` certificates in small slices, with a carry holder to count with.
struct CarryRig {
    FakeStore store;
    std::vector<cd::Source> plan;
    cc::CountingCarry carry;
    cd::Request req = request_of();
    std::size_t slice_bytes = 20u << 10;
    std::size_t tail = 12u << 10;

    explicit CarryRig(int certs = 600) {
        for (int i = 0; i < certs; ++i)
            store.certs.push_back("carry-certificate-" + std::to_string(i));
        plan = {keyed("win:A", "machine", store)};
    }
    [[nodiscard]] cd::SliceEnv env() {
        cd::SliceEnv e = env_for(req, &plan, slice_bytes, tail);
        e.carry = &carry;
        return e;
    }
    void forget_reads() {
        store.page_calls = 0;
        store.floors.clear();
    }
};

[[nodiscard]] std::size_t gap_rows_in(const std::vector<Answer>& answers) {
    std::size_t n = 0;
    for (const Answer& a : answers)
        n += a.count("gap");
    return n;
}

} // namespace

TEST_CASE("carry: the slices of a keyed scan read each page once and are scan-equal to slices that read it again",
          "[certificates_discover][carry]") {
    CarryRig r;
    r.carry.off = true; // the control: the holder keeps nothing, every slice asks the store
    const std::vector<Answer> again = run_all(r.env());
    const int pages_again = r.store.page_calls;
    r.carry.off = false;
    r.carry.misses = 0;
    r.forget_reads();

    const std::vector<Answer> kept = run_all(r.env());
    REQUIRE(kept.size() > 3);
    CHECK(kept.size() == again.size());
    CHECK(cc::scan_equal(rows_of(kept), rows_of(again)));
    CHECK(r.store.page_calls == 3); // 600 certificates over pages of 256: each page once, whatever the slices
    CHECK(std::set<std::string>(r.store.floors.begin(), r.store.floors.end()).size() == r.store.floors.size());
    CHECK(pages_again > r.store.page_calls); // fails without the carry: every slice reads the page it stands in again
    CHECK(r.carry.hits > 0);
    CHECK(r.carry.hits + r.carry.misses == kept.size() - 1); // every slice with a cursor asked the holder once
    CHECK_FALSE(r.carry.holds());                            // the slice that ended the scan left none
    CHECK(kept.back().cursor().empty());
}

TEST_CASE("carry: only the token the carry was kept under is served it, and a call that names another forgets it",
          "[certificates_discover][carry]") {
    CarryRig r;
    const Answer first = run(r.env(), r.req);
    const std::string c1 = first.cursor();
    REQUIRE_FALSE(c1.empty());
    REQUIRE(r.carry.holds());
    REQUIRE(r.store.page_calls == 1);

    const Answer second = run(r.env(), request_of({{"cursor", c1}}));
    const std::string c2 = second.cursor();
    REQUIRE_FALSE(c2.empty());
    CHECK(r.carry.hits == 1);
    CHECK(r.store.page_calls == 1); // served from the tail: the store was not asked

    // the first cursor again: the carry now held is for the second, so this slice reads the store and gives the same answer
    const Answer replay = run(r.env(), request_of({{"cursor", c1}}));
    CHECK(r.carry.hits == 1);
    CHECK(r.carry.misses == 1);
    CHECK(r.store.page_calls == 2);
    CHECK(replay.rows == second.rows);
}

TEST_CASE("carry: a busy answer leaves the carry for the call that is not busy", "[certificates_discover][carry]") {
    CarryRig r;
    const std::string c1 = run(r.env(), r.req).cursor();
    REQUIRE(r.carry.holds());
    cd::SliceEnv busy_env = r.env();
    busy_env.busy_reason = [] { return std::string_view("device_busy"); };
    const Answer busy = run(busy_env, request_of({{"cursor", c1}}));
    CHECK(busy.result.status == "busy");
    CHECK(r.carry.holds());
    CHECK(r.carry.hits == 0);
    CHECK(r.carry.misses == 0);
    const Answer next = run(r.env(), request_of({{"cursor", c1}}));
    CHECK(next.result.status == "ok");
    CHECK(r.carry.hits == 1);
    CHECK(r.store.page_calls == 1);
}

TEST_CASE("carry: a plan without the cursor's source reads none of the carry and keeps none of it",
          "[certificates_discover][carry]") {
    CarryRig r;
    FakeStore other;
    other.certs = {"another-certificate"};
    const std::string c1 = run(r.env(), r.req).cursor();
    REQUIRE(r.carry.holds());
    r.plan = {keyed("win:0", "machine", other)}; // before the cursor's source, and not the cursor's
    const Answer changed = run(r.env(), request_of({{"cursor", c1}}));
    CHECK(changed.count("cert") == 0);
    CHECK(std::ranges::any_of(changed.rows, [](const std::string& row) { return row.contains("plan_changed"); }));
    CHECK(r.carry.hits == 1); // taken before the plan was looked at
    CHECK_FALSE(r.carry.holds());
    CHECK(r.store.page_calls == 1); // and the cursor's source was not read again
}

TEST_CASE("carry: slices that move nothing keep the carry in place and the third one's successor closes the source",
          "[certificates_discover][carry]") {
    CarryRig r;
    std::string cursor = run(r.env(), r.req).cursor();
    REQUIRE(r.carry.holds());
    REQUIRE(r.carry.kept.size() == 1);
    bool halt = true; // the action's stop answers true before any read
    for (std::uint32_t slice = 1; slice <= cd::kMaxSliceStalls; ++slice) {
        cd::SliceEnv e = r.env();
        e.stop = [&halt] { return halt; };
        const Answer a = run(e, request_of({{"cursor", cursor}}));
        cursor = a.cursor();
        REQUIRE_FALSE(cursor.empty());
        CHECK(r.carry.holds());
        REQUIRE(r.carry.kept.size() == 1 + slice);
        CHECK(r.carry.kept.back().first == r.carry.kept.front().first); // the same item
        CHECK(r.carry.kept.back().items == r.carry.kept.front().items);
        CHECK(r.store.page_calls == 1);
    }
    cd::SliceEnv e = r.env();
    e.stop = [&halt] { return halt; };
    const Answer closed = run(e, request_of({{"cursor", cursor}}));
    CHECK(std::ranges::any_of(closed.rows, [](const std::string& row) { return row.contains("no_progress"); }));
    CHECK(closed.cursor().empty());
    CHECK_FALSE(r.carry.holds()); // taken, never given back
    CHECK(r.store.page_calls == 1);
}

TEST_CASE("carry: a half-written object and the one after it are served from the carry, the source is read once",
          "[certificates_discover][carry]") {
    cc::ListSource list;
    list.n = 400;
    std::vector<cd::Source> plan = {list.source()};
    const auto req = request_of();
    cc::CountingCarry carry;
    auto small = env_for(req, &plan, 8u << 10, 4u << 10); // a slice of a few objects: it ends often
    small.carry = &carry;
    const std::vector<Answer> kept = run_all(small);
    REQUIRE(kept.size() > 10);
    CHECK(list.reads == std::vector<std::string>{""}); // one read of the whole list, every other slice from its tail
    CHECK(carry.hits == kept.size() - 1);
    CHECK_FALSE(carry.holds());

    list.reads.clear();
    carry.off = true;
    const std::vector<Answer> again = run_all(small);
    CHECK(list.reads.size() == again.size()); // without it each slice reads from the cursor's position
    CHECK(cc::scan_equal(rows_of(kept), rows_of(again)));
}

TEST_CASE("carry: a gap the carried read met is written once held and once for each slice that reads it again, and counts in both",
          "[certificates_discover][carry]") {
    cc::ListSource list;
    list.n = 200;
    list.gaps.push_back({cd::CoverageState::partial, "unreadable_file", "/list/bad"});
    std::vector<cd::Source> plan = {list.source()};
    const auto req = request_of();
    cc::CountingCarry carry;
    auto small = env_for(req, &plan, 8u << 10, 4u << 10);
    small.carry = &carry;
    const std::vector<Answer> kept = run_all(small);
    REQUIRE(kept.size() > 3);
    carry.off = true;
    list.reads.clear();
    const std::vector<Answer> again = run_all(small);
    REQUIRE(again.size() >= kept.size()); // each repeated gap row takes room from its slice

    CHECK(gap_rows_in(kept) == 1);            // the slice that read the file wrote the row
    CHECK(gap_rows_in(again) == again.size()); // every slice that read the file from its position met the gap again
    CHECK(cc::scan_equal(rows_of(kept), rows_of(again)));
    // the slice that finished the source reports it partial on both
    for (const auto* run : {&kept, &again}) {
        const auto coverage = std::ranges::find_if(run->back().rows, [](const std::string& r) { return r.starts_with("coverage|"); });
        REQUIRE(coverage != run->back().rows.end());
        CHECK(col(*coverage)[3] == "partial");
        CHECK(col(*coverage)[4].contains("unreadable_file"));
        CHECK(run->back().trailer().contains("|coverage=partial|"));
        CHECK(run->back().trailer().contains("|gaps=1|"));
    }
}

TEST_CASE("carry: a tail over the bound is carried to the bound and the source is read on from the first item left out",
          "[certificates_discover][carry]") {
    cc::ListSource list;
    list.n = 9000;
    std::vector<cd::Source> plan = {list.source()};
    const auto req = request_of();
    cc::CountingCarry carry;
    auto env = env_for(req, &plan);
    env.carry = &carry;
    const std::vector<Answer> kept = run_all(env);
    REQUIRE(kept.size() > 2);
    REQUIRE_FALSE(carry.kept.empty());
    const auto& cut = carry.kept.front();
    CHECK(cut.items == cd::kMaxCarryItems);
    CHECK_FALSE(cut.finished);
    const std::size_t first = std::stoull(cut.first.substr(4));
    CHECK(cut.end_position == cc::ListSource::position_of(first + cd::kMaxCarryItems));
    REQUIRE(list.reads.size() == 2); // the whole list once, then the rest of it from where the carry ended
    CHECK(list.reads[0].empty());
    CHECK(list.reads[1] == cut.end_position);

    carry.off = true;
    list.reads.clear();
    const std::vector<Answer> again = run_all(env);
    CHECK(list.reads.size() == again.size());
    CHECK(cc::scan_equal(rows_of(kept), rows_of(again)));
}

// ---- an object over 4 MiB is delivered in pieces, behind one admission gate ----

namespace {

using PieceBytes = std::vector<unsigned char>;
namespace corpus = yuzu::test::certcorpus;

/// The size of an object that is pieced and no larger than it must be: a quarter MiB over the 4 MiB bound, two pieces.
constexpr std::size_t kPieced = sc::kMaxObjectBytes + (256u << 10);

/// A certificate of exactly `target` bytes: one unknown extension grown to fit, filled with `fill`.
PieceBytes grown_cert(std::size_t target, unsigned char fill = 0x5a) {
    std::size_t n = target - 400;
    for (int i = 0; i < 8; ++i) {
        const PieceBytes b = corpus::synthetic_cert(
            corpus::tlv(0x30, corpus::cat({corpus::oid_of({0x55, 0x1D, 0x63}), corpus::tlv(0x04, PieceBytes(n, fill))})));
        if (b.size() == target)
            return b;
        n = n + target - b.size();
    }
    FAIL("no extension size gives the certificate size");
    return {};
}

/// A key (a PKCS#8 shape) of `target` bytes: an opening that does not read as a certificate or a list.
PieceBytes grown_key(std::size_t target) {
    return corpus::tlv(0x30, corpus::cat({corpus::tlv(0x02, PieceBytes{0}), corpus::tlv(0x30, corpus::oid_of({0x2B, 0x65, 0x70})),
                                          corpus::tlv(0x04, PieceBytes(target - 40, 0x33))}));
}

/// One piece to deliver: `object` of the source's objects, from `offset`.
struct Step {
    std::size_t object = 0;
    std::size_t offset = 0;
};

/// A source that delivers the pieces of `objects` one per read, in the order of `steps`; its position is the step's index.
/// Every item is one occurrence of its object (the same store and discriminator), as a store hands out its copy.
cd::Source piece_source(const std::string& id, std::vector<std::shared_ptr<const PieceBytes>> objects, std::vector<Step> steps,
                        sc::Kind kind = sc::Kind::x509) {
    cd::Source s;
    s.id = id;
    s.kind = "machine";
    std::vector<std::string> ids;
    for (const auto& o : objects)
        ids.push_back(sc::object_id(*o));
    s.read = [objects = std::move(objects), ids = std::move(ids), steps = std::move(steps), kind](const std::string& position,
                                                                                                    std::size_t, std::size_t) {
        cd::Chunk c;
        const std::size_t at = position.empty() ? 0 : std::stoul(position);
        const Step& step = steps[at];
        const PieceBytes& whole = *objects[step.object];
        cd::Item it;
        it.id = ids[step.object];
        it.kind = kind;
        it.der_len = whole.size();
        it.piece_offset = step.offset;
        it.bytes.assign({whole.data() + step.offset, (std::min)(sc::kPieceBytes, whole.size() - step.offset)});
        it.occ.source_kind = "machine";
        it.occ.source_id = "fake";
        it.occ.store_id = "Fake\\Store";
        it.occ.store_or_path = "Fake\\Store";
        it.occ.discriminator = "0";
        it.position_before = position;
        c.items.push_back(std::move(it));
        c.finished = at + 1 >= steps.size();
        c.end_position = std::to_string(at + 1);
        return c;
    };
    return s;
}

/// The pieces of one object, front to back.
std::vector<Step> every_piece(const PieceBytes& whole, std::size_t object = 0) {
    std::vector<Step> out;
    for (std::size_t off = 0; off < whole.size(); off += sc::kPieceBytes)
        out.push_back({object, off});
    return out;
}

/// The bytes of `id` the `bytes` rows of some answers hold, in the order written, and whether every row began where the
/// one before it ended and named one total.
struct Assembled {
    std::string bytes;
    bool contiguous = true;
    std::set<std::string> totals;
    std::size_t rows = 0;
};

Assembled assembled(const std::vector<Answer>& answers, const std::string& id) {
    Assembled out;
    for (const auto& a : answers)
        for (const auto& r : a.rows)
            if (r.starts_with("bytes|")) {
                const auto c = col(r);
                if (c[1] != id)
                    continue;
                ++out.rows;
                out.contiguous = out.contiguous && std::stoull(c[2]) == out.bytes.size();
                out.totals.insert(c[3]);
                const auto raw = yuzu::shared::base64_decode(c[4]);
                REQUIRE(raw.has_value());
                out.bytes += *raw;
            }
    return out;
}

std::size_t rows_of_kind(const std::vector<Answer>& answers, std::string_view kind) {
    std::size_t n = 0;
    for (const auto& a : answers)
        n += a.count(kind);
    return n;
}

std::string as_text(const PieceBytes& b) {
    return std::string(b.begin(), b.end());
}

} // namespace

TEST_CASE("pieces: three pieces of one certificate are one object, in order, with no gap or overlap and no over_object_bound",
          "[certificates_discover][pieces]") {
    const auto whole = std::make_shared<const PieceBytes>(grown_cert(9u << 20));
    REQUIRE(whole->size() > 2 * sc::kPieceBytes);
    std::vector<cd::Source> plan = {piece_source("p", {whole}, every_piece(*whole))};
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan, 3u << 20, 512u << 10), {}, 40);
    REQUIRE(answers.size() > 3);
    const std::string id = sc::object_id(*whole);
    const Assembled got = assembled(answers, id);
    CHECK((got.bytes == as_text(*whole)));
    CHECK(got.contiguous);
    CHECK(got.totals == std::set<std::string>{std::to_string(whole->size())});
    CHECK(got.rows == (whole->size() + sc::kBytesChunkRaw - 1) / sc::kBytesChunkRaw);
    CHECK(rows_of_kind(answers, "occ") == 1); // the first piece writes the group, a later piece no occ or cert row
    CHECK(rows_of_kind(answers, "cert") == 1);
    for (const auto& a : answers)
        for (const auto& r : a.rows) {
            CHECK(r.find("over_object_bound") == std::string::npos);
            if (r.starts_with("cert|")) {
                const auto c = col(r);
                CHECK(c[3] == "skipped");
                CHECK(c[11] == "delivered_in_pieces");
            }
        }
    // counted once, on the last piece
    CHECK(coverage_by_source(answers.back()).at("p")[1] == "complete");
    CHECK(coverage_by_source(answers.back()).at("p")[3] == "objects=1");
    for (std::size_t i = 0; i + 1 < answers.size(); ++i)
        CHECK(coverage_by_source(answers[i]).at("p")[3] == "objects=0");
    CHECK(answers.back().trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("pieces: a slice full inside a piece ends at the same row of the same piece and the next slice goes on from it",
          "[certificates_discover][pieces]") {
    const auto whole = std::make_shared<const PieceBytes>(grown_cert(9u << 20));
    std::vector<cd::Source> plan = {piece_source("p", {whole}, every_piece(*whole))};
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan, 2u << 20, 512u << 10), {}, 60);
    REQUIRE(answers.size() > 5);
    bool inside = false;
    std::string last_row;
    for (const auto& a : answers) {
        const std::string token = a.cursor();
        if (token.empty())
            continue;
        const auto state = cd::decode_cursor(token, test_key());
        REQUIRE(state.has_value());
        inside = inside || state->pending_row != 0;
        // a cursor that ends the slice in a piece holds the occurrence and the row; one that ends between two pieces the first row
        CHECK_FALSE(cd::detail::all_zero(state->pending_occ));
    }
    CHECK(inside);
    const Assembled got = assembled(answers, sc::object_id(*whole));
    CHECK((got.bytes == as_text(*whole))); // byte for byte, whichever row a slice ended at
    CHECK(got.contiguous);
}

TEST_CASE("pieces: a predicate that matches nothing does not hide a pieced object", "[certificates_discover][pieces]") {
    const auto whole = std::make_shared<const PieceBytes>(grown_cert(kPieced));
    std::vector<cd::Source> plan = {piece_source("p", {whole}, every_piece(*whole))};
    const auto req = request_of({{"issuer", "nobody"}});
    const auto answers = run_all(env_for(req, &plan, 8u << 20, 512u << 10), {{"issuer", "nobody"}}, 20);
    CHECK(rows_of_kind(answers, "occ") == 1);
    CHECK((assembled(answers, sc::object_id(*whole)).bytes == as_text(*whole)));
    CHECK(coverage_by_source(answers.back()).at("p")[3] == "objects=1");
}

TEST_CASE("pieces: a first piece whose opening is not the kind it is offered as writes no row and no byte, and the source is partial",
          "[certificates_discover][pieces][gate]") {
    const auto key = std::make_shared<const PieceBytes>(grown_key(kPieced));
    const auto foreign = std::make_shared<const PieceBytes>(corpus::tlv(0x30, PieceBytes(kPieced, 0x11)));
    const auto certificate = std::make_shared<const PieceBytes>(grown_cert(kPieced));
    const auto over = std::make_shared<const PieceBytes>(grown_cert(sc::kMaxPiecedObjectBytes + 1));
    struct Case {
        std::shared_ptr<const PieceBytes> object;
        sc::Kind kind;
    };
    for (const Case& c : {Case{key, sc::Kind::x509}, Case{key, sc::Kind::crl}, Case{foreign, sc::Kind::x509},
                          Case{foreign, sc::Kind::crl}, Case{certificate, sc::Kind::crl}, Case{over, sc::Kind::x509},
                          Case{certificate, sc::Kind::csr}}) {
        INFO(sc::kind_name(c.kind) << " " << c.object->size());
        // the source offers the first piece only: a source that checks the opening itself (the keyed and file readers do)
        // offers no more, and the gate is what holds a source that does not
        std::vector<cd::Source> plan = {piece_source("p", {c.object}, {{0, 0}}, c.kind)};
        const auto req = request_of();
        const Answer a = run(env_for(req, &plan, 8u << 20, 512u << 10), req);
        CHECK(a.count("occ") == 0);
        CHECK(a.count("cert") == 0);
        CHECK(a.count("bytes") == 0);
        CHECK(a.count("prop") == 0);
        const auto cov = coverage_by_source(a).at("p");
        CHECK(cov[1] == "partial");
        CHECK(cov[2] == "unreadable_file");
        CHECK(cov[3] == "objects=0");
    }
}

TEST_CASE("pieces: a later piece is written only for the occurrence the cursor holds, else no row and the source is partial changed",
          "[certificates_discover][pieces][gate]") {
    const auto a = std::make_shared<const PieceBytes>(grown_cert(kPieced, 0x41));
    const auto b = std::make_shared<const PieceBytes>(grown_cert(kPieced, 0x42));
    REQUIRE(sc::object_id(*a) != sc::object_id(*b));
    const auto req = request_of();
    const auto env = [&](std::vector<cd::Source>& plan) { return env_for(req, &plan, 8u << 20, 512u << 10); };
    {
        // a later piece with no first piece before it
        std::vector<cd::Source> plan = {piece_source("p", {a}, {{0, sc::kPieceBytes}})};
        const Answer one = run(env(plan), req);
        CHECK(one.count("bytes") == 0);
        CHECK(one.count("occ") == 0);
        const auto cov = coverage_by_source(one).at("p");
        CHECK(cov[1] == "partial");
        CHECK(cov[2] == "changed");
        CHECK(cov[3] == "objects=0");
    }
    {
        // the first piece of A, then a later piece of B: B's piece is not A's, and A is not counted (its last piece never came)
        std::vector<cd::Source> plan = {piece_source("p", {a, b}, {{0, 0}, {1, sc::kPieceBytes}})};
        const auto answers = run_all(env(plan), {}, 10);
        CHECK(assembled(answers, sc::object_id(*b)).rows == 0);
        CHECK((assembled(answers, sc::object_id(*a)).bytes == as_text(*a).substr(0, sc::kPieceBytes)));
        CHECK(coverage_by_source(answers.back()).at("p")[2] == "changed");
        CHECK(coverage_by_source(answers.back()).at("p")[3] == "objects=0");
    }
    {
        // the piece after the first is of another object whose first piece was written: only one object's bytes are written
        std::vector<cd::Source> plan = {piece_source("p", {a, b}, {{0, 0}, {1, 0}, {0, sc::kPieceBytes}})};
        const auto answers = run_all(env(plan), {}, 10);
        CHECK((assembled(answers, sc::object_id(*b)).bytes == as_text(*b).substr(0, sc::kPieceBytes)));
        CHECK((assembled(answers, sc::object_id(*a)).bytes == as_text(*a).substr(0, sc::kPieceBytes))); // A's tail is not written
    }
}

TEST_CASE("pieces: a carried piece keeps its window and its bytes are charged, and a carried request piece writes no row",
          "[certificates_discover][pieces][carry]") {
    // text rows fill the slice, so the pieces behind them are carried to the slice that goes on
    const auto whole = std::make_shared<const PieceBytes>(grown_cert(kPieced));
    const auto csr = std::make_shared<const PieceBytes>(grown_cert(kPieced, 0x77));
    cd::Source s;
    s.id = "m";
    s.kind = "machine";
    s.unit = "rows";
    const std::string whole_id = sc::object_id(*whole);
    const std::string csr_id = sc::object_id(*csr);
    s.read = [=](const std::string& position, std::size_t, std::size_t) {
        cd::Chunk c;
        if (!position.empty())
            return c; // everything came in the first read
        for (std::size_t i = 0; i < 12; ++i) {
            cd::Item it;
            it.row = "text|" + std::to_string(i) + "|" + std::string(40u << 10, 'x');
            it.position_before = "t" + std::to_string(i);
            c.items.push_back(std::move(it));
        }
        const auto piece = [&](const PieceBytes& object, const std::string& id, sc::Kind kind, std::size_t offset,
                               const std::string& at) {
            cd::Item it;
            it.id = id;
            it.kind = kind;
            it.der_len = object.size();
            it.piece_offset = offset;
            it.bytes.assign({object.data() + offset, (std::min)(sc::kPieceBytes, object.size() - offset)});
            it.occ.source_kind = "machine";
            it.occ.source_id = "fake";
            it.occ.store_id = "Fake\\Store";
            it.occ.store_or_path = "Fake\\Store";
            it.occ.discriminator = "0";
            it.position_before = at;
            c.items.push_back(std::move(it));
        };
        piece(*csr, csr_id, sc::Kind::csr, 0, "r0");
        piece(*csr, csr_id, sc::Kind::csr, sc::kPieceBytes, "r1");
        piece(*whole, whole_id, sc::Kind::x509, 0, "w0");
        piece(*whole, whole_id, sc::Kind::x509, sc::kPieceBytes, "w1");
        c.finished = true;
        return c;
    };
    std::vector<cd::Source> plan = {s};
    const auto req = request_of();
    cc::CountingCarry carry;
    auto env = env_for(req, &plan, 400u << 10, 200u << 10);
    env.carry = &carry;
    const auto answers = run_all(env, {}, 200);
    CHECK(carry.hits > 0);
    // the carry holds the pieces whole: the window of each is charged, and the bound that holds a carry holds them
    REQUIRE_FALSE(carry.kept.empty());
    cd::Item probe;
    probe.bytes.assign({whole->data(), sc::kPieceBytes});
    CHECK(cd::carry_charge(probe) >= sc::kPieceBytes);
    CHECK(cd::carry_charge(probe) <= cd::kMaxCarryBytes);
    // a request has no row and no byte of it, carried or not; the object's two pieces are one object
    CHECK(assembled(answers, csr_id).rows == 0);
    const Assembled got = assembled(answers, whole_id);
    CHECK((got.bytes == as_text(*whole)));
    CHECK(got.contiguous);
    CHECK(rows_of_kind(answers, "occ") == 1);
    // the slice that wrote the request's pieces says what it met: the first piece is unreadable, the later one not the cursor's
    std::set<std::string> reasons;
    for (const auto& a : answers)
        if (const auto c = coverage_by_source(a).at("m"); c[1] == "partial")
            reasons.insert(c[2]);
    CHECK(reasons == std::set<std::string>{"unreadable_file,changed"});
}

// ---- a keyed store delivers an object over 4 MiB in pieces ----

namespace {

namespace wcs = yuzu::agent::win;

/// A store as the Windows page read serves it: the real two-pass page over fixed contents, its items mapped as the shell maps
/// them. Every call is counted, with the piece it was asked for.
struct OsStore {
    std::vector<PieceBytes> objects;
    int page_calls = 0;
    std::vector<std::pair<std::string, std::size_t>> asked;

    cd::KeyedPage page(const std::string& floor, std::size_t items, std::size_t bytes, const std::string& piece_id,
                       std::size_t piece_offset) {
        ++page_calls;
        asked.emplace_back(piece_id, piece_offset);
        std::size_t at = 0;
        wcs::CertStoreOps ops;
        ops.next = [&]() -> std::optional<std::span<const std::uint8_t>> {
            if (at >= objects.size())
                return std::nullopt;
            return std::span<const std::uint8_t>(objects[at++]);
        };
        ops.rewind = [&] { at = 0; };
        ops.read_props = [](wcs::CertStoreItem&) {};
        const wcs::CertStorePage read = wcs::detail::page_cert_store(ops, floor, items, bytes, piece_id, piece_offset);
        cd::KeyedPage p;
        p.more = read.more;
        p.changed = read.changed;
        for (const wcs::CertStoreItem& it : read.items)
            p.items.push_back(cd::keyed_item_of(it, "machine", "fake", "Fake\\Store"));
        return p;
    }
    cd::ReadFn reader() {
        return cd::keyed_reader([this](const std::string& floor, std::size_t items, std::size_t bytes, const std::string& piece_id,
                                       std::size_t piece_offset) { return page(floor, items, bytes, piece_id, piece_offset); });
    }
    cd::Source source(const std::string& id) {
        cd::Source s;
        s.id = id;
        s.kind = "machine";
        s.read = reader();
        return s;
    }
};

std::string id_of_bytes(const PieceBytes& b) {
    return sc::object_id(b);
}

/// A certificate of `target` bytes whose id sorts after (`after` true) or before `other`, found by changing its filler.
PieceBytes grown_cert_beside(std::size_t target, const std::string& other, bool after) {
    for (unsigned fill = 0x30; fill < 0x7f; ++fill) {
        PieceBytes b = grown_cert(target, static_cast<unsigned char>(fill));
        if ((id_of_bytes(b) > other) == after)
            return b;
    }
    FAIL("no filler gives the order");
    return {};
}

std::string piece_at(std::size_t offset, const std::string& id) {
    return "+" + std::to_string(offset) + "@" + id;
}

} // namespace

TEST_CASE("keyed pieces: a read delivers one piece, its position ends at the next piece, and the last piece goes to the floor",
          "[certificates_discover][pieces][keyed]") {
    OsStore os;
    os.objects = {grown_cert(kPieced)};
    const std::string id = id_of_bytes(os.objects[0]);
    const auto read = os.reader();

    const cd::Chunk first = read("", 256, 8u << 20);
    REQUIRE(first.ok);
    REQUIRE(first.items.size() == 1);
    CHECK(first.items[0].pieced());
    CHECK(first.items[0].piece_offset == 0);
    CHECK(first.items[0].bytes.size() == sc::kPieceBytes);
    CHECK(first.items[0].der_len == os.objects[0].size());
    CHECK(first.items[0].position_before.empty());
    CHECK_FALSE(first.finished);
    CHECK(first.end_position == piece_at(sc::kPieceBytes, id));
    CHECK(os.asked.back() == std::make_pair(std::string{}, std::size_t{0}));

    const cd::Chunk second = read(first.end_position, 256, 8u << 20);
    REQUIRE(second.ok);
    REQUIRE(second.items.size() == 1);
    CHECK(second.items[0].piece_offset == sc::kPieceBytes);
    CHECK(second.items[0].bytes.size() == os.objects[0].size() - sc::kPieceBytes);
    CHECK(second.items[0].last_piece());
    CHECK(second.items[0].position_before == first.end_position); // a slice that ends here resumes at this piece
    CHECK(second.finished);
    CHECK(os.asked.back() == std::make_pair(id, sc::kPieceBytes)); // the page was asked for exactly that piece of that object
    CHECK(os.page_calls == 2);
}

TEST_CASE("keyed pieces: a piece ends its chunk wherever it stands in the page, and the floor after it is the object's id",
          "[certificates_discover][pieces][keyed]") {
    const PieceBytes small = corpus::synthetic_cert(PieceBytes{});
    const std::string small_id = id_of_bytes(small);
    {
        // a small certificate before the piece: it is delivered whole, the piece ends the chunk, and the position names the floor
        OsStore os;
        const PieceBytes big = grown_cert_beside(kPieced, small_id, /*after=*/true);
        os.objects = {big, small};
        const std::string id = id_of_bytes(big);
        const cd::Chunk c = os.reader()("", 256, 8u << 20);
        REQUIRE(c.items.size() == 2);
        CHECK_FALSE(c.items[0].pieced());
        CHECK(c.items[0].id == small_id);
        CHECK(c.items[1].pieced());
        CHECK(c.items[1].position_before == small_id);
        CHECK(c.end_position == small_id + piece_at(sc::kPieceBytes, id));
        CHECK_FALSE(c.finished);
    }
    {
        // a small certificate after the last piece: it is read from the floor
        OsStore os;
        const PieceBytes big = grown_cert_beside(kPieced, small_id, /*after=*/false);
        os.objects = {big, small};
        const std::string id = id_of_bytes(big);
        const auto read = os.reader();
        const cd::Chunk last = read(piece_at(sc::kPieceBytes, id), 256, 8u << 20);
        REQUIRE(last.items.size() == 1);
        CHECK(last.items[0].last_piece());
        CHECK_FALSE(last.finished); // the small certificate is still above the floor
        CHECK(last.end_position == id);
        const cd::Chunk rest = read(last.end_position, 256, 8u << 20);
        REQUIRE(rest.items.size() == 1);
        CHECK(rest.items[0].id == small_id);
        CHECK(rest.finished);
    }
}

TEST_CASE("keyed pieces: copies of one object are delivered one after the other, each by its own pieces",
          "[certificates_discover][pieces][keyed]") {
    OsStore os;
    os.objects = {grown_cert(kPieced), grown_cert(kPieced)}; // two copies of one certificate
    const std::string id = id_of_bytes(os.objects[0]);
    const auto read = os.reader();
    const std::size_t piece = sc::kPieceBytes;

    const cd::Chunk a = read("", 256, 8u << 20);
    REQUIRE(a.items.size() == 1);
    CHECK(a.items[0].occ.discriminator == "0");
    CHECK(a.end_position == piece_at(piece, id));
    const cd::Chunk b = read(a.end_position, 256, 8u << 20);
    REQUIRE(b.items.size() == 1);
    CHECK(b.items[0].last_piece());
    CHECK(b.end_position == "#1@" + id + "/2"); // the next copy of the run
    CHECK_FALSE(b.finished);
    const cd::Chunk c = read(b.end_position, 256, 8u << 20);
    REQUIRE(c.items.size() == 1);
    CHECK(c.items[0].occ.discriminator == "1");
    CHECK(c.items[0].piece_offset == 0);
    CHECK(c.items[0].position_before == "#1@" + id + "/2");
    CHECK(c.end_position == "#1@" + id + "/2" + piece_at(piece, id));
    const cd::Chunk d = read(c.end_position, 256, 8u << 20);
    REQUIRE(d.items.size() == 1);
    CHECK(d.items[0].occ.discriminator == "1");
    CHECK(d.items[0].piece_offset == piece);
    CHECK(d.items[0].position_before == c.end_position);
    CHECK(d.items[0].last_piece());
    CHECK(d.end_position == id);
    CHECK(d.finished);

    // three copies are held by no page: the run is the existing duplicate_run_over_page, never a loop
    OsStore three;
    three.objects = {os.objects[0], os.objects[0], os.objects[0]};
    const cd::Chunk none = three.reader()("", 256, 8u << 20);
    CHECK_FALSE(none.ok);
    CHECK(none.failure.reason == "duplicate_run_over_page");
}

TEST_CASE("keyed pieces: a store that changed since the last piece is delivered from its first piece, with one gap and one page call",
          "[certificates_discover][pieces][keyed]") {
    const PieceBytes was = grown_cert(kPieced, 0x41);
    const PieceBytes now = grown_cert(kPieced, 0x42);
    const std::string was_id = id_of_bytes(was);
    {
        // the object the position names is gone and another is in the store
        OsStore os;
        os.objects = {now};
        const cd::Chunk c = os.reader()(piece_at(sc::kPieceBytes, was_id), 256, 8u << 20);
        REQUIRE(c.ok);
        REQUIRE(c.items.size() == 1);
        CHECK(c.items[0].id == id_of_bytes(now));
        CHECK(c.items[0].piece_offset == 0); // never bytes of one object under the offset of another
        CHECK(c.items[0].bytes.size() == sc::kPieceBytes);
        REQUIRE(c.gaps.size() == 1);
        CHECK(c.gaps[0].state == cd::CoverageState::partial);
        CHECK(c.gaps[0].reason == "store_changed_during_read");
        CHECK(os.page_calls == 1);
    }
    {
        // the store holds nothing of the kind: an empty, finished read that says the store changed
        OsStore os;
        os.objects = {corpus::synthetic_cert(PieceBytes{})};
        const cd::Chunk c = os.reader()(piece_at(sc::kPieceBytes, was_id), 256, 8u << 20);
        REQUIRE(c.ok);
        REQUIRE(c.gaps.size() == 1);
        CHECK(c.gaps[0].reason == "store_changed_during_read");
        CHECK(os.page_calls == 1);
    }
    {
        // the store is as it was: no gap
        OsStore os;
        os.objects = {was};
        const cd::Chunk c = os.reader()(piece_at(sc::kPieceBytes, was_id), 256, 8u << 20);
        REQUIRE(c.items.size() == 1);
        CHECK(c.items[0].piece_offset == sc::kPieceBytes);
        CHECK(c.gaps.empty());
    }
}

TEST_CASE("keyed pieces: an object over 4 MiB whose opening is not a certificate is no item and an unreadable_file gap",
          "[certificates_discover][pieces][keyed][gate]") {
    const PieceBytes small = corpus::synthetic_cert(PieceBytes{});
    OsStore os;
    os.objects = {grown_key(kPieced), small};
    const auto read = os.reader();
    const cd::Chunk c = read("", 256, 8u << 20);
    REQUIRE(c.ok);
    REQUIRE(c.items.size() == 1); // the small certificate, whatever the order the two sort in
    CHECK(c.items[0].id == id_of_bytes(small));
    CHECK_FALSE(c.items[0].pieced());
    REQUIRE(c.gaps.size() == 1);
    CHECK(c.gaps[0].state == cd::CoverageState::partial);
    CHECK(c.gaps[0].reason == "unreadable_file");
    CHECK(c.finished);
    CHECK(os.page_calls == 1); // one read, the floor goes past the refused object
    // the refused object is alone: an empty finished read with the gap
    OsStore alone;
    alone.objects = {grown_key(kPieced)};
    const cd::Chunk one = alone.reader()("", 256, 8u << 20);
    CHECK(one.items.empty());
    CHECK(one.finished);
    REQUIRE(one.gaps.size() == 1);
    CHECK(one.gaps[0].reason == "unreadable_file");
}

TEST_CASE("keyed pieces: an object of exactly 16 MiB is in pieces and one byte more is over_object_bound", "[certificates_discover][pieces][keyed][pieces_heavy]") {
    OsStore at;
    at.objects = {grown_cert(sc::kMaxPiecedObjectBytes)};
    const cd::Chunk c = at.reader()("", 256, 8u << 20);
    REQUIRE(c.items.size() == 1);
    CHECK(c.items[0].pieced());
    CHECK(c.items[0].der_len == sc::kMaxPiecedObjectBytes);
    OsStore over;
    over.objects = {grown_cert(sc::kMaxPiecedObjectBytes + 1)};
    const cd::Chunk o = over.reader()("", 256, 8u << 20);
    REQUIRE(o.items.size() == 1);
    CHECK(o.items[0].over_object_bound);
    CHECK_FALSE(o.items[0].pieced());
    CHECK(o.items[0].bytes.size() == 0);
}

TEST_CASE("keyed pieces: a store with a certificate over 4 MiB is read through small slices, byte for byte, and counted once",
          "[certificates_discover][pieces][keyed]") {
    OsStore os;
    os.objects = {grown_cert(kPieced), corpus::synthetic_cert(PieceBytes{}), grown_cert(1u << 20, 0x66)};
    std::vector<cd::Source> plan = {os.source("win:Fake")};
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan, 2u << 20, 512u << 10), {}, 60);
    REQUIRE(answers.size() > 3);
    const std::string big_id = id_of_bytes(os.objects[0]);
    const Assembled got = assembled(answers, big_id);
    CHECK((got.bytes == as_text(os.objects[0])));
    CHECK(got.contiguous);
    CHECK((assembled(answers, id_of_bytes(os.objects[1])).bytes == as_text(os.objects[1])));
    CHECK((assembled(answers, id_of_bytes(os.objects[2])).bytes == as_text(os.objects[2])));
    CHECK(coverage_by_source(answers.back()).at("win:Fake")[1] == "complete");
    std::size_t counted = 0;
    for (const auto& a : answers)
        if (const auto cov = coverage_by_source(a); cov.contains("win:Fake"))
            counted += std::stoul(cov.at("win:Fake")[3].substr(std::string("objects=").size()));
    CHECK(counted == 3); // each object once, however many slices its pieces fell in
    CHECK(rows_of_kind(answers, "occ") == 3);
    CHECK(answers.back().trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("pieces: three certificates over 4 MiB through the production slice budgets are byte for byte what the store holds",
          "[certificates_discover][pieces][keyed]") {
    OsStore os;
    os.objects = {grown_cert(kPieced), grown_cert(kPieced, 0x66), grown_cert(kPieced, 0x77)};
    std::vector<cd::Source> plan = {os.source("win:Fake")};
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan, sc::kSliceBytes, sc::kTailReserve), {}, 20);
    REQUIRE(answers.size() == 3);
    const std::vector<std::string> states = {"continuing", "continuing", "complete"};
    for (std::size_t i = 0; i < answers.size(); ++i)
        CHECK(coverage_by_source(answers[i]).at("win:Fake")[1] == states[i]);
    for (const PieceBytes& object : os.objects) {
        const std::string id = id_of_bytes(object);
        const Assembled got = assembled(answers, id);
        CHECK((got.bytes == as_text(object)));
        CHECK(got.contiguous);
        CHECK(id_of_bytes(PieceBytes(got.bytes.begin(), got.bytes.end())) == id); // the bytes hash to the id the rows carry
    }
    CHECK(rows_of_kind(answers, "occ") == 3);
    for (const auto& a : answers)
        for (const auto& r : a.rows)
            CHECK(r.find("over_object_bound") == std::string::npos);
    CHECK(answers.back().trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

// ---- a PEM list delivers a block over 4 MiB in pieces ----

namespace {

/// A CERTIFICATE block of `der`, its body wrapped at 64 columns.
std::string pem_block(const PieceBytes& der) {
    const std::string body = yuzu::shared::base64_encode(as_text(der));
    std::string out = "-----BEGIN CERTIFICATE-----\n";
    for (std::size_t i = 0; i < body.size(); i += 64)
        out += body.substr(i, 64) + "\n";
    return out + "-----END CERTIFICATE-----\n";
}

struct PemList {
    std::string text;
    sc::PemScan scan;
    explicit PemList(const std::vector<PieceBytes>& ders) {
        for (const auto& d : ders)
            text += pem_block(d);
        sc::Budget budget = sc::production_budget([] { return false; });
        scan = sc::scan_pem(text, budget);
    }
    cd::Chunk read(std::string_view position) const {
        cd::Chunk chunk;
        cd::pem_list_chunk(chunk, scan, text, position, {"user", "mac:login", "/Users/u/login.keychain-db", "u"});
        return chunk;
    }
};

} // namespace

TEST_CASE("pem list pieces: a block over 4 MiB is one piece a read, its position names the next, and its neighbours are whole",
          "[certificates_discover][pieces][list]") {
    const PieceBytes a = corpus::synthetic_cert(PieceBytes{});
    const PieceBytes big = grown_cert(kPieced);
    const PieceBytes b = grown_cert(300u << 10, 0x31);
    const PemList list({a, big, b});
    REQUIRE(list.scan.blocks.size() == 3);
    REQUIRE(list.scan.blocks[1].oversize.has_value());
    const std::string id = id_of_bytes(big);

    const cd::Chunk first = list.read("");
    REQUIRE(first.items.size() == 2); // A whole, then the first piece, which ends the chunk
    CHECK_FALSE(first.items[0].pieced());
    CHECK(first.items[0].bytes.size() == a.size());
    CHECK(first.items[1].pieced());
    CHECK(first.items[1].id == id);
    CHECK(first.items[1].piece_offset == 0);
    CHECK(first.items[1].bytes.size() == sc::kPieceBytes);
    CHECK(first.items[1].der_len == big.size());
    CHECK(std::equal(first.items[1].bytes.data(), first.items[1].bytes.data() + sc::kPieceBytes, big.begin()));
    CHECK_FALSE(first.finished);
    const std::string block_position = first.items[1].position_before;
    CHECK(first.end_position == block_position + piece_at(sc::kPieceBytes, id));

    const cd::Chunk second = list.read(first.end_position);
    REQUIRE(second.items.size() == 1);
    CHECK(second.items[0].piece_offset == sc::kPieceBytes);
    CHECK(second.items[0].position_before == first.end_position);
    CHECK(second.items[0].last_piece());
    CHECK(second.items[0].bytes.size() == big.size() - sc::kPieceBytes);
    CHECK(std::equal(second.items[0].bytes.data(), second.items[0].bytes.data() + second.items[0].bytes.size(),
                     big.begin() + static_cast<std::ptrdiff_t>(sc::kPieceBytes)));
    CHECK_FALSE(second.finished);
    const cd::Chunk rest = list.read(second.end_position);
    REQUIRE(rest.items.size() == 1);
    CHECK(rest.items[0].id == id_of_bytes(b));
    CHECK(rest.finished);
    CHECK(first.gaps.empty());
}

TEST_CASE("pem list pieces: a block whose body is not a certificate is a gap and no bytes, and the blocks around it are read",
          "[certificates_discover][pieces][list][gate]") {
    const PieceBytes a = corpus::synthetic_cert(PieceBytes{});
    const PemList list({a, grown_key(kPieced), grown_cert(300u << 10, 0x31)});
    REQUIRE(list.scan.blocks.size() == 3);
    const cd::Chunk c = list.read("");
    REQUIRE(c.items.size() == 2); // the two certificates; the key is no item
    CHECK(c.items[0].id == id_of_bytes(a));
    CHECK_FALSE(c.items[1].pieced());
    REQUIRE(c.gaps.size() == 1);
    CHECK(c.gaps[0].reason == "unreadable_file");
    CHECK(c.finished);
    for (const auto& it : c.items)
        CHECK(it.der_len <= sc::kMaxObjectBytes);
}

TEST_CASE("pem list pieces: a piece asked of an object that is not at the place is read from its first piece, with a gap",
          "[certificates_discover][pieces][list]") {
    const PieceBytes big = grown_cert(kPieced, 0x41);
    const PieceBytes other = grown_cert(kPieced, 0x42);
    const PemList list({other});
    const std::string was = id_of_bytes(big);
    const cd::Chunk c = list.read("0@" + std::string(64, 'f') + piece_at(sc::kPieceBytes, was));
    REQUIRE(c.items.size() == 1);
    CHECK(c.items[0].id == id_of_bytes(other));
    CHECK(c.items[0].piece_offset == 0);
    REQUIRE(c.gaps.size() == 1);
    CHECK(c.gaps[0].reason == "store_changed_during_read");
    // the same position naming the object that is there is its second piece
    const std::string now = id_of_bytes(other);
    const std::string occ = sc::occ_id(now, c.items[0].occ);
    const cd::Chunk d = list.read("0@" + occ + piece_at(sc::kPieceBytes, now));
    REQUIRE(d.items.size() == 1);
    CHECK(d.items[0].piece_offset == sc::kPieceBytes);
    CHECK(d.gaps.empty());
}

TEST_CASE("pem list pieces: a block of exactly 16 MiB is in pieces, one byte more is cut by the scan's budget",
          "[certificates_discover][pieces][list][pieces_heavy]") {
    const PemList at({grown_cert(sc::kMaxPiecedObjectBytes)});
    const cd::Chunk c = at.read("");
    REQUIRE(c.items.size() == 1);
    CHECK(c.items[0].pieced());
    CHECK(c.items[0].der_len == sc::kMaxPiecedObjectBytes);
    CHECK_FALSE(at.scan.cut);
    const PemList over({grown_cert(sc::kMaxPiecedObjectBytes + 1)});
    CHECK(over.scan.cut); // no block is framed: the shell reports the budget's reason
    CHECK(over.read("").items.empty());
}

// ---- an object in a file is delivered in pieces over slices, and a file that moves between two pieces is read again ----

namespace {

/// Whether the bytes assembled are `whole` (a failed compare of megabytes is never printed).
bool same_bytes(const Assembled& got, const PieceBytes& whole) {
    return got.bytes == as_text(whole);
}

/// The rows of every answer in `out` that start with `kind` and name `place` and `reason`.
std::size_t gap_rows(const std::vector<Answer>& answers, std::string_view reason, std::string_view place) {
    std::size_t n = 0;
    for (const auto& a : answers)
        for (const auto& r : a.rows)
            n += r.starts_with("gap|") && r.find(reason) != std::string::npos && r.find(place) != std::string::npos;
    return n;
}

/// Slices of `rig` from `cursor` to the end of the source, `between(n)` run before the n-th slice after the first.
template <typename Between>
std::vector<RestartRig::Out> slices_to_end(RestartRig& rig, RestartRig::Out first, Between&& between) {
    std::vector<RestartRig::Out> out;
    out.push_back(std::move(first));
    for (std::size_t n = 1; n < 40 && out.back().has_cursor; ++n) {
        between(n);
        const std::string cursor = out.back().answer.cursor();
        out.push_back(rig.slice(cursor));
    }
    return out;
}

std::vector<Answer> answers_of(const std::vector<RestartRig::Out>& outs, std::size_t from = 0) {
    std::vector<Answer> answers;
    for (std::size_t i = from; i < outs.size(); ++i)
        answers.push_back(outs[i].answer);
    return answers;
}

} // namespace

TEST_CASE("file pieces: a certificate over 4 MiB in a PEM file is delivered over slices, byte for byte, with no restart",
          "[certificates_discover][pieces][file][pieces_heavy]") {
    const PieceBytes big = grown_cert(kPieced);
    RestartRig rig;
    rig.tree.add("/r/a.pem", RestartRig::pem(1));
    rig.tree.add("/r/b.pem", pem_block(big));
    rig.tree.add("/r/c.pem", RestartRig::pem(2));
    const auto outs = slices_to_end(rig, rig.slice({}), [](std::size_t) {});
    REQUIRE(outs.size() > 3);
    for (const auto& o : outs)
        CHECK(o.generation == 0);
    const auto answers = answers_of(outs);
    const Assembled got = assembled(answers, id_of_bytes(big));
    CHECK(same_bytes(got, big));
    CHECK(got.contiguous);
    CHECK(got.totals == std::set<std::string>{std::to_string(big.size())});
    CHECK(rows_of_kind(answers, "occ") == 3); // each file's object once: the pieces of the big one are one occurrence
    CHECK(rows_of_kind(answers, "gap") == 0);
    for (const auto& a : answers)
        for (const auto& r : a.rows)
            CHECK(r.find("over_object_bound") == std::string::npos);
    CHECK(outs.back().answer.trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
    // the file is read from its start for each piece, and for no other reason
    CHECK(rig.tree.reads_of("/r/b.pem") > 0);
}

TEST_CASE("file pieces: a file rewritten after its first piece is read from its start, with one changed gap that names it",
          "[certificates_discover][pieces][file][pieces_heavy]") {
    const PieceBytes big = grown_cert(kPieced);
    RestartRig rig;
    rig.tree.add("/r/big.pem", pem_block(big));
    RestartRig::Out first = rig.slice({});
    REQUIRE(first.has_cursor);
    CHECK(assembled({first.answer}, id_of_bytes(big)).bytes.size() == sc::kPieceBytes); // the first piece, and the slice ends
    rig.tree.add("/r/big.pem", pem_block(big) + "# the file moved\n");
    const auto outs = slices_to_end(rig, std::move(first), [](std::size_t) {});
    const auto after = answers_of(outs, 1);
    REQUIRE(after.size() >= 2);
    CHECK(outs[1].generation == 1); // one restart
    CHECK(gap_rows(after, "changed", "/r/big.pem") == 1);
    const Assembled got = assembled(after, id_of_bytes(big));
    CHECK(same_bytes(got, big)); // from the first piece of the file as the second read finds it, never the second piece of the file the first read saw
    CHECK(got.contiguous);
    CHECK(outs.back().answer.trailer().find("|coverage=partial|") != std::string::npos);
}

TEST_CASE("file pieces: a file rewritten after every piece is given up at the third restart as a walk_budget gap",
          "[certificates_discover][pieces][file][restart_cap][pieces_heavy]") {
    const PieceBytes big = grown_cert(kPieced);
    RestartRig rig;
    rig.stop_rows = 2; // a slice that restarts goes on to the first piece of the file as the second read finds it: the gap is one row, the piece is not
    rig.tree.add("/r/big.pem", pem_block(big));
    rig.tree.add("/r/z.pem", RestartRig::pem(9));
    std::size_t rewrites = 0;
    const auto touch = [&](std::size_t n) {
        if (n <= 3)
            rig.tree.add("/r/big.pem", pem_block(big) + std::string(++rewrites, '#') + "\n"); // a new size each time
    };
    const auto outs = slices_to_end(rig, rig.slice({}), touch);
    const auto answers = answers_of(outs);
    CHECK(gap_rows(answers, "walk_budget", "/r/big.pem") == 1); // the first two restarts are read again, the third is one too many
    std::size_t gave_up_in = 0;
    for (std::size_t i = 0; i < outs.size() && gave_up_in == 0; ++i)
        if (has_gap_row(outs[i], "/r/big.pem"))
            gave_up_in = i;
    CHECK(gave_up_in == 3);
    CHECK(outs[1].generation == 1);
    CHECK(outs[2].generation == 2);
    CHECK(outs[gave_up_in].generation == 0); // the count starts again past the file
    CHECK_FALSE(outs.back().has_cursor);     // and the source went on to the file after it
    CHECK(gap_rows(answers, "changed", "/r/big.pem") == 2);
}

TEST_CASE("file pieces: a directory replaced where a read stands is restarted once, and the pieces after it stand in the new directory",
          "[certificates_discover][pieces][file][restart_cap][pieces_heavy]") {
    const PieceBytes big = grown_cert(kPieced);
    RestartRig rig;
    rig.tree.add("/r/a/x/a0.pem", RestartRig::pem(1));
    rig.tree.add("/r/a/x/f2.pem", pem_block(big));
    rig.tree.add("/r/b/h.pem", RestartRig::pem(3));
    RestartRig::Out first = rig.slice({}); // stands in /r/a/x after the first file
    REQUIRE(first.has_cursor);
    rig.tree.files.erase("/r/a/x/a0.pem"); // so the read that finds the directory replaced starts with the big file
    rig.tree.replace_dir("/r/a/x");
    const auto outs = slices_to_end(rig, std::move(first), [](std::size_t) {});
    REQUIRE(outs.size() > 3);
    CHECK(outs[1].generation == 1); // the one restart, in the read that delivers the first piece
    for (std::size_t i = 2; i < outs.size(); ++i)
        CHECK(outs[i].generation == 0); // no later slice meets the replacement again: its positions name the directory as it is
    const auto after = answers_of(outs, 1);
    const Assembled got = assembled(after, id_of_bytes(big));
    CHECK(same_bytes(got, big));
    CHECK(got.contiguous);
    CHECK(gap_rows(after, "changed", "/r/a/x") == 0);
    CHECK(gap_rows(after, "walk_budget", "/r/a/x") == 0);
    CHECK(outs.back().answer.trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("file pieces: a directory replaced between two pieces of a file is read again from the first piece, with no gap",
          "[certificates_discover][pieces][file][restart_cap][pieces_heavy]") {
    const PieceBytes big = grown_cert(kPieced);
    RestartRig rig;
    rig.tree.add("/r/a/x/a0.pem", RestartRig::pem(1));
    rig.tree.add("/r/a/x/f2.pem", pem_block(big));
    RestartRig::Out out = rig.slice({}); // a0; stands in /r/a/x
    REQUIRE(out.has_cursor);
    out = rig.slice(out.answer.cursor()); // the first piece of the big file, its position names /r/a/x
    REQUIRE(out.has_cursor);
    CHECK(assembled({out.answer}, id_of_bytes(big)).bytes.size() == sc::kPieceBytes);
    rig.tree.files.erase("/r/a/x/a0.pem"); // the walk the restart makes starts with the file the piece was of
    rig.tree.replace_dir("/r/a/x");
    const auto outs = slices_to_end(rig, std::move(out), [](std::size_t) {});
    REQUIRE(outs.size() > 2);
    CHECK(outs[1].generation == 1);
    const auto after = answers_of(outs, 1);
    const Assembled got = assembled(after, id_of_bytes(big));
    CHECK(same_bytes(got, big)); // from its first piece: the occurrence the earlier piece went on from is not held
    CHECK(got.contiguous);
    CHECK(gap_rows(after, "changed", "/r/a/x") == 0);
    CHECK(outs.back().answer.trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

// ---- a property over 64 KiB is delivered whole in propbytes rows ----

namespace {

/// A source of one small certificate whose occurrence holds `props`, delivered in one read.
cd::Source prop_source(std::vector<sc::Prop> props, const std::string& id = "m") {
    cd::Source s;
    s.id = id;
    s.kind = "machine";
    s.read = [props = std::move(props)](const std::string& position, std::size_t, std::size_t) {
        cd::Chunk c;
        c.finished = true;
        if (!position.empty())
            return c;
        const PieceBytes der = corpus::synthetic_cert(PieceBytes{});
        cd::Item it;
        it.id = sc::object_id(der);
        it.kind = sc::Kind::x509;
        it.der_len = der.size();
        it.bytes.assign(der);
        it.occ.source_kind = "machine";
        it.occ.source_id = "fake";
        it.occ.store_id = "Fake\\Store";
        it.occ.store_or_path = "Fake\\Store";
        it.occ.discriminator = "0";
        it.occ.props = props;
        c.items.push_back(std::move(it));
        return c;
    };
    return s;
}

/// The raw value of property `key` the propbytes rows of some answers hold, with whether they are in order and name one total.
struct LongProp {
    std::string value;
    bool contiguous = true;
    std::set<std::string> totals;
    std::size_t rows = 0;
};

LongProp long_prop_of(const std::vector<Answer>& answers, const std::string& key) {
    LongProp out;
    for (const auto& a : answers)
        for (const auto& r : a.rows)
            if (r.starts_with("propbytes|")) {
                const auto c = col(r);
                if (c[3] != key)
                    continue;
                ++out.rows;
                out.contiguous = out.contiguous && std::stoull(c[4]) == out.value.size();
                out.totals.insert(c[5]);
                const auto raw = yuzu::shared::base64_decode(c[6]);
                REQUIRE(raw.has_value());
                out.value += *raw;
            }
    return out;
}

std::string bytes_pattern(std::size_t n) {
    std::string out(n, '\0');
    for (std::size_t i = 0; i < n; ++i)
        out[i] = static_cast<char>(i * 7 + (i >> 8));
    return out;
}

} // namespace

TEST_CASE("long property: 100 KiB is delivered byte for byte across slices, once, and the source says nothing about a bound",
          "[certificates_discover][props][pieces]") {
    const std::string value = bytes_pattern(100u * 1024);
    std::vector<cd::Source> plan = {prop_source({{"win.prop.7", sc::FieldType::bytes, value, value.size(), true, true}})};
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan, 120u << 10, 20u << 10), {}, 20);
    REQUIRE(answers.size() > 1); // the rows of the occurrence are on more than one slice
    const LongProp got = long_prop_of(answers, "win.prop.7");
    CHECK((got.value == value));
    CHECK(got.contiguous);
    CHECK(got.rows == 3);
    CHECK(got.totals == std::set<std::string>{std::to_string(value.size())});
    CHECK(rows_of_kind(answers, "occ") == 1);
    for (const auto& a : answers)
        for (const auto& r : a.rows)
            CHECK(r.find("prop_over_bound") == std::string::npos);
    CHECK(answers.back().trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
}

TEST_CASE("long property: at the ceiling it is whole, one octet over it is a prop row with no value and a partial source",
          "[certificates_discover][props][pieces]") {
    const auto run_one = [](sc::Prop prop) {
        std::vector<cd::Source> plan = {prop_source({std::move(prop)})};
        const auto req = request_of();
        return run_all(env_for(req, &plan, sc::kSliceBytes, sc::kTailReserve), {}, 20);
    };
    const std::string whole = bytes_pattern(sc::kMaxPiecedPropBytes);
    const auto at = run_one({"win.prop.8", sc::FieldType::bytes, whole, whole.size(), true, true});
    CHECK(long_prop_of(at, "win.prop.8").rows == sc::kMaxPiecedPropBytes / sc::kBytesChunkRaw + 1);
    CHECK((long_prop_of(at, "win.prop.8").value == whole));
    CHECK(at.back().trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
    const auto over = run_one({"win.prop.8", sc::FieldType::bytes, "", sc::kMaxPiecedPropBytes + 1, true, false});
    CHECK(long_prop_of(over, "win.prop.8").rows == 0);
    CHECK(over.back().trailer().find("|coverage=partial|") != std::string::npos);
    CHECK(coverage_by_source(over.back()).at("m")[2].find("prop_over_bound") != std::string::npos);
    bool note = false;
    for (const auto& a : over)
        for (const auto& r : a.rows)
            note = note || r.find("prop_over_bound:win.prop.8") != std::string::npos;
    CHECK(note);
}

TEST_CASE("long property: a value that changes between slices is not resumed inside, and the source says it changed",
          "[certificates_discover][props][pieces]") {
    const std::size_t n = 100u * 1024;
    const std::string a(n, 'A');
    const std::string b(n, 'B');
    auto reads = std::make_shared<int>(0);
    cd::Source s;
    s.id = "m";
    s.kind = "machine";
    s.read = [reads, a, b](const std::string& position, std::size_t items, std::size_t bytes) {
        const std::string& v = (*reads)++ == 0 ? a : b; // the store changes after the first read, and there is no carry
        return prop_source({{"win.prop.7", sc::FieldType::bytes, v, v.size(), true, true}}).read(position, items, bytes);
    };
    std::vector<cd::Source> plan = {s};
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan, 120u << 10, 20u << 10), {}, 20);
    REQUIRE(answers.size() > 1);
    const LongProp got = long_prop_of(answers, "win.prop.7");
    // the second slice does not continue the first slice's value from its row index: it starts the value again, and says the store changed
    CHECK(!got.contiguous);
    bool changed = false;
    for (const auto& an : answers)
        for (const auto& r : an.rows)
            changed = changed || (r.starts_with("coverage|m|") && r.find("|changed|") != std::string::npos);
    CHECK(changed);
    CHECK(answers.back().trailer().find("|coverage=partial|") != std::string::npos);
    CHECK(answers.back().cursor().empty()); // the scan finishes
    CHECK(got.value.ends_with(b));          // and the new value arrives whole, after the rows of the value it replaced
}

TEST_CASE("long property: a value that is different on every read is no_progress after three slices, never a cursor for ever",
          "[certificates_discover][props][pieces][stall]") {
    const std::size_t n = 100u * 1024;
    auto reads = std::make_shared<int>(0);
    cd::Source s;
    s.id = "m";
    s.kind = "machine";
    s.read = [reads, n](const std::string& position, std::size_t items, std::size_t bytes) {
        const std::string v(n, static_cast<char>('A' + (*reads)++ % 26)); // a new value on each read
        return prop_source({{"win.prop.7", sc::FieldType::bytes, v, v.size(), true, true}}).read(position, items, bytes);
    };
    std::vector<cd::Source> plan = {s};
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan, 120u << 10, 20u << 10), {}, 20);
    // slice 1 writes part of the value; slices 2-4 restart it and end where the cursor stood; slice 5 ends the source
    REQUIRE(answers.size() == 5);
    CHECK(answers.back().cursor().empty());
    CHECK(answers.back().count("propbytes") == 0);
    CHECK(coverage_by_source(answers.back()).at("m")[1] == "partial");
    CHECK(coverage_by_source(answers.back()).at("m")[2].find("no_progress") != std::string::npos);
}

namespace {

/// A 500 KiB property whose value changes on every `every`-th read: the slices in between resume it and move on, so only a count of
/// the restarts of the one object ends the source.
std::vector<Answer> run_property_changing_every(std::size_t every, std::size_t unanswered_every = 0) {
    const std::size_t n = 500u * 1024;
    auto reads = std::make_shared<std::size_t>(0);
    cd::Source s;
    s.id = "m";
    s.kind = "machine";
    s.read = [reads, n, every, unanswered_every](const std::string& position, std::size_t items, std::size_t bytes) {
        const std::size_t r = (*reads)++;
        const std::string v(n, static_cast<char>('A' + r / every % 26));
        cd::Chunk c = prop_source({{"win.prop.7", sc::FieldType::bytes, v, v.size(), true, true}}).read(position, items, bytes);
        if (unanswered_every != 0 && r % unanswered_every == unanswered_every - 1)
        { // no answer: nothing read, and the read is asked again at the next slice from the same place
            cd::Chunk none;
            none.finished = false;
            none.end_position = position;
            none.unanswered = "deadline_exceeded";
            return none;
        }
        return c;
    };
    std::vector<cd::Source> plan = {s};
    const auto req = request_of();
    return run_all(env_for(req, &plan, 120u << 10, 20u << 10), {}, 40);
}

} // namespace

TEST_CASE("long property: a value that changes on every second read ends no_progress at the third restart, never a cursor for ever",
          "[certificates_discover][props][pieces][stall]") {
    const auto answers = run_property_changing_every(2);
    // restarts come on slices 3, 5 and 7 (each resumed once in between); slice 8 ends the source
    REQUIRE(answers.size() == 8);
    CHECK(answers.back().cursor().empty());
    CHECK(coverage_by_source(answers.back()).at("m")[1] == "partial");
    CHECK(coverage_by_source(answers.back()).at("m")[2].find("no_progress") != std::string::npos);
}

TEST_CASE("long property: reads that do not answer do not clear the restarts counted, so the source still ends no_progress",
          "[certificates_discover][props][pieces][stall]") {
    for (const std::size_t unanswered_every : {4u, 6u}) {
        const auto answers = run_property_changing_every(2, unanswered_every);
        INFO("unanswered every " << unanswered_every);
        REQUIRE(answers.size() < 40);
        CHECK(answers.back().cursor().empty());
        CHECK(coverage_by_source(answers.back()).at("m")[2].find("no_progress") != std::string::npos);
    }
}

TEST_CASE("long property: a value that changes on every third read ends no_progress at the third restart, never a cursor for ever",
          "[certificates_discover][props][pieces][stall]") {
    const auto answers = run_property_changing_every(3);
    // restarts come on slices 4, 7 and 10; slice 11 ends the source
    REQUIRE(answers.size() == 11);
    CHECK(answers.back().cursor().empty());
    CHECK(coverage_by_source(answers.back()).at("m")[2].find("no_progress") != std::string::npos);
}

namespace {

/// Two objects of one source, each with a 500 KiB property, read in order: the first changes on its first `a_changes` pairs of
/// reads, the second at the reads numbered in `b_changes`. Returns the restarts each slice's cursor counts (255: no cursor), and
/// the coverage reasons of the last slice.
struct TwoObjects {
    std::vector<unsigned> restarts;
    std::string last_reasons;
};

TwoObjects run_two_objects(std::size_t a_changes, std::set<std::size_t> b_changes) {
    const std::size_t n = 500u * 1024;
    auto reads = std::make_shared<std::size_t>(0);
    cd::Source s;
    s.id = "m";
    s.kind = "machine";
    s.read = [reads, n, a_changes, b_changes](const std::string& position, std::size_t, std::size_t) {
        const std::size_t r = (*reads)++;
        const auto item = [n](const std::string& at, const std::string& key, char fill) {
            const PieceBytes der = corpus::synthetic_cert(PieceBytes{});
            cd::Item it;
            it.id = sc::object_id(der);
            it.kind = sc::Kind::x509;
            it.der_len = der.size();
            it.bytes.assign(der);
            it.occ.source_kind = "machine";
            it.occ.source_id = "fake";
            it.occ.store_id = "Fake\\Store";
            it.occ.store_or_path = "Fake\\Store";
            it.occ.discriminator = at;
            const std::string v(n, fill);
            it.occ.props = {{key, sc::FieldType::bytes, v, v.size(), true, true}};
            it.position_before = at;
            return it;
        };
        cd::Chunk c;
        c.finished = true;
        if (position.empty() || position == "0")
            c.items.push_back(item("0", "win.prop.7", static_cast<char>('A' + std::min(r / 2, a_changes))));
        c.items.push_back(item("1", "win.prop.8",
                               static_cast<char>('a' + std::count_if(b_changes.begin(), b_changes.end(), [r](std::size_t k) { return k <= r; }))));
        return c;
    };
    std::vector<cd::Source> plan = {s};
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan, 120u << 10, 20u << 10), {}, 60);
    TwoObjects out;
    for (const Answer& a : answers)
        out.restarts.push_back(a.cursor().empty() ? 255u : cd::decode_cursor(a.cursor(), test_key())->restarts);
    out.last_reasons = coverage_by_source(answers.back()).at("m")[2];
    return out;
}

} // namespace

TEST_CASE("long property: the object a source holds after one that restarted twice starts with no restarts",
          "[certificates_discover][props][pieces][stall]") {
    const TwoObjects run = run_two_objects(2, {});
    // the first object restarts on slices 3 and 5 and ends whole on slice 13; the second is held from there with none counted
    const std::vector<unsigned> want = {0, 0, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255};
    CHECK(run.restarts == want);
    CHECK(run.last_reasons == "-");
}

TEST_CASE("long property: the object held after one that restarted twice survives one restart and ends the source at the third",
          "[certificates_discover][props][pieces][stall]") {
    // the second object changes once while it is held: one restart, counted from none, and the source ends whole
    const TwoObjects once = run_two_objects(2, {16});
    const std::vector<unsigned> want_once = {0, 0, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 255};
    CHECK(once.restarts == want_once);
    CHECK(once.last_reasons == "-");
    // it changes on three reads: the third restart ends the source
    const TwoObjects thrice = run_two_objects(2, {16, 18, 20});
    const std::vector<unsigned> want_thrice = {0, 0, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0, 0, 0, 1, 1, 2, 2, 3, 255};
    CHECK(thrice.restarts == want_thrice);
    CHECK(thrice.last_reasons.find("no_progress") != std::string::npos);
}

TEST_CASE("long property: a restarted object under a busy device answers its rows, not busy, and the cursor counts the restart",
          "[certificates_discover][props][pieces][stall]") {
    const std::size_t n = 100u * 1024;
    auto reads = std::make_shared<int>(0);
    cd::Source s;
    s.id = "m";
    s.kind = "machine";
    s.read = [reads, n](const std::string& position, std::size_t items, std::size_t bytes) {
        const std::string v(n, static_cast<char>('A' + (*reads)++ % 26)); // a new value on each read
        return prop_source({{"win.prop.7", sc::FieldType::bytes, v, v.size(), true, true}}).read(position, items, bytes);
    };
    std::vector<cd::Source> plan = {s};
    const auto req = request_of();
    auto env = env_for(req, &plan, 120u << 10, 20u << 10);
    const Answer first = run(env, req);
    const std::string cursor = first.cursor();
    REQUIRE_FALSE(cursor.empty());
    CHECK(cd::decode_cursor(cursor, test_key())->restarts == 0);
    env.yield_reason = []() -> std::string_view { return "device_busy"; }; // the device is busy from here on
    const Answer second = run(env, request_of({{"cursor", cursor}}));
    // the slice rewrote the object from row 0, so it wrote rows: a busy answer would drop them; it answers, and counts the restart
    CHECK_FALSE(second.trailer().starts_with("discover|busy|"));
    CHECK(second.count("propbytes") > 0);
    REQUIRE_FALSE(second.cursor().empty());
    CHECK(cd::decode_cursor(second.cursor(), test_key())->restarts == 1);
}

TEST_CASE("pieces: a property that changes while the first piece is half written says changed, and the object ends whole",
          "[certificates_discover][pieces]") {
    const auto whole = std::make_shared<const PieceBytes>(grown_cert(kPieced));
    const cd::Source inner = piece_source("p", {whole}, every_piece(*whole));
    auto reads = std::make_shared<int>(0);
    cd::Source s = inner;
    s.read = [inner, reads](const std::string& position, std::size_t items, std::size_t bytes) {
        cd::Chunk c = inner.read(position, items, bytes);
        const std::string v = (*reads)++ == 0 ? "before" : "after"; // the store changes after the first read
        for (auto& it : c.items)
            it.occ.props.push_back({"win.prop.1", sc::FieldType::text, v, v.size(), false, false});
        return c;
    };
    std::vector<cd::Source> plan = {s};
    const auto req = request_of();
    const auto answers = run_all(env_for(req, &plan, 2u << 20, 512u << 10), {}, 60);
    CHECK(answers.back().cursor().empty());
    bool changed = false;
    for (const auto& an : answers)
        for (const auto& r : an.rows)
            changed = changed || (r.starts_with("coverage|p|") && r.find("|changed|") != std::string::npos);
    CHECK(changed);
    CHECK(answers.back().trailer().find("|coverage=partial|") != std::string::npos);
    CHECK(rows_of_kind(answers, "occ") >= 1);
    // the object ends whole: the bytes rows end with every byte of it, in order, from offset 0 and under its one total, after the
    // rows of the half-written piece that the restart replaced
    const Assembled got = assembled(answers, sc::object_id(*whole));
    CHECK(got.bytes.size() > whole->size());
    CHECK((got.bytes.ends_with(as_text(*whole))));
    CHECK_FALSE(got.contiguous);
    CHECK(got.totals == std::set<std::string>{std::to_string(whole->size())});
}

TEST_CASE("long property: a carried item is charged for its raw value, and a carried run delivers it whole",
          "[certificates_discover][props][carry]") {
    const std::string value = bytes_pattern(100u * 1024);
    cd::Item probe;
    probe.occ.props.push_back({"win.prop.7", sc::FieldType::bytes, value, value.size(), true, true});
    CHECK(cd::carry_charge(probe) >= value.size());
    cd::Item bare;
    bare.occ.props.push_back({"win.prop.7", sc::FieldType::bytes, "", value.size(), true, false});
    CHECK(cd::carry_charge(bare) < value.size()); // an over-bound property holds no value to carry
    // text rows fill the slice behind the item, so the item is carried to the slice that goes on
    cd::Source s;
    s.id = "m";
    s.kind = "machine";
    s.unit = "rows";
    const cd::Source inner = prop_source({{"win.prop.7", sc::FieldType::bytes, value, value.size(), true, true}});
    s.read = [inner](const std::string& position, std::size_t items, std::size_t bytes) {
        if (!position.empty())
            return inner.read(position, items, bytes);
        cd::Chunk c = inner.read(position, items, bytes);
        for (std::size_t i = 0; i < 6; ++i) {
            cd::Item it;
            it.row = "text|" + std::to_string(i) + "|" + std::string(40u << 10, 'x');
            it.position_before = "t" + std::to_string(i);
            c.items.insert(c.items.begin() + static_cast<std::ptrdiff_t>(i), std::move(it));
        }
        return c;
    };
    std::vector<cd::Source> plan = {s};
    const auto req = request_of();
    cc::CountingCarry carry;
    auto env = env_for(req, &plan, 300u << 10, 150u << 10);
    env.carry = &carry;
    const auto answers = run_all(env, {}, 40);
    CHECK(carry.hits > 0);
    const LongProp got = long_prop_of(answers, "win.prop.7");
    CHECK((got.value == value));
    CHECK(got.contiguous);
}
