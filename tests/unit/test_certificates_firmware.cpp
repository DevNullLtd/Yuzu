/**
 * test_certificates_firmware.cpp -- the firmware sources of `discover` (certificates_firmware.hpp) over an injected
 * reader. The variables are fixture bytes handed in by a fake reader, so no test opens a firmware path, reads a
 * clock or sleeps; the signature lists are built here octet by octet (the framing itself is tested in
 * test_cert_efi_siglist.cpp), and the certificates are opaque payloads, because the source frames and the driver's
 * decoder reads them.
 *
 * MUTATION NOTES (each guard was removed in turn and the named case went red):
 *  - the variable set and order of each source: "the two sources read their variables in order".
 *  - the `efi.variable` and `efi.owner` properties, the occurrence's `efi:<variable>` store and path and its
 *    `<owner>#<n>` discriminator: "rows for each variable".
 *  - the occurrence identity: the variable left out of the store ("the same certificate in PK, KEK, db and dbx"), the
 *    owner left out of the discriminator ("two owners in db"), the count left out of it ("a byte-identical repeat"),
 *    the source and store of the two MOK lists ("db against MokListRT").
 *  - a hash-only list giving no row and no gap: "hash-only dbx is complete with zero rows".
 *  - too_large, the framing's `ok` and its `capped` being gaps: "over-cap variable is partial".
 *  - the one switch over BoundedStatus and the one over EfiVariableStatus (no default): "the coverage table".
 *  - the third per-source outcome, a source that does not answer with its first variable's state and reason:
 *    "unavailable firmware surface is never complete" and "the first variable's state and reason".
 *  - `unknown_lists` being a gap: "unknown signature list type is partial|format_unsupported".
 *  - the absent answer: "no efi directory is complete and absent" (a source reading every variable absent is complete
 *    with the reason `absent`; one absent variable among read ones is not).
 *  - each status's state and reason, and the default read failing closed: "the coverage table".
 *  - one unread variable not hiding the others': "one unread variable makes the source partial and keeps the others'
 *    rows".
 *  - the resume by index and occurrence (the object id alone skips an owner): "resume".
 *  - an over-bound object carrying no bytes: "over object bound".
 *  - the unsupported builders: "the unsupported builders".
 *  - the action's stop carried into each variable's budget (a budget built with no stop): "the action's stop reaches
 *    each variable's budget".
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_firmware.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace fw = yuzu::certificates_firmware;
namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;
namespace ya = yuzu::agent;
using ya::BoundedStatus;
using ya::EfiVar;
using ya::EfiVariableRead;
using ya::EfiVariableStatus;

namespace {

using Bytes = std::vector<unsigned char>;
using Guid = std::array<unsigned char, 16>;

// EFI_CERT_X509_GUID, EFI_CERT_SHA256_GUID and EFI_CERT_RSA2048_GUID as they lie in a variable (see test_cert_efi_siglist.cpp)
constexpr Guid kX509 = {0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72};
constexpr Guid kSha256 = {0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28};
constexpr Guid kRsa2048 = {0xe8, 0x66, 0x57, 0x3c, 0x9c, 0x26, 0x34, 0x4e, 0xaa, 0x14, 0xed, 0x77, 0x6e, 0x85, 0xb3, 0xb6};
// 77fa9abd-0359-4d32-bd60-28f4e78f784b
constexpr Guid kOwner = {0xbd, 0x9a, 0xfa, 0x77, 0x59, 0x03, 0x32, 0x4d, 0xbd, 0x60, 0x28, 0xf4, 0xe7, 0x8f, 0x78, 0x4b};
constexpr const char* kOwnerText = "77fa9abd-0359-4d32-bd60-28f4e78f784b";
// 11223344-5566-7788-99aa-bbccddeeff00
constexpr Guid kOwnerB = {0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00};
constexpr const char* kOwnerBText = "11223344-5566-7788-99aa-bbccddeeff00";
// 55667788-99aa-bbcc-ddee-ff0011223344
constexpr Guid kOwnerC = {0x88, 0x77, 0x66, 0x55, 0xaa, 0x99, 0xcc, 0xbb, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44};

void put32(Bytes& b, std::uint32_t v) {
    for (int i = 0; i < 4; ++i)
        b.push_back(static_cast<unsigned char>(v >> (8 * i)));
}

[[nodiscard]] Bytes entry(const Bytes& payload, const Guid& owner = kOwner) {
    Bytes e(owner.begin(), owner.end());
    e.insert(e.end(), payload.begin(), payload.end());
    return e;
}

[[nodiscard]] Bytes list(const Guid& type, const std::vector<Bytes>& entries) {
    const std::size_t sig_size = entries.empty() ? 0 : entries.front().size();
    Bytes l(type.begin(), type.end());
    put32(l, static_cast<std::uint32_t>(28 + sig_size * entries.size()));
    put32(l, 0);
    put32(l, static_cast<std::uint32_t>(sig_size));
    for (const Bytes& e : entries)
        l.insert(l.end(), e.begin(), e.end());
    return l;
}

[[nodiscard]] Bytes cert(unsigned char tag) { return {0x30, 0x03, 0x02, 0x01, tag}; }

/// A variable holding these certificates in one X.509 list.
[[nodiscard]] Bytes x509_variable(const std::vector<unsigned char>& tags) {
    std::vector<Bytes> entries;
    for (const unsigned char t : tags)
        entries.push_back(entry(cert(t)));
    return list(kX509, entries);
}

/// A completed call and the variable's own answer.
[[nodiscard]] EfiVariableRead ok(Bytes data) { return {BoundedStatus::Completed, EfiVariableStatus::ok, std::move(data)}; }
[[nodiscard]] EfiVariableRead status(EfiVariableStatus s) { return {BoundedStatus::Completed, s, {}}; }
/// A call that did not complete: the variable's status means nothing.
[[nodiscard]] EfiVariableRead call(BoundedStatus s) { return {s, EfiVariableStatus::failed, {}}; }

constexpr std::array<EfiVar, 6> kAll = {EfiVar::pk, EfiVar::kek, EfiVar::db, EfiVar::dbx, EfiVar::mok_list, EfiVar::mok_list_x};

/// The reader the sources are given: one answer per variable, and the order it was asked in. Every variable answers
/// `absent` until a case says otherwise.
struct Fake {
    std::array<EfiVariableRead, 6> answers{status(EfiVariableStatus::absent), status(EfiVariableStatus::absent),
                                           status(EfiVariableStatus::absent), status(EfiVariableStatus::absent),
                                           status(EfiVariableStatus::absent), status(EfiVariableStatus::absent)};
    std::vector<EfiVar> asked;

    void set(EfiVar var, EfiVariableRead r) { answers[static_cast<std::size_t>(var)] = std::move(r); }
    [[nodiscard]] fw::EfiReadFn reader() {
        return [this](EfiVar var) {
            asked.push_back(var);
            return answers[static_cast<std::size_t>(var)];
        };
    }
};

[[nodiscard]] cd::Source source_of(const std::vector<cd::Source>& sources, const std::string& id) {
    const auto it = std::ranges::find(sources, id, &cd::Source::id);
    REQUIRE(it != sources.end());
    return *it;
}

[[nodiscard]] cd::Chunk read(const cd::Source& s, const std::string& position = {}) { return s.read(position, 256, 8u * 1024 * 1024); }

[[nodiscard]] std::string prop(const cd::Item& item, const std::string& key) {
    const auto it = std::ranges::find(item.occ.props, key, &sc::Prop::key);
    return it == item.occ.props.end() ? std::string("<none>") : it->value;
}

/// The occurrence id of an item, as the driver computes it.
[[nodiscard]] std::string occ_of(const cd::Item& item) { return sc::occ_id(item.id, item.occ); }

/// Every gap names a state and a reason of the driver's closed vocabularies.
void check_vocabulary(const cd::Chunk& c) {
    for (const cd::SourceStatus& g : c.gaps) {
        INFO(sc::token(g.state) << "|" << g.reason.view());
        CHECK(std::ranges::find(cd::kCoverageStates, sc::token(g.state)) != cd::kCoverageStates.end());
        CHECK(cd::known_reason(g.reason.view()));
    }
}

} // namespace

TEST_CASE("firmware sources: the two sources read their variables in order, and no others", "[cert][firmware]") {
    Fake fake;
    const auto sources = fw::firmware_sources(fake.reader());
    REQUIRE(sources.size() == 2);
    CHECK(sources[0].id == "firmware:secure_boot");
    CHECK(sources[1].id == "firmware:mok");
    CHECK(sources[0].kind == "firmware");
    CHECK(sources[1].kind == "firmware");

    static_cast<void>(read(sources[0]));
    CHECK(fake.asked == std::vector<EfiVar>{EfiVar::pk, EfiVar::kek, EfiVar::db, EfiVar::dbx});
    fake.asked.clear();
    static_cast<void>(read(sources[1]));
    CHECK(fake.asked == std::vector<EfiVar>{EfiVar::mok_list, EfiVar::mok_list_x});
}

TEST_CASE("firmware sources: rows for each variable carry efi.variable and efi.owner", "[cert][firmware]") {
    Fake fake;
    const std::array<const char*, 6> names = {"PK", "KEK", "db", "dbx", "MokListRT", "MokListXRT"};
    for (std::size_t i = 0; i < kAll.size(); ++i)
        fake.set(kAll[i], ok(x509_variable({static_cast<unsigned char>(0x10 + i), static_cast<unsigned char>(0x20 + i)})));
    const auto sources = fw::firmware_sources(fake.reader());

    std::size_t v = 0;
    for (const char* id : {"firmware:secure_boot", "firmware:mok"}) {
        const cd::Chunk c = read(source_of(sources, id));
        REQUIRE(c.ok);
        CHECK(c.finished);
        CHECK(c.gaps.empty());
        CHECK(c.complete_reason.empty());
        REQUIRE(c.items.size() == (std::string(id) == "firmware:mok" ? 4u : 8u));
        std::size_t n = 0;
        for (const cd::Item& item : c.items) {
            const std::size_t var = v + n / 2;
            INFO(id << " item " << n << " variable " << names[var]);
            const Bytes der = cert(static_cast<unsigned char>((n % 2 == 0 ? 0x10 : 0x20) + var));
            CHECK(item.kind == sc::Kind::x509);
            CHECK(item.bytes == der);
            CHECK(item.id == sc::object_id(der));
            CHECK(item.der_len == der.size());
            CHECK_FALSE(item.over_object_bound);
            CHECK(item.occ.source_kind == "firmware");
            CHECK(item.occ.source_id == id);
            CHECK(item.occ.store_id == std::string("efi:") + names[var]);
            CHECK(item.occ.store_or_path == std::string("efi:") + names[var]);
            CHECK(item.occ.discriminator == std::string(kOwnerText) + "#0"); // the two certificates differ: both are the first of theirs
            CHECK(prop(item, "efi.variable") == names[var]);
            CHECK(prop(item, "efi.owner") == kOwnerText);
            CHECK(item.position_before == cd::indexed_position(n, occ_of(item)));
            ++n;
        }
        v += n / 2;
    }
}

TEST_CASE("firmware sources: the same certificate in PK, KEK, db and dbx is four occurrences with four distinct occ ids",
          "[cert][firmware]") {
    Fake fake;
    for (const EfiVar var : {EfiVar::pk, EfiVar::kek, EfiVar::db, EfiVar::dbx})
        fake.set(var, ok(x509_variable({7})));
    const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
    REQUIRE(c.items.size() == 4);
    std::set<std::string> ids;
    for (const cd::Item& item : c.items) {
        CHECK(item.id == c.items[0].id); // one object
        ids.insert(occ_of(item));
    }
    CHECK(ids.size() == 4); // four places: each fails when the variable is left out of the occurrence
}

TEST_CASE("firmware sources: the same certificate under two owners in db is two occurrences", "[cert][firmware]") {
    Fake fake;
    fake.set(EfiVar::db, ok(list(kX509, {entry(cert(7), kOwner), entry(cert(7), kOwnerB)})));
    const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
    REQUIRE(c.items.size() == 2);
    CHECK(c.items[0].id == c.items[1].id);
    CHECK(c.items[0].occ.discriminator == std::string(kOwnerText) + "#0");
    CHECK(c.items[1].occ.discriminator == std::string(kOwnerBText) + "#0"); // the count is per owner: each is its first
    CHECK(occ_of(c.items[0]) != occ_of(c.items[1])); // fails when the owner is left out of the discriminator
}

TEST_CASE("firmware sources: a byte-identical repeat under one owner is two occurrences, #0 and #1", "[cert][firmware]") {
    Fake fake;
    fake.set(EfiVar::db, ok(x509_variable({7, 8, 7})));
    const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
    REQUIRE(c.items.size() == 3);
    CHECK(c.items[0].occ.discriminator == std::string(kOwnerText) + "#0");
    CHECK(c.items[1].occ.discriminator == std::string(kOwnerText) + "#0"); // a different certificate: its own first
    CHECK(c.items[2].occ.discriminator == std::string(kOwnerText) + "#1");
    CHECK(c.items[0].id == c.items[2].id);
    CHECK(occ_of(c.items[0]) != occ_of(c.items[2])); // fails when the count is left out of the discriminator
}

TEST_CASE("firmware sources: the same certificate in db and MokListRT differs by source_id and store_id",
          "[cert][firmware]") {
    Fake fake;
    fake.set(EfiVar::db, ok(x509_variable({7})));
    fake.set(EfiVar::mok_list, ok(x509_variable({7})));
    const auto sources = fw::firmware_sources(fake.reader());
    const cd::Chunk boot = read(source_of(sources, "firmware:secure_boot"));
    const cd::Chunk mok = read(source_of(sources, "firmware:mok"));
    REQUIRE(boot.items.size() == 1);
    REQUIRE(mok.items.size() == 1);
    CHECK(boot.items[0].id == mok.items[0].id);
    CHECK(boot.items[0].occ.source_id == "firmware:secure_boot");
    CHECK(mok.items[0].occ.source_id == "firmware:mok");
    CHECK(boot.items[0].occ.store_id == "efi:db");
    CHECK(mok.items[0].occ.store_id == "efi:MokListRT");
    CHECK(boot.items[0].occ.discriminator == mok.items[0].occ.discriminator); // the same owner, the first of each
    CHECK(occ_of(boot.items[0]) != occ_of(mok.items[0]));
}

TEST_CASE("firmware sources: hash-only dbx is complete with zero rows", "[cert][firmware]") {
    Fake fake;
    const Bytes hash(32, 0xAB);
    fake.set(EfiVar::dbx, ok(list(kSha256, {entry(hash), entry(hash), entry(hash)})));
    const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
    CHECK(c.ok);
    CHECK(c.items.empty());
    CHECK(c.gaps.empty());
    CHECK(c.complete_reason.empty()); // read, and empty: not `absent`
}

TEST_CASE("firmware sources: over-cap variable is partial", "[cert][firmware]") {
    Fake fake;
    SECTION("a variable the read refused as too large") {
        fake.set(EfiVar::db, status(EfiVariableStatus::too_large));
        const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
        CHECK(c.ok);
        CHECK(c.items.empty());
        REQUIRE(c.gaps.size() == 1);
        CHECK(c.gaps[0].state == cd::CoverageState::partial);
        CHECK(c.gaps[0].reason.view() == "walk_budget");
    }
    SECTION("a variable of more certificates than the framing keeps") {
        std::vector<unsigned char> tags(sc::kMaxCertsPerSource + 1, 1);
        fake.set(EfiVar::db, ok(x509_variable(tags)));
        const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
        CHECK(c.items.size() == sc::kMaxCertsPerSource); // what framed is kept
        REQUIRE(c.gaps.size() == 1);
        CHECK(c.gaps[0].state == cd::CoverageState::partial);
        CHECK(c.gaps[0].reason.view() == "resource_exhausted"); // the one per-source cap, named for what it is
    }
}

TEST_CASE("firmware sources: unknown signature list type is partial|format_unsupported", "[cert][firmware]") {
    Fake fake;
    Bytes data = list(kRsa2048, {entry(Bytes(256, 3))});
    const Bytes certs = x509_variable({5});
    data.insert(data.end(), certs.begin(), certs.end());
    fake.set(EfiVar::kek, ok(data));
    const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
    REQUIRE(c.items.size() == 1); // the list the build reads is still read
    REQUIRE(c.gaps.size() == 1);
    CHECK(c.gaps[0].state == cd::CoverageState::partial);
    CHECK(c.gaps[0].reason.view() == "format_unsupported");
}

TEST_CASE("firmware sources: a variable that does not frame to its end is partial|format_unsupported",
          "[cert][firmware]") {
    Fake fake;
    Bytes data = x509_variable({1, 2});
    data.insert(data.end(), 9, 0x00); // octets after the last list that are not a list
    fake.set(EfiVar::pk, ok(data));
    const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
    CHECK(c.items.size() == 2);
    REQUIRE(c.gaps.size() == 1);
    CHECK(c.gaps[0].state == cd::CoverageState::partial);
    CHECK(c.gaps[0].reason.view() == "format_unsupported");
}

TEST_CASE("firmware sources: no efi directory is complete and absent", "[cert][firmware]") {
    Fake fake; // every variable answers absent
    const auto sources = fw::firmware_sources(fake.reader());
    for (const cd::Source& s : sources) {
        const cd::Chunk c = read(s);
        CHECK(c.ok);
        CHECK(c.items.empty());
        CHECK(c.gaps.empty());
        CHECK(c.complete_reason.view() == "absent");
    }

    // one variable that is there makes the source not `absent`, even when it holds nothing the build reads
    fake.set(EfiVar::dbx, ok(list(kSha256, {entry(Bytes(32, 1))})));
    const cd::Chunk hash_only = read(sources[0]);
    CHECK(hash_only.gaps.empty());
    CHECK(hash_only.complete_reason.empty());
}

TEST_CASE("firmware sources: the coverage table, one row per status of a variable that is not read", "[cert][firmware]") {
    struct Row {
        EfiVariableRead answer;
        const char* state;
        const char* reason;
    };
    for (const Row& row : {
             // a call that did not complete: inaccessible, with the cause agent core names for it
             Row{call(BoundedStatus::TimedOut), "inaccessible", "deadline_exceeded"},
             Row{call(BoundedStatus::Rejected), "inaccessible", "deadline_exceeded"},
             Row{call(BoundedStatus::Busy), "inaccessible", "call_in_progress"},
             Row{call(BoundedStatus::Abandoned), "inaccessible", "abandoned_call_pending"},
             // a call that completed: the variable's own status
             Row{status(EfiVariableStatus::permission_denied), "inaccessible", "permission_denied"},
             Row{status(EfiVariableStatus::surface_unavailable), "inaccessible", "not_readable"},
             Row{status(EfiVariableStatus::failed), "inaccessible", "read_failed"},
             Row{status(EfiVariableStatus::too_large), "partial", "walk_budget"},
             Row{status(EfiVariableStatus::unsupported), "unsupported", "not_supported_here"},
             // a read that never answered at all (the default) is a missed deadline, not nothing
             Row{EfiVariableRead{}, "inaccessible", "deadline_exceeded"},
         }) {
        Fake fake; // the other variables are absent: the source answers, and the one unread variable is its gap
        fake.set(EfiVar::db, row.answer);
        const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
        INFO(row.state << "|" << row.reason);
        CHECK(c.ok);
        CHECK(c.items.empty());
        REQUIRE(c.gaps.size() == 1);
        CHECK(sc::token(c.gaps[0].state) == row.state);
        CHECK(c.gaps[0].reason.view() == row.reason);
        CHECK(c.complete_reason.empty());
        check_vocabulary(c);
    }
}

TEST_CASE("firmware sources: unavailable firmware surface is never complete", "[cert][firmware]") {
    Fake fake;
    for (const EfiVar var : kAll)
        fake.set(var, status(EfiVariableStatus::surface_unavailable));
    const auto sources = fw::firmware_sources(fake.reader());
    REQUIRE(sources.size() == 2);
    for (const cd::Source& s : sources) {
        INFO(s.id);
        const cd::Chunk c = read(s);
        CHECK_FALSE(c.ok); // the source does not answer: not an empty success, not complete with no rows
        CHECK(c.failure.state == cd::CoverageState::inaccessible);
        CHECK(c.failure.reason.view() == "not_readable");
        CHECK(c.items.empty());
        CHECK(c.gaps.empty());
        CHECK(c.complete_reason.empty());
    }
}

TEST_CASE("firmware sources: a source with no variable read or absent answers with its first variable's state and reason",
          "[cert][firmware]") {
    Fake fake;
    fake.set(EfiVar::pk, status(EfiVariableStatus::permission_denied));
    fake.set(EfiVar::kek, status(EfiVariableStatus::surface_unavailable));
    fake.set(EfiVar::db, call(BoundedStatus::Busy));
    fake.set(EfiVar::dbx, status(EfiVariableStatus::too_large));
    const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
    CHECK_FALSE(c.ok);
    CHECK(c.failure.state == cd::CoverageState::inaccessible);
    CHECK(c.failure.reason.view() == "permission_denied");
    CHECK(c.items.empty());
    check_vocabulary(c);

    // the first variable is not read, and one that is absent is an answer: the source answers, with the gap
    fake.set(EfiVar::kek, status(EfiVariableStatus::absent));
    const cd::Chunk partial = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
    CHECK(partial.ok);
    CHECK(partial.gaps.size() == 3);
}

TEST_CASE("firmware sources: the action's stop reaches each variable's budget, and the lists read before it are kept",
          "[cert][firmware][budget]") {
    Fake fake;
    for (const EfiVar var : {EfiVar::pk, EfiVar::kek, EfiVar::db, EfiVar::dbx})
        fake.set(var, ok(x509_variable({static_cast<unsigned char>(0x10 + static_cast<unsigned char>(var))})));
    // the stop is asked once per signature list: it fires at the third ask, which is the third variable's list
    int asked = 0;
    const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader(), [&asked] { return ++asked >= 3; }), "firmware:secure_boot"));
    CHECK(c.ok);
    REQUIRE(c.items.size() == 2); // PK and KEK, read before the stop
    CHECK(prop(c.items[0], "efi.variable") == "PK");
    CHECK(prop(c.items[1], "efi.variable") == "KEK");
    REQUIRE(c.gaps.size() == 1);
    CHECK(c.gaps[0].state == cd::CoverageState::partial);
    CHECK(c.gaps[0].reason.view() == "deadline_exceeded");
    check_vocabulary(c);
}

TEST_CASE("firmware sources: one unread variable makes the source partial and keeps the others' rows", "[cert][firmware]") {
    Fake fake;
    fake.set(EfiVar::pk, ok(x509_variable({1})));
    fake.set(EfiVar::kek, status(EfiVariableStatus::permission_denied));
    fake.set(EfiVar::db, call(BoundedStatus::TimedOut));
    fake.set(EfiVar::dbx, ok(x509_variable({4})));
    const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
    CHECK(c.ok);
    REQUIRE(c.items.size() == 2);
    CHECK(prop(c.items[0], "efi.variable") == "PK");
    CHECK(prop(c.items[1], "efi.variable") == "dbx");
    REQUIRE(c.gaps.size() == 2); // both are told; the driver's coverage row shows the first
    CHECK(c.gaps[0].reason.view() == "permission_denied");
    CHECK(c.gaps[1].reason.view() == "deadline_exceeded");
    CHECK(c.complete_reason.empty());
    check_vocabulary(c);
}

TEST_CASE("firmware sources: resume starts at the recorded index and object, and a shifted list is found by id",
          "[cert][firmware]") {
    Fake fake;
    fake.set(EfiVar::pk, ok(x509_variable({1, 2, 3})));
    const auto sources = fw::firmware_sources(fake.reader());
    const cd::Source& boot = sources[0];
    const cd::Chunk whole = read(boot);
    REQUIRE(whole.items.size() == 3);

    CHECK(whole.items[1].position_before == cd::indexed_position(1, occ_of(whole.items[1])));

    const cd::Chunk from_second = read(boot, whole.items[1].position_before);
    REQUIRE(from_second.items.size() == 2);
    CHECK(occ_of(from_second.items[0]) == occ_of(whole.items[1]));
    CHECK(from_second.items[0].position_before == whole.items[1].position_before);

    // the variable lost its first certificate between two slices: the recorded occurrence sits at index 0
    fake.set(EfiVar::pk, ok(x509_variable({2, 3})));
    const cd::Chunk shifted = read(boot, whole.items[1].position_before);
    REQUIRE(shifted.items.size() == 2);
    CHECK(occ_of(shifted.items[0]) == occ_of(whole.items[1]));

    // a recorded object that is gone starts again from the beginning
    fake.set(EfiVar::pk, ok(x509_variable({8, 9})));
    CHECK(read(boot, whole.items[1].position_before).items.size() == 2);
}

TEST_CASE("firmware sources: a resume keys on the occurrence, so the same certificate under other owners is never skipped",
          "[cert][firmware]") {
    // one certificate under three owners X, Y, Z: a slice ended before Y
    Fake fake;
    fake.set(EfiVar::db, ok(list(kX509, {entry(cert(7), kOwner), entry(cert(7), kOwnerB), entry(cert(7), kOwnerC)})));
    const auto sources = fw::firmware_sources(fake.reader());
    const cd::Source& boot = sources[0];
    const cd::Chunk whole = read(boot);
    REQUIRE(whole.items.size() == 3);
    CHECK(whole.items[0].id == whole.items[2].id); // one object, three occurrences
    const std::string at_y = whole.items[1].position_before;

    // X is removed between the two slices: the recorded occurrence moved to index 0, and Y and Z are both delivered
    fake.set(EfiVar::db, ok(list(kX509, {entry(cert(7), kOwnerB), entry(cert(7), kOwnerC)})));
    const cd::Chunk after_x = read(boot, at_y);
    REQUIRE(after_x.items.size() == 2); // fails when the position names the object id alone: Y is skipped
    CHECK(occ_of(after_x.items[0]) == occ_of(whole.items[1]));
    CHECK(occ_of(after_x.items[1]) == occ_of(whole.items[2]));

    // Y itself is removed: the recorded occurrence is gone, and the read starts again with what the variable holds
    fake.set(EfiVar::db, ok(list(kX509, {entry(cert(7), kOwner), entry(cert(7), kOwnerC)})));
    const cd::Chunk after_y = read(boot, at_y);
    REQUIRE(after_y.items.size() == 2);
    CHECK(occ_of(after_y.items[0]) == occ_of(whole.items[0]));
    CHECK(occ_of(after_y.items[1]) == occ_of(whole.items[2]));
}

TEST_CASE("firmware sources: a repeat under one owner whose first copy is removed delivers every occurrence the variable then holds",
          "[cert][firmware]") {
    // A, B, A under one owner: the occurrences are A#0, B#0 and A#1, and a slice ended before the second A
    Fake fake;
    fake.set(EfiVar::db, ok(x509_variable({7, 8, 7})));
    const auto sources = fw::firmware_sources(fake.reader());
    const cd::Source& boot = sources[0];
    const cd::Chunk whole = read(boot);
    REQUIRE(whole.items.size() == 3);

    // the first A is removed: the variable is B, A, and the second A sits at A#0, which the position does not name
    fake.set(EfiVar::db, ok(x509_variable({8, 7})));
    const cd::Chunk now = read(boot);
    REQUIRE(now.items.size() == 2);
    const cd::Chunk resumed = read(boot, whole.items[2].position_before);
    REQUIRE(resumed.items.size() == 2); // fails when the position names the object id alone: B is skipped
    CHECK(occ_of(resumed.items[0]) == occ_of(now.items[0]));
    CHECK(occ_of(resumed.items[1]) == occ_of(now.items[1]));
}

TEST_CASE("firmware sources: a certificate over the object bound carries no bytes", "[cert][firmware]") {
    // The read caps a variable at 1 MiB, so this cannot come from it; the item keeps the driver's invariant anyway.
    Fake fake;
    Bytes big(sc::kMaxObjectBytes + 1, 0x42);
    fake.set(EfiVar::db, ok(list(kX509, {entry(big)})));
    const cd::Chunk c = read(source_of(fw::firmware_sources(fake.reader()), "firmware:secure_boot"));
    REQUIRE(c.items.size() == 1);
    CHECK(c.items[0].over_object_bound);
    CHECK(c.items[0].bytes.empty());
    CHECK(c.items[0].der_len == big.size());
}

TEST_CASE("firmware sources: the unsupported builders return the three ids with not_supported_here", "[cert][firmware]") {
    std::vector<cd::Source> all = fw::unsupported_firmware_sources();
    all.push_back(fw::tpm_source());
    REQUIRE(all.size() == 3);
    CHECK(all[0].id == "firmware:secure_boot");
    CHECK(all[1].id == "firmware:mok");
    CHECK(all[2].id == "firmware:tpm_ek");
    for (const cd::Source& s : all) {
        INFO(s.id);
        CHECK(s.kind == "firmware");
        const cd::Chunk c = read(s);
        CHECK_FALSE(c.ok);
        CHECK(c.failure.state == cd::CoverageState::unsupported);
        CHECK(c.failure.reason.view() == "not_supported_here");
        CHECK(c.items.empty());
        CHECK(cd::known_reason(c.failure.reason.view()));
    }
}
