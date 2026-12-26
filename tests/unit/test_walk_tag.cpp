/**
 * test_walk_tag.cpp -- the pure rules of a walk's file tag (yuzu/agent/walk_tag.hpp, ADR-3019 D10): the binding a
 * tag is sealed for, the lead a read tag gives, the closed outcome of a tag write and the rule that a hash taken
 * after a tag was set confirms the first one. No file, process or clock: the key comes from an in-memory file
 * table through TagKey::open_or_create_for_test, and every answer is a value the test builds.
 *
 * MUTATION CATALOGUE (what a regression does):
 *  - binding: a binding that truncates the volume to 32 bits, drops a byte of the file index, the birth time,
 *    the size or a time field fails the binding case; one that is not part of the MAC fails its mismatch row.
 *  - lead: a lead for a tag whose MAC does not verify, for another file, another key or another generation, or
 *    for a read that was not a Completed `ok` over the walk's own stamp, fails the matching row.
 *  - write kind: a status or outcome that maps to another kind fails the table (every enumerator has a row).
 *  - confirm: a confirming hash that is accepted with another digest or another stamp fails the confirm table.
 *  - waits: an outer wait that drops the tag call's allowance (stamp read with a tag read) or the stamp read, tag
 *    write and confirming hash it covers (hash with a key) fails the wait table.
 *    The volume forms hold the per-OS rule over a WalkVolume: one that does not read the key or `read_tags`, or
 *    that makes a Linux volume wait for a tag call, fails the volume table.
 *
 * TEST-EFFICIENCY JUSTIFICATION: pure value tests over a 50-byte tag; one HMAC per row.
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/walk_tag.hpp>

#include <tag_key_format.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ag = yuzu::agent;
namespace ft = yuzu::shared::file_tag;
namespace tk = yuzu::shared::tag_key;
using ag::WalkTagKind;

namespace {

using yuzu::shared::fs_read::FileStamp;

const std::filesystem::path kDir = "fake-data-dir";

/// A key of `generation` over the in-memory file `tag.key`.
ag::TagKey make_key(std::uint8_t generation, unsigned char start) {
    tk::Key raw{};
    for (std::size_t i = 0; i < raw.size(); ++i)
        raw[i] = static_cast<unsigned char>(start + i);
    const std::string payload(tk::encode_payload(generation, raw).view());
    ag::TagKeyOps ops;
    ops.check_volume = [](const std::filesystem::path&) { return ag::TagKeyReason::none; };
    ops.read_file = [&payload](const std::filesystem::path&) {
        ag::TagKeyFileRead out;
        out.bytes.assign(payload);
        return out;
    };
    ops.random = [](unsigned char*, std::size_t) { return false; };
    ops.write_temp = [](const std::filesystem::path&, std::string_view) { return ag::TagKeyTempWrite{}; };
    ops.publish = [](const std::filesystem::path&, const std::filesystem::path&, bool) {
        return ag::TagKeyPublish::failed;
    };
    ops.remove_temp = [](const std::filesystem::path&) {};
    auto opened = ag::TagKey::open_or_create_for_test(kDir, ops);
    REQUIRE(opened.key.has_value());
    return std::move(*opened.key);
}

FileStamp stamp_of() {
    FileStamp s;
    s.dev = 0x1122334455667788ULL;
    s.id = 0x0102030405060708ULL;
    s.size = 0x0A0B0C0D0E0FULL;
    s.mtime_s = 1700000000;
    s.mtime_ns = 123456700;
    s.ctime_s = 1700000001;
    s.ctime_ns = 5;
    s.birth_s = 1690000000;
    return s;
}

const std::string kHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// What a read of the attribute answers for `tag` over `stamp`.
ag::win::FileEaResult read_of(const ft::TagBytes& tag, const FileStamp& stamp) {
    ag::win::FileEaResult r;
    r.status = ag::BoundedStatus::Completed;
    r.outcome = ag::win::FileEaOutcome::ok;
    r.value.assign(reinterpret_cast<const char*>(tag.data()), tag.size());
    r.stamp = stamp;
    return r;
}

/// A key whose MAC or whose verify throws: the walk's rules must answer `failed` for it and never let it out
/// (the rules are noexcept, and a throw from the key is an answer, not a crash).
struct ThrowingKey {
    bool throw_mac = false;
    bool throw_verify = false;
    [[nodiscard]] std::uint8_t generation() const noexcept { return 0; }
    [[nodiscard]] std::array<unsigned char, 16> mac(std::span<const std::byte>) const {
        if (throw_mac)
            throw std::runtime_error("mac");
        return {};
    }
    [[nodiscard]] ag::TagMacCheck verify(std::span<const std::byte>, std::span<const unsigned char, 16>) const {
        if (throw_verify)
            throw std::runtime_error("verify");
        return ag::TagMacCheck::authentic_needs_continuity;
    }
};

ft::TagBytes sealed(const ag::TagKey& key, const FileStamp& stamp) {
    const auto tag = ag::seal_walk_tag(key, kHex, stamp);
    REQUIRE(tag.has_value());
    return *tag;
}

} // namespace

TEST_CASE("walk tag: the binding carries the full 64-bit volume, file index, birth, size and times",
          "[walk_tag][agent]") {
    const auto b = ag::tag_binding_of(stamp_of());
    CHECK(b.volume == 0x1122334455667788ULL);
    const std::array<unsigned char, 16> want{8, 7, 6, 5, 4, 3, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0};
    CHECK(b.file_id == want);
    CHECK(b.incarnation == 1690000000ULL);
    CHECK(b.size == 0x0A0B0C0D0E0FULL);
    CHECK(b.mtime_s == 1700000000);
    CHECK(b.mtime_ns == 123456700u);

    FileStamp no_birth = stamp_of();
    no_birth.birth_s.reset();
    CHECK(ag::tag_binding_of(no_birth).incarnation == 0);
}

TEST_CASE("walk tag: a sealed tag is a lead with the same digest under the same key and stamp",
          "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    const auto stamp = stamp_of();
    const auto lead = ag::walk_tag_lead_of(read_of(sealed(key, stamp), stamp), stamp, key);
    CHECK(lead.kind == WalkTagKind::lead);
    CHECK(lead.hex == kHex);
}

TEST_CASE("walk tag: only a 64-digit lower-case hex digest is sealed", "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    const auto stamp = stamp_of();
    CHECK(ag::seal_walk_tag(key, kHex, stamp).has_value());
    CHECK_FALSE(ag::seal_walk_tag(key, kHex.substr(1), stamp).has_value());
    CHECK_FALSE(ag::seal_walk_tag(key, kHex + "0", stamp).has_value());
    std::string upper = kHex;
    std::ranges::transform(upper, upper.begin(), [](char c) { return static_cast<char>(std::toupper(c)); });
    CHECK_FALSE(ag::seal_walk_tag(key, upper, stamp).has_value());
    std::string bad = kHex;
    bad[10] = 'g';
    CHECK_FALSE(ag::seal_walk_tag(key, bad, stamp).has_value());
    CHECK_FALSE(ag::seal_walk_tag(key, "", stamp).has_value());
}

TEST_CASE("walk tag: a tag read for another file, volume, birth, size or time is a mismatch, never a lead",
          "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    const auto stamp = stamp_of();
    const auto tag = sealed(key, stamp);

    const auto other = [&](auto change) {
        FileStamp s = stamp;
        change(s);
        return ag::walk_tag_lead_of(read_of(tag, s), s, key);
    };
    CHECK(other([](FileStamp& s) { s.dev ^= std::uint64_t{1} << 32; }).kind == WalkTagKind::mismatch);
    CHECK(other([](FileStamp& s) { s.dev ^= 1; }).kind == WalkTagKind::mismatch);
    CHECK(other([](FileStamp& s) { s.id ^= std::uint64_t{1} << 63; }).kind == WalkTagKind::mismatch);
    CHECK(other([](FileStamp& s) { s.id ^= 1; }).kind == WalkTagKind::mismatch);
    CHECK(other([](FileStamp& s) { *s.birth_s += 1; }).kind == WalkTagKind::mismatch);
    CHECK(other([](FileStamp& s) { s.birth_s.reset(); }).kind == WalkTagKind::mismatch);
    CHECK(other([](FileStamp& s) { s.size += 1; }).kind == WalkTagKind::mismatch);
    CHECK(other([](FileStamp& s) { s.mtime_s += 1; }).kind == WalkTagKind::mismatch);
    CHECK(other([](FileStamp& s) { s.mtime_ns += 1; }).kind == WalkTagKind::mismatch);
    for (const auto& r : {other([](FileStamp& s) { s.size += 1; })})
        CHECK(r.hex.empty());
}

TEST_CASE("walk tag: a flipped byte in any field of the tag is a mismatch", "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    const auto stamp = stamp_of();
    const auto tag = sealed(key, stamp);
    for (std::size_t i = 0; i < tag.size(); ++i) {
        auto bad = tag;
        bad[i] = static_cast<unsigned char>(bad[i] ^ 0x01);
        CAPTURE(i);
        const auto lead = ag::walk_tag_lead_of(read_of(bad, stamp), stamp, key);
        CHECK(lead.kind == WalkTagKind::mismatch);
        CHECK(lead.hex.empty());
    }
}

TEST_CASE("walk tag: another key or another generation never gives a lead", "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    const auto stamp = stamp_of();
    const auto tag = sealed(key, stamp);
    const auto other_key = make_key(0, 77);
    CHECK(ag::walk_tag_lead_of(read_of(tag, stamp), stamp, other_key).kind == WalkTagKind::mismatch);
    const auto next_generation = make_key(1, 1);
    CHECK(ag::walk_tag_lead_of(read_of(tag, stamp), stamp, next_generation).kind == WalkTagKind::mismatch);
    // a tag sealed under the next generation is a lead under it and a mismatch under the first
    const auto tag1 = sealed(next_generation, stamp);
    CHECK(ag::walk_tag_lead_of(read_of(tag1, stamp), stamp, next_generation).kind == WalkTagKind::lead);
    CHECK(ag::walk_tag_lead_of(read_of(tag1, stamp), stamp, key).kind == WalkTagKind::mismatch);
}

TEST_CASE("walk tag: an absent attribute is `absent`; no other answer is ever a lead", "[walk_tag][agent]") {
    using Outcome = ag::win::FileEaOutcome;
    const auto key = make_key(0, 1);
    const auto stamp = stamp_of();
    const auto tag = sealed(key, stamp);

    auto absent = read_of(tag, stamp);
    absent.outcome = Outcome::absent;
    absent.value.clear();
    CHECK(ag::walk_tag_lead_of(absent, stamp, key).kind == WalkTagKind::absent);

    for (const auto outcome :
         {Outcome::unchanged, Outcome::changed, Outcome::timeout, Outcome::cancelled, Outcome::not_regular, Outcome::link,
          Outcome::placeholder, Outcome::truncated, Outcome::ea_limit, Outcome::invalid_value, Outcome::unsupported,
          Outcome::read_only, Outcome::access_denied, Outcome::sharing_violation, Outcome::reopen_failed,
          Outcome::query_failed, Outcome::set_failed, Outcome::unknown}) {
        auto r = read_of(tag, stamp);
        r.outcome = outcome;
        CAPTURE(static_cast<int>(outcome));
        const auto lead = ag::walk_tag_lead_of(r, stamp, key);
        CHECK(lead.kind == WalkTagKind::failed);
        CHECK(lead.hex.empty());
    }
    for (const auto status : {ag::BoundedStatus::TimedOut, ag::BoundedStatus::Busy, ag::BoundedStatus::Abandoned,
                              ag::BoundedStatus::Rejected}) {
        auto r = read_of(tag, stamp);
        r.status = status;
        CAPTURE(static_cast<int>(status));
        CHECK(ag::walk_tag_lead_of(r, stamp, key).kind == WalkTagKind::failed);
    }
    // a read whose stamp is not the stamp the walk holds: the file moved between the two
    FileStamp moved = stamp;
    moved.mtime_s += 1;
    CHECK(ag::walk_tag_lead_of(read_of(tag, moved), stamp, key).kind == WalkTagKind::failed);
    // a truncated value does not open
    auto cut = read_of(tag, stamp);
    cut.value.resize(cut.value.size() - 1);
    CHECK(ag::walk_tag_lead_of(cut, stamp, key).kind == WalkTagKind::mismatch);
}

TEST_CASE("walk tag: a write's answer maps to one closed kind for every status and outcome", "[walk_tag][agent]") {
    using Outcome = ag::win::FileEaOutcome;
    using ag::BoundedStatus;
    const auto kind = [](BoundedStatus status, Outcome outcome) {
        ag::win::FileEaResult r;
        r.status = status;
        r.outcome = outcome;
        return ag::walk_tag_write_kind_of(r);
    };
    CHECK(kind(BoundedStatus::TimedOut, Outcome::ok) == WalkTagKind::timeout);
    CHECK(kind(BoundedStatus::Busy, Outcome::ok) == WalkTagKind::busy);
    CHECK(kind(BoundedStatus::Abandoned, Outcome::ok) == WalkTagKind::busy);
    CHECK(kind(BoundedStatus::Rejected, Outcome::ok) == WalkTagKind::busy);

    const std::map<Outcome, WalkTagKind> table{
        {Outcome::ok, WalkTagKind::written},
        {Outcome::unchanged, WalkTagKind::kept},
        {Outcome::changed, WalkTagKind::changed},
        {Outcome::cancelled, WalkTagKind::interrupted},
        {Outcome::timeout, WalkTagKind::timeout},
        {Outcome::access_denied, WalkTagKind::access_denied},
        {Outcome::read_only, WalkTagKind::read_only},
        {Outcome::ea_limit, WalkTagKind::ea_limit},
        {Outcome::unsupported, WalkTagKind::unsupported},
        {Outcome::absent, WalkTagKind::failed},
        {Outcome::not_regular, WalkTagKind::failed},
        {Outcome::link, WalkTagKind::failed},
        {Outcome::placeholder, WalkTagKind::failed},
        {Outcome::truncated, WalkTagKind::failed},
        {Outcome::invalid_value, WalkTagKind::failed},
        {Outcome::sharing_violation, WalkTagKind::failed},
        {Outcome::reopen_failed, WalkTagKind::failed},
        {Outcome::query_failed, WalkTagKind::failed},
        {Outcome::set_failed, WalkTagKind::failed},
        {Outcome::unknown, WalkTagKind::failed},
    };
    REQUIRE(table.size() == static_cast<std::size_t>(Outcome::unknown) + 1);
    for (const auto& [outcome, want] : table) {
        CAPTURE(static_cast<int>(outcome));
        CHECK(kind(BoundedStatus::Completed, outcome) == want);
    }
}

TEST_CASE("walk tag: a confirming hash is ok only for the same digest and the stamp the tag call returned",
          "[walk_tag][agent]") {
    using ag::WalkHashKind;
    const auto stamp = stamp_of();
    CHECK(ag::walk_confirm_kind_of(kHex, stamp, WalkHashKind::ok, kHex, stamp) == WalkHashKind::ok);

    std::string other = kHex;
    other[0] = '1';
    CHECK(ag::walk_confirm_kind_of(kHex, stamp, WalkHashKind::ok, other, stamp) == WalkHashKind::changed);
    FileStamp moved = stamp;
    moved.size += 1;
    CHECK(ag::walk_confirm_kind_of(kHex, stamp, WalkHashKind::ok, kHex, moved) == WalkHashKind::changed);

    for (const auto k : {WalkHashKind::interrupted, WalkHashKind::changed, WalkHashKind::timeout, WalkHashKind::busy,
                         WalkHashKind::sharing_violation, WalkHashKind::placeholder, WalkHashKind::link,
                         WalkHashKind::not_regular, WalkHashKind::mount_refused, WalkHashKind::access_denied,
                         WalkHashKind::read_failure}) {
        CAPTURE(static_cast<int>(k));
        // the confirming hash's own kind, even when its digest and stamp match
        CHECK(ag::walk_confirm_kind_of(kHex, stamp, k, kHex, stamp) == k);
    }
}

TEST_CASE("walk tag: the key's state token is one closed word for every answer", "[walk_tag][agent]") {
    using ag::BoundedStatus;
    using ag::TagKeyReason;
    using ag::TagKeyStatus;
    const auto state = [](BoundedStatus status, TagKeyStatus key_status, TagKeyReason reason, bool key) {
        ag::WalkTagKeyRead r;
        r.status = status;
        r.key_status = key_status;
        r.reason = reason;
        if (key)
            r.key = std::make_shared<const ag::TagKey>(make_key(0, 1));
        return ag::walk_tag_key_state_of(r);
    };
    CHECK(state(BoundedStatus::Completed, TagKeyStatus::ready, TagKeyReason::none, true) == "ready");
    // `ready` without a key is a defect of the caller's, never reported as ready
    CHECK(state(BoundedStatus::Completed, TagKeyStatus::ready, TagKeyReason::none, false) == "unavailable:io_error");
    CHECK(state(BoundedStatus::Completed, TagKeyStatus::unsupported, TagKeyReason::none, false) == "unsupported");
    CHECK(state(BoundedStatus::Completed, TagKeyStatus::unavailable, TagKeyReason::insecure_mode, false) ==
          "unavailable:insecure_mode");
    CHECK(state(BoundedStatus::Completed, TagKeyStatus::unavailable, TagKeyReason::acl_unsupported_volume, false) ==
          "unavailable:acl_unsupported_volume");
    CHECK(state(BoundedStatus::TimedOut, TagKeyStatus::ready, TagKeyReason::none, true) == "timeout");
    for (const auto status : {BoundedStatus::Busy, BoundedStatus::Abandoned, BoundedStatus::Rejected})
        CHECK(state(status, TagKeyStatus::ready, TagKeyReason::none, true) == "busy");
}

TEST_CASE("walk tag: the outer wait of a stamp read and of a hash covers the calls inside it", "[walk_tag][agent]") {
    using std::chrono::milliseconds;
    // A deadline that is neither allowance, so a helper that swaps one for it is not equal.
    const milliseconds deadline{7000};
    const milliseconds tag_call = ag::win::kFileEaDeadline;
    const milliseconds stamp_read = ag::kWalkStampDeadline;
    REQUIRE(tag_call > milliseconds::zero());
    REQUIRE(stamp_read > milliseconds::zero());
    REQUIRE(deadline != tag_call);
    REQUIRE(deadline != stamp_read);

    struct StampRow {
        bool reads_tag;
        milliseconds wait;
    };
    // no tag read: the deadline alone; a tag read: the tag call's deadline on top
    for (const auto& row : {StampRow{false, deadline}, StampRow{true, deadline + tag_call}})
        CHECK(ag::walk_stamp_wait(deadline, row.reads_tag) == row.wait);

    struct HashRow {
        bool has_key;
        milliseconds wait;
    };
    // no key: the deadline and the stamp read before it; a key: the tag write and the confirming hash on top
    for (const auto& row : {HashRow{false, deadline + stamp_read}, HashRow{true, deadline + stamp_read + tag_call + deadline}})
        CHECK(ag::walk_hash_wait(deadline, row.has_key) == row.wait);
}

TEST_CASE("walk tag: the outer wait of a volume holds the tag call's allowances where this build makes a tag call",
          "[walk_tag][agent]") {
    using std::chrono::milliseconds;
    const milliseconds deadline{7000};
    const milliseconds tag_call = ag::win::kFileEaDeadline;
    const milliseconds stamp_read = ag::kWalkStampDeadline;
#if defined(_WIN32) || defined(__APPLE__)
    constexpr bool tags_here = true;
#else
    constexpr bool tags_here = false; // Linux keeps no key and makes no tag call, whatever the volume holds
#endif
    const auto key = std::make_shared<const ag::TagKey>(make_key(0, 1));
    struct VolumeRow {
        bool has_key;
        bool read_tags;
    };
    // every volume a walk holds: with and without a key, with and without tag reads
    for (const auto& row : {VolumeRow{false, false}, VolumeRow{false, true}, VolumeRow{true, false},
                            VolumeRow{true, true}}) {
        CAPTURE(row.has_key, row.read_tags);
        ag::WalkVolume volume;
        if (row.has_key)
            volume.tag_key = key;
        volume.read_tags = row.read_tags;
        // a stamp read waits for the tag read only with a key and tag reads on; a hash waits for the tag write and
        // the confirming hash with a key, whether or not tag reads are on
        const milliseconds stamp = deadline + (tags_here && row.has_key && row.read_tags ? tag_call : milliseconds{0});
        const milliseconds hash =
            deadline + stamp_read + (tags_here && row.has_key ? tag_call + deadline : milliseconds{0});
        CHECK(ag::walk_stamp_wait(volume, deadline) == stamp);
        CHECK(ag::walk_hash_wait(volume, deadline) == hash);
    }
}

TEST_CASE("walk tag: a key whose MAC throws seals nothing and gives no lead", "[walk_tag][agent]") {
    const auto stamp = stamp_of();
    // A fake that does not throw seals and, with a verify that accepts, is a lead: the seam is the template.
    CHECK(ag::seal_walk_tag(ThrowingKey{}, kHex, stamp).has_value());
    CHECK_FALSE(ag::seal_walk_tag(ThrowingKey{.throw_mac = true}, kHex, stamp).has_value());

    // The lead rule over a verify that throws is `failed` with no digest, never a throw.
    const auto good = make_key(0, 1);
    const auto tag = sealed(good, stamp);
    const auto lead = ag::walk_tag_lead_of(read_of(tag, stamp), stamp, ThrowingKey{.throw_verify = true});
    CHECK(lead.kind == WalkTagKind::failed);
    CHECK(lead.hex.empty());
}

namespace {

/// A neutral attribute read holding `tag` over `stamp`.
ag::WalkTagAttr attr_of(const ft::TagBytes& tag, const FileStamp& stamp) {
    ag::WalkTagAttr a;
    a.state = ag::WalkTagAttrState::value;
    a.value.assign(reinterpret_cast<const char*>(tag.data()), tag.size());
    a.stamp = stamp;
    return a;
}

constexpr std::uint64_t kVolume = 0xA1B2C3D4E5F60718ULL; // a volume identity that is not the stamp's device number

} // namespace

TEST_CASE("walk tag: the lead of each attribute state", "[walk_tag][agent]") {
    using ag::WalkTagAttrState;
    const auto key = make_key(0, 1);
    const auto stamp = stamp_of();
    const auto binding = ag::tag_binding_of(stamp, kVolume);
    const auto tag = ag::seal_walk_tag(key, kHex, binding);
    REQUIRE(tag.has_value());

    const auto lead_of = [&](ag::WalkTagAttr a) { return ag::walk_tag_lead_of(a, stamp, binding, key); };

    auto value = attr_of(*tag, stamp);
    CHECK(lead_of(value).kind == WalkTagKind::lead);
    CHECK(lead_of(value).hex == kHex);

    ag::WalkTagAttr none;
    none.state = WalkTagAttrState::none;
    CHECK(lead_of(none).kind == WalkTagKind::none);

    ag::WalkTagAttr absent;
    absent.state = WalkTagAttrState::absent;
    CHECK(lead_of(absent).kind == WalkTagKind::absent);

    CHECK(lead_of(ag::WalkTagAttr{}).kind == WalkTagKind::failed); // the default is a call that gave no answer

    auto oversize = attr_of(*tag, stamp);
    oversize.state = WalkTagAttrState::oversize;
    oversize.value.clear();
    const auto over = lead_of(oversize);
    CHECK(over.kind == WalkTagKind::mismatch);
    CHECK(over.hex.empty());

    // a value that does not open is a mismatch, never a lead
    auto cut = attr_of(*tag, stamp);
    cut.value.resize(cut.value.size() - 1);
    CHECK(lead_of(cut).kind == WalkTagKind::mismatch);
}

TEST_CASE("walk tag: a read whose stamp equals the held stamp gives the lead under a binding whose volume differs "
          "from the stamp's device number",
          "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    const auto stamp = stamp_of();
    REQUIRE(stamp.dev != kVolume);
    const auto binding = ag::tag_binding_of(stamp, kVolume);
    const auto tag = ag::seal_walk_tag(key, kHex, binding);
    REQUIRE(tag.has_value());
    const auto lead = ag::walk_tag_lead_of(attr_of(*tag, stamp), stamp, binding, key);
    CHECK(lead.kind == WalkTagKind::lead);
    CHECK(lead.hex == kHex);
    // the same tag judged under the stamp's own device number is not for this file: the binding decides
    CHECK(ag::walk_tag_lead_of(attr_of(*tag, stamp), stamp, ag::tag_binding_of(stamp), key).kind ==
          WalkTagKind::mismatch);
}

TEST_CASE("walk tag: a read whose stamp differs from the held stamp is failed whatever the binding",
          "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    const auto stamp = stamp_of();
    const auto binding = ag::tag_binding_of(stamp, kVolume);
    const auto tag = ag::seal_walk_tag(key, kHex, binding);
    REQUIRE(tag.has_value());
    FileStamp moved = stamp;
    moved.ctime_ns += 1; // a change time moves with the file's metadata, and it is part of the comparison
    for (const auto& b : {binding, ag::tag_binding_of(stamp), ag::tag_binding_of(moved, kVolume)}) {
        const auto lead = ag::walk_tag_lead_of(attr_of(*tag, moved), stamp, b, key);
        CHECK(lead.kind == WalkTagKind::failed);
        CHECK(lead.hex.empty());
    }
    // the device number is part of the stamp: a read stamp with another one is failed, not rewritten to match
    FileStamp other_device = stamp;
    other_device.dev = kVolume;
    CHECK(ag::walk_tag_lead_of(attr_of(*tag, other_device), stamp, binding, key).kind == WalkTagKind::failed);
    // an oversize read of a file that moved is failed too
    auto oversize = attr_of(*tag, moved);
    oversize.state = ag::WalkTagAttrState::oversize;
    CHECK(ag::walk_tag_lead_of(oversize, stamp, binding, key).kind == WalkTagKind::failed);
}

TEST_CASE("walk tag: a binding made with a volume id changes the volume field only, and a value sealed under "
          "another volume id is a mismatch",
          "[walk_tag][agent]") {
    const auto stamp = stamp_of();
    const auto plain = ag::tag_binding_of(stamp);
    const auto volume = ag::tag_binding_of(stamp, kVolume);
    CHECK(volume.volume == kVolume);
    CHECK(plain.volume == stamp.dev);
    CHECK(volume.file_id == plain.file_id);
    CHECK(volume.incarnation == plain.incarnation);
    CHECK(volume.size == plain.size);
    CHECK(volume.mtime_s == plain.mtime_s);
    CHECK(volume.mtime_ns == plain.mtime_ns);

    const auto key = make_key(0, 1);
    const auto tag = ag::seal_walk_tag(key, kHex, volume);
    REQUIRE(tag.has_value());
    const auto under = [&](std::uint64_t id) {
        return ag::walk_tag_lead_of(attr_of(*tag, stamp), stamp, ag::tag_binding_of(stamp, id), key).kind;
    };
    CHECK(under(kVolume) == WalkTagKind::lead);
    CHECK(under(kVolume ^ 1) == WalkTagKind::mismatch);
    CHECK(under(kVolume ^ (std::uint64_t{1} << 63)) == WalkTagKind::mismatch);
    // the stamp form of the seal is the binding form with the device number
    CHECK(ag::seal_walk_tag(key, kHex, stamp) == ag::seal_walk_tag(key, kHex, plain));
}

// ---- the tag leg: its order over fakes (no file, no clock, no thread) ------------------------------------------

namespace {

using ag::WalkHashKind;
using ag::detail::WalkTagPhase;

/// One run of the shared tag leg: a hash that answered ok for kHex over `first`, a write and a confirming hash
/// the test scripts, and counters that say which of them the leg made.
struct LegRun {
    FileStamp first = stamp_of();
    ag::WalkTagWrite wrote{WalkTagKind::written, {}};
    ag::WalkTagConfirm again{WalkHashKind::ok, kHex, {}};
    bool throw_write = false;
    bool throw_confirm = false;
    bool stop_before_write = false;
    int writes = 0;
    int confirms = 0;
    std::string value; ///< the bytes handed to the write
    std::vector<WalkTagPhase> phases;
    ag::WalkHashRead out;

    LegRun() {
        wrote.stamp = first;
        wrote.stamp.ctime_s += 1; // a set moves the change time
        again.stamp = wrote.stamp;
    }

    template <class Key>
    void run(const Key& key, const ft::Binding& binding) {
        out = {};
        out.kind = WalkHashKind::ok;
        out.hex = kHex;
        out.before = first;
        out.after = first;
        const std::atomic<bool> stop{stop_before_write};
        ag::run_walk_tag_leg(
            out, key, binding, &stop, [this](WalkTagPhase p) { phases.push_back(p); },
            [this](std::string_view v) {
                ++writes;
                value.assign(v);
                if (throw_write)
                    throw std::runtime_error("write");
                return wrote;
            },
            [this]() {
                ++confirms;
                if (throw_confirm)
                    throw std::runtime_error("confirm");
                return again;
            });
    }
};

} // namespace

TEST_CASE("walk tag leg: a stop flag before the write makes no write and drops the digest", "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    LegRun leg;
    leg.stop_before_write = true;
    leg.run(key, ag::tag_binding_of(leg.first));
    CHECK(leg.writes == 0);
    CHECK(leg.confirms == 0);
    CHECK(leg.out.kind == WalkHashKind::interrupted);
    CHECK(leg.out.tag == WalkTagKind::interrupted);
    CHECK(leg.out.hex.empty());
    CHECK(leg.phases == std::vector<WalkTagPhase>{WalkTagPhase::before_write});
}

TEST_CASE("walk tag leg: a tag that cannot be sealed is failed and the digest stands", "[walk_tag][agent]") {
    LegRun leg;
    leg.run(ThrowingKey{.throw_mac = true}, ag::tag_binding_of(leg.first));
    CHECK(leg.writes == 0);
    CHECK(leg.out.tag == WalkTagKind::failed);
    CHECK(leg.out.kind == WalkHashKind::ok);
    CHECK(leg.out.hex == kHex);
    CHECK(leg.out.before == leg.first);

    // a digest that is not 64 lower-case hex digits is not sealed either
    const auto key = make_key(0, 1);
    LegRun bad;
    bad.out.kind = WalkHashKind::ok;
    bad.out.hex = "zz";
    ag::run_walk_tag_leg(
        bad.out, key, ag::tag_binding_of(bad.first), nullptr, [](WalkTagPhase) {},
        [&bad](std::string_view) {
            ++bad.writes;
            return bad.wrote;
        },
        [&bad]() {
            ++bad.confirms;
            return bad.again;
        });
    CHECK(bad.writes == 0);
    CHECK(bad.out.tag == WalkTagKind::failed);
    CHECK(bad.out.hex == "zz");
}

TEST_CASE("walk tag leg: equal bytes are kept with no second hash", "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    LegRun leg;
    leg.wrote = {WalkTagKind::kept, leg.first};
    leg.run(key, ag::tag_binding_of(leg.first));
    CHECK(leg.writes == 1);
    CHECK(leg.confirms == 0);
    CHECK(leg.out.tag == WalkTagKind::kept);
    CHECK(leg.out.kind == WalkHashKind::ok);
    CHECK(leg.out.hex == kHex);
    CHECK(leg.out.before == leg.first); // the hash's own stamp: no set moved the file
    CHECK(leg.out.after == leg.first);
    CHECK(leg.phases == std::vector<WalkTagPhase>{WalkTagPhase::before_write});
}

TEST_CASE("walk tag leg: each refusal keeps the digest and the hash's own stamp", "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    for (const auto kind : {WalkTagKind::access_denied, WalkTagKind::read_only, WalkTagKind::ea_limit,
                            WalkTagKind::unsupported, WalkTagKind::timeout, WalkTagKind::busy, WalkTagKind::failed}) {
        CAPTURE(static_cast<int>(kind));
        LegRun leg;
        leg.wrote = {kind, {}};
        leg.run(key, ag::tag_binding_of(leg.first));
        CHECK(leg.writes == 1);
        CHECK(leg.confirms == 0);
        CHECK(leg.out.tag == kind);
        CHECK(leg.out.kind == WalkHashKind::ok);
        CHECK(leg.out.hex == kHex);
        CHECK(leg.out.before == leg.first);
    }
}

TEST_CASE("walk tag leg: a set tag is confirmed by a second hash whose stamp is the write's", "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    LegRun leg;
    leg.run(key, ag::tag_binding_of(leg.first));
    CHECK(leg.writes == 1);
    CHECK(leg.confirms == 1);
    CHECK(leg.out.tag == WalkTagKind::written);
    CHECK(leg.out.kind == WalkHashKind::ok);
    CHECK(leg.out.hex == kHex);
    CHECK(leg.out.before == leg.wrote.stamp); // the stored stamp is the post-write one
    CHECK(leg.out.after == leg.wrote.stamp);
    CHECK_FALSE(leg.out.before == leg.first);
    CHECK(leg.phases == std::vector<WalkTagPhase>{WalkTagPhase::before_write, WalkTagPhase::before_confirm});
    CHECK(leg.value.size() == ft::kTagBytes); // the bytes handed to the write are a whole tag
}

TEST_CASE("walk tag leg: a confirming hash that is not the first answers its own kind", "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    const auto run = [&](WalkHashKind kind, std::string hex, bool moved) {
        LegRun leg;
        leg.again.kind = kind;
        leg.again.hex = std::move(hex);
        if (moved)
            leg.again.stamp.size += 1;
        leg.run(key, ag::tag_binding_of(leg.first));
        return leg.out;
    };
    std::string other = kHex;
    other[0] = '1';

    const auto digest = run(WalkHashKind::ok, other, false);
    CHECK(digest.kind == WalkHashKind::changed);
    CHECK(digest.tag == WalkTagKind::changed);
    CHECK(digest.hex.empty());
    const auto stamp = run(WalkHashKind::ok, kHex, true);
    CHECK(stamp.kind == WalkHashKind::changed);
    CHECK(stamp.tag == WalkTagKind::changed);

    const auto interrupted = run(WalkHashKind::interrupted, "", false);
    CHECK(interrupted.kind == WalkHashKind::interrupted);
    CHECK(interrupted.tag == WalkTagKind::interrupted);
    CHECK(interrupted.hex.empty());

    // a confirming hash that timed out drops the digest and leaves the tag as written: it is on the file
    const auto timeout = run(WalkHashKind::timeout, "", false);
    CHECK(timeout.kind == WalkHashKind::timeout);
    CHECK(timeout.tag == WalkTagKind::written);
    CHECK(timeout.hex.empty());
    CHECK(timeout.before == FileStamp{});
}

TEST_CASE("walk tag leg: a write that moved the file or saw the stop flag drops the digest", "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    for (const auto& [wrote, want] : {std::pair{WalkTagKind::changed, WalkHashKind::changed},
                                       std::pair{WalkTagKind::interrupted, WalkHashKind::interrupted}}) {
        LegRun leg;
        leg.wrote = {wrote, {}};
        leg.run(key, ag::tag_binding_of(leg.first));
        CHECK(leg.confirms == 0);
        CHECK(leg.out.kind == want);
        CHECK(leg.out.tag == wrote);
        CHECK(leg.out.hex.empty());
        CHECK(leg.out.after == FileStamp{});
    }
}

TEST_CASE("walk tag leg: a write or a confirming hash that throws leaves the digest standing, tag failed",
          "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    LegRun write;
    write.throw_write = true;
    write.run(key, ag::tag_binding_of(write.first));
    CHECK(write.out.tag == WalkTagKind::failed);
    CHECK(write.out.kind == WalkHashKind::ok);
    CHECK(write.out.hex == kHex);
    CHECK(write.confirms == 0);

    LegRun confirm;
    confirm.throw_confirm = true;
    confirm.run(key, ag::tag_binding_of(confirm.first));
    CHECK(confirm.out.tag == WalkTagKind::failed);
    CHECK(confirm.out.kind == WalkHashKind::ok);
    CHECK(confirm.out.hex == kHex);
    CHECK(confirm.out.before == confirm.first);
}

TEST_CASE("walk tag leg: a binding whose volume differs from the write stamp's device number still confirms",
          "[walk_tag][agent]") {
    const auto key = make_key(0, 1);
    LegRun leg;
    REQUIRE(leg.wrote.stamp.dev != kVolume);
    const auto binding = ag::tag_binding_of(leg.first, kVolume);
    leg.run(key, binding);
    CHECK(leg.out.tag == WalkTagKind::written);
    CHECK(leg.out.kind == WalkHashKind::ok);
    CHECK(leg.out.before == leg.wrote.stamp);
    // the bytes written are sealed for the binding, not for the stamp's device number
    ag::WalkTagAttr read;
    read.state = ag::WalkTagAttrState::value;
    read.value = leg.value;
    read.stamp = leg.first;
    CHECK(ag::walk_tag_lead_of(read, leg.first, binding, key).kind == WalkTagKind::lead);
    CHECK(ag::walk_tag_lead_of(read, leg.first, ag::tag_binding_of(leg.first), key).kind == WalkTagKind::mismatch);
}

TEST_CASE("walk tag: the confirming hash's allowance is zero past the outer wait's end and never more than the "
          "deadline",
          "[walk_tag][agent]") {
    using std::chrono::milliseconds;
    // nothing left (or past the end): no hash starts
    static_assert(ag::walk_confirm_allowance(milliseconds{7000}, milliseconds{0}) == milliseconds{0});
    static_assert(ag::walk_confirm_allowance(milliseconds{7000}, milliseconds{-1}) == milliseconds{0});
    static_assert(ag::walk_confirm_allowance(milliseconds{7000}, milliseconds{-60000}) == milliseconds{0});
    // less left than the deadline: what is left
    static_assert(ag::walk_confirm_allowance(milliseconds{7000}, milliseconds{1}) == milliseconds{1});
    static_assert(ag::walk_confirm_allowance(milliseconds{7000}, milliseconds{6999}) == milliseconds{6999});
    // as much as or more than the deadline: the deadline
    static_assert(ag::walk_confirm_allowance(milliseconds{7000}, milliseconds{7000}) == milliseconds{7000});
    static_assert(ag::walk_confirm_allowance(milliseconds{7000}, milliseconds{60000}) == milliseconds{7000});
    CHECK(ag::walk_confirm_allowance(milliseconds{7000}, milliseconds{3000}) == milliseconds{3000});
    CHECK(ag::walk_confirm_allowance(milliseconds{7000}, milliseconds{0}) == milliseconds::zero());
}
