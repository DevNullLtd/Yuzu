/**
 * test_tag_key_store.cpp -- the device tag key: the pure file format (agents/shared/tag_key_format.hpp)
 * and the key store over injected and real file operations.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - payload: skipping the length, magic, version or generation check, or reading the key before the
 *    length is checked, fails the matching refusal case; a generation outside 0..3 is refused.
 *  - envelope: trusting the length field over the bytes present, or not refusing bytes beyond the claimed
 *    blob, fails the length cases (a huge claim over a tiny file must answer short_file).
 *  - generation: a step that does not wrap at four, or that does not restart at zero, fails the step case.
 *  - mac: not truncating to 16 bytes, or keying the mac with anything but the key, fails the vector; a
 *    compare that ignores any one byte fails the per-byte case.
 *  - wipe: a guard that does not zero its buffer at scope exit fails the wipe case.
 *  - payload copies: a Payload that does not wipe its key when destroyed fails the Payload wipe case, which
 *    looks for the key bytes in the storage of a copy that was destroyed.
 *  - types: a copyable TagKey or a throwing move fails the static_asserts. A third verify answer fails lexical
 *    check 5 (tests/test_tag_key_custody_lexical.py), which counts the enumerators of TagMacCheck.
 *  - real platform (Windows, macOS): a key file that is not created through the operating system's
 *    exclusive create and no-replace publish, a second writer that does not read the winner's key back,
 *    or a refusal path that writes, fails the real-filesystem cases (a two-thread first-boot race, a
 *    corrupt file compared byte for byte afterwards).
 *  - macOS: a read that accepts a mode other than exactly 0600, follows a link, accepts a directory or
 *    reads past the format's length, or a create that leaves a temporary file behind, fails the macOS
 *    case (each refusal compares the file byte for byte and its mode afterwards: nothing is repaired).
 *  - windows (real files): a load that skips the DACL read, accepts an unprotected, NULL or foreign-trustee
 *    DACL, or repairs one, fails the Windows DACL case (it compares the file's bytes and DACL before and after).
 *    A directory at the name that answers anything but not_regular, or is removed, fails the directory case.
 *  - rotation (real files): a rotate that does not replace the file, or that does not step the
 *    generation, fails the rotation case.
 *  - linux: an open_or_create or rotate that answers anything but unsupported, or that creates a file,
 *    fails the Linux case.
 *  - verdict: dropping or reordering one of the four checks of detail::judge_open_file (regular, one link,
 *    owner, protection) fails its row in the verdict case; both operating systems judge through it.
 *  - load: a refusal that does not reach the caller with its own reason, a load that answers ready for a
 *    file that is short, long, of another magic, version or generation, or that does not unwrap, or a
 *    load that touches the file table (every refusal case compares the table before and after), fails the
 *    matching case. Skipping the volume check fails the volume case (the read must not run).
 *  - logging: a reason string that carries the key in any spelling (raw, hex, base64) fails the log case,
 *    as does a log line where the capture reaches agent-core; the lexical gate pins the log calls on every
 *    toolchain.
 *  - verify: answering authentic_needs_continuity for a flipped byte or for another key fails the verify
 *    case. A TagKey that keeps bytes after a move or a destroy fails the wipe case, which looks for the key
 *    bytes in the storage of the object that held them.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/tag_key_store.hpp>

#include "test_helpers.hpp"
#include "test_log_capture.hpp"
#include "win_junction_test_support.hpp" // empty off Windows

#include <base64.hpp>
#include <tag_key_format.hpp>

#include "secret_wipe_probe.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <latch>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#ifdef _WIN32
#include "win_acl_test_helpers.hpp"

#include <windows.h>

#include <aclapi.h>
#endif

#ifdef __APPLE__
#include <posix_secure_read.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace tk = yuzu::shared::tag_key;
namespace ag = yuzu::agent;

namespace {

using ag::TagKeyReason;

tk::Key key_of(unsigned char start) {
    tk::Key k{};
    for (std::size_t i = 0; i < k.size(); ++i)
        k[i] = static_cast<unsigned char>(start + i);
    return k;
}

// A file table in memory: the key store sees only these operations. Every counter that could move
// something stays zero across a load.
struct FakeFiles {
    struct Entry {
        TagKeyReason refuse = TagKeyReason::none; ///< the reason the read operation answers for this file
        std::string bytes;
    };
    std::map<std::string, Entry> files;
    TagKeyReason volume = TagKeyReason::none;
    bool wrapped = false; ///< the file carries the envelope and `unwrap` undoes a one-byte XOR
    bool unwrap_fails = false;
    // What the key drawn next is, and what fails.
    tk::Key next_key = key_of(0x11);
    bool random_fails = false;
    bool wrap_fails = false;
    TagKeyReason write_fails = TagKeyReason::none;
    ag::TagKeyPublish publish_answers_failed = ag::TagKeyPublish::published; ///< `failed` forces a failure
    std::function<void()> before_publish;                                    ///< runs once, when the next publish starts
    std::vector<const void*> blocks; ///< every secret block this fake handed out (a file read, an unwrap result)
    int reads = 0;
    int volume_checks = 0;
    int writes = 0;
    int removes = 0;
    int publishes = 0;
    int temp_counter = 0;

    static std::string xor_all(std::string_view in) {
        std::string out(in);
        for (char& c : out)
            c = static_cast<char>(c ^ 0x5A);
        return out;
    }

    ag::TagKeyOps ops() {
        ag::TagKeyOps o;
        o.check_volume = [this](const std::filesystem::path&) {
            ++volume_checks;
            return volume;
        };
        o.read_file = [this](const std::filesystem::path& file) {
            ++reads;
            ag::TagKeyFileRead out;
            const auto it = files.find(file.filename().string());
            if (it == files.end()) {
                out.absent = true;
                return out;
            }
            out.reason = it->second.refuse;
            if (out.reason == TagKeyReason::none) {
                out.bytes.assign(it->second.bytes);
                if (out.bytes.data() != nullptr)
                    blocks.push_back(out.bytes.data());
            }
            return out;
        };
        if (wrapped) {
            o.unwrap = [this](std::string_view blob) -> std::optional<yuzu::shared::SecretBytes> {
                if (unwrap_fails)
                    return std::nullopt;
                yuzu::shared::SecretBytes plain;
                plain.assign(xor_all(blob));
                if (plain.data() != nullptr)
                    blocks.push_back(plain.data());
                return plain;
            };
            o.wrap = [this](std::string_view payload) -> std::optional<yuzu::shared::SecretBytes> {
                if (wrap_fails)
                    return std::nullopt;
                yuzu::shared::SecretBytes blob;
                blob.assign(xor_all(payload));
                return blob;
            };
        }
        o.random = [this](unsigned char* out, std::size_t n) {
            if (random_fails)
                return false;
            std::copy_n(next_key.begin(), n, out);
            return true;
        };
        o.write_temp = [this](const std::filesystem::path& dir, std::string_view bytes) {
            ++writes;
            ag::TagKeyTempWrite out;
            if (write_fails != TagKeyReason::none) {
                out.reason = write_fails;
                return out;
            }
            out.temp = dir / ("tag.key.tmp." + std::to_string(++temp_counter));
            files[out.temp.filename().string()] = Entry{TagKeyReason::none, std::string(bytes)};
            return out;
        };
        o.publish = [this](const std::filesystem::path& temp, const std::filesystem::path& file, bool replace) {
            ++publishes;
            if (before_publish) { // one-shot: taken out first, so the hook may start another writer
                const auto hook = std::exchange(before_publish, nullptr);
                hook();
            }
            if (publish_answers_failed == ag::TagKeyPublish::failed)
                return ag::TagKeyPublish::failed;
            const std::string to = file.filename().string();
            if (!replace && files.contains(to))
                return ag::TagKeyPublish::exists;
            files[to] = std::move(files[temp.filename().string()]);
            files.erase(temp.filename().string());
            return ag::TagKeyPublish::published;
        };
        o.remove_temp = [this](const std::filesystem::path& temp) {
            ++removes;
            files.erase(temp.filename().string());
        };
        return o;
    }

    void put(std::string bytes, TagKeyReason refuse = TagKeyReason::none) {
        files[std::string(ag::kTagKeyFileName)] = Entry{refuse, std::move(bytes)};
    }
    [[nodiscard]] bool has_temp() const {
        return std::ranges::any_of(files, [](const auto& f) { return f.first.starts_with("tag.key.tmp."); });
    }
    [[nodiscard]] std::map<std::string, std::string> snapshot() const {
        std::map<std::string, std::string> out;
        for (const auto& [name, entry] : files)
            out[name] = entry.bytes;
        return out;
    }
};

const std::filesystem::path kDir = "fake-data-dir";

// the encoders return the wiping type; the fakes and the comparisons here work on text
std::string payload_text(std::uint8_t generation, const tk::Key& key) {
    return std::string(tk::encode_payload(generation, key).view());
}
std::string envelope_text(std::string_view blob) {
    return std::string(tk::encode_envelope(blob).view());
}

std::span<const std::byte> bytes_of(std::string_view s) {
    return std::as_bytes(std::span{s.data(), s.size()});
}

} // namespace

TEST_CASE("tag key format: a payload round-trips and has exactly the format length", "[tag_key][format]") {
    for (std::uint8_t generation = 0; generation < tk::kGenerations; ++generation) {
        const std::string bytes = payload_text(generation, key_of(7));
        REQUIRE(bytes.size() == tk::kPayloadBytes);
        const auto decoded = tk::decode_payload(bytes);
        REQUIRE(decoded.has_value());
        CHECK(decoded->generation == generation);
        CHECK(decoded->key == key_of(7));
    }
}

TEST_CASE("tag key format: every truncation of a payload is short_file and an extra byte is oversize",
          "[tag_key][format]") {
    const std::string bytes = payload_text(1, key_of(1));
    for (std::size_t len = 0; len < bytes.size(); ++len) {
        const auto decoded = tk::decode_payload(std::string_view(bytes).substr(0, len));
        REQUIRE_FALSE(decoded.has_value());
        CHECK(decoded.error() == tk::FormatError::short_file);
    }
    const auto longer = tk::decode_payload(bytes + '\0');
    REQUIRE_FALSE(longer.has_value());
    CHECK(longer.error() == tk::FormatError::oversize);
}

TEST_CASE("tag key format: a payload with a wrong magic, version or generation is refused",
          "[tag_key][format]") {
    std::string bytes = payload_text(2, key_of(3));

    std::string bad_magic = bytes;
    bad_magic[0] = 'X';
    CHECK(tk::decode_payload(bad_magic).error() == tk::FormatError::bad_magic);

    std::string bad_version = bytes;
    bad_version[tk::kMagic.size()] = static_cast<char>(tk::kFormatVersion + 1);
    CHECK(tk::decode_payload(bad_version).error() == tk::FormatError::bad_version);

    for (const unsigned char generation : {4, 5, 127, 255}) {
        std::string bad_generation = bytes;
        bad_generation[tk::kMagic.size() + 1] = static_cast<char>(generation);
        CHECK(tk::decode_payload(bad_generation).error() == tk::FormatError::bad_generation);
    }
}

TEST_CASE("tag key format: an envelope round-trips and its length is checked against the bytes present",
          "[tag_key][format]") {
    const std::string blob = "wrapped-bytes";
    const std::string file = envelope_text(blob);
    REQUIRE(file.size() == tk::kEnvelopeHeaderBytes + blob.size());
    const auto decoded = tk::decode_envelope(file);
    REQUIRE(decoded.has_value());
    CHECK(*decoded == blob);

    // Every shorter file is short_file: a cut header, or a length claiming more than is present.
    for (std::size_t len = 0; len < file.size(); ++len) {
        const auto cut = tk::decode_envelope(std::string_view(file).substr(0, len));
        REQUIRE_FALSE(cut.has_value());
        CHECK(cut.error() == tk::FormatError::short_file);
    }
    // Bytes beyond the claimed blob are oversize.
    CHECK(tk::decode_envelope(file + 'x').error() == tk::FormatError::oversize);

    // A length field of 0xFFFFFFFF over a header-only file claims far more than is present.
    std::string huge = file.substr(0, tk::kEnvelopeHeaderBytes);
    for (std::size_t i = tk::kMagic.size() + 1; i < tk::kEnvelopeHeaderBytes; ++i)
        huge[i] = static_cast<char>(0xFF);
    CHECK(tk::decode_envelope(huge).error() == tk::FormatError::short_file);

    std::string bad_magic = file;
    bad_magic[1] = 'Q';
    CHECK(tk::decode_envelope(bad_magic).error() == tk::FormatError::bad_magic);
    std::string bad_version = file;
    bad_version[tk::kMagic.size()] = 9;
    CHECK(tk::decode_envelope(bad_version).error() == tk::FormatError::bad_version);
}

TEST_CASE("tag key format: the generation steps 0, 1, 2, 3 and wraps to 0, and restarts at 0",
          "[tag_key][format]") {
    CHECK(tk::next_generation(std::nullopt) == 0);
    CHECK(tk::next_generation(0) == 1);
    CHECK(tk::next_generation(1) == 2);
    CHECK(tk::next_generation(2) == 3);
    CHECK(tk::next_generation(3) == 0);
}

TEST_CASE("tag key format: the mac is the first 16 bytes of HMAC-SHA-256 under the key",
          "[tag_key][format]") {
    // Independent vector: HMAC-SHA-256 under the key bytes 0..31 over the message below, first 16 bytes.
    const tk::Mac expected = {0x99, 0x5c, 0x5c, 0xa2, 0xf9, 0x5d, 0x43, 0xf2,
                              0xdb, 0x79, 0x38, 0x7b, 0x09, 0xf3, 0x9d, 0x0c};
    const tk::Mac got = tk::mac16(key_of(0), "yuzu tag mac vector");
    CHECK(got == expected);
    CHECK(tk::mac16(key_of(1), "yuzu tag mac vector") != expected);
    CHECK(tk::mac16(key_of(0), "yuzu tag mac vector.") != expected);
}

TEST_CASE("tag key format: mac_equal compares every byte", "[tag_key][format]") {
    const tk::Mac a = tk::mac16(key_of(0), "m");
    CHECK(tk::mac_equal(a, a));
    for (std::size_t i = 0; i < a.size(); ++i) {
        tk::Mac b = a;
        b[i] = static_cast<unsigned char>(b[i] ^ 0x01);
        CHECK_FALSE(tk::mac_equal(a, b));
    }
}

// verify has two answers and neither means "trusted": a third enumerator is a decision for the owner. The
// static_asserts pin the two values; lexical check 5 in tests/test_tag_key_custody_lexical.py counts the
// enumerators.
static_assert(static_cast<int>(ag::TagMacCheck::mismatch) == 0);
static_assert(static_cast<int>(ag::TagMacCheck::authentic_needs_continuity) == 1);
static_assert(!std::is_copy_constructible_v<ag::TagKey> && !std::is_copy_assignable_v<ag::TagKey>);
static_assert(std::is_nothrow_move_constructible_v<ag::TagKey> && std::is_nothrow_move_assignable_v<ag::TagKey>);

// Both operating systems judge the open key file through this one verdict, so each refusal has a row here
// on every host, whatever the host can create.
TEST_CASE("tag key store: the open-file verdict answers each refusal, in a fixed order", "[tag_key][store][verdict]") {
    using ag::detail::judge_open_file;
    using ag::detail::OpenFileFacts;
    static_assert(judge_open_file(OpenFileFacts{true, 1, true, true}) == TagKeyReason::none);
    CHECK(judge_open_file({false, 1, true, true}) == TagKeyReason::not_regular);
    CHECK(judge_open_file({true, 0, true, true}) == TagKeyReason::extra_links);
    CHECK(judge_open_file({true, 2, true, true}) == TagKeyReason::extra_links);
    CHECK(judge_open_file({true, 1, false, true}) == TagKeyReason::foreign_owner);
    CHECK(judge_open_file({true, 1, true, false}) == TagKeyReason::insecure_mode);
    // With more than one defect the first in the order answers.
    CHECK(judge_open_file({false, 2, false, false}) == TagKeyReason::not_regular);
    CHECK(judge_open_file({true, 2, false, false}) == TagKeyReason::extra_links);
    CHECK(judge_open_file({true, 1, false, false}) == TagKeyReason::foreign_owner);
}

#if !defined(_WIN32) && !defined(__APPLE__)
TEST_CASE("tag key store: Linux answers unsupported for open_or_create and rotate and creates no file",
          "[tag_key][store]") {
    const yuzu::test::TempDir dir;
    std::filesystem::create_directories(dir.path);
    const auto opened = ag::TagKey::open_or_create(dir.path);
    CHECK(opened.status == ag::TagKeyStatus::unsupported);
    CHECK(opened.reason == ag::TagKeyReason::none);
    CHECK_FALSE(opened.created);
    CHECK_FALSE(opened.key.has_value());
    const auto rotated = ag::TagKey::rotate(dir.path);
    CHECK(rotated.status == ag::TagKeyStatus::unsupported);
    CHECK_FALSE(rotated.key.has_value());
    CHECK(std::filesystem::is_empty(dir.path));
}
#endif

TEST_CASE("tag key store: an existing key loads, created is false, and the mac is stable across opens",
          "[tag_key][store]") {
    FakeFiles fs;
    fs.put(payload_text(2, key_of(0)));
    const auto expected = tk::mac16(key_of(0), "yuzu tag mac vector");
    for (int open = 0; open < 2; ++open) {
        const auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
        REQUIRE(opened.status == ag::TagKeyStatus::ready);
        REQUIRE(opened.key.has_value());
        CHECK(opened.reason == TagKeyReason::none);
        CHECK_FALSE(opened.created);
        CHECK(opened.key->generation() == 2);
        CHECK(opened.key->mac(bytes_of("yuzu tag mac vector")) == expected);
    }
}

TEST_CASE("tag key format: the encoders return the wiping type, each in one block that wipes when it is destroyed",
          "[tag_key][format][wipe]") {
    static_assert(std::is_same_v<decltype(tk::encode_payload(0, tk::Key{})), yuzu::shared::SecretBytes>);
    static_assert(std::is_same_v<decltype(tk::encode_envelope({})), yuzu::shared::SecretBytes>);
    const yuzu::test::WipeProbe probe;
    const void* payload_block = nullptr;
    const void* envelope_block = nullptr;
    {
        const auto payload = tk::encode_payload(2, key_of(9));
        payload_block = payload.data();
        CHECK(payload.size() == tk::kPayloadBytes);
        const auto envelope = tk::encode_envelope(payload.view());
        envelope_block = envelope.data();
        CHECK(envelope.size() == tk::kEnvelopeHeaderBytes + tk::kPayloadBytes);
    }
    CHECK(yuzu::test::WipeProbe::wiped_once(payload_block, tk::kPayloadBytes));
    CHECK(yuzu::test::WipeProbe::wiped_once(envelope_block, tk::kEnvelopeHeaderBytes + tk::kPayloadBytes));
    CHECK(yuzu::test::WipeProbe::count() == 2); // nothing grew: one block each
}

TEST_CASE("tag key store: a file the operating system refuses is unavailable with its own reason and is untouched",
          "[tag_key][store]") {
    for (const TagKeyReason reason :
         {TagKeyReason::not_regular, TagKeyReason::extra_links, TagKeyReason::foreign_owner,
          TagKeyReason::insecure_mode, TagKeyReason::io_error}) {
        FakeFiles fs;
        fs.put(payload_text(0, key_of(1)), reason);
        const auto before = fs.snapshot();
        const auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
        CAPTURE(ag::to_string(reason));
        CHECK(opened.status == ag::TagKeyStatus::unavailable);
        CHECK(opened.reason == reason);
        CHECK_FALSE(opened.key.has_value());
        CHECK_FALSE(opened.created);
        CHECK(fs.snapshot() == before);
        CHECK(fs.writes == 0);
        CHECK(fs.removes == 0);
        CHECK(fs.publishes == 0);
    }
}

TEST_CASE("tag key store: a short, long, corrupt or mis-versioned file is unavailable and byte-identical afterwards",
          "[tag_key][store]") {
    const std::string good = payload_text(1, key_of(2));
    struct Case {
        std::string bytes;
        TagKeyReason reason;
    };
    std::string bad_magic = good;
    bad_magic[0] = 'Z';
    std::string bad_version = good;
    bad_version[tk::kMagic.size()] = 7;
    std::string bad_generation = good;
    bad_generation[tk::kMagic.size() + 1] = 4;
    const std::vector<Case> cases = {
        {"", TagKeyReason::short_file},
        {good.substr(0, tk::kPayloadBytes - 1), TagKeyReason::short_file},
        {good + 'x', TagKeyReason::oversize},
        {std::string(tk::kMaxFileBytes + 1, 'a'), TagKeyReason::oversize},
        {bad_magic, TagKeyReason::bad_magic},
        {bad_version, TagKeyReason::bad_version},
        {bad_generation, TagKeyReason::bad_generation},
    };
    for (const auto& c : cases) {
        FakeFiles fs;
        fs.put(c.bytes);
        const auto before = fs.snapshot();
        const auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
        CAPTURE(ag::to_string(c.reason), c.bytes.size());
        CHECK(opened.status == ag::TagKeyStatus::unavailable);
        CHECK(opened.reason == c.reason);
        CHECK_FALSE(opened.key.has_value());
        CHECK(fs.snapshot() == before);
        CHECK(fs.writes + fs.removes + fs.publishes == 0);
    }
}

TEST_CASE("tag key store: every block the load path holds is wiped, whatever the file was",
          "[tag_key][store][wipe]") {
    const std::string good = payload_text(1, key_of(2));
    std::string bad_magic = good;
    bad_magic[0] = 'Z';
    std::string bad_generation = good;
    bad_generation[tk::kMagic.size() + 1] = 4;
    const std::string envelope = envelope_text(FakeFiles::xor_all(good));
    struct Case {
        const char* name;
        bool wrapped;
        bool unwrap_fails;
        std::string bytes;
        TagKeyReason refuse;
    };
    const std::vector<Case> cases = {
        {"a good file", false, false, good, TagKeyReason::none},
        {"a refused open", false, false, good, TagKeyReason::foreign_owner},
        {"a short file", false, false, good.substr(0, tk::kPayloadBytes - 1), TagKeyReason::none},
        {"an oversize file", false, false, std::string(tk::kMaxFileBytes + 1, 'a'), TagKeyReason::none},
        {"a bad magic", false, false, bad_magic, TagKeyReason::none},
        {"a bad generation", false, false, bad_generation, TagKeyReason::none},
        {"a wrapped good file", true, false, envelope, TagKeyReason::none},
        {"a wrapped file that does not unwrap", true, true, envelope, TagKeyReason::none},
        {"a cut envelope", true, false, envelope.substr(0, envelope.size() - 1), TagKeyReason::none},
    };
    for (const auto& c : cases) {
        const yuzu::test::WipeProbe probe;
        FakeFiles fs;
        fs.wrapped = c.wrapped;
        fs.unwrap_fails = c.unwrap_fails;
        fs.put(c.bytes, c.refuse);
        (void)ag::TagKey::open_or_create_for_test(kDir, fs.ops());
        CAPTURE(c.name);
        // a refused open hands out no block: the table only holds blocks that carried file bytes
        CHECK(fs.blocks.empty() == (c.refuse != TagKeyReason::none));
        for (const void* block : fs.blocks)
            CHECK(yuzu::test::WipeProbe::wiped(block));
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
}

TEST_CASE("tag key store: a wrapped file unwraps through the injected operation and refuses what does not",
          "[tag_key][store]") {
    FakeFiles fs;
    fs.wrapped = true;
    const std::string payload = payload_text(3, key_of(4));
    fs.put(envelope_text(FakeFiles::xor_all(payload)));
    const auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    REQUIRE(opened.status == ag::TagKeyStatus::ready);
    CHECK(opened.key->generation() == 3);
    CHECK(opened.key->mac(bytes_of("m")) == tk::mac16(key_of(4), "m"));

    // The wrapped blob does not unwrap on this machine.
    fs.unwrap_fails = true;
    const auto before = fs.snapshot();
    const auto failed = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    CHECK(failed.status == ag::TagKeyStatus::unavailable);
    CHECK(failed.reason == TagKeyReason::unwrap_failed);
    CHECK(fs.snapshot() == before);
    fs.unwrap_fails = false;

    // A cut or mis-tagged envelope is refused before the unwrap runs.
    const std::string envelope = envelope_text(FakeFiles::xor_all(payload));
    fs.put(envelope.substr(0, envelope.size() - 1));
    CHECK(ag::TagKey::open_or_create_for_test(kDir, fs.ops()).reason == TagKeyReason::short_file);
    fs.put(envelope + 'x');
    CHECK(ag::TagKey::open_or_create_for_test(kDir, fs.ops()).reason == TagKeyReason::oversize);
    std::string bad_magic = envelope;
    bad_magic[0] = 'Q';
    fs.put(bad_magic);
    CHECK(ag::TagKey::open_or_create_for_test(kDir, fs.ops()).reason == TagKeyReason::bad_magic);

    // The generation inside the unwrapped payload is checked after the unwrap.
    std::string bad_generation = payload;
    bad_generation[tk::kMagic.size() + 1] = 9;
    fs.put(envelope_text(FakeFiles::xor_all(bad_generation)));
    CHECK(ag::TagKey::open_or_create_for_test(kDir, fs.ops()).reason == TagKeyReason::bad_generation);
}

TEST_CASE("tag key store: a volume that cannot hold the protection answers before any file is read",
          "[tag_key][store]") {
    FakeFiles fs;
    fs.volume = TagKeyReason::acl_unsupported_volume;
    fs.put(payload_text(0, key_of(1)));
    const auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    CHECK(opened.status == ag::TagKeyStatus::unavailable);
    CHECK(opened.reason == TagKeyReason::acl_unsupported_volume);
    CHECK(fs.volume_checks == 1);
    CHECK(fs.reads == 0);
    CHECK(fs.writes == 0);
}

TEST_CASE("tag key store: verify never answers trusted, and answers mismatch for any other mac or key",
          "[tag_key][store]") {
    FakeFiles fs;
    fs.put(payload_text(0, key_of(0)));
    const auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    REQUIRE(opened.key.has_value());
    const auto message = bytes_of("yuzu tag mac vector");
    const auto good = opened.key->mac(message);
    CHECK(opened.key->verify(message, good) == ag::TagMacCheck::authentic_needs_continuity);
    for (std::size_t i = 0; i < good.size(); ++i) {
        auto bad = good;
        bad[i] = static_cast<unsigned char>(bad[i] ^ 0x80);
        CHECK(opened.key->verify(message, bad) == ag::TagMacCheck::mismatch);
    }
    CHECK(opened.key->verify(bytes_of("another message"), good) == ag::TagMacCheck::mismatch);

    FakeFiles other;
    other.put(payload_text(0, key_of(1)));
    const auto other_open = ag::TagKey::open_or_create_for_test(kDir, other.ops());
    REQUIRE(other_open.key.has_value());
    CHECK(other_open.key->verify(message, good) == ag::TagMacCheck::mismatch);
}

namespace {
// How many times the 32 key bytes appear in the storage of `object`.
template <typename T>
int key_copies_in(const T& object, const tk::Key& key) {
    const auto* begin = reinterpret_cast<const unsigned char*>(&object);
    const auto* end = begin + sizeof(T);
    int found = 0;
    for (const auto* at = begin; (at = std::search(at, end, key.begin(), key.end())) != end; ++at)
        ++found;
    return found;
}
} // namespace

TEST_CASE("tag key store: a destroyed or moved-from TagKey holds no key bytes", "[tag_key][store]") {
    const tk::Key key = key_of(0x40);
    FakeFiles fs;
    fs.put(payload_text(1, key));
    auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    REQUIRE(opened.key.has_value());
    REQUIRE(key_copies_in(opened, key) == 1);

    // Moved from: the new owner holds the key and the old storage holds none.
    std::optional<ag::TagKey> moved(std::move(*opened.key));
    CHECK(key_copies_in(opened, key) == 0);
    CHECK(key_copies_in(moved, key) == 1);
    CHECK(moved->mac(bytes_of("m")) == tk::mac16(key, "m"));

    // Destroyed: the storage that held the key holds none.
    moved.reset();
    CHECK(key_copies_in(moved, key) == 0);
}

TEST_CASE("tag key format: a decoded Payload holds no key bytes once destroyed, however it was copied",
          "[tag_key][format]") {
    const tk::Key key = key_of(0x55);
    const std::string bytes = payload_text(2, key);
    std::optional<tk::Payload> held;
    held.emplace(*tk::decode_payload(bytes)); // a copy out of the decoder's own result
    REQUIRE(key_copies_in(held, key) == 1);
    std::optional<tk::Payload> copied(held); // a second copy
    REQUIRE(key_copies_in(copied, key) == 1);

    // The storage that held each copy holds none after the copy is destroyed.
    copied.reset();
    CHECK(key_copies_in(copied, key) == 0);
    held.reset();
    CHECK(key_copies_in(held, key) == 0);
}

TEST_CASE("tag key store: a missing key is created once, reported, and the same key loads on the next open",
          "[tag_key][store]") {
    FakeFiles fs;
    fs.next_key = key_of(0x21);
    const auto first = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    REQUIRE(first.status == ag::TagKeyStatus::ready);
    REQUIRE(first.key.has_value());
    CHECK(first.created);
    CHECK(first.key->generation() == 0);
    CHECK(first.key->mac(bytes_of("m")) == tk::mac16(key_of(0x21), "m"));
    CHECK(fs.writes == 1);
    CHECK(fs.publishes == 1);
    CHECK_FALSE(fs.has_temp());
    CHECK(fs.files.size() == 1);

    // A later open, even where the generator would now draw another key, reads the published file.
    fs.next_key = key_of(0x31);
    const auto second = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    REQUIRE(second.key.has_value());
    CHECK_FALSE(second.created);
    CHECK(second.key->mac(bytes_of("m")) == first.key->mac(bytes_of("m")));
    CHECK(fs.writes == 1);
}

TEST_CASE("tag key store: a created key on a wrapping platform is stored in the envelope",
          "[tag_key][store]") {
    FakeFiles fs;
    fs.wrapped = true;
    fs.next_key = key_of(0x51);
    const auto first = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    REQUIRE(first.key.has_value());
    CHECK(first.created);
    const std::string& stored = fs.files.at(std::string(ag::kTagKeyFileName)).bytes;
    const auto blob = tk::decode_envelope(stored);
    REQUIRE(blob.has_value());
    CHECK(FakeFiles::xor_all(*blob) == payload_text(0, key_of(0x51)));
    CHECK(stored.find(std::string(reinterpret_cast<const char*>(key_of(0x51).data()), tk::kKeyBytes)) ==
          std::string::npos);
}

TEST_CASE("tag key store: two first-boot writers end with one key in either publish order",
          "[tag_key][store]") {
    for (const bool writer_two_publishes_first : {false, true}) {
        CAPTURE(writer_two_publishes_first);
        FakeFiles fs; // the one file table both writers share; each draws its own key
        std::optional<ag::TagKeyOpen> one;
        std::optional<ag::TagKeyOpen> two;
        const auto key_one = key_of(0x61);
        const auto key_two = key_of(0x71);
        auto ops_for = [&fs](const tk::Key& k) {
            auto o = fs.ops();
            o.random = [k](unsigned char* out, std::size_t n) {
                std::copy_n(k.begin(), n, out);
                return true;
            };
            return o;
        };
        if (writer_two_publishes_first) {
            // Writer two runs to completion while writer one has written its temporary file and not yet
            // published it, so writer one loses the publish.
            fs.before_publish = [&] { two = ag::TagKey::open_or_create_for_test(kDir, ops_for(key_two)); };
            one = ag::TagKey::open_or_create_for_test(kDir, ops_for(key_one));
        } else {
            one = ag::TagKey::open_or_create_for_test(kDir, ops_for(key_one));
            two = ag::TagKey::open_or_create_for_test(kDir, ops_for(key_two));
        }
        REQUIRE(one->key.has_value());
        REQUIRE(two->key.has_value());
        const tk::Key& winner = writer_two_publishes_first ? key_two : key_one;
        CHECK(one->key->mac(bytes_of("m")) == tk::mac16(winner, "m"));
        CHECK(two->key->mac(bytes_of("m")) == tk::mac16(winner, "m"));
        // Exactly one writer created the key; the loser's temporary file is gone.
        CHECK(one->created == !writer_two_publishes_first);
        CHECK(two->created == writer_two_publishes_first);
        CHECK_FALSE(fs.has_temp());
        CHECK(fs.files.size() == 1);
        CHECK(fs.removes == (writer_two_publishes_first ? 1 : 0));
    }
}

TEST_CASE("tag key store: a failed draw, wrap, write or publish is unavailable and leaves no file",
          "[tag_key][store]") {
    {
        FakeFiles fs;
        fs.random_fails = true;
        const auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
        CHECK(opened.status == ag::TagKeyStatus::unavailable);
        CHECK(opened.reason == TagKeyReason::io_error);
        CHECK(fs.files.empty());
        CHECK(fs.writes == 0);
    }
    {
        FakeFiles fs;
        fs.wrapped = true;
        fs.wrap_fails = true;
        const auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
        CHECK(opened.status == ag::TagKeyStatus::unavailable);
        CHECK(opened.reason == TagKeyReason::io_error);
        CHECK(fs.files.empty());
        CHECK(fs.writes == 0);
    }
    {
        FakeFiles fs;
        fs.write_fails = TagKeyReason::io_error;
        const auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
        CHECK(opened.status == ag::TagKeyStatus::unavailable);
        CHECK(opened.reason == TagKeyReason::io_error);
        CHECK(fs.files.empty());
        CHECK(fs.publishes == 0);
    }
    {
        FakeFiles fs;
        fs.publish_answers_failed = ag::TagKeyPublish::failed;
        const auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
        CHECK(opened.status == ag::TagKeyStatus::unavailable);
        CHECK(opened.reason == TagKeyReason::io_error);
        CHECK(fs.files.empty()); // the temporary file was removed, nothing was published
        CHECK(fs.removes == 1);
    }
}

TEST_CASE("tag key store: an operation that throws is unavailable/io_error and touches no file",
          "[tag_key][store]") {
    enum class Throws { check_volume, read_file, random, write_temp, publish, unwrap };
    for (const Throws where : {Throws::check_volume, Throws::read_file, Throws::random, Throws::write_temp,
                               Throws::publish, Throws::unwrap}) {
        INFO(static_cast<int>(where));
        // `unwrap` is only called for a file that is there, so that row loads a wrapped key.
        FakeFiles fs;
        fs.wrapped = where == Throws::unwrap;
        if (where == Throws::unwrap)
            fs.put(envelope_text(FakeFiles::xor_all(payload_text(0, key_of(0x22)))));
        auto ops = fs.ops();
        switch (where) {
        case Throws::check_volume:
            ops.check_volume = [](const std::filesystem::path&) -> TagKeyReason { throw std::runtime_error("volume"); };
            break;
        case Throws::read_file:
            ops.read_file = [](const std::filesystem::path&) -> ag::TagKeyFileRead { throw std::runtime_error("read"); };
            break;
        case Throws::random:
            ops.random = [](unsigned char*, std::size_t) -> bool { throw std::bad_alloc(); };
            break;
        case Throws::write_temp:
            ops.write_temp = [](const std::filesystem::path&, std::string_view) -> ag::TagKeyTempWrite {
                throw std::runtime_error("write");
            };
            break;
        case Throws::publish:
            ops.publish = [](const std::filesystem::path&, const std::filesystem::path&, bool) -> ag::TagKeyPublish {
                throw std::runtime_error("publish");
            };
            break;
        case Throws::unwrap:
            ops.unwrap = [](std::string_view) -> std::optional<yuzu::shared::SecretBytes> {
                throw std::runtime_error("unwrap");
            };
            break;
        }
        const auto before = fs.snapshot();
        const auto opened = ag::TagKey::open_or_create_for_test(kDir, ops);
        CHECK(opened.status == ag::TagKeyStatus::unavailable);
        CHECK(opened.reason == TagKeyReason::io_error);
        CHECK_FALSE(opened.key.has_value());
        if (where != Throws::publish) // a throw at the publish leaves the temporary file the removal then takes
            CHECK(fs.snapshot() == before);
        else
            CHECK_FALSE(fs.has_temp());
        const auto rotated = ag::TagKey::rotate_for_test(kDir, ops);
        CHECK(rotated.status == ag::TagKeyStatus::unavailable);
        CHECK(rotated.reason == TagKeyReason::io_error);
    }
}

TEST_CASE("tag key store: a remove_temp that throws after a failed publish is io_error and no exception leaves",
          "[tag_key][store]") {
    FakeFiles fs;
    fs.publish_answers_failed = ag::TagKeyPublish::failed;
    auto ops = fs.ops();
    ops.remove_temp = [&fs](const std::filesystem::path&) { ++fs.removes; throw std::runtime_error("remove"); };
    const auto opened = ag::TagKey::open_or_create_for_test(kDir, ops);
    CHECK(opened.status == ag::TagKeyStatus::unavailable);
    CHECK(opened.reason == TagKeyReason::io_error);
    CHECK(fs.removes == 1);
    CHECK(fs.has_temp()); // the removal failed: the temporary file stays, and the call still ends
    CHECK_FALSE(fs.files.contains(std::string(ag::kTagKeyFileName)));
}

TEST_CASE("tag key store: a wrap that does not unwrap to the key publishes nothing", "[tag_key][store]") {
    for (const bool unwrap_answers_nothing : {false, true}) {
        INFO((unwrap_answers_nothing ? "unwrap answers nothing" : "unwrap answers other bytes"));
        FakeFiles fs;
        fs.wrapped = true;
        auto ops = fs.ops();
        ops.unwrap = [unwrap_answers_nothing](std::string_view blob) -> std::optional<yuzu::shared::SecretBytes> {
            if (unwrap_answers_nothing)
                return std::nullopt;
            yuzu::shared::SecretBytes other;
            other.assign(std::string(blob.size(), 'x')); // the right length, not the key
            return other;
        };
        const auto opened = ag::TagKey::open_or_create_for_test(kDir, ops);
        CHECK(opened.status == ag::TagKeyStatus::unavailable);
        CHECK(opened.reason == TagKeyReason::io_error);
        CHECK_FALSE(opened.key.has_value());
        CHECK(fs.writes == 0);
        CHECK(fs.publishes == 0);
        CHECK(fs.files.empty());
    }
}

TEST_CASE("tag key store: an operation set with an empty field is refused before any call", "[tag_key][store]") {
    enum class Empty { read_file, random, write_temp, publish, remove_temp, wrap_only, unwrap_only };
    for (const Empty which : {Empty::read_file, Empty::random, Empty::write_temp, Empty::publish, Empty::remove_temp,
                              Empty::wrap_only, Empty::unwrap_only}) {
        INFO(static_cast<int>(which));
        FakeFiles fs;
        fs.wrapped = which == Empty::wrap_only || which == Empty::unwrap_only;
        auto ops = fs.ops();
        switch (which) {
        case Empty::read_file: ops.read_file = nullptr; break;
        case Empty::random: ops.random = nullptr; break;
        case Empty::write_temp: ops.write_temp = nullptr; break;
        case Empty::publish: ops.publish = nullptr; break;
        case Empty::remove_temp: ops.remove_temp = nullptr; break;
        case Empty::wrap_only: ops.unwrap = nullptr; break;
        case Empty::unwrap_only: ops.wrap = nullptr; break;
        }
        for (const bool rotate : {false, true}) {
            const auto opened = rotate ? ag::TagKey::rotate_for_test(kDir, ops)
                                       : ag::TagKey::open_or_create_for_test(kDir, ops);
            CHECK(opened.status == ag::TagKeyStatus::unavailable);
            CHECK(opened.reason == TagKeyReason::io_error);
        }
        CHECK(fs.volume_checks + fs.reads + fs.writes + fs.publishes + fs.removes == 0);
        CHECK(fs.files.empty());
    }
}

TEST_CASE("tag key store: the create path holds its payload, wrapped blob and envelope in the wiping type",
          "[tag_key][store][wipe]") {
    struct Case {
        const char* name;
        bool wrapped;
        bool wrap_fails;
        TagKeyReason write_fails;
        std::size_t blocks; ///< payload; wrapped adds blob, the blob unwrapped for the pairing check, and envelope; a created key is read back (and unwrapped)
    };
    const std::vector<Case> cases = {
        {"created, unwrapped", false, false, TagKeyReason::none, 2},
        {"created, wrapped", true, false, TagKeyReason::none, 6},
        {"a failed wrap", true, true, TagKeyReason::none, 1},
        {"a failed write, unwrapped", false, false, TagKeyReason::io_error, 1},
        {"a failed write, wrapped", true, false, TagKeyReason::io_error, 4},
    };
    for (const auto& c : cases) {
        const yuzu::test::WipeProbe probe;
        FakeFiles fs;
        fs.wrapped = c.wrapped;
        fs.wrap_fails = c.wrap_fails;
        fs.write_fails = c.write_fails;
        (void)ag::TagKey::open_or_create_for_test(kDir, fs.ops());
        CAPTURE(c.name);
        CHECK(yuzu::test::WipeProbe::count() == c.blocks);
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
}

TEST_CASE("tag key store: a volume that cannot hold the protection creates no file", "[tag_key][store]") {
    FakeFiles fs;
    fs.volume = TagKeyReason::acl_unsupported_volume;
    const auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    CHECK(opened.reason == TagKeyReason::acl_unsupported_volume);
    CHECK(fs.files.empty());
    CHECK(fs.writes == 0);
    CHECK(fs.publishes == 0);
}

TEST_CASE("tag key store: a lost key is created visibly and tags made under the lost key answer mismatch",
          "[tag_key][store]") {
    FakeFiles fs;
    fs.next_key = key_of(0x81);
    const auto before = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    REQUIRE(before.key.has_value());
    const auto old_mac = before.key->mac(bytes_of("m"));

    fs.files.clear(); // the file is lost
    fs.next_key = key_of(0x91);
    const auto after = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    REQUIRE(after.key.has_value());
    CHECK(after.created);
    CHECK(after.key->verify(bytes_of("m"), old_mac) == ag::TagMacCheck::mismatch);
}

TEST_CASE("tag key store: rotation steps the generation 0, 1, 2, 3, 0 and the old mac answers mismatch",
          "[tag_key][store]") {
    FakeFiles fs;
    fs.next_key = key_of(0xA0);
    auto current = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    REQUIRE(current.key.has_value());
    CHECK(current.key->generation() == 0);
    for (const std::uint8_t expected : {1, 2, 3, 0, 1}) {
        const auto old_mac = current.key->mac(bytes_of("m"));
        fs.next_key = key_of(static_cast<unsigned char>(0xB0 + expected));
        auto rotated = ag::TagKey::rotate_for_test(kDir, fs.ops());
        REQUIRE(rotated.status == ag::TagKeyStatus::ready);
        REQUIRE(rotated.key.has_value());
        CAPTURE(int{expected});
        CHECK(rotated.created);
        CHECK(rotated.key->generation() == expected);
        // The tag made before the rotation fails; one made under the new key verifies, needing continuity.
        CHECK(rotated.key->verify(bytes_of("m"), old_mac) == ag::TagMacCheck::mismatch);
        const auto new_mac = rotated.key->mac(bytes_of("m"));
        CHECK(rotated.key->verify(bytes_of("m"), new_mac) == ag::TagMacCheck::authentic_needs_continuity);
        CHECK_FALSE(fs.has_temp());
        CHECK(fs.files.size() == 1);
        // The file on disk is the new key: a fresh open reads it.
        const auto reopened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
        REQUIRE(reopened.key.has_value());
        CHECK_FALSE(reopened.created);
        CHECK(reopened.key->generation() == expected);
        CHECK(reopened.key->mac(bytes_of("m")) == new_mac);
        current = std::move(rotated);
    }
}

TEST_CASE("tag key store: rotating a file that does not decode, or none, restarts at generation 0",
          "[tag_key][store]") {
    for (const bool have_file : {false, true}) {
        FakeFiles fs;
        if (have_file)
            fs.put("not a key file");
        fs.next_key = key_of(0xC0);
        const auto rotated = ag::TagKey::rotate_for_test(kDir, fs.ops());
        CAPTURE(have_file);
        REQUIRE(rotated.status == ag::TagKeyStatus::ready);
        CHECK(rotated.key->generation() == 0);
        CHECK(rotated.created);
        CHECK(fs.files.size() == 1);
        CHECK(fs.snapshot().begin()->second == payload_text(0, key_of(0xC0)));
    }
}

TEST_CASE("tag key store: rotation is the only call that replaces an existing file", "[tag_key][store]") {
    FakeFiles fs;
    fs.put(payload_text(1, key_of(0xD0)));
    // open_or_create leaves a decodable file alone.
    const auto opened = ag::TagKey::open_or_create_for_test(kDir, fs.ops());
    REQUIRE(opened.key.has_value());
    CHECK(fs.writes == 0);
    CHECK(fs.publishes == 0);
    // rotate asks the publish to replace, and a publish that refuses is an unavailable answer, never
    // the old key handed back as a rotated one.
    fs.publish_answers_failed = ag::TagKeyPublish::failed;
    const auto failed = ag::TagKey::rotate_for_test(kDir, fs.ops());
    CHECK(failed.status == ag::TagKeyStatus::unavailable);
    CHECK_FALSE(failed.key.has_value());
    CHECK(fs.files.at(std::string(ag::kTagKeyFileName)).bytes == payload_text(1, key_of(0xD0)));
    CHECK_FALSE(fs.has_temp());
}

namespace {

/// The first six bytes of `key` in every spelling a log line could carry. Six bytes are two whole base64
/// groups, so the base64 of the prefix is a prefix of the base64 of the whole key.
std::map<std::string, std::string> key_spellings(const tk::Key& key) {
    const std::string raw(reinterpret_cast<const char*>(key.data()), 6);
    std::string lower;
    std::string upper;
    for (std::size_t i = 0; i < 6; ++i) {
        char two[3];
        std::snprintf(two, sizeof two, "%02x", static_cast<unsigned>(key[i]));
        lower += two;
        std::snprintf(two, sizeof two, "%02X", static_cast<unsigned>(key[i]));
        upper += two;
    }
    return {{"raw", raw}, {"hex", lower}, {"HEX", upper}, {"base64", yuzu::shared::base64_encode(raw)}};
}

std::size_t occurrences(const std::string& text, std::string_view needle) {
    std::size_t n = 0;
    for (auto at = text.find(needle); at != std::string::npos; at = text.find(needle, at + needle.size()))
        ++n;
    return n;
}

} // namespace

TEST_CASE("tag key store: a known key never appears in a reason string, or in a log line the capture sees",
          "[tag_key][store][log]") {
    const tk::Key injected = key_of(0xA0);
    const auto spellings = key_spellings(injected);

    yuzu::test::LogCapture capture;
    FakeFiles fs;
    fs.next_key = injected;
    const auto created = ag::TagKey::open_or_create_for_test(kDir, fs.ops()); // the one log line
    REQUIRE(created.created);
    REQUIRE(ag::TagKey::open_or_create_for_test(kDir, fs.ops()).key.has_value());
    FakeFiles refused; // a file that holds the key and is refused for its length
    refused.put(payload_text(0, injected) + "x");
    const auto refusal = ag::TagKey::open_or_create_for_test(kDir, refused.ops());
    CHECK(refusal.reason == TagKeyReason::oversize);
    CHECK(key_copies_in(refusal, injected) == 0);
    fs.next_key = key_of(0xB0);
    REQUIRE(ag::TagKey::rotate_for_test(kDir, fs.ops()).created);
    capture.stop();

    const std::string logs = capture.text();
    // agent-core is a shared library with its own spdlog state, so the capture reaches its log line only
    // on some toolchains (test_log_capture.hpp); where it does not, `logs` is empty and the reason
    // strings are what this case inspects. The pin on the log calls is the lexical gate
    // (test_tag_key_custody_lexical.py): every call is a bare literal, so no value can reach a line.
    INFO("log capture reached agent-core: " << (logs.find("tag key created") != std::string::npos));
    for (const auto& [spelling, needle] : spellings) {
        CAPTURE(spelling);
        CHECK(logs.find(needle) == std::string::npos);
        for (int r = static_cast<int>(TagKeyReason::none);
             r <= static_cast<int>(TagKeyReason::acl_unsupported_volume); ++r) {
            const std::string reason{ag::to_string(static_cast<TagKeyReason>(r))};
            CHECK(reason.find(needle) == std::string::npos);
        }
    }
}

TEST_CASE("tag key store: a first boot logs one created line and a rotation logs one rotated line, never the key",
          "[tag_key][store][log]") {
    FakeFiles fs;
    fs.next_key = key_of(0xA0);
    std::string boot_logs;
    {
        yuzu::test::LogCapture capture;
        REQUIRE(ag::TagKey::open_or_create_for_test(kDir, fs.ops()).created);
        capture.stop();
        boot_logs = capture.text();
    }
    fs.next_key = key_of(0xB0);
    std::string rotate_logs;
    {
        yuzu::test::LogCapture capture;
        REQUIRE(ag::TagKey::rotate_for_test(kDir, fs.ops()).created);
        capture.stop();
        rotate_logs = capture.text();
    }
    // agent-core is a shared library with its own spdlog state, so the capture reaches its log lines only on
    // some toolchains (test_log_capture.hpp); the lexical gate (test_tag_key_custody_lexical.py) pins the two
    // lines to their own functions wherever this case cannot see them.
    if (occurrences(boot_logs, "tag key created") == 0)
        SKIP("the spdlog default-logger swap does not reach agent core's own spdlog state on this toolchain "
             "(test_log_capture.hpp)");
    CHECK(occurrences(boot_logs, "tag key created") == 1);
    CHECK(occurrences(boot_logs, "tag key rotated") == 0);
    CHECK(occurrences(rotate_logs, "tag key rotated") == 1);
    CHECK(occurrences(rotate_logs, "tag key created") == 0);
    for (const auto& key : {key_of(0xA0), key_of(0xB0)}) {
        for (const auto& [spelling, needle] : key_spellings(key)) {
            CAPTURE(spelling);
            CHECK(occurrences(boot_logs, needle) == 0);
            CHECK(occurrences(rotate_logs, needle) == 0);
        }
    }
}

namespace {

[[maybe_unused]] std::string read_all(const std::filesystem::path& file) {
    std::ifstream in(file, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

[[maybe_unused]] void write_all(const std::filesystem::path& file, std::string_view bytes) {
    std::ofstream out(file, std::ios::binary | std::ios::trunc);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

} // namespace

#if defined(_WIN32) || defined(__APPLE__)

namespace {

std::size_t entries_in(const std::filesystem::path& dir) {
    std::size_t entries = 0;
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        (void)entry;
        ++entries;
    }
    return entries;
}

std::filesystem::path key_file_in(const std::filesystem::path& dir) {
    return dir / std::filesystem::path(ag::kTagKeyFileName);
}

#ifdef __APPLE__
// What the store itself judges: facts read from an open descriptor, never from the name.
struct OpenFacts {
    mode_t mode = 0;
    uid_t owner = 0;
    nlink_t links = 0;
};

std::optional<OpenFacts> open_facts(const std::filesystem::path& file) {
    const yuzu::shared::ScopedFile fd{::open(file.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC)};
    struct stat st {};
    if (!fd.valid() || ::fstat(fd.fd(), &st) != 0)
        return std::nullopt;
    return OpenFacts{static_cast<mode_t>(st.st_mode & 07777), st.st_uid, st.st_nlink};
}
#endif

} // namespace

TEST_CASE("tag key store (real files): the key is created under the platform protection and loads again",
          "[tag_key][store][real]") {
    const yuzu::test::TempDir dir("yuzu_test_tagkey_");
    std::filesystem::create_directories(dir.path);
    const auto first = ag::TagKey::open_or_create(dir.path);
    REQUIRE(first.status == ag::TagKeyStatus::ready);
    REQUIRE(first.key.has_value());
    CHECK(first.created);
    CHECK(first.key->generation() == 0);
    const auto file = key_file_in(dir.path);
    REQUIRE(std::filesystem::is_regular_file(file));
    const std::string stored = read_all(file);

#ifdef _WIN32
    // The file is the envelope around a DPAPI blob: its own magic once, never the payload's in the clear.
    REQUIRE(tk::decode_envelope(stored).has_value());
    std::size_t magics = 0;
    for (std::size_t at = stored.find(tk::kMagic); at != std::string::npos;
         at = stored.find(tk::kMagic, at + 1))
        ++magics;
    CHECK(magics == 1);

    // The DACL is the protected owner-only one: SYSTEM, Administrators and this account, nobody else.
    yuzu::test::win_acl::assert_owner_only(file);
#else
    // The file is the payload itself, on one link, owned by this user, mode exactly 0600.
    CHECK(stored.size() == tk::kPayloadBytes);
    const auto payload = tk::decode_payload(stored);
    REQUIRE(payload.has_value());
    CHECK(first.key->mac(bytes_of("m")) == tk::mac16(payload->key, "m"));
    const auto facts = open_facts(file);
    REQUIRE(facts.has_value());
    CHECK(facts->mode == 0600);
    CHECK(facts->owner == ::geteuid());
    CHECK(facts->links == 1);
#endif
    CHECK(entries_in(dir.path) == 1); // no temporary file is left

    const auto second = ag::TagKey::open_or_create(dir.path);
    REQUIRE(second.key.has_value());
    CHECK_FALSE(second.created);
    CHECK(second.key->mac(bytes_of("m")) == first.key->mac(bytes_of("m")));
    CHECK((read_all(file) == stored));
}

TEST_CASE("tag key store (real files): a hard-linked or corrupt key file is refused and left as it was",
          "[tag_key][store][real]") {
    const yuzu::test::TempDir dir("yuzu_test_tagkey_");
    std::filesystem::create_directories(dir.path);
    REQUIRE(ag::TagKey::open_or_create(dir.path).key.has_value());
    const auto file = key_file_in(dir.path);
    const std::string stored = read_all(file);

    const auto link = dir.path / "yuzu_test_hard_link";
    std::filesystem::create_hard_link(file, link);
    const auto linked = ag::TagKey::open_or_create(dir.path);
    CHECK(linked.status == ag::TagKeyStatus::unavailable);
    CHECK(linked.reason == TagKeyReason::extra_links);
    CHECK_FALSE(linked.key.has_value());
    CHECK((read_all(file) == stored));
    std::filesystem::remove(link);

    write_all(file, "short");
    const auto corrupt = ag::TagKey::open_or_create(dir.path);
    CHECK(corrupt.status == ag::TagKeyStatus::unavailable);
    CHECK(corrupt.reason == TagKeyReason::short_file);
    CHECK(read_all(file) == "short");
    CHECK(entries_in(dir.path) == 1);
}

TEST_CASE("tag key store (real files): two first-boot writers end with one key", "[tag_key][store][real]") {
    const yuzu::test::TempDir dir("yuzu_test_tagkey_");
    std::filesystem::create_directories(dir.path);
    std::latch start{2};
    std::optional<ag::TagKeyOpen> one;
    std::optional<ag::TagKeyOpen> two;
    std::thread writer_one([&] {
        start.arrive_and_wait();
        one = ag::TagKey::open_or_create(dir.path);
    });
    std::thread writer_two([&] {
        start.arrive_and_wait();
        two = ag::TagKey::open_or_create(dir.path);
    });
    writer_one.join();
    writer_two.join();
    REQUIRE(one->key.has_value());
    REQUIRE(two->key.has_value());
    CHECK(one->key->mac(bytes_of("m")) == two->key->mac(bytes_of("m")));
    CHECK((one->created ? 1 : 0) + (two->created ? 1 : 0) == 1);
    CHECK(entries_in(dir.path) == 1); // the loser's temporary file is gone
}

TEST_CASE("tag key store (real files): rotation replaces the file with the next generation",
          "[tag_key][store][real]") {
    const yuzu::test::TempDir dir("yuzu_test_tagkey_");
    std::filesystem::create_directories(dir.path);
    const auto first = ag::TagKey::open_or_create(dir.path);
    REQUIRE(first.key.has_value());
    const auto rotated = ag::TagKey::rotate(dir.path);
    REQUIRE(rotated.status == ag::TagKeyStatus::ready);
    REQUIRE(rotated.key.has_value());
    CHECK(rotated.created);
    CHECK(rotated.key->generation() == 1);
    CHECK_FALSE(rotated.key->mac(bytes_of("m")) == first.key->mac(bytes_of("m")));
    CHECK(entries_in(dir.path) == 1);

    const auto reloaded = ag::TagKey::open_or_create(dir.path);
    REQUIRE(reloaded.key.has_value());
    CHECK_FALSE(reloaded.created);
    CHECK(reloaded.key->generation() == 1);
    CHECK(reloaded.key->mac(bytes_of("m")) == rotated.key->mac(bytes_of("m")));
}

#endif // _WIN32 || __APPLE__

#ifdef _WIN32

TEST_CASE("tag key store (Windows): a key file whose DACL is not the protected owner-only one is refused untouched",
          "[tag_key][store][windows]") {
    namespace acl = yuzu::test::win_acl;
    const yuzu::test::TempDir dir("yuzu_test_tagkey_");
    std::filesystem::create_directories(dir.path);
    REQUIRE(ag::TagKey::open_or_create(dir.path).key.has_value());
    const auto file = key_file_in(dir.path);
    const std::string stored = read_all(file);
    const std::vector<std::string> owner_only{acl::kSystem, acl::kAdministrators, acl::token_user_sid()};

    // Each damage changes the DACL and nothing else; the load refuses it and repairs nothing.
    const auto refused_untouched = [&](const char* damage) {
        INFO(damage);
        const acl::DaclFacts before = acl::dacl_facts(file);
        const auto refused = ag::TagKey::open_or_create(dir.path);
        CHECK(refused.status == ag::TagKeyStatus::unavailable);
        CHECK(refused.reason == TagKeyReason::insecure_mode);
        CHECK_FALSE(refused.key.has_value());
        CHECK((read_all(file) == stored));
        const acl::DaclFacts after = acl::dacl_facts(file);
        CHECK(after.dacl_protected == before.dacl_protected);
        CHECK(after.allowed == before.allowed);
    };

    // An entry for Users on a DACL that is not protected: the shape a file has when it arrives without its
    // own descriptor and inherits the data directory's.
    acl::seed_users_ace(file, false);
    refused_untouched("a Users entry on an unprotected DACL");

    // The same entry on a protected DACL.
    acl::set_only_dacl(file, FILE_ALL_ACCESS, {acl::kSystem, acl::token_user_sid(), acl::kUsers});
    refused_untouched("a protected DACL with a trustee outside the three");

    // A NULL DACL grants everyone; it is kept protected so it is the one defect.
    std::wstring name = file.wstring();
    REQUIRE(::SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT,
                                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                    nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS);
    refused_untouched("a NULL DACL");

    // A protected DACL of exactly the three loads: the refusals above are about the DACL and nothing else.
    acl::set_only_dacl(file, FILE_ALL_ACCESS, owner_only);
    const auto loaded = ag::TagKey::open_or_create(dir.path);
    CHECK(loaded.status == ag::TagKeyStatus::ready);
    CHECK((read_all(file) == stored));
}

TEST_CASE("tag key store (Windows): the DACL rule is protected, allow entries only, no trustee but SYSTEM, "
          "Administrators and the agent's account",
          "[tag_key][store][windows]") {
    namespace acl = yuzu::test::win_acl;
    const yuzu::test::TempDir dir("yuzu_test_tagkey_");
    std::filesystem::create_directories(dir.path);
    REQUIRE(ag::TagKey::open_or_create(dir.path).key.has_value());
    const auto file = key_file_in(dir.path);
    const std::string stored = read_all(file);

    // A DACL that names fewer of the three is accepted: the rule is a subset, not an equality.
    acl::set_only_dacl(file, FILE_ALL_ACCESS, {acl::kSystem, acl::token_user_sid()});
    const auto fewer = ag::TagKey::open_or_create(dir.path);
    CHECK(fewer.status == ag::TagKeyStatus::ready);
    CHECK((read_all(file) == stored));

    // A deny entry, on a protected DACL that otherwise names only the three: refused, and left as it is.
    PSID users = nullptr;
    REQUIRE(::ConvertStringSidToSidW(L"S-1-5-32-545", &users));
    const acl::LocalPtr users_guard{users, ::LocalFree};
    const acl::LocalPtr allowed = acl::grant_only_acl(FILE_ALL_ACCESS, {acl::kSystem, acl::token_user_sid()});
    REQUIRE(allowed.get() != nullptr);
    EXPLICIT_ACCESS_W deny{};
    // FILE_EXECUTE is a right no open in this case asks for: the test's own account is in Users, and a deny of a
    // right the key open asks for (FILE_GENERIC_READ) would fail that open before the entry type is read.
    deny.grfAccessPermissions = FILE_EXECUTE;
    deny.grfAccessMode = DENY_ACCESS;
    deny.grfInheritance = NO_INHERITANCE;
    deny.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    deny.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
    deny.Trustee.ptstrName = reinterpret_cast<LPWSTR>(users);
    PACL with_deny = nullptr;
    REQUIRE(::SetEntriesInAclW(1, &deny, static_cast<PACL>(allowed.get()), &with_deny) == ERROR_SUCCESS);
    const acl::LocalPtr with_deny_guard{with_deny, ::LocalFree};
    std::wstring name = file.wstring();
    REQUIRE(::SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT,
                                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                                    nullptr, with_deny, nullptr) == ERROR_SUCCESS);
    const acl::DaclFacts before = acl::dacl_facts(file);
    const auto denied = ag::TagKey::open_or_create(dir.path);
    CHECK(denied.status == ag::TagKeyStatus::unavailable);
    CHECK(denied.reason == TagKeyReason::insecure_mode);
    CHECK_FALSE(denied.key.has_value());
    CHECK((read_all(file) == stored));
    CHECK(acl::dacl_facts(file).dacl_protected == before.dacl_protected);
}

TEST_CASE("tag key store (Windows): a key file owned by another account is refused untouched",
          "[tag_key][store][windows]") {
    namespace acl = yuzu::test::win_acl;
    const yuzu::test::TempDir dir("yuzu_test_tagkey_");
    std::filesystem::create_directories(dir.path);
    REQUIRE(ag::TagKey::open_or_create(dir.path).key.has_value());
    const auto file = key_file_in(dir.path);
    const std::string stored = read_all(file);
    const acl::DaclFacts before = acl::dacl_facts(file);
    // The DACL stays the protected owner-only one, so the owner is the only defect.
    if (!acl::set_foreign_owner(file, acl::kUsers))
        SKIP("SeRestorePrivilege unavailable");

    const auto refused = ag::TagKey::open_or_create(dir.path);
    CHECK(refused.status == ag::TagKeyStatus::unavailable);
    CHECK(refused.reason == TagKeyReason::foreign_owner);
    CHECK_FALSE(refused.key.has_value());
    CHECK((read_all(file) == stored));
    const acl::DaclFacts after = acl::dacl_facts(file);
    CHECK(after.dacl_protected == before.dacl_protected);
    CHECK(after.allowed == before.allowed);
    CHECK(entries_in(dir.path) == 1);
}

TEST_CASE("tag key store (Windows): a directory at the key name is not_regular and is left in place",
          "[tag_key][store][windows]") {
    const yuzu::test::TempDir dir("yuzu_test_tagkey_");
    std::filesystem::create_directories(dir.path);
    const auto file = key_file_in(dir.path);
    std::filesystem::create_directory(file);
    const auto refused = ag::TagKey::open_or_create(dir.path);
    CHECK(refused.status == ag::TagKeyStatus::unavailable);
    CHECK(refused.reason == TagKeyReason::not_regular);
    CHECK_FALSE(refused.key.has_value());
    CHECK(std::filesystem::is_directory(file));
    CHECK(entries_in(dir.path) == 1);
}

TEST_CASE("tag key store (Windows): a junction, a file link or a directory link at the key name is not_regular and "
          "is left in place",
          "[tag_key][store][windows]") {
    enum class Kind { junction, file_link, directory_link };
    for (const Kind kind : {Kind::junction, Kind::file_link, Kind::directory_link}) {
        const char* const name =
            kind == Kind::junction ? "junction" : (kind == Kind::file_link ? "file link" : "directory link");
        INFO(name);
        const yuzu::test::TempDir dir("yuzu_test_tagkey_");
        const yuzu::test::TempDir outside("yuzu_test_tagkey_target_");
        std::filesystem::create_directories(dir.path);
        std::filesystem::create_directories(outside.path);
        const auto target = outside.path / (kind == Kind::file_link ? "target.bin" : "target_dir");
        if (kind == Kind::file_link)
            write_all(target, "not a key");
        else
            std::filesystem::create_directory(target);
        const auto link = key_file_in(dir.path);
        std::error_code ec;
        bool made = false;
        switch (kind) {
        case Kind::junction:
            made = yuzu::test::create_junction(link, target);
            if (!made)
                ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
            break;
        case Kind::file_link:
            std::filesystem::create_symlink(target, link, ec);
            made = !ec;
            break;
        case Kind::directory_link:
            std::filesystem::create_directory_symlink(target, link, ec);
            made = !ec;
            break;
        }
        // A link this account cannot make fails the case with the cause: a skipped row would pass for nothing.
        if (!made)
            FAIL("cannot create a " << name << " at the key name: " << ec.message());

        const auto refused = ag::TagKey::open_or_create(dir.path);
        CHECK(refused.status == ag::TagKeyStatus::unavailable);
        CHECK(refused.reason == TagKeyReason::not_regular);
        CHECK_FALSE(refused.key.has_value());
        const DWORD attributes = GetFileAttributesW(link.c_str());
        REQUIRE(attributes != INVALID_FILE_ATTRIBUTES);
        CHECK((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0); // the entry is the link it was
        CHECK(entries_in(dir.path) == 1);
        if (kind == Kind::file_link)
            CHECK(read_all(target) == "not a key"); // the target is never read as a key or written
        else
            CHECK(entries_in(target) == 0);
    }
}

#endif // _WIN32

#ifdef __APPLE__

TEST_CASE("tag key store (macOS): a key file that is not owner-only, a link or a directory is refused untouched",
          "[tag_key][store][macos]") {
    const yuzu::test::TempDir dir("yuzu_test_tagkey_");
    std::filesystem::create_directories(dir.path);
    REQUIRE(ag::TagKey::open_or_create(dir.path).key.has_value());
    const auto file = key_file_in(dir.path);
    const std::string stored = read_all(file);

    // Any mode but exactly 0600 refuses, and the store does not repair it.
    for (const mode_t mode : {mode_t{0644}, mode_t{0640}, mode_t{0400}, mode_t{0700}}) {
        REQUIRE(::chmod(file.c_str(), mode) == 0);
        const auto refused = ag::TagKey::open_or_create(dir.path);
        CAPTURE(mode);
        CHECK(refused.status == ag::TagKeyStatus::unavailable);
        CHECK(refused.reason == TagKeyReason::insecure_mode);
        CHECK_FALSE(refused.key.has_value());
        const auto facts = open_facts(file);
        REQUIRE(facts.has_value());
        CHECK(facts->mode == mode);
        CHECK((read_all(file) == stored));
    }
    REQUIRE(::chmod(file.c_str(), 0600) == 0);
    REQUIRE(ag::TagKey::open_or_create(dir.path).key.has_value());

    // A symlink at the name is refused as itself; its target is never read as a key or written.
    const auto outside = dir.path / "yuzu_test_outside";
    write_all(outside, stored);
    REQUIRE(::chmod(outside.c_str(), 0600) == 0);
    std::filesystem::remove(file);
    std::filesystem::create_symlink(outside, file);
    const auto linked = ag::TagKey::open_or_create(dir.path);
    CHECK(linked.status == ag::TagKeyStatus::unavailable);
    CHECK(linked.reason == TagKeyReason::not_regular);
    CHECK(std::filesystem::is_symlink(file));
    CHECK((read_all(outside) == stored));

    // A directory at the name is not a key file either.
    std::filesystem::remove(file);
    std::filesystem::create_directory(file);
    const auto directory = ag::TagKey::open_or_create(dir.path);
    CHECK(directory.status == ag::TagKeyStatus::unavailable);
    CHECK(directory.reason == TagKeyReason::not_regular);
    CHECK(std::filesystem::is_directory(file));
}

TEST_CASE("tag key store (macOS): a file longer than the format is refused without being read further",
          "[tag_key][store][macos]") {
    const yuzu::test::TempDir dir("yuzu_test_tagkey_");
    std::filesystem::create_directories(dir.path);
    const auto file = key_file_in(dir.path);
    const std::string big(tk::kMaxFileBytes + 1, 'x');
    write_all(file, big);
    REQUIRE(::chmod(file.c_str(), 0600) == 0);
    const auto refused = ag::TagKey::open_or_create(dir.path);
    CHECK(refused.status == ag::TagKeyStatus::unavailable);
    CHECK(refused.reason == TagKeyReason::oversize);
    CHECK(read_all(file) == big);
    CHECK(entries_in(dir.path) == 1);
}

#endif // __APPLE__
