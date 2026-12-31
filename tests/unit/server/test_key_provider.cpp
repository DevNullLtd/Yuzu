/**
 * test_key_provider.cpp — Unit tests for FileKeyProvider (PR1).
 *
 * Covers: store/load roundtrip, 0600 file mode (POSIX), the path-traversal
 * guard on key_id, the within-base guard on opaque refs (load/has/delete must
 * refuse a ref pointing outside the provider's base dir), and delete.
 */

#include "key_provider.hpp"

#include <catch2/catch_test_macros.hpp>

#include "../test_bounded_return.hpp"
#include "../test_helpers.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <csignal>
#include <fcntl.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

using namespace yuzu::server;

namespace {

constexpr const char* kSampleKey =
    "-----BEGIN PRIVATE KEY-----\nMIGHAgEA...test...\n-----END PRIVATE KEY-----\n";

#ifndef _WIN32
/// Sets the process umask for a scope and restores it on exit.
struct UmaskGuard {
    mode_t old;
    explicit UmaskGuard(mode_t m) : old(::umask(m)) {}
    ~UmaskGuard() { ::umask(old); }
    UmaskGuard(const UmaskGuard&) = delete;
    UmaskGuard& operator=(const UmaskGuard&) = delete;
};
#endif

} // namespace

TEST_CASE("FileKeyProvider: store/load roundtrip", "[key_provider]") {
    yuzu::test::TempDir dir;
    FileKeyProvider provider(dir.path);

    auto ref = provider.store_key("ca-root", kSampleKey);
    REQUIRE(ref);
    REQUIRE(provider.has_key(*ref));

    auto loaded = provider.load_key(*ref);
    REQUIRE(loaded);
    REQUIRE(*loaded == kSampleKey);

    // ref resolves to <base>/ca-root.key
    REQUIRE(*ref == provider.path_for("ca-root").string());
}

#ifndef _WIN32
TEST_CASE("FileKeyProvider: stored key is 0600", "[key_provider][posix]") {
    namespace fs = std::filesystem;
    yuzu::test::TempDir dir;
    FileKeyProvider provider(dir.path);
    auto ref = provider.store_key("k", kSampleKey);
    REQUIRE(ref);

    const auto p = fs::status(*ref).permissions();
    REQUIRE((p & fs::perms::owner_read) != fs::perms::none);
    REQUIRE((p & fs::perms::owner_write) != fs::perms::none);
    REQUIRE((p & fs::perms::group_all) == fs::perms::none);
    REQUIRE((p & fs::perms::others_all) == fs::perms::none);
}
#endif

#ifndef _WIN32
TEST_CASE("FileKeyProvider: store_named_file writes 0600 regardless of umask",
          "[key_provider][posix][security]") {
    namespace fs = std::filesystem;
    yuzu::test::TempDir dir{"yuzu_test_keyprov_"};
    FileKeyProvider provider(dir.path / "fresh"); // created by the call => 0700

    bool ok = false;
    {
        UmaskGuard umask_zero{0}; // a plain create would now be 0666
        ok = provider.store_named_file("server-key.pem", kSampleKey);
    }
    REQUIRE(ok);

    const auto key = dir.path / "fresh" / "server-key.pem";
    REQUIRE((fs::status(key).permissions() & fs::perms::mask) ==
            (fs::perms::owner_read | fs::perms::owner_write));
    REQUIRE((fs::status(dir.path / "fresh").permissions() & fs::perms::mask) ==
            fs::perms::owner_all);
}

TEST_CASE("FileKeyProvider: store_named_file replaces a planted symlink, never follows it",
          "[key_provider][posix][security]") {
    namespace fs = std::filesystem;
    yuzu::test::TempDir dir{"yuzu_test_keyprov_"};
    const auto victim = dir.path / "victim";
    REQUIRE(fs::create_directories(dir.path / "certs"));
    {
        std::ofstream v(victim);
        v << "untouched";
    }
    fs::create_symlink(victim, dir.path / "certs" / "server-key.pem");

    FileKeyProvider provider(dir.path / "certs");
    REQUIRE(provider.store_named_file("server-key.pem", kSampleKey));

    std::ifstream in(victim);
    std::string got((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    REQUIRE(got == "untouched");
    REQUIRE_FALSE(fs::is_symlink(dir.path / "certs" / "server-key.pem"));
}

TEST_CASE("FileKeyProvider: store_named_file leaves an existing dir's mode alone",
          "[key_provider][posix]") {
    namespace fs = std::filesystem;
    yuzu::test::TempDir dir{"yuzu_test_keyprov_"};
    REQUIRE(fs::create_directories(dir.path));
    fs::permissions(dir.path,
                    fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec,
                    fs::perm_options::replace); // 0750
    FileKeyProvider provider(dir.path);
    REQUIRE(provider.store_named_file("server-key.pem", kSampleKey));
    REQUIRE((fs::status(dir.path).permissions() & fs::perms::mask) ==
            (fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec));
}
#endif

TEST_CASE("FileKeyProvider: store_named_file rejects unsafe names and bad sizes",
          "[key_provider][security][negative]") {
    yuzu::test::TempDir dir{"yuzu_test_keyprov_"};
    FileKeyProvider provider(dir.path);
    REQUIRE_FALSE(provider.store_named_file("../evil.pem", kSampleKey));
    REQUIRE_FALSE(provider.store_named_file("a/b.pem", kSampleKey));
    REQUIRE_FALSE(provider.store_named_file("", kSampleKey));
    REQUIRE_FALSE(provider.store_named_file("k.pem", ""));
    REQUIRE_FALSE(provider.store_named_file("k.pem", std::string(1024 * 1024 + 1, 'x')));
}

TEST_CASE("FileKeyProvider: store_named_file writes and replaces a named file (all platforms)",
          "[key_provider]") {
    yuzu::test::TempDir dir{"yuzu_test_keyprov_"};
    FileKeyProvider provider(dir.path);
    const auto dest = dir.path / "server-key.pem";

    REQUIRE(provider.store_named_file("server-key.pem", kSampleKey));
    std::ifstream first(dest, std::ios::binary);
    REQUIRE(std::string((std::istreambuf_iterator<char>(first)),
                        std::istreambuf_iterator<char>()) == kSampleKey);
    first.close();

    // A second store atomically replaces the first (Windows rename-over-existing).
    REQUIRE(provider.store_named_file("server-key.pem", "-----BEGIN PRIVATE KEY-----\nB\n"));
    std::ifstream second(dest, std::ios::binary);
    REQUIRE(std::string((std::istreambuf_iterator<char>(second)),
                        std::istreambuf_iterator<char>()) ==
            "-----BEGIN PRIVATE KEY-----\nB\n");
}

TEST_CASE("FileKeyProvider: rejects unsafe key_id (traversal)", "[key_provider][security]") {
    yuzu::test::TempDir dir;
    FileKeyProvider provider(dir.path);
    REQUIRE_FALSE(provider.store_key("../evil", kSampleKey));
    REQUIRE_FALSE(provider.store_key("a/b", kSampleKey));
    REQUIRE_FALSE(provider.store_key("..", kSampleKey));
    REQUIRE_FALSE(provider.store_key("", kSampleKey));
    REQUIRE_FALSE(provider.store_key("has space", kSampleKey));
    REQUIRE_FALSE(provider.store_key("semi;colon", kSampleKey));
    // A valid id still works.
    REQUIRE(provider.store_key("valid-id_1.key", kSampleKey));
}

TEST_CASE("FileKeyProvider: refuses refs outside base dir", "[key_provider][security]") {
    yuzu::test::TempDir dir;
    FileKeyProvider provider(dir.path);
    REQUIRE(provider.store_key("k", kSampleKey));

    // An opaque ref pointing outside the base must not be readable/deletable.
    REQUIRE_FALSE(provider.load_key("/etc/hostname"));
    REQUIRE_FALSE(provider.has_key("/etc/hostname"));
    REQUIRE_FALSE(provider.delete_key("/etc/passwd"));
    const std::string escape = (dir.path / ".." / "outside.key").string();
    REQUIRE_FALSE(provider.load_key(escape));
}

TEST_CASE("FileKeyProvider: rejects empty and oversized keys", "[key_provider][negative]") {
    yuzu::test::TempDir dir;
    FileKeyProvider provider(dir.path);
    REQUIRE_FALSE(provider.store_key("k", ""));
    const std::string huge(1024 * 1024 + 1, 'x'); // > kMaxKeyPemSize
    REQUIRE_FALSE(provider.store_key("k", huge));
    // A normal key still stores after the rejections.
    REQUIRE(provider.store_key("k", kSampleKey));
}

TEST_CASE("FileKeyProvider: delete removes the key", "[key_provider]") {
    yuzu::test::TempDir dir;
    FileKeyProvider provider(dir.path);
    auto ref = provider.store_key("temp", kSampleKey);
    REQUIRE(ref);
    REQUIRE(provider.has_key(*ref));
    REQUIRE(provider.delete_key(*ref));
    REQUIRE_FALSE(provider.has_key(*ref));
    // Deleting an already-absent key is success (idempotent).
    REQUIRE(provider.delete_key(*ref));
}

// ── KEK wrap/unwrap seam (ADR-0010 §2, #1320 PR 4) ───────────────────────────

namespace {

std::vector<std::uint8_t> bytes_of(std::string_view s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()),
            reinterpret_cast<const std::uint8_t*>(s.data()) + s.size()};
}

} // namespace

TEST_CASE("FileKeyProvider: generate_kek mints a 32-byte key, resolve finds it",
          "[key_provider][kek]") {
    namespace fs = std::filesystem;
    yuzu::test::TempDir dir;
    FileKeyProvider provider(dir.path);

    REQUIRE_FALSE(provider.resolve_kek("secrets-kek-v1"));
    auto ref = provider.generate_kek("secrets-kek-v1");
    REQUIRE(ref);
    REQUIRE(fs::file_size(fs::path{*ref}) == 32);

    auto resolved = provider.resolve_kek("secrets-kek-v1");
    REQUIRE(resolved);
    REQUIRE(*resolved == *ref);

#ifndef _WIN32
    const auto perms = fs::status(fs::path{*ref}).permissions();
    REQUIRE((perms & (fs::perms::group_all | fs::perms::others_all)) == fs::perms::none);
#endif

    // Re-minting the same id must refuse — overwriting a KEK would orphan
    // every blob wrapped under it.
    REQUIRE_FALSE(provider.generate_kek("secrets-kek-v1"));
    // Unsafe ids are rejected before touching the filesystem.
    REQUIRE_FALSE(provider.generate_kek("../escape"));
}

TEST_CASE("FileKeyProvider: wrap/unwrap round-trip binds the wrap AAD", "[key_provider][kek]") {
    yuzu::test::TempDir dir;
    FileKeyProvider provider(dir.path);
    auto ref = provider.generate_kek("secrets-kek-v1");
    REQUIRE(ref);

    std::array<std::uint8_t, 32> dek{};
    for (std::size_t i = 0; i < dek.size(); ++i)
        dek[i] = static_cast<std::uint8_t>(i * 7 + 1);
    const auto aad = bytes_of("store|table|column|pk|v1");

    auto wrapped = provider.wrap_dek(*ref, dek, aad);
    REQUIRE(wrapped);

    auto unwrapped = provider.unwrap_dek(*ref, *wrapped, aad);
    REQUIRE(unwrapped);
    REQUIRE(unwrapped->size() == 32);
    REQUIRE(std::equal(dek.begin(), dek.end(), unwrapped->data()));

    SECTION("different wrap AAD fails the tag") {
        const auto other = bytes_of("store|table|column|pk|v2");
        auto bad = provider.unwrap_dek(*ref, *wrapped, other);
        REQUIRE_FALSE(bad);
        REQUIRE(bad.error() == yuzu::server::KekError::tag_mismatch);
    }
    SECTION("tampered tag fails") {
        auto t = *wrapped;
        t.tag[0] ^= 0x01;
        auto bad = provider.unwrap_dek(*ref, t, aad);
        REQUIRE_FALSE(bad);
        REQUIRE(bad.error() == yuzu::server::KekError::tag_mismatch);
    }
    SECTION("tampered wrapped DEK fails") {
        auto t = *wrapped;
        t.wrapped[5] ^= 0x80;
        auto bad = provider.unwrap_dek(*ref, t, aad);
        REQUIRE_FALSE(bad);
        REQUIRE(bad.error() == yuzu::server::KekError::tag_mismatch);
    }
    SECTION("fresh nonce per wrap — same DEK+AAD wraps differently") {
        auto again = provider.wrap_dek(*ref, dek, aad);
        REQUIRE(again);
        REQUIRE(again->nonce != wrapped->nonce);
        REQUIRE(again->wrapped != wrapped->wrapped);
    }
}

TEST_CASE("FileKeyProvider: unknown / wrong-size / deleted KEK is unresolvable",
          "[key_provider][kek][negative]") {
    yuzu::test::TempDir dir;
    FileKeyProvider provider(dir.path);
    std::array<std::uint8_t, 32> dek{};
    const auto aad = bytes_of("aad");

    SECTION("unknown ref") {
        auto r = provider.wrap_dek((dir.path / "nope.key").string(), dek, aad);
        REQUIRE_FALSE(r);
        REQUIRE(r.error() == yuzu::server::KekError::unresolvable);
    }
    SECTION("a PEM-sized file is not a 32-byte KEK") {
        auto pem_ref = provider.store_key("not-a-kek", kSampleKey);
        REQUIRE(pem_ref);
        auto r = provider.wrap_dek(*pem_ref, dek, aad);
        REQUIRE_FALSE(r);
        REQUIRE(r.error() == yuzu::server::KekError::unresolvable);
    }
    SECTION("delete_key evicts the resident KEK") {
        auto ref = provider.generate_kek("secrets-kek-v1");
        REQUIRE(ref);
        REQUIRE(provider.wrap_dek(*ref, dek, aad));
        REQUIRE(provider.delete_key(*ref));
        auto r = provider.wrap_dek(*ref, dek, aad);
        REQUIRE_FALSE(r);
        REQUIRE(r.error() == yuzu::server::KekError::unresolvable);
    }
}

TEST_CASE("FileKeyProvider: kek_check_value is deterministic and key-distinct",
          "[key_provider][kek]") {
    yuzu::test::TempDir dir;
    FileKeyProvider provider(dir.path);
    auto r1 = provider.generate_kek("secrets-kek-v1");
    auto r2 = provider.generate_kek("secrets-kek-v2");
    REQUIRE(r1);
    REQUIRE(r2);

    auto k1a = provider.kek_check_value(*r1, "sha256");
    auto k2 = provider.kek_check_value(*r2, "sha256");
    REQUIRE(k1a);
    REQUIRE(k2);
    REQUIRE(*k1a != *k2);

    // Survives a provider restart (fresh cache, re-read from disk).
    FileKeyProvider reopened(dir.path);
    auto k1b = reopened.kek_check_value(*r1, "sha256");
    REQUIRE(k1b);
    REQUIRE(*k1a == *k1b);

    REQUIRE_FALSE(provider.kek_check_value((dir.path / "nope.key").string(), "sha256"));

    // An algorithm this provider cannot compute (e.g. a token-derived KCV from
    // a future HSM/KMS provider) returns nullopt rather than mis-verifying
    // (S2; ADR-0010 Amendment 4).
    REQUIRE_FALSE(provider.kek_check_value(*r1, "hsm-aes-kwp"));
}

TEST_CASE("FileKeyProvider: concurrent wrap vs delete_kek never resurrects a deleted KEK",
          "[key_provider][kek][concurrency]") {
    // Governance safety-S1/TSan coverage: delete_kek removes the file and
    // evicts the resident copy under one lock, so a racing wrap either
    // succeeds (pre-delete) or reports unresolvable — it must never re-cache
    // the deleted key from a stale file read.
    yuzu::test::TempDir dir;
    FileKeyProvider provider(dir.path);
    auto ref = provider.generate_kek("secrets-kek-v1");
    REQUIRE(ref);

    std::array<std::uint8_t, 32> dek{};
    const auto aad = bytes_of("aad");
    std::atomic<bool> stop{false};
    std::atomic<int> wrapped_after_delete{0};
    std::atomic<bool> deleted{false};

    std::thread wrapper([&] {
        while (!stop.load(std::memory_order_relaxed)) {
            const bool was_deleted = deleted.load(std::memory_order_acquire);
            auto r = provider.wrap_dek(*ref, dek, aad);
            if (was_deleted && r.has_value())
                wrapped_after_delete.fetch_add(1, std::memory_order_relaxed);
        }
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    REQUIRE(provider.delete_kek(*ref));
    deleted.store(true, std::memory_order_release);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    stop.store(true, std::memory_order_relaxed);
    wrapper.join();

    REQUIRE(wrapped_after_delete.load() == 0);
    auto r = provider.wrap_dek(*ref, dek, aad);
    REQUIRE_FALSE(r);
    REQUIRE(r.error() == yuzu::server::KekError::unresolvable);
}

// ── load_key_strict: the read of a key an operator supplied ─────────────────

#include <catch2/catch_tostring.hpp>

template <> struct Catch::StringMaker<yuzu::server::StrictKeyFault> {
    static std::string convert(yuzu::server::StrictKeyFault f) {
        static constexpr const char* kNames[] = {"BadName",    "Missing",    "Unsafe",
                                                 "TooLarge",   "ReadFailed", "Unsupported"};
        const auto i = static_cast<std::size_t>(f);
        return i < std::size(kNames) ? kNames[i] : "StrictKeyFault(?)";
    }
};

#ifdef _WIN32
TEST_CASE("FileKeyProvider: load_key_strict is unsupported on Windows", "[key_provider][strict]") {
    yuzu::test::TempDir dir{"yuzu_test_strict_"};
    FileKeyProvider provider(dir.path);
    auto r = provider.load_key_strict("k");
    REQUIRE_FALSE(r);
    CHECK(r.error() == StrictKeyFault::Unsupported);
}
#else
namespace {

namespace fs = std::filesystem;

/// A private folder to hold key files, mode 0700.
struct StrictDir {
    yuzu::test::TempDir root{"yuzu_test_strict_"};
    fs::path folder;
    StrictDir() : folder(root.path / "keys") {
        fs::create_directories(folder);
        fs::permissions(folder, fs::perms::owner_all, fs::perm_options::replace);
    }
    [[nodiscard]] fs::path file(std::string_view name) const {
        return folder / (std::string(name) + ".key");
    }
    /// Writes `bytes` to the key file `name` and sets its mode (the umask does not matter).
    fs::path put(std::string_view name, std::string_view bytes, mode_t mode = 0600) const {
        const auto p = file(name);
        {
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        }
        REQUIRE(::chmod(p.c_str(), mode) == 0);
        return p;
    }
    void folder_mode(mode_t mode) const { REQUIRE(::chmod(folder.c_str(), mode) == 0); }
};

std::string text_of(const SecureBuffer& b) {
    return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}

std::optional<StrictKeyFault> strict_fault(const FileKeyProvider& p, std::string_view id) {
    auto r = p.load_key_strict(id);
    if (r)
        return std::nullopt;
    return r.error();
}

} // namespace

TEST_CASE("FileKeyProvider: load_key_strict reads a private file into a wiping buffer",
          "[key_provider][strict]") {
    static_assert(std::is_same_v<decltype(std::declval<const FileKeyProvider&>().load_key_strict(
                                     std::string_view{})),
                                 std::expected<SecureBuffer, StrictKeyFault>>);
    StrictDir d;
    FileKeyProvider provider(d.folder);
    d.put("k", kSampleKey);
    auto r = provider.load_key_strict("k");
    REQUIRE(r);
    CHECK(text_of(*r) == kSampleKey);

    SECTION("a mode with fewer bits is as good") {
        d.put("ro", kSampleKey, 0400);
        CHECK(provider.load_key_strict("ro"));
        d.put("exec", kSampleKey, 0700);
        CHECK(provider.load_key_strict("exec"));
    }
    SECTION("a key the provider stored itself") {
        auto ref = provider.store_key("stored", kSampleKey);
        REQUIRE(ref);
        auto again = provider.load_key_strict("stored");
        REQUIRE(again);
        CHECK(text_of(*again) == kSampleKey);
    }
    SECTION("one byte and exactly 1 MiB") {
        d.put("one", "x");
        auto one = provider.load_key_strict("one");
        REQUIRE(one);
        CHECK(one->size() == 1);
        d.put("max", std::string(1024 * 1024, 'm'));
        auto max = provider.load_key_strict("max");
        REQUIRE(max);
        CHECK(max->size() == 1024u * 1024u);
    }
}

TEST_CASE("FileKeyProvider: load_key_strict refuses a size outside 1 byte to 1 MiB",
          "[key_provider][strict]") {
    StrictDir d;
    FileKeyProvider provider(d.folder);
    d.put("empty", "");
    CHECK(strict_fault(provider, "empty") == StrictKeyFault::ReadFailed);
    d.put("big", std::string(1024 * 1024 + 1, 'b'));
    CHECK(strict_fault(provider, "big") == StrictKeyFault::TooLarge);
}

TEST_CASE("FileKeyProvider: load_key_strict refuses a name that is not one file name",
          "[key_provider][strict][security]") {
    StrictDir d;
    FileKeyProvider provider(d.folder);
    // The file a traversal would reach exists, and so does the one with no name.
    d.put("k", kSampleKey);
    std::ofstream(d.root.path / "outside.key") << kSampleKey;
    const std::vector<std::string> bad_ids{"",      ".",   "..",  "a/b", "../outside", "/etc/passwd",
                                           "a b",   "a\\b", "a:b", std::string(129, 'a')};
    for (const auto& id : bad_ids)
        CHECK(strict_fault(provider, id) == StrictKeyFault::BadName);
    CHECK(strict_fault(provider, std::string_view("k\0x", 3)) == StrictKeyFault::BadName);
}

TEST_CASE("FileKeyProvider: load_key_strict says missing for a folder or file that is not there",
          "[key_provider][strict]") {
    StrictDir d;
    SECTION("no such file") {
        FileKeyProvider provider(d.folder);
        CHECK(strict_fault(provider, "absent") == StrictKeyFault::Missing);
    }
    SECTION("no such folder") {
        FileKeyProvider provider(d.root.path / "not-there");
        CHECK(strict_fault(provider, "k") == StrictKeyFault::Missing);
    }
    SECTION("the folder path is a regular file: unsafe, not missing") {
        const auto plain = d.root.path / "plain";
        std::ofstream(plain) << "x";
        FileKeyProvider provider(plain);
        CHECK(strict_fault(provider, "k") == StrictKeyFault::Unsafe);
    }
}

TEST_CASE("FileKeyProvider: load_key_strict refuses a link, however it points",
          "[key_provider][strict][security]") {
    StrictDir d;
    FileKeyProvider provider(d.folder);

    SECTION("a symbolic link to a good file") {
        const auto real = d.root.path / "real.key";
        std::ofstream(real) << kSampleKey;
        REQUIRE(::chmod(real.c_str(), 0600) == 0);
        fs::create_symlink(real, d.file("k"));
        CHECK(strict_fault(provider, "k") == StrictKeyFault::Unsafe);
    }
    SECTION("a dangling symbolic link") {
        fs::create_symlink(d.root.path / "nothing", d.file("k"));
        CHECK(strict_fault(provider, "k") == StrictKeyFault::Unsafe);
    }
    SECTION("a second hard link to the file") {
        const auto first = d.put("first", kSampleKey);
        REQUIRE(::link(first.c_str(), d.file("k").c_str()) == 0);
        CHECK(strict_fault(provider, "k") == StrictKeyFault::Unsafe);
        CHECK(strict_fault(provider, "first") == StrictKeyFault::Unsafe);
        REQUIRE(::unlink(d.file("k").c_str()) == 0);
        CHECK(provider.load_key_strict("first"));
    }
    SECTION("the folder is a link") {
        const auto link = d.root.path / "link";
        fs::create_directory_symlink(d.folder, link);
        d.put("k", kSampleKey);
        FileKeyProvider through(link);
        CHECK(strict_fault(through, "k") == StrictKeyFault::Unsafe);
    }
}

TEST_CASE("FileKeyProvider: load_key_strict refuses a file that others can reach",
          "[key_provider][strict][security]") {
    StrictDir d;
    FileKeyProvider provider(d.folder);
    for (const mode_t mode : {0640, 0604, 0660, 0606, 0644, 0666, 0620, 0602, 0610, 0601, 0670}) {
        CAPTURE(mode);
        d.put("k", kSampleKey, mode);
        CHECK(strict_fault(provider, "k") == StrictKeyFault::Unsafe);
    }
    d.put("k", kSampleKey, 0600);
    CHECK(provider.load_key_strict("k"));
    // The old read has no such rule.
    d.put("old", kSampleKey, 0644);
    CHECK(provider.load_key(d.file("old").string()));
    CHECK(strict_fault(provider, "old") == StrictKeyFault::Unsafe);
}

TEST_CASE("FileKeyProvider: load_key_strict refuses a folder that others can write to",
          "[key_provider][strict][security]") {
    StrictDir d;
    FileKeyProvider provider(d.folder);
    d.put("k", kSampleKey);
    for (const mode_t mode : {0770, 0707, 0777, 0720, 0702}) {
        CAPTURE(mode);
        d.folder_mode(mode);
        CHECK(strict_fault(provider, "k") == StrictKeyFault::Unsafe);
    }
    // Others may look, not change.
    for (const mode_t mode : {0750, 0755, 0700, 0500}) {
        CAPTURE(mode);
        d.folder_mode(mode);
        CHECK(provider.load_key_strict("k"));
    }
    d.folder_mode(0700);
}

TEST_CASE("FileKeyProvider: load_key_strict refuses what is not a regular file, and does not wait",
          "[key_provider][strict][security]") {
    StrictDir d;
    FileKeyProvider provider(d.folder);

    SECTION("a named pipe nobody writes to") {
        REQUIRE(::mkfifo(d.file("k").c_str(), 0600) == 0);
        // A read that blocked would never return: the watchdog ends the process, naming the call.
        std::optional<StrictKeyFault> fault;
        yuzu::test::must_return_within(yuzu::test::kReturnBound, "the strict read of a named pipe",
                                       [&] { fault = strict_fault(provider, "k"); });
        CHECK(fault == StrictKeyFault::Unsafe);
    }
    SECTION("a directory") {
        fs::create_directory(d.file("k"));
        fs::permissions(d.file("k"), fs::perms::owner_all, fs::perm_options::replace);
        CHECK(strict_fault(provider, "k") == StrictKeyFault::Unsafe);
    }
    SECTION("a link to a device") {
        // A device can be named in the folder only through a link, and a link is refused.
        fs::create_symlink("/dev/null", d.file("k"));
        CHECK(strict_fault(provider, "k") == StrictKeyFault::Unsafe);
    }
}

TEST_CASE("FileKeyProvider: load_key_strict asks about the owner of the folder and of the file",
          "[key_provider][strict][security][root_only]") {
    if (::geteuid() != 0) {
        // A file or a folder of another user cannot be made without privilege. The owner rules
        // are exercised only when the suite runs as root.
        SKIP("owner cases not run: they need root to change an owner");
    }
    StrictDir d;
    FileKeyProvider provider(d.folder);
    d.put("k", kSampleKey);
    REQUIRE(provider.load_key_strict("k"));

    SECTION("a file of another user") {
        REQUIRE(::chown(d.file("k").c_str(), 65534, static_cast<gid_t>(-1)) == 0);
        CHECK(strict_fault(provider, "k") == StrictKeyFault::Unsafe);
    }
    SECTION("a folder of another user") {
        REQUIRE(::chown(d.folder.c_str(), 65534, static_cast<gid_t>(-1)) == 0);
        CHECK(strict_fault(provider, "k") == StrictKeyFault::Unsafe);
    }
}

TEST_CASE("FileKeyProvider: load_key_strict keeps nothing between two reads",
          "[key_provider][strict]") {
    StrictDir d;
    FileKeyProvider provider(d.folder);
    d.put("k", "first-key-bytes");
    auto one = provider.load_key_strict("k");
    REQUIRE(one);
    CHECK(text_of(*one) == "first-key-bytes");

    // Replaced in place: the next read is of the new file.
    fs::remove(d.file("k"));
    d.put("k", "second-key-bytes-longer");
    auto two = provider.load_key_strict("k");
    REQUIRE(two);
    CHECK(text_of(*two) == "second-key-bytes-longer");
    CHECK(text_of(*one) == "first-key-bytes");

    fs::remove(d.file("k"));
    CHECK(strict_fault(provider, "k") == StrictKeyFault::Missing);
}
// ── The judgements of the strict read, over what fstat answers ──────────────

namespace {

constexpr uid_t kSelf = 1000;
constexpr uid_t kOther = 1234;

struct stat folder_stat(uid_t owner, mode_t perms) {
    struct stat st{};
    st.st_mode = S_IFDIR | perms;
    st.st_uid = owner;
    return st;
}

struct stat file_stat(mode_t type_and_perms = S_IFREG | 0600, uid_t owner = kSelf,
                      nlink_t links = 1, off_t size = 100) {
    struct stat st{};
    st.st_mode = type_and_perms;
    st.st_uid = owner;
    st.st_nlink = links;
    st.st_size = size;
    return st;
}

} // namespace

TEST_CASE("key_provider: judge_key_folder: owner and the write bits of group and others",
          "[key_provider][strict][judge]") {
    SECTION("the process's own folder, and root's, are accepted") {
        CHECK_FALSE(judge_key_folder(folder_stat(kSelf, 0700), kSelf));
        CHECK_FALSE(judge_key_folder(folder_stat(0, 0755), kSelf));
        CHECK_FALSE(judge_key_folder(folder_stat(0, 0700), 0));
    }
    SECTION("a folder of another user is refused") {
        CHECK(judge_key_folder(folder_stat(kOther, 0700), kSelf) == StrictKeyFault::Unsafe);
        CHECK(judge_key_folder(folder_stat(kOther, 0755), kSelf) == StrictKeyFault::Unsafe);
        CHECK(judge_key_folder(folder_stat(kSelf, 0700), kOther) == StrictKeyFault::Unsafe);
    }
    SECTION("a write bit for the group or others refuses, whoever owns it") {
        for (const mode_t mode : {0720, 0702, 0770, 0707, 0777, 0722}) {
            CAPTURE(mode);
            CHECK(judge_key_folder(folder_stat(kSelf, mode), kSelf) == StrictKeyFault::Unsafe);
            CHECK(judge_key_folder(folder_stat(0, mode), kSelf) == StrictKeyFault::Unsafe);
        }
    }
    SECTION("others may look and enter, not change") {
        for (const mode_t mode : {0750, 0755, 0705, 0500, 0555}) {
            CAPTURE(mode);
            CHECK_FALSE(judge_key_folder(folder_stat(kSelf, mode), kSelf));
        }
    }
}

TEST_CASE("key_provider: judge_key_file: type, owner, mode, links and size",
          "[key_provider][strict][judge]") {
    SECTION("a private regular file of the process's user is accepted") {
        CHECK_FALSE(judge_key_file(file_stat(), kSelf));
        CHECK_FALSE(judge_key_file(file_stat(S_IFREG | 0400), kSelf));
        CHECK_FALSE(judge_key_file(file_stat(S_IFREG | 0700), kSelf));
        CHECK_FALSE(judge_key_file(file_stat(S_IFREG | 0600, 0), 0));
    }
    SECTION("what is not a regular file is refused") {
        for (const mode_t type : {S_IFDIR, S_IFIFO, S_IFCHR, S_IFBLK, S_IFLNK, S_IFSOCK}) {
            CAPTURE(type);
            CHECK(judge_key_file(file_stat(type | 0600), kSelf) == StrictKeyFault::Unsafe);
        }
    }
    SECTION("a file of another user is refused, root's included") {
        CHECK(judge_key_file(file_stat(S_IFREG | 0600, kOther), kSelf) == StrictKeyFault::Unsafe);
        CHECK(judge_key_file(file_stat(S_IFREG | 0600, 0), kSelf) == StrictKeyFault::Unsafe);
        CHECK(judge_key_file(file_stat(S_IFREG | 0600, kSelf), kOther) == StrictKeyFault::Unsafe);
    }
    SECTION("any access for the group or others is refused") {
        for (const mode_t bit : {0040, 0020, 0010, 0004, 0002, 0001}) {
            CAPTURE(bit);
            CHECK(judge_key_file(file_stat(S_IFREG | 0600 | bit), kSelf) == StrictKeyFault::Unsafe);
        }
    }
    SECTION("one hard link: none is a read failure, more is unsafe") {
        CHECK(judge_key_file(file_stat(S_IFREG | 0600, kSelf, 0), kSelf) == StrictKeyFault::ReadFailed);
        CHECK(judge_key_file(file_stat(S_IFREG | 0600, kSelf, 2), kSelf) == StrictKeyFault::Unsafe);
        CHECK(judge_key_file(file_stat(S_IFREG | 0600, kSelf, 100), kSelf) == StrictKeyFault::Unsafe);
    }
    SECTION("1 byte to 1 MiB") {
        constexpr off_t kMax = 1024 * 1024;
        CHECK_FALSE(judge_key_file(file_stat(S_IFREG | 0600, kSelf, 1, 1), kSelf));
        CHECK_FALSE(judge_key_file(file_stat(S_IFREG | 0600, kSelf, 1, kMax), kSelf));
        CHECK(judge_key_file(file_stat(S_IFREG | 0600, kSelf, 1, kMax + 1), kSelf) ==
              StrictKeyFault::TooLarge);
        CHECK(judge_key_file(file_stat(S_IFREG | 0600, kSelf, 1, 0), kSelf) == StrictKeyFault::ReadFailed);
        CHECK(judge_key_file(file_stat(S_IFREG | 0600, kSelf, 1, -1), kSelf) ==
              StrictKeyFault::ReadFailed);
    }
    SECTION("what is unsafe is said before what is unreadable or too large") {
        CHECK(judge_key_file(file_stat(S_IFREG | 0644, kSelf, 0), kSelf) == StrictKeyFault::Unsafe);
        CHECK(judge_key_file(file_stat(S_IFREG | 0600, kSelf, 2, 0), kSelf) == StrictKeyFault::Unsafe);
        CHECK(judge_key_file(file_stat(S_IFREG | 0600, kSelf, 2, 2 * 1024 * 1024), kSelf) ==
              StrictKeyFault::Unsafe);
        CHECK(judge_key_file(file_stat(S_IFREG | 0600, kSelf, 0, 2 * 1024 * 1024), kSelf) ==
              StrictKeyFault::ReadFailed);
    }
}

// ── The read of the bytes ───────────────────────────────────────────────────

namespace {

/// Both ends of a pipe, closed with the object.
struct Pipe {
    int in = -1;  ///< read end
    int out = -1; ///< write end
    Pipe() {
        int fds[2];
        REQUIRE(::pipe2(fds, O_CLOEXEC) == 0);
        in = fds[0];
        out = fds[1];
    }
    ~Pipe() {
        close_in();
        close_out();
    }
    Pipe(const Pipe&) = delete;
    Pipe& operator=(const Pipe&) = delete;
    void close_in() {
        if (in >= 0)
            (void)::close(in);
        in = -1;
    }
    void close_out() {
        if (out >= 0)
            (void)::close(out);
        out = -1;
    }
    void write_all(std::string_view bytes) const {
        for (std::size_t off = 0; off < bytes.size();) {
            const auto n = ::write(out, bytes.data() + off, bytes.size() - off);
            REQUIRE(n > 0);
            off += static_cast<std::size_t>(n);
        }
    }
    [[nodiscard]] int unread() const {
        int n = -1;
        REQUIRE(::ioctl(in, FIONREAD, &n) == 0);
        return n;
    }
};

std::string text_of_prefix(const SecureBuffer& b, std::size_t n) {
    return std::string(reinterpret_cast<const char*>(b.data()), n);
}

/// A descriptor closed with the object.
struct OwnedFd {
    int fd;
    explicit OwnedFd(int f) noexcept : fd(f) {}
    ~OwnedFd() {
        if (fd >= 0)
            (void)::close(fd);
    }
    OwnedFd(const OwnedFd&) = delete;
    OwnedFd& operator=(const OwnedFd&) = delete;
};

/// Is the thread `tid` of this process asleep, as the kernel reports it in its stat file? A thread
/// that waits in a read is. The state follows the last closing bracket of the line, which ends the
/// thread's name.
bool thread_is_asleep(long tid) {
    std::ifstream in("/proc/self/task/" + std::to_string(tid) + "/stat");
    std::string line;
    if (!std::getline(in, line))
        return false;
    const auto close = line.rfind(')');
    return close != std::string::npos && close + 2 < line.size() && line[close + 2] == 'S';
}

std::atomic<int> g_signals_seen{0};
void note_signal(int) {
    g_signals_seen.fetch_add(1);
}

/// Installs a SIGUSR1 handler that does not restart a read, and puts the old one back.
class SignalWithoutRestart {
public:
    SignalWithoutRestart() {
        struct sigaction sa{};
        sa.sa_handler = &note_signal;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0; // no SA_RESTART: a blocked read ends with EINTR
        REQUIRE(::sigaction(SIGUSR1, &sa, &old_) == 0);
        g_signals_seen.store(0);
    }
    ~SignalWithoutRestart() { (void)::sigaction(SIGUSR1, &old_, nullptr); }
    SignalWithoutRestart(const SignalWithoutRestart&) = delete;
    SignalWithoutRestart& operator=(const SignalWithoutRestart&) = delete;

private:
    struct sigaction old_{};
};

} // namespace

TEST_CASE("key_provider: read_key_bytes fills the buffer, and tells the end of the file from an error",
          "[key_provider][strict][read]") {
    SECTION("a file that is exactly the buffer") {
        Pipe p;
        p.write_all("0123456789");
        SecureBuffer buf{10};
        const auto r = read_key_bytes(p.in, buf);
        CHECK(r.count == 10);
        CHECK_FALSE(r.failed);
        CHECK(text_of_prefix(buf, 10) == "0123456789");
    }
    SECTION("a file shorter than the buffer ends at the end of the file, without an error") {
        Pipe p;
        p.write_all("01234");
        p.close_out();
        SecureBuffer buf{10};
        const auto r = read_key_bytes(p.in, buf);
        CHECK(r.count == 5);
        CHECK_FALSE(r.failed);
        CHECK(text_of_prefix(buf, 5) == "01234");
    }
    SECTION("a file longer than the buffer: the buffer is full and the next byte is still there") {
        Pipe p;
        p.write_all("0123456789ABCDEFGHIJ");
        p.close_out();
        SecureBuffer buf{10};
        const auto r = read_key_bytes(p.in, buf);
        CHECK(r.count == 10);
        CHECK_FALSE(r.failed);
        CHECK(text_of_prefix(buf, 10) == "0123456789");
        SecureBuffer extra{1};
        const auto beyond = read_key_bytes(p.in, extra);
        CHECK(beyond.count == 1);
        CHECK_FALSE(beyond.failed);
        // At the end the extra read finds nothing, and that is not an error.
        SecureBuffer rest{20};
        (void)read_key_bytes(p.in, rest);
        SecureBuffer none{1};
        const auto end = read_key_bytes(p.in, none);
        CHECK(end.count == 0);
        CHECK_FALSE(end.failed);
    }
    SECTION("a short read: the rest is read on, and the count is the sum") {
        Pipe p;
        p.write_all("0123");
        SecureBuffer buf{12};
        std::optional<KeyReadOutcome> r;
        {
            std::jthread reader([&] { r = read_key_bytes(p.in, buf); });
            // The first read returns the 4 bytes there are. Once the pipe is empty, the rest comes.
            // CHECK, not REQUIRE: the reader is joined on every way out, so it must be given the
            // rest of the file whatever happened.
            CHECK(yuzu::test::spin_until([&] { return p.unread() == 0; }));
            p.write_all("456789AB");
        }
        REQUIRE(r.has_value());
        CHECK(r->count == 12);
        CHECK_FALSE(r->failed);
        CHECK(text_of_prefix(buf, 12) == "0123456789AB");
    }
    SECTION("a read error is a failure, not an end of the file") {
        // A directory can be opened and read, and every read of it fails.
        const OwnedFd dir{::open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
        REQUIRE(dir.fd >= 0);
        SecureBuffer buf{8};
        const auto r = read_key_bytes(dir.fd, buf);
        CHECK(r.failed);
        CHECK(r.count == 0);
    }
    SECTION("a read that a signal interrupts is tried again") {
        const SignalWithoutRestart handler;
        Pipe p;
        SecureBuffer buf{8};
        std::atomic<long> tid{0};
        std::optional<KeyReadOutcome> r;
        {
            std::jthread reader([&] {
                tid.store(::syscall(SYS_gettid));
                r = read_key_bytes(p.in, buf);
            });
            // The pipe is empty, so the reader sleeps in its read once it gets there. Wait for
            // that, and only then signal: every signal below then lands in a blocked read. CHECK,
            // not REQUIRE: the reader is joined on every way out, so it must get its bytes.
            const bool blocked = yuzu::test::spin_until([&] {
                const long t = tid.load();
                return t != 0 && thread_is_asleep(t);
            });
            CHECK(blocked);
            if (blocked) {
                // Each signal that lands in the read makes it return EINTR; the thread sleeps again
                // in its next read, so the same wait is repeated before each one.
                for (int i = 1; i <= 3; ++i) {
                    (void)::pthread_kill(reader.native_handle(), SIGUSR1);
                    CHECK(yuzu::test::spin_until([&] { return g_signals_seen.load() >= i; }));
                    CHECK(yuzu::test::spin_until([&] { return thread_is_asleep(tid.load()); }));
                }
            }
            p.write_all("01234567");
        }
        REQUIRE(r.has_value());
        CHECK(r->count == 8);
        CHECK_FALSE(r->failed);
        CHECK(text_of_prefix(buf, 8) == "01234567");
    }
}
#endif
