/**
 * test_walk_read.cpp -- agent core's bounded walk reads (yuzu/agent/walk_read.hpp): a read stalled on its
 * worker is left behind once the stop flag is set, and is never an answer. What the reads say about a real
 * tree is covered through the Imprint shell (test_imprint_fs_posix.cpp).
 *
 * TEST-EFFICIENCY JUSTIFICATION: the property is a wait that ends; one case waits out the give-up grace
 * (two seconds) and starts one worker. Nothing is timed to pass.
 */
#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/walk_read.hpp>

#include "busy_device_load.hpp"
#include "device_load_read.hpp" // set_device_load_for_test
#include "volume_slots.hpp"     // agents/core/src

#include "test_bounded_return.hpp"
#include "test_helpers.hpp"
#include "win_clock_tick_test_support.hpp" // empty off Windows

#include <array>
#include <atomic>
#include <chrono>
#include <fstream>
#include <future>
#include <filesystem>
#include <memory>
#include <set>
#include <string>

#if defined(__APPLE__)
#include "mac_file_tag.hpp" // agents/core/src: the attribute name

#include <yuzu/agent/walk_tag.hpp>

#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#endif

#if defined(__linux__)
#include <yuzu/agent/tag_key_store.hpp>

#include <tag_key_format.hpp>
#endif

#if defined(_WIN32)
#include <yuzu/agent/walk_tag.hpp>
#include <yuzu/agent/win_file_ea.hpp>

#include <fs_walk_win.hpp> // walk_path_from_native

#include <vector>

#include <windows.h>

#include <aclapi.h>
#endif

namespace {

using namespace std::chrono_literals;

std::shared_future<void>& stall() {
    static std::shared_future<void> gate;
    return gate;
}

/// Set by a test hook when its first call is inside the stalled read: the one signal a test waits on before it
/// lets the caller give up, so the call that stalls is the one the test means and no other.
std::promise<void>& inside_read() {
    static std::promise<void> inside;
    return inside;
}

} // namespace

TEST_CASE("walk read: past 384 distinct reads and roots, later roots share their read's one slot",
          "[walk_read][agent]") {
    using yuzu::agent::detail::kMaxVolumeSlots;
    using yuzu::agent::detail::VolumeSlots;
    // Three reads on Linux and macOS (128 roots fit) and four on Windows, where the handle hash is a read of its
    // own (96 roots fit): the same table holds the same 384 slots either way.
    for (const unsigned reads : {3u, 4u}) {
        CAPTURE(reads);
        // A local table: the process-wide one is never destroyed, and every later case would share its overflow slot.
        VolumeSlots table{kMaxVolumeSlots};
        const std::size_t roots = kMaxVolumeSlots / reads;
        std::set<yuzu::agent::SingleFlightSlot*> own;
        auto* const first_root = table.get(0, "/r0");
        for (unsigned read = 0; read < reads; ++read)
            for (std::size_t root = 0; root < roots; ++root) {
                auto* slot = table.get(read, "/r" + std::to_string(root));
                REQUIRE(slot != nullptr);
                CHECK(own.insert(slot).second); // never the slot of another read or root
            }
        CHECK(own.size() == kMaxVolumeSlots);
        // A root that has one keeps it; the next root of a read takes that read's overflow slot, every later root
        // of the read shares it, and two reads never share one.
        CHECK(table.get(0, "/r0") == first_root);
        auto* const first = table.get(0, "/past1");
        CHECK_FALSE(own.contains(first));
        CHECK(table.get(0, "/past2") == first);
        CHECK(table.get(0, "") == first);
        auto* const other = table.get(1, "/past1");
        CHECK_FALSE(own.contains(other));
        CHECK(other != first);
        CHECK(table.get(1, "/past3") == other);
    }
}

TEST_CASE("walk read: the free-space probe answers bytes, and a stalled one is left behind", "[walk_read][agent]") {
    const auto here = std::filesystem::temp_directory_path();
    const auto read = yuzu::agent::read_free_space(here, nullptr, 10s);
    CHECK(read.status == yuzu::agent::BoundedStatus::Completed);
    CHECK(read.bytes.value_or(0) > 0);
    std::promise<void> release;
    stall() = release.get_future().share();
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] { stall().wait(); });
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_read_hook_for_test(nullptr); }};
    const auto stop = std::make_shared<std::atomic<bool>>(true);
    yuzu::test::must_return_within(60s, "a stalled free-space probe", [&] {
        CHECK_FALSE(yuzu::agent::read_free_space(here, stop, 10min).bytes);
    });
    release.set_value();
    REQUIRE(yuzu::test::spin_until([&] {
        return yuzu::agent::read_free_space(here, nullptr, 10s).status == yuzu::agent::BoundedStatus::Completed;
    }));
}

TEST_CASE("walk read: a second caller waits behind a healthy read", "[walk_read][bounded_os_call][agent]") {
    std::promise<void> release;
    stall() = release.get_future().share();
    static std::atomic<int> entered;
    static std::atomic<bool> first_left;          // the first read has passed its stall
    static std::atomic<bool> second_saw_first_left; // when the second read entered, the first had passed it
    entered = 0;
    first_left = false;
    second_saw_first_left = false;
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] {
        if (entered.fetch_add(1) == 0) {
            stall().wait();
            first_left = true;
        } else {
            second_saw_first_left = first_left.load();
        }
    });
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_read_hook_for_test(nullptr); }};
    const yuzu::agent::WalkVolume volume{};
    auto read = [&volume] { return yuzu::agent::read_walk_stamp(volume, "/", "x", nullptr, 30s).status; };
    auto first = std::async(std::launch::async, read);
    REQUIRE(yuzu::test::spin_until([] { return entered.load() == 1; }));
    std::atomic<bool> second_started{false};
    auto second = std::async(std::launch::async, [&] {
        second_started = true;
        return read();
    });
    REQUIRE(yuzu::test::spin_until([&] { return second_started.load(); }));
    release.set_value();
    CHECK(first.get() == yuzu::agent::BoundedStatus::Completed);
    // An answer given while the first held the slot would be `Busy`, and a read that ran beside it would have
    // entered the hook before the first left it.
    CHECK(second.get() == yuzu::agent::BoundedStatus::Completed);
    CHECK(second_saw_first_left.load());
}

#if defined(__linux__)
TEST_CASE("walk read (Linux): the tag key is unsupported and no file is named or made", "[walk_read][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_tag_key_"};
    std::filesystem::create_directories(tmp.path);
    const auto r = yuzu::agent::open_walk_tag_key(tmp.path, nullptr, 10s);
    CHECK(r.status == yuzu::agent::BoundedStatus::Completed);
    CHECK(r.key_status == yuzu::agent::TagKeyStatus::unsupported);
    CHECK(r.reason == yuzu::agent::TagKeyReason::none);
    CHECK_FALSE(r.key);
    CHECK(std::filesystem::is_empty(tmp.path));
}
#endif

#if defined(_WIN32) || defined(__APPLE__)
TEST_CASE("walk read (Windows, macOS): the tag key of a data directory is created once and a second open reads the "
          "same key",
          "[walk_read][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_tag_key_"};
    std::filesystem::create_directories(tmp.path);
    const auto first = yuzu::agent::open_walk_tag_key(tmp.path, nullptr, 30s);
    REQUIRE(first.status == yuzu::agent::BoundedStatus::Completed);
    REQUIRE(first.key_status == yuzu::agent::TagKeyStatus::ready);
    REQUIRE(first.key);
    const auto second = yuzu::agent::open_walk_tag_key(tmp.path, nullptr, 30s);
    REQUIRE(second.key_status == yuzu::agent::TagKeyStatus::ready);
    REQUIRE(second.key);
    CHECK(first.key.get() != second.key.get());
    const std::array<std::byte, 3> message{std::byte{1}, std::byte{2}, std::byte{3}};
    const auto mac = first.key->mac(message);
    CHECK(second.key->verify(message, mac) == yuzu::agent::TagMacCheck::authentic_needs_continuity);
#if defined(__APPLE__)
    // the key file is one link at mode 0600: owner and mode are the custody on this system
    struct stat st {};
    REQUIRE(::stat((tmp.path / "tag.key").c_str(), &st) == 0);
    CHECK((st.st_mode & 07777) == 0600);
    CHECK(st.st_nlink == 1);
    CHECK(S_ISREG(st.st_mode));
#endif
}
#endif

TEST_CASE("walk read: a tag key open that never returns is left behind, then reads Abandoned",
          "[walk_read][bounded_os_call][agent]") {
    std::promise<void> release;
    stall() = release.get_future().share();
    static std::atomic<int> entered;
    entered = 0;
    inside_read() = std::promise<void>{};
    auto inside = inside_read().get_future();
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] {
        if (entered.fetch_add(1) == 0) {
            inside_read().set_value();
            stall().wait();
        }
    });
    const auto stop = std::make_shared<std::atomic<bool>>(false);
    yuzu::test::TempDir tmp{"yuzu_test_walk_tag_key_hung_"};
    std::filesystem::create_directories(tmp.path);
    auto first = std::async(std::launch::async, [&] { return yuzu::agent::open_walk_tag_key(tmp.path, stop, 10min); });
    bool released = false;
    const auto open_gate = [&] {
        if (!released) {
            released = true;
            release.set_value();
        }
    };
    const yuzu::test::ScopeExit cleanup{[&] {
        *stop = true;
        open_gate();
        yuzu::agent::detail::set_walk_read_hook_for_test(nullptr);
    }};
    REQUIRE(inside.wait_for(60s) == std::future_status::ready);
    *stop = true;
    yuzu::test::must_return_within(60s, "a tag key open stalled on its worker", [&] {
        CHECK(first.get().status == yuzu::agent::BoundedStatus::TimedOut);
    });
    CHECK(yuzu::agent::open_walk_tag_key(tmp.path, nullptr, 10s).status == yuzu::agent::BoundedStatus::Abandoned);
    open_gate();
    REQUIRE(yuzu::test::spin_until([&] {
        return yuzu::agent::open_walk_tag_key(tmp.path, nullptr, 10s).status == yuzu::agent::BoundedStatus::Completed;
    }));
}

#if !defined(_WIN32)
TEST_CASE("walk read: a hash with no tag key makes no tag call and reads one pass", "[walk_read][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_hash_notag_"};
    std::filesystem::create_directories(tmp.path);
    const auto file = std::filesystem::canonical(tmp.path) / "abc";
    std::ofstream(file, std::ios::binary) << "abc";
    static std::atomic<int> reads;
    reads = 0;
    static std::atomic<int> tag_phases;
    tag_phases = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++reads; });
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](yuzu::agent::detail::WalkTagPhase) { ++tag_phases; });
    const yuzu::test::ScopeExit unhook{[] {
        yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr);
        yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr);
    }};
    const std::string path = file.string();
    const yuzu::agent::WalkVolume volume{};
    const auto r = yuzu::agent::hash_walk_file(volume, path, {}, nullptr, 30s);
    REQUIRE(r.kind == yuzu::agent::WalkHashKind::ok);
    CHECK(r.tag == yuzu::agent::WalkTagKind::none);
    CHECK(tag_phases.load() == 0);
    const int one_pass = reads.load();
    CHECK(one_pass > 0);
    reads = 0;
    REQUIRE(yuzu::agent::hash_walk_file(volume, path, {}, nullptr, 30s).kind == yuzu::agent::WalkHashKind::ok);
    CHECK(reads.load() == one_pass); // no second pass is ever made without a key
}

#if defined(__linux__)
TEST_CASE("walk read (Linux): a hash on a volume handed a tag key makes no tag call and reads one pass",
          "[walk_read][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_hash_linuxkey_"};
    std::filesystem::create_directories(tmp.path);
    const auto file = std::filesystem::canonical(tmp.path) / "abc";
    std::ofstream(file, std::ios::binary) << "abc";
    // Linux keeps no key, so one reaches a volume only through the test seam over an in-memory key file.
    namespace tk = yuzu::shared::tag_key;
    tk::Key raw{};
    for (std::size_t i = 0; i < raw.size(); ++i)
        raw[i] = static_cast<unsigned char>(i + 1);
    const std::string payload(tk::encode_payload(0, raw).view());
    yuzu::agent::TagKeyOps ops;
    ops.check_volume = [](const std::filesystem::path&) { return yuzu::agent::TagKeyReason::none; };
    ops.read_file = [&payload](const std::filesystem::path&) {
        yuzu::agent::TagKeyFileRead out;
        out.bytes.assign(payload);
        return out;
    };
    ops.random = [](unsigned char*, std::size_t) { return false; };
    ops.write_temp = [](const std::filesystem::path&, std::string_view) { return yuzu::agent::TagKeyTempWrite{}; };
    ops.publish = [](const std::filesystem::path&, const std::filesystem::path&, bool) {
        return yuzu::agent::TagKeyPublish::failed;
    };
    ops.remove_temp = [](const std::filesystem::path&) {};
    auto opened = yuzu::agent::TagKey::open_or_create_for_test("fake-data-dir", ops);
    REQUIRE(opened.key.has_value());
    yuzu::agent::WalkVolume volume{};
    volume.tag_key = std::make_shared<const yuzu::agent::TagKey>(std::move(*opened.key));
    volume.read_tags = true;

    static std::atomic<int> reads;
    reads = 0;
    static std::atomic<int> tag_phases;
    tag_phases = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++reads; });
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](yuzu::agent::detail::WalkTagPhase) { ++tag_phases; });
    const yuzu::test::ScopeExit unhook{[] {
        yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr);
        yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr);
    }};
    const auto r = yuzu::agent::hash_walk_file(volume, file.string(), {}, nullptr, 30s);
    REQUIRE(r.kind == yuzu::agent::WalkHashKind::ok);
    CHECK(r.tag == yuzu::agent::WalkTagKind::none);
    CHECK(tag_phases.load() == 0);
    const int one_pass = reads.load();
    CHECK(one_pass > 0);
    reads = 0;
    REQUIRE(yuzu::agent::hash_walk_file(volume, file.string(), {}, nullptr, 30s).kind ==
            yuzu::agent::WalkHashKind::ok);
    CHECK(reads.load() == one_pass);
    const auto stamp = yuzu::agent::read_walk_stamp(volume, file.parent_path().string(), "abc", nullptr, 30s);
    REQUIRE(stamp.kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(stamp.tag == yuzu::agent::WalkTagKind::none);
    CHECK(stamp.lead.empty());
}
#endif

TEST_CASE("walk read: a hash reads the device's load between its reads", "[walk_read][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_read_"};
    std::filesystem::create_directories(tmp.path);
    const auto file = std::filesystem::canonical(tmp.path) / "big";
    // 4 MiB is 64 reads of 64 KiB: the pace reads the clock and the load only once a 1 ms work quantum has
    // passed, so the file must take longer than that to hash on any host, hardware SHA-256 included.
    std::ofstream(file, std::ios::binary) << std::string(4 * 1024 * 1024, 'z');
    yuzu::test::busy_load_reads = 0;
    yuzu::shared::file_search::GovernorLimits pace;
    pace.work_quantum = 1ms;
    pace.load.interval = 1ms;
    pace.load.busy_pause = 1ms;
    yuzu::agent::detail::set_device_load_for_test(&yuzu::test::counted_busy_reading, true);
    const yuzu::test::ScopeExit restore{[] { yuzu::agent::detail::set_device_load_for_test(nullptr, false); }};
    const auto r = yuzu::agent::hash_walk_file({}, file.string(), pace, nullptr, 60s);
    CHECK(r.kind == yuzu::agent::WalkHashKind::ok);
    CHECK(yuzu::test::busy_load_reads.load() > 0);
}
#endif

TEST_CASE("walk read: a read that never returns holds its own volume's slot and no other",
          "[walk_read][bounded_os_call][agent]") {
    std::promise<void> release;
    stall() = release.get_future().share();
    static std::atomic<int> entered;
    entered = 0;
    inside_read() = std::promise<void>{};
    auto inside = inside_read().get_future();
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] {
        if (entered.fetch_add(1) == 0) {
            inside_read().set_value();
            stall().wait();
        }
    });
    const auto stop = std::make_shared<std::atomic<bool>>(false);
    const yuzu::agent::WalkVolume hung{"/yuzu_test_hung", {}, {}};
    const yuzu::agent::WalkVolume healthy{"/yuzu_test_healthy", {}, {}};
    auto first = std::async(std::launch::async, [&] {
        return yuzu::agent::read_walk_stamp(hung, "/", "x", stop, 10min);
    });
    // Declared after `first`: a failing REQUIRE ends the stalled call before the future waits for it.
    bool released = false;
    const auto open_gate = [&] {
        if (!released) {
            released = true;
            release.set_value();
        }
    };
    const yuzu::test::ScopeExit cleanup{[&] {
        *stop = true;
        open_gate();
        yuzu::agent::detail::set_walk_read_hook_for_test(nullptr);
    }};
    // The caller gives up only once its worker is inside the read, so the call that stalls is this one.
    REQUIRE(inside.wait_for(60s) == std::future_status::ready);
    *stop = true;
    yuzu::test::must_return_within(60s, "a stamp stalled on its worker", [&] {
        CHECK(first.get().status == yuzu::agent::BoundedStatus::TimedOut);
    });
    CHECK(yuzu::agent::read_walk_stamp(healthy, "/", "x", nullptr, 10s).status == yuzu::agent::BoundedStatus::Completed);
    CHECK(yuzu::agent::read_walk_stamp(hung, "/", "x", nullptr, 10s).status == yuzu::agent::BoundedStatus::Abandoned);
    open_gate();
    REQUIRE(yuzu::test::spin_until([&] {
        return yuzu::agent::read_walk_stamp(hung, "/", "x", nullptr, 10s).status == yuzu::agent::BoundedStatus::Completed;
    }));
}

#if !defined(_WIN32)
TEST_CASE("walk read: a hash worker whose caller gave up reads nothing more once it is released",
          "[walk_read][bounded_os_call][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_hash_gone_"};
    std::filesystem::create_directories(tmp.path);
    const auto file = std::filesystem::canonical(tmp.path) / "big";
    std::ofstream(file, std::ios::binary) << std::string(512 * 1024, 'q'); // several 64 KiB reads when nothing stops it
    std::promise<void> release;
    stall() = release.get_future().share();
    static std::atomic<int> reads;
    reads = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] {
        if (reads.fetch_add(1) == 0)
            stall().wait();
    });
    const auto stop = std::make_shared<std::atomic<bool>>(false);
    const yuzu::agent::WalkVolume volume{"/yuzu_test_hash_gone", {}, {}};
    bool released = false;
    const auto open_gate = [&] {
        if (!released) {
            released = true;
            release.set_value();
        }
    };
    auto first = std::async(std::launch::async, [&] {
        return yuzu::agent::hash_walk_file(volume, file.string(), {}, stop, 10min);
    });
    // Declared after `first`: a failing REQUIRE ends the stalled call before the future waits for it.
    const yuzu::test::ScopeExit cleanup{[&] {
        *stop = true;
        open_gate();
        yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr);
    }};
    REQUIRE(yuzu::test::spin_until([] { return reads.load() == 1; })); // the worker is inside its first read
    *stop = true;
    yuzu::test::must_return_within(60s, "a hash whose worker is stalled in a read", [&] {
        CHECK(first.get().status == yuzu::agent::BoundedStatus::TimedOut);
    });
    // a later call finds the slot held by the left-behind worker and ends at once
    CHECK(yuzu::agent::hash_walk_file(volume, file.string(), {}, nullptr, 10s).status ==
          yuzu::agent::BoundedStatus::Abandoned);
    open_gate();
    int reads_before_recovery = -1;
    REQUIRE(yuzu::test::spin_until([&] {
        const int before = reads.load();
        if (yuzu::agent::hash_walk_file(volume, file.string(), {}, nullptr, 30s).status !=
            yuzu::agent::BoundedStatus::Completed)
            return false;
        reads_before_recovery = before;
        return true;
    }));
    CHECK(reads_before_recovery == 1); // the released worker saw the flag and made no further read
}
#else
namespace {

/// A volume on the drive the temp directory is on, under a root spelling of its own: the slots are keyed by the
/// spelling, so two spellings of one drive are two volumes to the reads.
yuzu::agent::WalkVolume volume_of_drive(const std::string& walk_path, char first_letter) {
    std::string root = walk_path.substr(0, 3);
    root[0] = first_letter;
    return yuzu::agent::WalkVolume{root, {}, "NTFS"};
}

} // namespace

TEST_CASE("walk read: a real file hashes ok through the per-volume slots", "[walk_read][bounded_os_call][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_hash_win_"};
    std::filesystem::create_directories(tmp.path);
    const auto file = std::filesystem::canonical(tmp.path) / "abc";
    std::ofstream(file, std::ios::binary) << "abc";
    const std::string path = yuzu::shared::fs_walk::walk_path_from_native(file.string());
    const auto r = yuzu::agent::hash_walk_file(volume_of_drive(path, path[0]), path, {}, nullptr, 30s);
    CHECK(r.status == yuzu::agent::BoundedStatus::Completed);
    CHECK(r.kind == yuzu::agent::WalkHashKind::ok); // never busy against its own outer slot
    CHECK(r.hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST_CASE("walk read: a hash with no tag key makes no tag call and reads one pass", "[walk_read][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_hash_notag_"};
    std::filesystem::create_directories(tmp.path);
    const auto file = std::filesystem::canonical(tmp.path) / "abc";
    std::ofstream(file, std::ios::binary) << "abc";
    static std::atomic<int> reads;
    reads = 0;
    static std::atomic<int> tag_phases;
    tag_phases = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++reads; });
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](yuzu::agent::detail::WalkTagPhase) { ++tag_phases; });
    const yuzu::test::ScopeExit unhook{[] {
        yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr);
        yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr);
    }};
    const std::string path = yuzu::shared::fs_walk::walk_path_from_native(file.string());
    const auto volume = volume_of_drive(path, path[0]);
    const auto r = yuzu::agent::hash_walk_file(volume, path, {}, nullptr, 30s);
    REQUIRE(r.kind == yuzu::agent::WalkHashKind::ok);
    CHECK(r.tag == yuzu::agent::WalkTagKind::none);
    CHECK(tag_phases.load() == 0);
    const int one_pass = reads.load();
    CHECK(one_pass > 0);
    reads = 0;
    REQUIRE(yuzu::agent::hash_walk_file(volume, path, {}, nullptr, 30s).kind == yuzu::agent::WalkHashKind::ok);
    CHECK(reads.load() == one_pass); // no second pass is ever made without a key
}

TEST_CASE("walk read: a handle hash that never returns holds its own volume's slot and no other",
          "[walk_read][bounded_os_call][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_hash_win_"};
    std::filesystem::create_directories(tmp.path);
    const auto file = std::filesystem::canonical(tmp.path) / "abc";
    std::ofstream(file, std::ios::binary) << "abc";
    const std::string path = yuzu::shared::fs_walk::walk_path_from_native(file.string());
    const auto hung = volume_of_drive(path, static_cast<char>(path[0] | 0x20));    // "c:/"
    const auto healthy = volume_of_drive(path, static_cast<char>(path[0] & ~0x20)); // "C:/"
    std::promise<void> release;
    stall() = release.get_future().share();
    static std::atomic<int> reads;
    reads = 0;
    inside_read() = std::promise<void>{};
    auto inside = inside_read().get_future();
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] {
        if (reads.fetch_add(1) == 0) {
            inside_read().set_value();
            stall().wait();
        }
    });
    const auto stop = std::make_shared<std::atomic<bool>>(false);
    auto first = std::async(std::launch::async, [&] { return yuzu::agent::hash_walk_file(hung, path, {}, stop, 10min); });
    // Declared after `first`: a failing REQUIRE ends the stalled call before the future waits for it.
    bool released = false;
    const auto open_gate = [&] {
        if (!released) {
            released = true;
            release.set_value();
        }
    };
    const yuzu::test::ScopeExit cleanup{[&] {
        *stop = true;
        open_gate();
        yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr);
    }};
    // The caller gives up only once its worker is inside the read, so the call that stalls is the hung volume's.
    REQUIRE(inside.wait_for(60s) == std::future_status::ready);
    *stop = true;
    yuzu::test::must_return_within(60s, "a handle hash stalled on its worker", [&] {
        CHECK(first.get().kind != yuzu::agent::WalkHashKind::ok);
    });
    CHECK(yuzu::agent::hash_walk_file(healthy, path, {}, nullptr, 30s).kind == yuzu::agent::WalkHashKind::ok);
    CHECK(yuzu::agent::hash_walk_file(hung, path, {}, nullptr, 30s).kind != yuzu::agent::WalkHashKind::ok);
    open_gate();
    REQUIRE(yuzu::test::spin_until([&] {
        return yuzu::agent::hash_walk_file(hung, path, {}, nullptr, 30s).kind == yuzu::agent::WalkHashKind::ok;
    }));
}

// ---- the tag leg of a hash on real NTFS files (ADR-3019 D10) ----

namespace {

constexpr DWORD kAllShares = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
using yuzu::shared::fs_read::FileStamp;

struct OwnedHandle {
    HANDLE h;
    explicit OwnedHandle(HANDLE x) : h(x) {}
    OwnedHandle(const OwnedHandle&) = delete;
    OwnedHandle& operator=(const OwnedHandle&) = delete;
    ~OwnedHandle() {
        if (h != INVALID_HANDLE_VALUE)
            CloseHandle(h);
    }
};

/// A handle on `path` with `rights` and the attribute rights, every share mode.
OwnedHandle open_rights(const std::filesystem::path& path, DWORD rights) {
    return OwnedHandle{CreateFileW(path.c_str(), rights | FILE_READ_ATTRIBUTES | SYNCHRONIZE, kAllShares, nullptr,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
}

/// The stamp the file at `path` shows now, taken through a handle of its own.
FileStamp stamp_now(const std::filesystem::path& path) {
    const auto handle = open_rights(path, 0);
    REQUIRE(handle.h != INVALID_HANDLE_VALUE);
    const auto stamp = yuzu::shared::fs_walk::content_stamp(handle.h);
    REQUIRE(stamp.has_value());
    return *stamp;
}

/// What a read of the file's tag attribute answers, taken through a handle of its own.
yuzu::agent::win::FileEaResult read_tag_now(const std::filesystem::path& path) {
    const auto handle = open_rights(path, GENERIC_READ);
    REQUIRE(handle.h != INVALID_HANDLE_VALUE);
    return yuzu::agent::win::read_tag_ea_bounded(handle.h, 5s);
}

/// The `abc` file under a scratch directory, the volume that walks it and a key of its own.
struct TagFixture {
    yuzu::test::TempDir dir{"yuzu_test_walk_tag_"};
    std::filesystem::path file;
    std::string path;
    yuzu::agent::WalkVolume volume;
    std::shared_ptr<const yuzu::agent::TagKey> key;

    TagFixture() {
        std::filesystem::create_directories(dir.path);
        file = std::filesystem::canonical(dir.path) / "abc";
        std::ofstream(file, std::ios::binary) << "abc";
        path = yuzu::shared::fs_walk::walk_path_from_native(file.string());
        volume = volume_of_drive(path, path[0]);
        const auto opened = yuzu::agent::open_walk_tag_key(dir.path, nullptr, 30s);
        REQUIRE(opened.key_status == yuzu::agent::TagKeyStatus::ready);
        key = opened.key;
    }
    [[nodiscard]] yuzu::agent::WalkVolume tagged() const {
        auto v = volume;
        v.tag_key = key;
        return v;
    }
};

std::atomic<int> g_reads;
std::shared_ptr<std::atomic<bool>> g_stop;
const std::filesystem::path* g_file = nullptr;

/// Replaces the file's bytes with `bytes`, which are as long as the old ones, and keeps what the hook was
/// asked to keep: with `restore` the last-write time and the change time are put back to what they were.
void rewrite_same_size(const std::filesystem::path& file, const std::string& bytes, bool restore) {
    FILE_BASIC_INFO before{};
    {
        const auto h = open_rights(file, FILE_READ_ATTRIBUTES);
        REQUIRE(GetFileInformationByHandleEx(h.h, FileBasicInfo, &before, sizeof(before)));
    }
    {
        std::fstream out(file, std::ios::in | std::ios::out | std::ios::binary);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }
    if (restore) {
        const auto h = open_rights(file, FILE_WRITE_ATTRIBUTES);
        REQUIRE(h.h != INVALID_HANDLE_VALUE);
        FILE_BASIC_INFO put{};
        put.LastWriteTime = before.LastWriteTime;
        put.ChangeTime = before.ChangeTime;
        REQUIRE(SetFileInformationByHandle(h.h, FileBasicInfo, &put, sizeof(put)));
    }
}

/// Denies the account this test runs as the right to write attributes of `path`, keeping every other entry.
void deny_attribute_writes(const std::filesystem::path& path) {
    HANDLE raw_token = nullptr;
    REQUIRE(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token));
    const OwnedHandle token{raw_token};
    DWORD needed = 0;
    GetTokenInformation(token.h, TokenUser, nullptr, 0, &needed);
    std::vector<unsigned char> user_bytes(needed);
    REQUIRE(GetTokenInformation(token.h, TokenUser, user_bytes.data(), needed, &needed));
    const auto* user = reinterpret_cast<const TOKEN_USER*>(user_bytes.data());
    PACL current = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    REQUIRE(GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &current,
                                  nullptr, &descriptor) == ERROR_SUCCESS);
    const std::unique_ptr<void, void (*)(void*)> descriptor_owner{descriptor, [](void* p) { LocalFree(p); }};
    EXPLICIT_ACCESSW deny{};
    deny.grfAccessPermissions = FILE_WRITE_EA;
    deny.grfAccessMode = DENY_ACCESS;
    deny.grfInheritance = NO_INHERITANCE;
    deny.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    deny.Trustee.TrusteeType = TRUSTEE_IS_USER;
    deny.Trustee.ptstrName = reinterpret_cast<LPWSTR>(user->User.Sid);
    PACL changed = nullptr;
    REQUIRE(SetEntriesInAclW(1, &deny, current, &changed) == ERROR_SUCCESS);
    const std::unique_ptr<void, void (*)(void*)> changed_owner{changed, [](void* p) { LocalFree(p); }};
    std::wstring name = path.wstring();
    REQUIRE(SetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, changed,
                                  nullptr) == ERROR_SUCCESS);
}

/// The reads one hash of this file makes with no key: what a pass over its bytes costs.
int reads_of_one_pass(const TagFixture& f) {
    g_reads = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++g_reads; });
    const auto r = yuzu::agent::hash_walk_file(f.volume, f.path, {}, nullptr, 30s);
    yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr);
    REQUIRE(r.kind == yuzu::agent::WalkHashKind::ok);
    return g_reads.load();
}

} // namespace

TEST_CASE("walk read: a hash of a file with a key writes its tag, hashes again, and records the second hash's stamp",
          "[walk_read][win_file_ea][agent]") {
    TagFixture f;
    const int pass = reads_of_one_pass(f);
    REQUIRE(pass > 0);
    yuzu::test::wait_for_clock_tick(); // the tag write lands in a later tick than the file's change time
    const FileStamp before_call = stamp_now(f.file);

    g_reads = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++g_reads; });
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr); }};
    const auto first = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    REQUIRE(first.kind == yuzu::agent::WalkHashKind::ok);
    CHECK(first.tag == yuzu::agent::WalkTagKind::written);
    CHECK(first.hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(g_reads.load() == 2 * pass); // the bytes were read in two passes
    const FileStamp after_call = stamp_now(f.file);
    CHECK(first.before == after_call);
    CHECK(first.after == after_call);
    CHECK(first.after.size == before_call.size);
    CHECK(first.after.mtime_s == before_call.mtime_s);
    CHECK(first.after.mtime_ns == before_call.mtime_ns);
    CHECK_FALSE((first.after.ctime_s == before_call.ctime_s && first.after.ctime_ns == before_call.ctime_ns));

    g_reads = 0;
    const auto second = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    REQUIRE(second.kind == yuzu::agent::WalkHashKind::ok);
    CHECK(second.tag == yuzu::agent::WalkTagKind::kept);
    CHECK(g_reads.load() == pass); // one pass
    CHECK(second.after == after_call); // nothing was set, so the change time did not move
}

TEST_CASE("walk read: a hash with no key leaves the file with no attribute", "[walk_read][win_file_ea][agent]") {
    TagFixture f;
    const auto r = yuzu::agent::hash_walk_file(f.volume, f.path, {}, nullptr, 30s);
    REQUIRE(r.kind == yuzu::agent::WalkHashKind::ok);
    CHECK(r.tag == yuzu::agent::WalkTagKind::none);
    CHECK(read_tag_now(f.file).outcome == yuzu::agent::win::FileEaOutcome::absent);
}

TEST_CASE("walk read: a file that refuses attribute writes keeps its digest with access_denied",
          "[walk_read][win_file_ea][agent]") {
    TagFixture f;
    deny_attribute_writes(f.file);
    const auto r = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    REQUIRE(r.kind == yuzu::agent::WalkHashKind::ok);
    CHECK(r.tag == yuzu::agent::WalkTagKind::access_denied);
    CHECK(r.hex == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(r.after == stamp_now(f.file)); // the hash's own stamp: nothing was set
}

TEST_CASE("walk read: a rewrite between the hash and the tag write answers changed and leaves no attribute",
          "[walk_read][win_file_ea][agent]") {
    TagFixture f;
    g_file = &f.file;
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](yuzu::agent::detail::WalkTagPhase phase) {
        if (phase == yuzu::agent::detail::WalkTagPhase::before_write)
            std::ofstream(*g_file, std::ios::binary | std::ios::app) << "more";
    });
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr); }};
    const auto r = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    CHECK(r.kind == yuzu::agent::WalkHashKind::changed);
    CHECK(r.tag == yuzu::agent::WalkTagKind::changed);
    CHECK(r.hex.empty());
    CHECK(read_tag_now(f.file).outcome == yuzu::agent::win::FileEaOutcome::absent);
}

TEST_CASE("walk read: a same-size rewrite with its times put back after the tag was set answers changed, and the next "
          "hash records the new digest and replaces the tag",
          "[walk_read][win_file_ea][agent]") {
    TagFixture f;
    g_file = &f.file;
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](yuzu::agent::detail::WalkTagPhase phase) {
        if (phase == yuzu::agent::detail::WalkTagPhase::before_confirm)
            rewrite_same_size(*g_file, "xyz", true);
    });
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr); }};
    const auto first = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    CHECK(first.kind == yuzu::agent::WalkHashKind::changed);
    CHECK(first.hex.empty());

    yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr);
    const auto next = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    REQUIRE(next.kind == yuzu::agent::WalkHashKind::ok);
    CHECK(next.tag == yuzu::agent::WalkTagKind::written); // the stored tag was for the old digest: replaced
    CHECK(next.hex != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const auto read = read_tag_now(f.file);
    REQUIRE(read.outcome == yuzu::agent::win::FileEaOutcome::ok);
    const auto lead = yuzu::agent::walk_tag_lead_of(read, next.after, *f.key);
    CHECK(lead.kind == yuzu::agent::WalkTagKind::lead);
    CHECK(lead.hex == next.hex);
}

TEST_CASE("walk read: a stop flag seen before the tag write answers interrupted with no attribute",
          "[walk_read][win_file_ea][agent]") {
    TagFixture f;
    g_stop = std::make_shared<std::atomic<bool>>(false);
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](yuzu::agent::detail::WalkTagPhase phase) {
        if (phase == yuzu::agent::detail::WalkTagPhase::before_write)
            *g_stop = true;
    });
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr); }};
    const auto r = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, g_stop, 30s);
    CHECK(r.kind == yuzu::agent::WalkHashKind::interrupted);
    CHECK(r.tag == yuzu::agent::WalkTagKind::interrupted);
    CHECK(r.hex.empty());
    CHECK(read_tag_now(f.file).outcome == yuzu::agent::win::FileEaOutcome::absent);
}

TEST_CASE("walk read: a stop flag seen before the confirming hash answers interrupted, the tag stays, and the next "
          "hash keeps it",
          "[walk_read][win_file_ea][agent]") {
    TagFixture f;
    const int pass = reads_of_one_pass(f);
    g_stop = std::make_shared<std::atomic<bool>>(false);
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](yuzu::agent::detail::WalkTagPhase phase) {
        if (phase == yuzu::agent::detail::WalkTagPhase::before_confirm)
            *g_stop = true;
    });
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr); }};
    const auto first = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, g_stop, 30s);
    CHECK(first.kind == yuzu::agent::WalkHashKind::interrupted);
    CHECK(first.tag == yuzu::agent::WalkTagKind::interrupted);
    CHECK(first.hex.empty());
    CHECK(read_tag_now(f.file).outcome == yuzu::agent::win::FileEaOutcome::ok);

    yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr);
    g_reads = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++g_reads; });
    const yuzu::test::ScopeExit unhook_reads{[] { yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr); }};
    const auto next = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    REQUIRE(next.kind == yuzu::agent::WalkHashKind::ok);
    CHECK(next.tag == yuzu::agent::WalkTagKind::kept);
    CHECK(g_reads.load() == pass);
}

namespace {

/// The stamp read of the fixture's file, as a walk's listing does it.
yuzu::agent::WalkStampRead stamp_read_of(const yuzu::agent::WalkVolume& volume, const std::string& path) {
    const std::size_t slash = path.rfind('/');
    return yuzu::agent::read_walk_stamp(volume, path.substr(0, slash == 2 ? 3 : slash), path.substr(slash + 1), nullptr, 30s);
}

/// The volume of `f` that also reads tags under `key`.
yuzu::agent::WalkVolume reading(const TagFixture& f, const std::shared_ptr<const yuzu::agent::TagKey>& key) {
    auto v = f.volume;
    v.tag_key = key;
    v.read_tags = true;
    return v;
}

/// Sets the file's attribute to `bytes` through a handle of its own, as another process would.
void set_tag_bytes(const std::filesystem::path& file, const std::string& bytes) {
    const auto handle = open_rights(file, GENERIC_READ);
    REQUIRE(handle.h != INVALID_HANDLE_VALUE);
    const auto seen = yuzu::agent::win::read_tag_ea_bounded(handle.h, 5s);
    const auto wrote = yuzu::agent::win::write_tag_ea_bounded(handle.h, bytes, seen.stamp, nullptr, 5s);
    REQUIRE(wrote.status == yuzu::agent::BoundedStatus::Completed);
    REQUIRE(wrote.outcome == yuzu::agent::win::FileEaOutcome::ok);
}

} // namespace

TEST_CASE("walk read: a stamp reads and verifies the tag the hash wrote, and a lead is the digest and nothing more",
          "[walk_read][win_file_ea][agent]") {
    TagFixture f;
    const auto hashed = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    REQUIRE(hashed.tag == yuzu::agent::WalkTagKind::written);
    const auto r = stamp_read_of(reading(f, f.key), f.path);
    REQUIRE(r.kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(r.tag == yuzu::agent::WalkTagKind::lead);
    CHECK(r.lead == hashed.hex);
    CHECK(r.stamp == hashed.after);
}

TEST_CASE("walk read: a stamp with reads off makes no tag call", "[walk_read][win_file_ea][agent]") {
    TagFixture f;
    REQUIRE(yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s).tag == yuzu::agent::WalkTagKind::written);
    auto volume = f.tagged();
    volume.read_tags = false;
    const auto r = stamp_read_of(volume, f.path);
    REQUIRE(r.kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(r.tag == yuzu::agent::WalkTagKind::none);
    CHECK(r.lead.empty());
}

TEST_CASE("walk read: a file with no attribute is absent", "[walk_read][win_file_ea][agent]") {
    TagFixture f;
    const auto r = stamp_read_of(reading(f, f.key), f.path);
    REQUIRE(r.kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(r.tag == yuzu::agent::WalkTagKind::absent);
    CHECK(r.lead.empty());
}

TEST_CASE("walk read: a copied, damaged or foreign tag is a mismatch and never a lead", "[walk_read][win_file_ea][agent]") {
    TagFixture f;
    REQUIRE(yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s).tag == yuzu::agent::WalkTagKind::written);
    const std::string tag = read_tag_now(f.file).value;
    REQUIRE_FALSE(tag.empty());

    // the same tag on another file of the same bytes
    const auto other = f.file.parent_path() / "copy";
    std::ofstream(other, std::ios::binary) << "abc";
    set_tag_bytes(other, tag);
    const std::string other_path = yuzu::shared::fs_walk::walk_path_from_native(other.string());
    const auto copied = stamp_read_of(reading(f, f.key), other_path);
    REQUIRE(copied.kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(copied.tag == yuzu::agent::WalkTagKind::mismatch);
    CHECK(copied.lead.empty());

    // a flipped byte of the digest
    std::string flipped = tag;
    flipped[5] = static_cast<char>(flipped[5] ^ 0x01);
    set_tag_bytes(f.file, flipped);
    const auto damaged = stamp_read_of(reading(f, f.key), f.path);
    CHECK(damaged.tag == yuzu::agent::WalkTagKind::mismatch);
    CHECK(damaged.lead.empty());

    // a tag sealed under another key: the file is tagged afresh under the first key, and read under a second
    set_tag_bytes(f.file, tag);
    yuzu::test::TempDir other_dir{"yuzu_test_walk_tag_other_key_"};
    std::filesystem::create_directories(other_dir.path);
    const auto second = yuzu::agent::open_walk_tag_key(other_dir.path, nullptr, 30s);
    REQUIRE(second.key);
    const auto foreign = stamp_read_of(reading(f, second.key), f.path);
    CHECK(foreign.tag == yuzu::agent::WalkTagKind::mismatch);
    CHECK(foreign.lead.empty());
}
#endif

#if defined(__APPLE__)
TEST_CASE("walk read: nothing is opened or read when cloud files cannot be kept unmaterialised", "[walk_read][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_dataless_"};
    std::filesystem::create_directories(tmp.path);
    const auto dir = std::filesystem::canonical(tmp.path);
    std::ofstream(dir / "a", std::ios::binary) << "abc";
    static std::atomic<int> reads;
    reads = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++reads; });
    yuzu::agent::detail::set_walk_dataless_failure_for_test(true);
    const yuzu::test::ScopeExit restore{[] {
        yuzu::agent::detail::set_walk_dataless_failure_for_test(false);
        yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr);
    }};
    const yuzu::agent::WalkVolume volume{dir.string(), {}, "apfs"};
    const auto page = yuzu::agent::read_walk_page(volume, dir.string(), {}, 10, nullptr, 30s);
    CHECK(page.status == yuzu::agent::BoundedStatus::Rejected);
    CHECK(page.list.entries.empty());
    CHECK(yuzu::agent::read_walk_stamp(volume, dir.string(), "a", nullptr, 30s).status ==
          yuzu::agent::BoundedStatus::Rejected);
    CHECK(yuzu::agent::hash_walk_file(volume, (dir / "a").string(), {}, nullptr, 30s).status ==
          yuzu::agent::BoundedStatus::Rejected);
    CHECK(reads.load() == 0);
    CHECK_FALSE(yuzu::agent::walk_thread_scope());
}
#endif

#if defined(__APPLE__)
TEST_CASE("walk read: a dataless file is a placeholder when stamped and is never read", "[walk_read][agent]") {
    yuzu::test::TempDir tmp{"yuzu_test_walk_dataless_file_"};
    std::filesystem::create_directories(tmp.path);
    const auto dir = std::filesystem::canonical(tmp.path);
    std::ofstream(dir / "a", std::ios::binary) << "abc";
    static std::atomic<int> reads;
    reads = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++reads; });
    yuzu::agent::detail::set_walk_dataless_file_for_test(true);
    const yuzu::test::ScopeExit restore{[] {
        yuzu::agent::detail::set_walk_dataless_file_for_test(false);
        yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr);
    }};
    const yuzu::agent::WalkVolume volume{dir.string(), {}, "apfs"};
    const auto stamp = yuzu::agent::read_walk_stamp(volume, dir.string(), "a", nullptr, 30s);
    CHECK(stamp.status == yuzu::agent::BoundedStatus::Completed);
    CHECK(stamp.kind == yuzu::agent::WalkStampKind::placeholder);
    const auto hash = yuzu::agent::hash_walk_file(volume, (dir / "a").string(), {}, nullptr, 30s);
    CHECK(hash.status == yuzu::agent::BoundedStatus::Completed);
    CHECK(hash.kind == yuzu::agent::WalkHashKind::placeholder);
    CHECK(reads.load() == 0); // the read is what would download it
    // the same file, once it is not dataless, reads
    yuzu::agent::detail::set_walk_dataless_file_for_test(false);
    CHECK(yuzu::agent::read_walk_stamp(volume, dir.string(), "a", nullptr, 30s).kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(yuzu::agent::hash_walk_file(volume, (dir / "a").string(), {}, nullptr, 30s).kind == yuzu::agent::WalkHashKind::ok);
}
#endif

TEST_CASE("walk read: a stalled worker holds neither the caller nor the next call once the stop flag is set",
          "[walk_read][bounded_os_call][agent]") {
    std::promise<void> release;
    stall() = release.get_future().share();
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] { stall().wait(); });
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_read_hook_for_test(nullptr); }};
    const auto stop = std::make_shared<std::atomic<bool>>(true);
    const yuzu::agent::WalkVolume volume{};

    yuzu::test::must_return_within(60s, "a stamp stalled on its worker", [&] {
        const auto first = yuzu::agent::read_walk_stamp(volume, "/", "x", stop, 10min);
        CHECK(first.status == yuzu::agent::BoundedStatus::TimedOut);
        const auto next = yuzu::agent::read_walk_stamp(volume, "/", "x", stop, 10min);
        CHECK(next.status == yuzu::agent::BoundedStatus::Abandoned);
    });

    release.set_value();
    REQUIRE(yuzu::test::spin_until([&] {
        return yuzu::agent::read_walk_stamp(volume, "/", "x", nullptr, 10s).status ==
               yuzu::agent::BoundedStatus::Completed;
    }));
}

#if defined(__APPLE__)

namespace {

namespace mtag = yuzu::agent::mac_tag;
using yuzu::agent::WalkHashKind;
using yuzu::agent::WalkTagKind;

constexpr const char* kSha256OfAbc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

std::atomic<int> g_mac_reads;
std::atomic<int> g_mac_phases;
const std::filesystem::path* g_mac_file = nullptr;
std::shared_ptr<std::atomic<bool>> g_mac_stop;

/// One file of "abc" on the temp volume, and a tag key made in a directory beside it. The real cases SKIP,
/// naming the filesystem, when the temp directory is not APFS: no case requires a volume.
struct MacTagFixture {
    yuzu::test::TempDir tmp{"yuzu_test_walk_mac_tag_"};
    std::filesystem::path dir;
    std::filesystem::path file;
    std::string path;
    yuzu::agent::WalkVolume volume;
    std::shared_ptr<const yuzu::agent::TagKey> key;
    std::string fs;

    MacTagFixture() {
        std::filesystem::create_directories(tmp.path / "data");
        std::filesystem::create_directories(tmp.path / "key");
        dir = std::filesystem::canonical(tmp.path / "data");
        file = dir / "a";
        std::ofstream(file, std::ios::binary) << "abc";
        path = file.string();
        volume = yuzu::agent::WalkVolume{dir.string(), {}, "apfs"};
        struct statfs sf {};
        if (::statfs(dir.c_str(), &sf) == 0)
            fs = sf.f_fstypename;
        auto opened = yuzu::agent::TagKey::open_or_create(tmp.path / "key");
        if (opened.key)
            key = std::make_shared<const yuzu::agent::TagKey>(std::move(*opened.key));
    }
    [[nodiscard]] bool usable() const { return fs == "apfs" && key != nullptr; }
    [[nodiscard]] yuzu::agent::WalkVolume tagged() const {
        auto v = volume;
        v.tag_key = key;
        v.read_tags = true;
        return v;
    }
    [[nodiscard]] yuzu::agent::WalkStampRead stamp() const {
        return yuzu::agent::read_walk_stamp(tagged(), dir.string(), "a", nullptr, 30s);
    }
    /// The bytes of the file's tag attribute, empty when it has none.
    [[nodiscard]] std::string attribute() const {
        std::array<char, 256> buf{};
        const auto n = ::getxattr(path.c_str(), mtag::kMacFileTagName.data(), buf.data(), buf.size(), 0, 0);
        return n < 0 ? std::string{} : std::string(buf.data(), static_cast<std::size_t>(n));
    }
};

#define YUZU_MAC_TAG_FIXTURE(f)                                                                      \
    MacTagFixture f;                                                                                 \
    if (!f.usable())                                                                                 \
        SKIP("the temp directory is on " + f.fs + (f.key ? "" : " and no tag key opened") +          \
             ", so no tag is written here")

/// The reads one hash of this file makes with no key: what a pass over its bytes costs.
int mac_reads_of_one_pass(const MacTagFixture& f) {
    g_mac_reads = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++g_mac_reads; });
    const auto r = yuzu::agent::hash_walk_file(f.volume, f.path, {}, nullptr, 30s);
    yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr);
    REQUIRE(r.kind == WalkHashKind::ok);
    return g_mac_reads.load();
}

} // namespace

TEST_CASE("walk read (macOS): a first hash writes the tag, its stamp equals a fresh stamp, and a second hash, the "
          "retry after a set whose answer was lost, answers kept with the same stamp",
          "[walk_read][mac_file_tag][agent]") {
    YUZU_MAC_TAG_FIXTURE(f);
    const int pass = mac_reads_of_one_pass(f);
    REQUIRE(pass > 0);

    g_mac_reads = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++g_mac_reads; });
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr); }};
    const auto first = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    REQUIRE(first.kind == WalkHashKind::ok);
    CHECK(first.tag == WalkTagKind::written);
    CHECK(first.hex == kSha256OfAbc);
    CHECK(g_mac_reads.load() == 2 * pass); // the bytes were read in two passes
    CHECK(f.attribute().size() == yuzu::shared::file_tag::kTagBytes);

    // the stored stamp is the file's stamp now, change time included, and its device number is the one fstat reports
    const auto fresh = f.stamp();
    REQUIRE(fresh.kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(first.before == fresh.stamp);
    CHECK(first.after == fresh.stamp);
    struct stat st {};
    REQUIRE(::stat(f.path.c_str(), &st) == 0);
    CHECK(first.after.dev == static_cast<std::uint64_t>(static_cast<std::make_unsigned_t<decltype(st.st_dev)>>(st.st_dev)));

    // the second hash finds the stored bytes equal and sets nothing: one pass, the same stamp
    g_mac_reads = 0;
    const auto second = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    REQUIRE(second.kind == WalkHashKind::ok);
    CHECK(second.tag == WalkTagKind::kept);
    CHECK(g_mac_reads.load() == pass);
    CHECK(second.before == first.after);
    CHECK(second.after == first.after);
}

TEST_CASE("walk read (macOS): a hash with no key leaves the file with no attribute", "[walk_read][mac_file_tag][agent]") {
    YUZU_MAC_TAG_FIXTURE(f);
    const auto r = yuzu::agent::hash_walk_file(f.volume, f.path, {}, nullptr, 30s);
    REQUIRE(r.kind == WalkHashKind::ok);
    CHECK(r.tag == WalkTagKind::none);
    CHECK(f.attribute().empty());
}

TEST_CASE("walk read (macOS): a file moved before the write answers changed and keeps no digest",
          "[walk_read][mac_file_tag][agent]") {
    using yuzu::agent::detail::WalkTagPhase;
    YUZU_MAC_TAG_FIXTURE(f);
    g_mac_file = &f.file;
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr); }};

    // bytes appended before the write: the stamp the hash returned is not the file's
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](WalkTagPhase phase) {
        if (phase == WalkTagPhase::before_write)
            std::ofstream(*g_mac_file, std::ios::binary | std::ios::app) << "more";
    });
    const auto appended = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    CHECK(appended.kind == WalkHashKind::changed);
    CHECK(appended.tag == WalkTagKind::changed);
    CHECK(appended.hex.empty());
    CHECK(f.attribute().empty());

    // the modification time moved forward before the write, with the size unchanged
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](WalkTagPhase phase) {
        if (phase != WalkTagPhase::before_write)
            return;
        struct stat st {};
        REQUIRE(::stat(g_mac_file->c_str(), &st) == 0);
        struct timespec when[2] = {{0, UTIME_OMIT}, st.st_mtimespec};
        when[1].tv_sec += 10;
        REQUIRE(::utimensat(AT_FDCWD, g_mac_file->c_str(), when, 0) == 0);
    });
    const auto touched = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    CHECK(touched.kind == WalkHashKind::changed);
    CHECK(touched.tag == WalkTagKind::changed);
    CHECK(touched.hex.empty());
    CHECK(f.attribute().empty());
}

TEST_CASE("walk read (macOS): bytes appended between the write and the confirming hash answer changed",
          "[walk_read][mac_file_tag][agent]") {
    using yuzu::agent::detail::WalkTagPhase;
    YUZU_MAC_TAG_FIXTURE(f);
    g_mac_file = &f.file;
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](WalkTagPhase phase) {
        if (phase == WalkTagPhase::before_confirm)
            std::ofstream(*g_mac_file, std::ios::binary | std::ios::app) << "more";
    });
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr); }};
    const auto r = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    CHECK(r.kind == WalkHashKind::changed);
    CHECK(r.tag == WalkTagKind::changed);
    CHECK(r.hex.empty());
    CHECK(r.after == yuzu::shared::fs_read::FileStamp{}); // no stamp stands beside a digest that was dropped
}

TEST_CASE("walk read (macOS): a stop flag before the write leaves no attribute, and before the confirming hash "
          "drops the digest and keeps the tag",
          "[walk_read][mac_file_tag][agent]") {
    using yuzu::agent::detail::WalkTagPhase;
    YUZU_MAC_TAG_FIXTURE(f);
    const int pass = mac_reads_of_one_pass(f);
    const yuzu::test::ScopeExit unhook{[] {
        yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr);
        yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr);
    }};

    g_mac_stop = std::make_shared<std::atomic<bool>>(false);
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](WalkTagPhase phase) {
        if (phase == WalkTagPhase::before_write)
            *g_mac_stop = true;
    });
    const auto before_write = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, g_mac_stop, 30s);
    CHECK(before_write.kind == WalkHashKind::interrupted);
    CHECK(before_write.tag == WalkTagKind::interrupted);
    CHECK(before_write.hex.empty());
    CHECK(f.attribute().empty());

    g_mac_stop = std::make_shared<std::atomic<bool>>(false);
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](WalkTagPhase phase) {
        if (phase == WalkTagPhase::before_confirm)
            *g_mac_stop = true;
    });
    const auto before_confirm = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, g_mac_stop, 30s);
    CHECK(before_confirm.kind == WalkHashKind::interrupted);
    CHECK(before_confirm.tag == WalkTagKind::interrupted);
    CHECK(before_confirm.hex.empty());
    CHECK(f.attribute().size() == yuzu::shared::file_tag::kTagBytes); // the set landed

    // the next hash finds the stored bytes equal, sets nothing, and reads one pass
    yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr);
    g_mac_reads = 0;
    yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++g_mac_reads; });
    const auto next = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    REQUIRE(next.kind == WalkHashKind::ok);
    CHECK(next.tag == WalkTagKind::kept);
    CHECK(g_mac_reads.load() == pass);
}

TEST_CASE("walk read (macOS): an immutable file answers access_denied and its digest stands",
          "[walk_read][mac_file_tag][agent]") {
    YUZU_MAC_TAG_FIXTURE(f);
    REQUIRE(::chflags(f.path.c_str(), UF_IMMUTABLE) == 0);
    const yuzu::test::ScopeExit clear{[&f] { (void)::chflags(f.path.c_str(), 0); }};
    const auto r = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    REQUIRE(r.kind == WalkHashKind::ok);
    CHECK(r.tag == WalkTagKind::access_denied);
    CHECK(r.hex == kSha256OfAbc);
    CHECK(r.before == r.after); // the hash's own stamp: nothing was set
    CHECK(f.attribute().empty());
}

TEST_CASE("walk read (macOS): a dataless file answers placeholder with no tag phase", "[walk_read][mac_file_tag][agent]") {
    YUZU_MAC_TAG_FIXTURE(f);
    g_mac_phases = 0;
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](yuzu::agent::detail::WalkTagPhase) { ++g_mac_phases; });
    yuzu::agent::detail::set_walk_dataless_file_for_test(true);
    const yuzu::test::ScopeExit restore{[] {
        yuzu::agent::detail::set_walk_dataless_file_for_test(false);
        yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr);
    }};
    const auto r = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    CHECK(r.kind == WalkHashKind::placeholder);
    CHECK(r.tag == WalkTagKind::none);
    CHECK(g_mac_phases.load() == 0);
    CHECK(f.attribute().empty());
}

TEST_CASE("walk read (macOS): a stamp gives the lead the hash wrote, and its stamp equals a plain stamp of the file",
          "[walk_read][mac_file_tag][agent]") {
    YUZU_MAC_TAG_FIXTURE(f);
    const auto hashed = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    REQUIRE(hashed.tag == WalkTagKind::written);
    const auto r = f.stamp();
    REQUIRE(r.kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(r.tag == WalkTagKind::lead);
    CHECK(r.lead == hashed.hex);
    CHECK(r.lead == kSha256OfAbc);
    // the answer's stamp is the held stamp, device number as the OS reports it: a stamp read with no key says the same
    const auto plain = yuzu::agent::read_walk_stamp(f.volume, f.dir.string(), "a", nullptr, 30s);
    REQUIRE(plain.kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(plain.tag == WalkTagKind::none);
    CHECK(r.stamp == plain.stamp);
    CHECK(r.stamp == hashed.after);
}

TEST_CASE("walk read (macOS): a file with no attribute is absent, and a stamp with reads off makes no tag call",
          "[walk_read][mac_file_tag][agent]") {
    YUZU_MAC_TAG_FIXTURE(f);
    const auto absent = f.stamp();
    REQUIRE(absent.kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(absent.tag == WalkTagKind::absent);
    CHECK(absent.lead.empty());

    REQUIRE(yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s).tag == WalkTagKind::written);
    auto off = f.tagged();
    off.read_tags = false;
    const auto r = yuzu::agent::read_walk_stamp(off, f.dir.string(), "a", nullptr, 30s);
    REQUIRE(r.kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(r.tag == WalkTagKind::none);
    CHECK(r.lead.empty());
}

TEST_CASE("walk read (macOS): tag bytes copied onto another file, or made under another key, are a mismatch and "
          "never a lead",
          "[walk_read][mac_file_tag][agent]") {
    YUZU_MAC_TAG_FIXTURE(f);
    REQUIRE(yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s).tag == WalkTagKind::written);
    const std::string tag = f.attribute();
    REQUIRE(tag.size() == yuzu::shared::file_tag::kTagBytes);

    // the same tag on another file of the same bytes: another file id
    const auto other = f.dir / "copy";
    std::ofstream(other, std::ios::binary) << "abc";
    REQUIRE(::setxattr(other.c_str(), mtag::kMacFileTagName.data(), tag.data(), tag.size(), 0, 0) == 0);
    const auto copied = yuzu::agent::read_walk_stamp(f.tagged(), f.dir.string(), "copy", nullptr, 30s);
    REQUIRE(copied.kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(copied.tag == WalkTagKind::mismatch);
    CHECK(copied.lead.empty());

    // a flipped byte of the digest
    std::string flipped = tag;
    flipped[5] = static_cast<char>(flipped[5] ^ 0x01);
    REQUIRE(::setxattr(f.path.c_str(), mtag::kMacFileTagName.data(), flipped.data(), flipped.size(), 0, 0) == 0);
    CHECK(f.stamp().tag == WalkTagKind::mismatch);
    REQUIRE(::setxattr(f.path.c_str(), mtag::kMacFileTagName.data(), tag.data(), tag.size(), 0, 0) == 0);
    CHECK(f.stamp().tag == WalkTagKind::lead); // the genuine bytes put back read as a lead again

    // read under a second key
    std::filesystem::create_directories(f.tmp.path / "key2");
    auto second = yuzu::agent::TagKey::open_or_create(f.tmp.path / "key2");
    REQUIRE(second.key.has_value());
    auto other_key = f.tagged();
    other_key.tag_key = std::make_shared<const yuzu::agent::TagKey>(std::move(*second.key));
    const auto foreign = yuzu::agent::read_walk_stamp(other_key, f.dir.string(), "a", nullptr, 30s);
    CHECK(foreign.tag == WalkTagKind::mismatch);
    CHECK(foreign.lead.empty());
}

TEST_CASE("walk read (macOS): a hard link to a tagged file gives the same lead", "[walk_read][mac_file_tag][agent]") {
    YUZU_MAC_TAG_FIXTURE(f);
    const auto hashed = yuzu::agent::hash_walk_file(f.tagged(), f.path, {}, nullptr, 30s);
    REQUIRE(hashed.tag == WalkTagKind::written);
    if (::link(f.path.c_str(), (f.dir / "linked").c_str()) != 0)
        SKIP("hard links are unavailable on this volume");
    // the attribute belongs to the file, not to a name: the tag binds the file id and is a lead under both
    const auto linked = yuzu::agent::read_walk_stamp(f.tagged(), f.dir.string(), "linked", nullptr, 30s);
    REQUIRE(linked.kind == yuzu::agent::WalkStampKind::stamped);
    CHECK(linked.tag == WalkTagKind::lead);
    CHECK(linked.lead == hashed.hex);
    CHECK(f.stamp().lead == hashed.hex);
}

#endif // __APPLE__
