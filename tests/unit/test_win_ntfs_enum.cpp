/**
 * test_win_ntfs_enum.cpp -- yuzu::agent::win::read_ntfs_volume, read_usn_enum_page and
 * read_file_names_by_id (agent-core), and the portable per-id loop of the names call.
 *
 * The injected-reader cases run on every OS and share the production process-wide slots, so each
 * one that blocks a reader opens its gate with a ScopeExit and waits for the slot to recover.
 * Ordering comes from promises; anything an abandonable reader touches is captured BY VALUE.
 * The names loop is tested directly: its completeness contract (one entry per id, in order, the
 * unattempted codes, `processed`) must hold on every OS, with fake stop and resolve callables.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock, thread creation and, on Windows, the
 * OS): the deadline on a detached worker is the property under test (one 200 ms wait per
 * function). The real-API cases are the only check that the shipped readers answer at all and
 * that the FILE_LINKS_INFORMATION layout the decoder reads is the one NTFS writes; they accept
 * win_error 5 where a volume device open is involved (it needs an administrator), and the names
 * case opens no volume device.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/win_ntfs_enum.hpp>

#include "test_helpers.hpp"
#include "win_ntfs_names_loop.hpp" // agents/core/src

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <filesystem>
#include <fstream>
#include <set>
#endif

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::FileNameEntry;
using yuzu::agent::win::FileNames;
using yuzu::agent::win::NtfsFileId;
using yuzu::agent::win::NtfsVolume;
using yuzu::agent::win::UsnEnumPage;
namespace win = yuzu::agent::win;

namespace {

constexpr const char* kVolume = "C:";

/// Runs `invoke(deadline, body)` (a _for_test seam whose injected reader calls `body` and returns
/// an empty result) through the whole stall: the first call times out while its reader is blocked,
/// the next is Abandoned without starting a reader, then the slot recovers once the reader is
/// released. Returns the first (timed-out) result.
template <typename Result, typename Invoke> Result stall_then_recover(Invoke invoke) {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged: it holds the process-wide slot.
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const std::function<void()> stalled = [opened = gate.get_future().share(), entered, calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
    };

    Result first = invoke(200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const Result second = invoke(5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([&] {
        return invoke(5000ms, [] {}).status == BoundedStatus::Completed;
    }));
    return first;
}

} // namespace

TEST_CASE("the _for_test seams pass the request and the injected result through",
          "[bounded_os_call][agent]") {
    SECTION("read_ntfs_volume") {
        const auto r = win::read_ntfs_volume_for_test(
            "Volume{01234567-89ab-cdef-0123-456789abcdef}", 5000ms, [](const std::string& volume) {
                NtfsVolume out;
                out.ntfs = true;
                out.volume_serial = volume.size();
                out.bytes_per_file_record = 1024;
                out.journal_active = true;
                out.journal_id = 99;
                out.seek_penalty = 1;
                out.bus_type = 17;
                return out;
            });
        REQUIRE(r.status == BoundedStatus::Completed);
        CHECK(r.win_error == 0);
        CHECK(r.ntfs);
        CHECK(r.volume_serial == 44);
        CHECK(r.bytes_per_file_record == 1024);
        CHECK(r.journal_active);
        CHECK(r.journal_id == 99);
        CHECK(r.seek_penalty == 1);
        CHECK(r.bus_type == 17);
    }
    SECTION("read_usn_enum_page") {
        const auto r = win::read_usn_enum_page_for_test(
            "D:", 77, 5000ms, [](const std::string& volume, std::uint64_t start) {
                UsnEnumPage out;
                out.win_error = 38;
                out.end = true;
                out.next_frn = start + volume.size();
                out.parse_error = yuzu::shared::ntfs::UsnParseError::truncated;
                return out;
            });
        REQUIRE(r.status == BoundedStatus::Completed);
        CHECK(r.win_error == 38);
        CHECK(r.end);
        CHECK(r.next_frn == 79);
        REQUIRE(r.parse_error.has_value());
        CHECK(*r.parse_error == yuzu::shared::ntfs::UsnParseError::truncated);
    }
    SECTION("read_file_names_by_id") {
        const std::vector<NtfsFileId> ids{{5, 0}, {6, 0}};
        const auto r = win::read_file_names_by_id_for_test(
            "C:", ids, 5000ms,
            [](const std::string& volume, const std::vector<NtfsFileId>& copied) {
                FileNames out;
                out.processed = static_cast<std::uint32_t>(copied.size());
                out.entries.resize(copied.size());
                for (std::size_t i = 0; i < copied.size(); ++i)
                    out.entries[i].paths.push_back(std::u16string(1, static_cast<char16_t>(volume[0])) +
                                                   std::u16string(1, static_cast<char16_t>(copied[i].lo)));
                return out;
            });
        REQUIRE(r.status == BoundedStatus::Completed);
        CHECK(r.processed == 2);
        REQUIRE(r.entries.size() == 2);
        CHECK(r.entries[0].paths.at(0) == u"C\x05");
        CHECK(r.entries[1].paths.at(0) == u"C\x06");
    }
}

TEST_CASE("a never-returning volume reader times out, then Abandoned, then recovers",
          "[bounded_os_call][agent]") {
    stall_then_recover<NtfsVolume>([](std::chrono::milliseconds deadline,
                                      const std::function<void()>& body) {
        return win::read_ntfs_volume_for_test(kVolume, deadline, [body](const std::string&) {
            body();
            return NtfsVolume{};
        });
    });
}

TEST_CASE("a never-returning enumeration reader times out, then Abandoned, then recovers",
          "[bounded_os_call][agent]") {
    const auto first = stall_then_recover<UsnEnumPage>(
        [](std::chrono::milliseconds deadline, const std::function<void()>& body) {
            return win::read_usn_enum_page_for_test(
                kVolume, 0, deadline, [body](const std::string&, std::uint64_t) {
                    body();
                    return UsnEnumPage{};
                });
        });
    CHECK(first.records.empty());
}

TEST_CASE("a never-returning names reader times out with no entries, then Abandoned, then recovers",
          "[bounded_os_call][agent]") {
    const auto first = stall_then_recover<FileNames>(
        [](std::chrono::milliseconds deadline, const std::function<void()>& body) {
            return win::read_file_names_by_id_for_test(
                kVolume, {{5, 0}, {6, 0}}, deadline,
                [body](const std::string&, const std::vector<NtfsFileId>&) {
                    body();
                    return FileNames{};
                });
        });
    // Not Completed: every id is unprocessed, and there is no entry to read as an answer.
    CHECK(first.entries.empty());
    CHECK(first.processed == 0);
}

TEST_CASE("an invalid volume name answers win_error 87 and the reader is never called",
          "[bounded_os_call][agent]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    for (const char* bad : {"", "C", "C:\\", "\\\\.\\C:", "\\\\server\\share", "Volume{nope}"}) {
        INFO("name: " << bad);
        const auto volume = win::read_ntfs_volume_for_test(bad, 5000ms, [calls](const std::string&) {
            ++*calls;
            return NtfsVolume{};
        });
        CHECK(volume.status == BoundedStatus::Completed);
        CHECK(volume.win_error == 87);
        CHECK_FALSE(volume.ntfs);

        const auto page = win::read_usn_enum_page_for_test(
            bad, 0, 5000ms, [calls](const std::string&, std::uint64_t) {
                ++*calls;
                return UsnEnumPage{};
            });
        CHECK(page.status == BoundedStatus::Completed);
        CHECK(page.win_error == 87);
        CHECK(page.records.empty());

        const auto names = win::read_file_names_by_id_for_test(
            bad, {{5, 0}, {6, 0}, {7, 0}}, 5000ms,
            [calls](const std::string&, const std::vector<NtfsFileId>&) {
                ++*calls;
                return FileNames{};
            });
        // A whole-call failure still answers one entry per id, each carrying the code.
        CHECK(names.status == BoundedStatus::Completed);
        CHECK(names.win_error == 87);
        CHECK(names.processed == 0);
        REQUIRE(names.entries.size() == 3);
        for (const auto& entry : names.entries) {
            CHECK(entry.win_error == 87);
            CHECK(entry.paths.empty());
        }
        // The real functions refuse the same names before any call.
        CHECK(win::read_ntfs_volume(bad, 5000ms).win_error == 87);
        CHECK(win::read_usn_enum_page(bad, 0, 5000ms).win_error == 87);
    }
    CHECK(calls->load() == 0);
}

TEST_CASE("more than kMaxFileNameIds ids is refused with win_error 87 and no call",
          "[bounded_os_call][agent]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    const std::vector<NtfsFileId> ids(win::kMaxFileNameIds + 1, NtfsFileId{5, 0});
    const auto r = win::read_file_names_by_id_for_test(
        kVolume, ids, 5000ms, [calls](const std::string&, const std::vector<NtfsFileId>&) {
            ++*calls;
            return FileNames{};
        });
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.win_error == 87);
    CHECK(r.entries.size() == ids.size());
    CHECK(calls->load() == 0);
}

// ---- the names loop (portable) -------------------------------------------------------------

namespace {

/// An entry for `id` that carries one path of `units` UTF-16 units, the first of them its id.
FileNameEntry entry_for(const NtfsFileId& id, std::size_t units = 1) {
    FileNameEntry e;
    std::u16string path(units, u'x');
    path[0] = static_cast<char16_t>(id.lo);
    e.paths.push_back(std::move(path));
    return e;
}

std::vector<NtfsFileId> ids_of(std::uint64_t count) {
    std::vector<NtfsFileId> ids;
    for (std::uint64_t i = 1; i <= count; ++i)
        ids.push_back({i, 0});
    return ids;
}

constexpr std::size_t kNoCap = 1u << 30;

} // namespace

TEST_CASE("names loop: every id resolved gives one entry per id in input order",
          "[bounded_os_call][agent]") {
    const auto ids = ids_of(4);
    const auto r = win::detail::resolve_names(
        ids, [] { return false; }, [](const NtfsFileId& id) { return entry_for(id); }, kNoCap);
    CHECK(r.processed == 4);
    REQUIRE(r.entries.size() == 4);
    for (std::size_t i = 0; i < 4; ++i) {
        CHECK(r.entries[i].win_error == 0);
        REQUIRE(r.entries[i].paths.size() == 1);
        CHECK(r.entries[i].paths[0][0] == static_cast<char16_t>(i + 1));
    }
}

TEST_CASE("names loop: a failing id keeps its own win_error and the ids after it are resolved",
          "[bounded_os_call][agent]") {
    const auto ids = ids_of(3);
    const auto r = win::detail::resolve_names(
        ids, [] { return false; },
        [](const NtfsFileId& id) {
            if (id.lo != 2)
                return entry_for(id);
            FileNameEntry failed;
            failed.win_error = 5;
            return failed;
        },
        kNoCap);
    CHECK(r.processed == 3);
    REQUIRE(r.entries.size() == 3);
    CHECK(r.entries[0].win_error == 0);
    CHECK(r.entries[1].win_error == 5);
    CHECK(r.entries[1].paths.empty());
    CHECK(r.entries[2].win_error == 0);
    CHECK(r.entries[2].paths.size() == 1);
}

TEST_CASE("names loop: stop_now turning true after k ids leaves n-k unattempted with 1460",
          "[bounded_os_call][agent]") {
    const auto ids = ids_of(5);
    std::size_t asked = 0;
    const auto r = win::detail::resolve_names(
        ids, [&asked] { return asked++ >= 2; }, [](const NtfsFileId& id) { return entry_for(id); },
        kNoCap);
    CHECK(r.processed == 2);
    REQUIRE(r.entries.size() == 5);
    for (std::size_t i = 0; i < 2; ++i)
        CHECK(r.entries[i].paths.size() == 1);
    for (std::size_t i = 2; i < 5; ++i) {
        CHECK(r.entries[i].win_error == 1460);
        CHECK(r.entries[i].paths.empty());
    }
    CHECK(asked == 3); // asked before each attempted id and once more, then never again
}

TEST_CASE("names loop: the size cap reached after k ids leaves n-k unattempted with 234",
          "[bounded_os_call][agent]") {
    const auto ids = ids_of(6);
    // 10 units = 20 bytes per entry against a 50-byte cap: the third entry takes the total to 60.
    const auto r = win::detail::resolve_names(
        ids, [] { return false; }, [](const NtfsFileId& id) { return entry_for(id, 10); }, 50);
    CHECK(r.processed == 3);
    REQUIRE(r.entries.size() == 6);
    for (std::size_t i = 0; i < 3; ++i)
        CHECK(r.entries[i].paths.size() == 1);
    for (std::size_t i = 3; i < 6; ++i) {
        CHECK(r.entries[i].win_error == 234);
        CHECK(r.entries[i].paths.empty());
    }
}

TEST_CASE("names loop: stop_now true before the first id leaves every id unattempted",
          "[bounded_os_call][agent]") {
    const auto ids = ids_of(3);
    int resolved = 0;
    const auto r = win::detail::resolve_names(
        ids, [] { return true; },
        [&resolved](const NtfsFileId& id) {
            ++resolved;
            return entry_for(id);
        },
        kNoCap);
    CHECK(resolved == 0);
    CHECK(r.processed == 0);
    REQUIRE(r.entries.size() == 3);
    for (const auto& entry : r.entries) {
        CHECK(entry.win_error == 1460);
        CHECK(entry.paths.empty());
    }
}

TEST_CASE("names loop: an empty id list gives no entries", "[bounded_os_call][agent]") {
    const auto r = win::detail::resolve_names(
        std::vector<NtfsFileId>{}, [] { return false; },
        [](const NtfsFileId& id) { return entry_for(id); }, kNoCap);
    CHECK(r.processed == 0);
    CHECK(r.entries.empty());
}

// ---- this OS's answer ----------------------------------------------------------------------

#ifndef _WIN32

TEST_CASE("non-Windows: each function completes with win_error 120", "[bounded_os_call][agent]") {
    const auto volume = win::read_ntfs_volume(kVolume, win::kNtfsVolumeDeadline);
    REQUIRE(volume.status == BoundedStatus::Completed);
    CHECK(volume.win_error == 120);
    CHECK_FALSE(volume.ntfs);

    const auto page = win::read_usn_enum_page(kVolume, 0, win::kUsnEnumDeadline);
    REQUIRE(page.status == BoundedStatus::Completed);
    CHECK(page.win_error == 120);
    CHECK(page.records.empty());

    const auto names = win::read_file_names_by_id(kVolume, {{5, 0}, {6, 0}}, win::kFileNamesDeadline);
    REQUIRE(names.status == BoundedStatus::Completed);
    CHECK(names.win_error == 120);
    CHECK(names.processed == 0);
    REQUIRE(names.entries.size() == 2);
    for (const auto& entry : names.entries) {
        CHECK(entry.win_error == 120);
        CHECK(entry.paths.empty());
    }
}

#else

namespace {

std::string system_drive() {
    char dir[MAX_PATH] = {};
    REQUIRE(::GetWindowsDirectoryA(dir, MAX_PATH) >= 2);
    return std::string(dir, 2);
}

/// A scratch file with three hard links in a yuzu_test_ temp directory. `ready` is false where the
/// temp directory is not on a lettered NTFS volume (a UNC path, a FAT drive).
struct LinkedFile {
    yuzu::test::TempDir dir{"yuzu_test_ntfs_names_"};
    std::vector<std::string> names{"first.dat", "second.dat", "third.dat"};
    std::string volume;
    NtfsFileId id;
    bool ready = false;

    LinkedFile() {
        const std::string root = dir.path.root_name().string();
        if (root.size() != 2 || root[1] != ':')
            return;
        std::error_code ec;
        std::filesystem::create_directories(dir.path, ec);
        { std::ofstream(dir.path / names[0]) << "x"; }
        for (std::size_t i = 1; i < names.size() && !ec; ++i)
            std::filesystem::create_hard_link(dir.path / names[0], dir.path / names[i], ec);
        if (ec)
            return;
        const HANDLE h = ::CreateFileW((dir.path / names[0]).c_str(), FILE_READ_ATTRIBUTES,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                       nullptr, OPEN_EXISTING, 0, nullptr);
        REQUIRE(h != INVALID_HANDLE_VALUE);
        BY_HANDLE_FILE_INFORMATION info{};
        const BOOL ok = ::GetFileInformationByHandle(h, &info);
        ::CloseHandle(h);
        REQUIRE(ok);
        volume = root;
        id = {(std::uint64_t{info.nFileIndexHigh} << 32) | info.nFileIndexLow, 0};
        ready = true;
    }
};

std::set<std::string> leaf_names(const FileNameEntry& entry) {
    std::set<std::string> out;
    for (const std::u16string& path : entry.paths) {
        REQUIRE(!path.empty());
        CHECK(path.front() == u'\\'); // volume-relative
        const auto cut = path.rfind(u'\\');
        std::string leaf;
        for (std::size_t i = cut + 1; i < path.size(); ++i)
            leaf.push_back(static_cast<char>(path[i]));
        out.insert(leaf);
    }
    return out;
}

} // namespace

TEST_CASE("read_ntfs_volume of the system drive answers with this host's rights",
          "[bounded_os_call][agent]") {
    const auto r = win::read_ntfs_volume(system_drive(), win::kNtfsVolumeDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    // 5 is the volume device open refused to a caller that is not an administrator.
    CHECK((r.win_error == 5 || (r.ntfs && r.volume_serial != 0)));
}

TEST_CASE("read_usn_enum_page from FRN 0 answers with this host's rights",
          "[bounded_os_call][agent]") {
    const auto r = win::read_usn_enum_page(system_drive(), 0, win::kUsnEnumDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK((r.win_error == 5 || (!r.records.empty() && r.next_frn > 0)));
    CHECK_FALSE(r.parse_error.has_value());
}

TEST_CASE("read_file_names_by_id returns every hard link of a scratch file",
          "[bounded_os_call][agent]") {
    LinkedFile file;
    if (!file.ready) {
        WARN("the temp directory is not on a lettered NTFS volume; nothing to check");
        return;
    }
    const auto r = win::read_file_names_by_id(file.volume, {file.id}, win::kFileNamesDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.win_error == 0);
    CHECK(r.processed == 1);
    REQUIRE(r.entries.size() == 1);
    CHECK(r.entries[0].win_error == 0);
    CHECK_FALSE(r.entries[0].truncated);
    CHECK(leaf_names(r.entries[0]) == std::set<std::string>(file.names.begin(), file.names.end()));
}

TEST_CASE("read_file_names_by_id answers an id with a high half 87 and the ids beside it in order",
          "[bounded_os_call][agent]") {
    LinkedFile file;
    if (!file.ready) {
        WARN("the temp directory is not on a lettered NTFS volume; nothing to check");
        return;
    }
    const std::vector<NtfsFileId> ids{file.id, NtfsFileId{1, 1}, file.id};
    const auto r = win::read_file_names_by_id(file.volume, ids, win::kFileNamesDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.processed == 3);
    REQUIRE(r.entries.size() == 3);
    CHECK(r.entries[0].win_error == 0);
    CHECK(r.entries[0].paths.size() == 3);
    CHECK(r.entries[1].win_error == 87);
    CHECK(r.entries[1].paths.empty());
    CHECK(r.entries[2].win_error == 0);
    CHECK(r.entries[2].paths.size() == 3);
}

#endif
