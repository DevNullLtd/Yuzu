/**
 * test_win_ntfs_enum.cpp -- yuzu::agent::win::read_ntfs_volume, read_usn_enum_page,
 * read_file_names_by_id and the change-journal reads (agent-core), and the portable per-id loop of
 * the names call. The journal seams inject the OS call, so its rules run on every OS.
 *
 * The injected-reader cases run on every OS and share the production process-wide slots, so each
 * one that blocks a reader opens its gate with a ScopeExit and waits for the slot to recover.
 * Ordering comes from promises; anything an abandonable reader touches is captured BY VALUE.
 * The names loop and the link-path join are tested directly: the completeness contract (one entry
 * per id, in order, the unattempted codes, `processed`, the first id and the first link always
 * attempted) must hold on every OS, with fake stop and resolve callables.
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

#include <bounded_wait.hpp> // time_budget_spent (agents/shared)
#include "test_helpers.hpp"
#include "win_ntfs_names_loop.hpp" // agents/core/src

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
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
#include <string_view>
#include <utility>

#include "guard_win_handle.hpp" // agents/core/src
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
                out.seek_penalty = win::SeekPenalty::none;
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
        CHECK(r.seek_penalty == win::SeekPenalty::none);
        CHECK(r.bus_type == 17);
    }
    SECTION("read_usn_enum_page") {
        const auto r = win::read_usn_enum_page_for_test(
            "D:", 77, 5000ms, [](const std::string& volume, std::uint64_t start) {
                UsnEnumPage out;
                out.win_error = 38;
                out.end = true;
                out.volume_serial = 0x1234'5678'9abc'def0 + volume.size();
                out.next_frn = start + volume.size();
                out.parse_error = yuzu::shared::ntfs::UsnParseError::truncated;
                return out;
            });
        REQUIRE(r.status == BoundedStatus::Completed);
        CHECK(r.win_error == 38);
        CHECK(r.end);
        CHECK(r.volume_serial == 0x1234'5678'9abc'def2); // the base plus "D:".size()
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
                out.volume_serial = 0x0fed'cba9'8765'4321;
                out.entries.resize(copied.size());
                for (std::size_t i = 0; i < copied.size(); ++i)
                    out.entries[i].paths.push_back(std::u16string(1, static_cast<char16_t>(volume[0])) +
                                                   std::u16string(1, static_cast<char16_t>(copied[i].lo)));
                return out;
            });
        REQUIRE(r.status == BoundedStatus::Completed);
        CHECK(r.processed == 2);
        CHECK(r.volume_serial == 0x0fed'cba9'8765'4321);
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
    CHECK(r.processed == 0);
    REQUIRE(r.entries.size() == ids.size());
    for (const FileNameEntry& entry : r.entries) {
        CHECK(entry.win_error == 87);
        CHECK(entry.paths.empty());
    }
    CHECK(calls->load() == 0);
}

TEST_CASE("exactly kMaxFileNameIds ids is accepted and reaches the reader once",
          "[bounded_os_call][agent]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    const std::vector<NtfsFileId> ids(win::kMaxFileNameIds, NtfsFileId{5, 0});
    const auto r = win::read_file_names_by_id_for_test(
        kVolume, ids, 5000ms, [calls](const std::string&, const std::vector<NtfsFileId>& copied) {
            ++*calls;
            FileNames out;
            out.processed = static_cast<std::uint32_t>(copied.size());
            out.entries.resize(copied.size());
            return out;
        });
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.win_error == 0);
    CHECK(r.processed == win::kMaxFileNameIds);
    CHECK(r.entries.size() == win::kMaxFileNameIds);
    CHECK(calls->load() == 1);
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
    // The first id is attempted without asking, so the first answer comes before the second id and
    // the second answer, true, before the third: two ids are attempted.
    const auto r = win::detail::resolve_names(
        ids, [&asked] { return asked++ >= 1; }, [](const NtfsFileId& id) { return entry_for(id); },
        kNoCap);
    CHECK(r.processed == 2);
    REQUIRE(r.entries.size() == 5);
    for (std::size_t i = 0; i < 2; ++i)
        CHECK(r.entries[i].paths.size() == 1);
    for (std::size_t i = 2; i < 5; ++i) {
        CHECK(r.entries[i].win_error == 1460);
        CHECK(r.entries[i].paths.empty());
    }
    CHECK(asked == 2); // before each id after the first, until it said stop, then never again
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

TEST_CASE("names loop: the first id is attempted even when stop_now is already true",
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
    // A Completed answer to a non-empty batch has processed >= 1, so a retry makes progress.
    CHECK(resolved == 1);
    CHECK(r.processed == 1);
    REQUIRE(r.entries.size() == 3);
    CHECK(r.entries[0].win_error == 0);
    CHECK(r.entries[0].paths.size() == 1);
    for (std::size_t i = 1; i < 3; ++i) {
        CHECK(r.entries[i].win_error == 1460);
        CHECK(r.entries[i].paths.empty());
    }
}

TEST_CASE("names loop: a 1 ms deadline still attempts the first id", "[bounded_os_call][agent]") {
    // The old budget was deadline * 3 / 4 in integer milliseconds: 0 for 1 ms, spent before the
    // first id on every retry.
    const auto started = std::chrono::steady_clock::now();
    CHECK_FALSE(yuzu::shared::time_budget_spent(started, 1ms, started));
    const auto r = win::detail::resolve_names(
        ids_of(2), [&] { return yuzu::shared::time_budget_spent(started, 1ms, started + 1h); },
        [](const NtfsFileId& id) { return entry_for(id); }, kNoCap);
    CHECK(r.processed == 1);
    REQUIRE(r.entries.size() == 2);
    CHECK(r.entries[0].win_error == 0);
    CHECK(r.entries[1].win_error == 1460);
}

TEST_CASE("names loop: an empty id list gives no entries", "[bounded_os_call][agent]") {
    const auto r = win::detail::resolve_names(
        std::vector<NtfsFileId>{}, [] { return false; },
        [](const NtfsFileId& id) { return entry_for(id); }, kNoCap);
    CHECK(r.processed == 0);
    CHECK(r.entries.empty());
}

TEST_CASE("names loop: the time budget is spent at exactly three quarters of the deadline",
          "[bounded_os_call][agent]") {
    const auto started = std::chrono::steady_clock::now();
    CHECK_FALSE(yuzu::shared::time_budget_spent(started, 4000ms, started));
    CHECK_FALSE(yuzu::shared::time_budget_spent(started, 4000ms, started + 3000ms - 1ns));
    CHECK(yuzu::shared::time_budget_spent(started, 4000ms, started + 3000ms));
    CHECK(yuzu::shared::time_budget_spent(started, 4000ms, started + 4000ms));
    CHECK_FALSE(yuzu::shared::time_budget_spent(started, 5000ms, started + 3750ms - 1ns));
    CHECK(yuzu::shared::time_budget_spent(started, 5000ms, started + 3750ms));
}

// The largest deadline overflowed deadline * 3 / 4. The rule multiplies nothing and converts nothing
// to a finer period, and constant evaluation refuses an overflow, so these compile only if it holds.
static_assert(!yuzu::shared::time_budget_spent(std::chrono::steady_clock::time_point{},
                                               std::chrono::milliseconds::max(),
                                               std::chrono::steady_clock::time_point{}));
static_assert(!yuzu::shared::time_budget_spent(std::chrono::steady_clock::time_point{},
                                               std::chrono::milliseconds::max(),
                                               std::chrono::steady_clock::time_point::max()));

TEST_CASE("names loop: the largest deadline never spends the budget", "[bounded_os_call][agent]") {
    const auto started = std::chrono::steady_clock::now();
    CHECK_FALSE(yuzu::shared::time_budget_spent(started, std::chrono::milliseconds::max(),
                                                started + 24h * 365 * 100));
}

TEST_CASE("names loop: the budget rule stops the loop after three quarters of the deadline",
          "[bounded_os_call][agent]") {
    // The production rule on a fake clock the resolver advances one second per id: no sleep.
    const auto started = std::chrono::steady_clock::now();
    auto now = started;
    const auto r = win::detail::resolve_names(
        ids_of(6), [&] { return yuzu::shared::time_budget_spent(started, 4000ms, now); },
        [&](const NtfsFileId& id) {
            now += 1000ms;
            return entry_for(id);
        },
        kNoCap);
    // Elapsed before each id: 0, 1, 2 s attempted; 3 s is three quarters of 4 s, so ids 4 to 6 stop.
    CHECK(r.processed == 3);
    REQUIRE(r.entries.size() == 6);
    for (std::size_t i = 0; i < 3; ++i)
        CHECK(r.entries[i].paths.size() == 1);
    for (std::size_t i = 3; i < 6; ++i) {
        CHECK(r.entries[i].win_error == 1460);
        CHECK(r.entries[i].paths.empty());
    }
}

// ---- the link-path join of one entry (portable) --------------------------------------------

namespace {

using yuzu::shared::ntfs::FileLink;

/// The volume root's id as NTFS reports it: record 5, sequence number 5.
constexpr std::uint64_t kRootId = 0x0005'0000'0000'0005ULL;
/// A file whose record is none of the parents below.
constexpr std::uint64_t kLinkedId = 42;

/// Parent 5 (or kRootId) is the volume root, 7 is "\dir", every other id is a directory whose path
/// could not be read.
const std::u16string& parent_of(std::uint64_t id) {
    static const std::u16string root = u"\\";
    static const std::u16string dir = u"\\dir";
    static const std::u16string unreadable;
    return id == 5 || id == kRootId ? root : id == 7 ? dir : unreadable;
}

} // namespace

TEST_CASE("link paths: the root and a deeper parent each join with one separator",
          "[bounded_os_call][agent]") {
    FileNameEntry entry;
    const std::vector<FileLink> links{{5, u"a.txt"}, {7, u"b.txt"}};
    win::detail::append_link_paths(links, kLinkedId, [] { return false; }, parent_of, entry);
    CHECK_FALSE(entry.truncated);
    REQUIRE(entry.paths.size() == 2);
    CHECK(entry.paths[0] == u"\\a.txt");
    CHECK(entry.paths[1] == u"\\dir\\b.txt");
}

TEST_CASE("link paths: the budget spent after k links leaves k paths and truncated",
          "[bounded_os_call][agent]") {
    FileNameEntry entry;
    const std::vector<FileLink> links{{7, u"1"}, {7, u"2"}, {7, u"3"}, {7, u"4"}};
    std::size_t asked = 0;
    // Asked before each link after the first: false before the second, true before the third.
    win::detail::append_link_paths(links, kLinkedId, [&asked] { return asked++ >= 1; }, parent_of,
                                   entry);
    CHECK(entry.truncated);
    REQUIRE(entry.paths.size() == 2);
    CHECK(entry.paths[0] == u"\\dir\\1");
    CHECK(entry.paths[1] == u"\\dir\\2");
    CHECK(asked == 2);
}

TEST_CASE("link paths: a spent budget still resolves the first link and asks nothing of one link",
          "[bounded_os_call][agent]") {
    const std::vector<FileLink> many{{7, u"1"}, {7, u"2"}, {7, u"3"}};
    FileNameEntry spent;
    win::detail::append_link_paths(many, kLinkedId, [] { return true; }, parent_of, spent);
    CHECK(spent.truncated);
    REQUIRE(spent.paths.size() == 1);
    CHECK(spent.paths[0] == u"\\dir\\1");

    const std::vector<FileLink> one{{7, u"1"}};
    std::size_t asked = 0;
    FileNameEntry alone;
    win::detail::append_link_paths(one, kLinkedId, [&asked] { return ++asked > 0; }, parent_of,
                                   alone);
    CHECK_FALSE(alone.truncated);
    CHECK(alone.paths.size() == 1);
    CHECK(asked == 0);
}

TEST_CASE("link paths: a parent whose path could not be read drops its link and sets truncated",
          "[bounded_os_call][agent]") {
    FileNameEntry entry;
    const std::vector<FileLink> links{{99, u"lost"}, {7, u"kept"}};
    win::detail::append_link_paths(links, kLinkedId, [] { return false; }, parent_of, entry);
    CHECK(entry.truncated);
    REQUIRE(entry.paths.size() == 1);
    CHECK(entry.paths[0] == u"\\dir\\kept");
}

TEST_CASE("link paths: a link whose name holds a backslash is dropped and sets truncated, its siblings stay",
          "[bounded_os_call][agent]") {
    // A name of `a\b` would read back as folder a and leaf b: the join never guesses which was meant.
    FileNameEntry entry;
    const std::vector<FileLink> links{{7, u"a\\b"}, {7, u"kept"}, {5, u"\\"}, {5, u"also"}};
    win::detail::append_link_paths(links, kLinkedId, [] { return false; }, parent_of, entry);
    CHECK(entry.truncated);
    REQUIRE(entry.paths.size() == 2);
    CHECK(entry.paths[0] == u"\\dir\\kept");
    CHECK(entry.paths[1] == u"\\also");
}

TEST_CASE("link paths: the root directory's self link answers the parent path alone",
          "[bounded_os_call][agent]") {
    // The root's one link names the root itself as its parent, with the name ".". The join compares
    // record numbers only, so a bare own id matches here. A real read does not take one: on Windows
    // the bare root id 5 answers 87 at OpenFileById.
    const std::vector<FileLink> self{{kRootId, u"."}};
    for (const std::uint64_t own : {kRootId, std::uint64_t{5}}) {
        INFO("own id: " << own);
        FileNameEntry entry;
        win::detail::append_link_paths(self, own, [] { return false; }, parent_of, entry);
        CHECK_FALSE(entry.truncated);
        REQUIRE(entry.paths.size() == 1);
        CHECK(entry.paths[0] == u"\\");
    }
    // A self link whose parent path could not be read is dropped like any other.
    FileNameEntry lost;
    win::detail::append_link_paths({{99, u"."}}, 99, [] { return false; }, parent_of, lost);
    CHECK(lost.truncated);
    CHECK(lost.paths.empty());
}

TEST_CASE("link paths: another file named \".\" joins as parent, separator and name",
          "[bounded_os_call][agent]") {
    // The self link is told by its ids, never by its name, so such a file does not read as its
    // parent directory.
    FileNameEntry entry;
    win::detail::append_link_paths({{7, u"."}}, kLinkedId, [] { return false; }, parent_of, entry);
    CHECK_FALSE(entry.truncated);
    REQUIRE(entry.paths.size() == 1);
    CHECK(entry.paths[0] == u"\\dir\\.");
}

// ---- the change journal ----------------------------------------------------------------------

namespace {

/// A query that answers `code` and, on success, a journal at id 7, first 100, next 900.
std::function<std::uint32_t(const std::string&, win::UsnJournalPosition&)>
journal_query(std::uint32_t code = 0) {
    return [code](const std::string&, win::UsnJournalPosition& at) -> std::uint32_t {
        if (code == 0) {
            at.journal_id = 7;
            at.first_usn = 100;
            at.next_usn = 900;
        }
        return code;
    };
}

/// A callable that std::function moves into place and then refuses to copy.
struct ThrowsOnCopy {
    ThrowsOnCopy() = default;
    ThrowsOnCopy(const ThrowsOnCopy&) { throw std::runtime_error("no copy"); }
    ThrowsOnCopy(ThrowsOnCopy&&) noexcept = default;
    std::uint32_t operator()(const std::string&, win::UsnJournalPosition&) const { return 0; }
};

/// The output of one journal read: the next USN, then one version 2 record named "a".
std::vector<std::byte> journal_output(std::uint64_t next_usn) {
    namespace ntfs = yuzu::shared::ntfs;
    std::vector<std::byte> out(8 + 64);
    const auto put = [&](std::size_t at, std::uint64_t value, std::size_t bytes) {
        for (std::size_t i = 0; i < bytes; ++i)
            out[at + i] = static_cast<std::byte>(value >> (8 * i));
    };
    put(0, next_usn, 8);
    put(8 + ntfs::kUsnLengthOffset, 64, 4);
    put(8 + ntfs::kUsnMajorOffset, 2, 2);
    put(8 + ntfs::kUsnV2FrnOffset, 41, 8);
    put(8 + ntfs::kUsnV2ParentOffset, 5, 8);
    put(8 + ntfs::kUsnV2UsnOffset, 150, 8);
    put(8 + ntfs::kUsnV2ReasonOffset, ntfs::kUsnReasonFileCreate, 4);
    put(8 + ntfs::kUsnV2NameLengthOffset, 2, 2);
    put(8 + ntfs::kUsnV2NameOffsetOffset, ntfs::kUsnV2HeaderSize, 2);
    put(8 + ntfs::kUsnV2HeaderSize, u'a', 2);
    return out;
}

using JournalReadCall = std::function<std::uint32_t(std::uint64_t, std::uint64_t,
                                                    std::span<std::byte>, std::uint32_t&)>;

/// A journal read that answers `page` and `code`, reporting `got` bytes (else the page's size).
JournalReadCall journal_records(std::vector<std::byte> page, std::uint32_t code = 0,
                                std::optional<std::uint32_t> got = std::nullopt) {
    return [page = std::move(page), code, got](std::uint64_t, std::uint64_t, std::span<std::byte> out,
                                               std::uint32_t& n) -> std::uint32_t {
        std::copy(page.begin(), page.end(), out.begin());
        n = got.value_or(static_cast<std::uint32_t>(page.size()));
        return code;
    };
}

/// One batch read of journal 7 from `start`, over journal_query() and `read`.
win::UsnJournalBatch journal_batch(const JournalReadCall& read, std::uint64_t start = 100,
                                   std::uint64_t journal_id = 7, std::uint32_t query_code = 0) {
    return win::read_usn_journal_for_test(kVolume, journal_id, start, 5000ms,
                                          journal_query(query_code), read);
}

} // namespace

TEST_CASE("journal position: the answer carries the id, first and next USN", "[bounded_os_call][agent]") {
    const auto r = win::read_usn_journal_position_for_test(kVolume, 5000ms, journal_query());
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.end == win::UsnJournalEnd::ok);
    CHECK(r.win_error == 0);
    CHECK(r.journal_id == 7);
    CHECK(r.first_usn == 100);
    CHECK(r.next_usn == 900);
}

TEST_CASE("journal position: each journal code names its own end", "[bounded_os_call][agent]") {
    using End = win::UsnJournalEnd;
    const std::vector<std::pair<std::uint32_t, End>> cases{
        {1181, End::entry_deleted}, {1178, End::delete_in_progress}, {1179, End::not_active},
        {5, End::access_denied},    {1, End::failed},                {87, End::failed}};
    for (const auto& [code, end] : cases) {
        INFO("code " << code);
        const auto r = win::read_usn_journal_position_for_test(kVolume, 5000ms, journal_query(code));
        CHECK(r.status == BoundedStatus::Completed);
        CHECK(r.end == end);
        CHECK(r.win_error == code);
    }
}

TEST_CASE("journal position: a parked read holds its own volume's slot and no other's",
          "[bounded_os_call][agent]") {
    std::promise<void> gate;
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    const auto parked = [entered, opened = gate.get_future().share()](
                            const std::string&, win::UsnJournalPosition&) -> std::uint32_t {
        entered->set_value();
        opened.wait();
        return 0;
    };
    auto first = std::async(std::launch::async, [&] {
        return win::read_usn_journal_position_for_test("Q:", 60s, parked);
    });
    // Declared after `first` so it opens the gate before `first` waits for its thread.
    bool open = false;
    const auto release = [&] {
        if (!open) {
            open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{release};
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    CHECK(win::read_usn_journal_position_for_test("Q:", 0ms, journal_query()).status ==
          BoundedStatus::Busy);
    CHECK(win::read_usn_journal_position_for_test("R:", 5000ms, journal_query()).status ==
          BoundedStatus::Completed);
    release();
    CHECK(first.get().status == BoundedStatus::Completed);
}

TEST_CASE("a never-returning journal position read times out, then Abandoned, then recovers",
          "[bounded_os_call][agent]") {
    stall_then_recover<win::UsnJournalPosition>(
        [](std::chrono::milliseconds deadline, const std::function<void()>& body) {
            return win::read_usn_journal_position_for_test(
                "U:", deadline, [body](const std::string&, win::UsnJournalPosition&) -> std::uint32_t {
                    body();
                    return 0;
                });
        });
}

TEST_CASE("a never-returning journal batch read times out with no records, then Abandoned, then recovers",
          "[bounded_os_call][agent]") {
    const auto first = stall_then_recover<win::UsnJournalBatch>(
        [](std::chrono::milliseconds deadline, const std::function<void()>& body) {
            const JournalReadCall answer = journal_records(journal_output(400));
            return win::read_usn_journal_for_test(
                "V:", 7, 120, deadline, journal_query(),
                [body, answer](std::uint64_t id, std::uint64_t start, std::span<std::byte> out, std::uint32_t& got) {
                    body();
                    return answer(id, start, out, got);
                });
        });
    CHECK(first.records.empty());
}

TEST_CASE("journal position: a setup that throws answers Rejected", "[bounded_os_call][agent]") {
    const std::function<std::uint32_t(const std::string&, win::UsnJournalPosition&)> query{
        ThrowsOnCopy{}};
    CHECK(win::read_usn_journal_position_for_test("S:", 5000ms, query).status ==
          BoundedStatus::Rejected);
}

TEST_CASE("journal position: a refused volume name is win_error 87 with no call",
          "[bounded_os_call][agent]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto r = win::read_usn_journal_position_for_test(
        "C:\\", 5000ms, [calls](const std::string&, win::UsnJournalPosition&) -> std::uint32_t {
            ++*calls;
            return 0;
        });
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.end == win::UsnJournalEnd::failed);
    CHECK(r.win_error == 87);
    CHECK(win::read_usn_journal_position("C", 5000ms).win_error == 87);
    CHECK(calls->load() == 0);
}

TEST_CASE("journal batch: the records, the next start and whether more are held",
          "[bounded_os_call][agent]") {
    auto asked = std::make_shared<std::vector<std::uint64_t>>();
    const auto read = journal_records(journal_output(400));
    const JournalReadCall watching = [asked, read](std::uint64_t id, std::uint64_t start,
                                                   std::span<std::byte> out, std::uint32_t& got) {
        *asked = {id, start, out.size()};
        return read(id, start, out, got);
    };
    const auto r = journal_batch(watching, 120);
    CHECK(*asked == std::vector<std::uint64_t>{7, 120, 64 * 1024});
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.end == win::UsnJournalEnd::ok);
    CHECK(r.win_error == 0);
    CHECK(r.next_usn == 400);
    CHECK(r.more); // the journal stood at 900 when it was asked
    REQUIRE(r.records.size() == 1);
    CHECK(r.records[0].usn == 150);
    CHECK(r.records[0].name == u"a");

    // Caught up: the answer is the next USN alone.
    std::vector<std::byte> none = journal_output(900);
    none.resize(8);
    const auto last = journal_batch(journal_records(none), 900);
    CHECK(last.end == win::UsnJournalEnd::ok);
    CHECK(last.next_usn == 900);
    CHECK_FALSE(last.more);
    CHECK(last.records.empty());
}

TEST_CASE("journal batch: another journal or a dropped start is answered without a read",
          "[bounded_os_call][agent]") {
    auto reads = std::make_shared<std::atomic<int>>(0);
    const JournalReadCall counting = [reads](std::uint64_t, std::uint64_t, std::span<std::byte>,
                                             std::uint32_t&) -> std::uint32_t {
        ++*reads;
        return 0;
    };
    CHECK(journal_batch(counting, 120, 8).end == win::UsnJournalEnd::id_mismatch);
    CHECK(journal_batch(counting, 99).end == win::UsnJournalEnd::entry_deleted); // first is 100
    const auto ahead = journal_batch(counting, 901);                             // next is 900
    CHECK(ahead.end == win::UsnJournalEnd::entry_deleted);
    CHECK(ahead.records.empty());
    const auto refused = journal_batch(counting, 120, 7, 1179);
    CHECK(refused.end == win::UsnJournalEnd::not_active);
    CHECK(refused.win_error == 1179);
    CHECK(reads->load() == 0);
}

TEST_CASE("journal batch: a failed, short or undecodable read gives its end and no records",
          "[bounded_os_call][agent]") {
    using End = win::UsnJournalEnd;
    const std::vector<std::pair<std::uint32_t, End>> cases{
        {1181, End::entry_deleted}, {1178, End::delete_in_progress}, {1179, End::not_active},
        {5, End::access_denied},    {1, End::failed}};
    for (const auto& [code, end] : cases) {
        INFO("code " << code);
        const auto r = journal_batch(journal_records(journal_output(400), code), 120);
        CHECK(r.status == BoundedStatus::Completed);
        CHECK(r.end == end);
        CHECK(r.win_error == code);
        CHECK(r.records.empty());
        CHECK(r.next_usn == 0);
    }
    std::vector<std::byte> cut = journal_output(400);
    cut.resize(cut.size() - 8); // the record runs past the answer
    for (const auto& read :
         {journal_records(journal_output(400), 0, 4), journal_records(cut),
          journal_records(journal_output(400), 0, 64 * 1024 + 1)}) {
        const auto r = journal_batch(read, 120);
        CHECK(r.end == End::failed);
        CHECK(r.win_error == 13);
        CHECK(r.records.empty());
        CHECK(r.next_usn == 0);
    }
}

TEST_CASE("journal batch: a setup that throws answers Rejected", "[bounded_os_call][agent]") {
    const std::function<std::uint32_t(const std::string&, win::UsnJournalPosition&)> query{
        ThrowsOnCopy{}};
    CHECK(win::read_usn_journal_for_test("T:", 7, 120, 5000ms, query, journal_records({})).status ==
          BoundedStatus::Rejected);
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

    const auto at = win::read_usn_journal_position(kVolume, win::kUsnJournalDeadline);
    REQUIRE(at.status == BoundedStatus::Completed);
    CHECK(at.win_error == 120);
    CHECK(at.end == win::UsnJournalEnd::failed);
}

#else

namespace {

constexpr const char* kNotLetteredNtfs = "the temp directory is not on a lettered NTFS volume";
constexpr const char* kNeedsAdministrator = "the volume device open needs an administrator";

/// The page deadline of the real-API cases. They read the first two pages of the system drive and
/// the page past its end. On the one measured host none of these crossed a large gap, and a page
/// from FRN 0 took at most 518.7 ms. kUsnEnumDeadline (60 s) is sized for a walk's worst page;
/// four calls at it would bound these cases at 240 s, a whole agent shard's timeout.
constexpr std::chrono::milliseconds kRealPageDeadline{15000};

std::string system_drive() {
    char dir[MAX_PATH] = {};
    REQUIRE(::GetWindowsDirectoryA(dir, MAX_PATH) >= 2);
    return std::string(dir, 2);
}

/// The drive ("C:") the temp directory is on when that is a lettered NTFS volume, else empty: the
/// one cause the hard-link cases skip for. Every other failure here fails the case.
std::string temp_ntfs_drive() {
    std::error_code ec;
    const auto temp = std::filesystem::temp_directory_path(ec);
    REQUIRE(!ec);
    const auto real = std::filesystem::canonical(temp, ec);
    REQUIRE(!ec);
    const std::string root = real.root_name().string();
    if (root.size() != 2 || root[1] != ':')
        return {};
    const std::wstring root_dir = std::wstring(root.begin(), root.end()) + L"\\";
    wchar_t fs_name[MAX_PATH + 1] = {};
    REQUIRE(::GetVolumeInformationW(root_dir.c_str(), nullptr, 0, nullptr, nullptr, nullptr, fs_name,
                                    MAX_PATH + 1));
    return std::wstring_view{fs_name} == L"NTFS" ? root : std::string{};
}

/// `count` distinct link names of `units` UTF-16 units each.
std::vector<std::string> link_names(std::size_t count, std::size_t units) {
    std::vector<std::string> names;
    for (std::size_t i = 0; i < count; ++i) {
        std::string name = std::to_string(i) + "_";
        name.resize(units - 4, 'x');
        names.push_back(name + ".dat");
    }
    return names;
}

/// The NTFS file id of `path`, a file or a directory. A failure here fails the case.
NtfsFileId file_id_of(const std::filesystem::path& path) {
    // Closed on every exit, a failing REQUIRE included. Backup semantics so a directory opens, and
    // the path is opened as itself (a mount point or junction is not followed), the rule the
    // production by-id open follows (win_ntfs_enum.cpp, open_by_id).
    const yuzu::agent::detail::ScopedWinHandle<&yuzu::agent::detail::close_handle_> h{
        ::CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                      nullptr)};
    REQUIRE(h.get() != nullptr);
    BY_HANDLE_FILE_INFORMATION info{};
    REQUIRE(::GetFileInformationByHandle(h.get(), &info));
    return {(std::uint64_t{info.nFileIndexHigh} << 32) | info.nFileIndexLow, 0};
}

/// A scratch file with one hard link per name, in a yuzu_test_ temp directory on `drive`. Every
/// step of the setup must succeed: a failure here fails the case, it never reads as a pass.
struct LinkedFile {
    yuzu::test::TempDir dir{"yuzu_test_ntfs_names_"};
    std::vector<std::string> names;
    std::string volume;
    NtfsFileId id;

    LinkedFile(std::string drive, std::vector<std::string> link_list)
        : names(std::move(link_list)), volume(std::move(drive)) {
        std::error_code ec;
        std::filesystem::create_directories(dir.path, ec);
        REQUIRE(!ec);
        {
            std::ofstream file(dir.path / names[0]);
            file << "x";
            file.close();
            REQUIRE_FALSE(file.fail());
        }
        for (std::size_t i = 1; i < names.size(); ++i) {
            std::filesystem::create_hard_link(dir.path / names[0], dir.path / names[i], ec);
            INFO("link " << i << ": " << ec.message());
            REQUIRE(!ec);
        }
        id = file_id_of(dir.path / names[0]);
    }

    /// The full volume-relative path of every link: the canonical directory path, then the name.
    std::set<std::u16string> expected_paths() const {
        std::error_code ec;
        const auto real = std::filesystem::canonical(dir.path, ec);
        REQUIRE(!ec);
        std::set<std::u16string> out;
        for (const std::string& name : names)
            out.insert(u"\\" + real.relative_path().u16string() + u"\\" +
                       std::u16string(name.begin(), name.end()));
        return out;
    }
};

/// The serial read_ntfs_volume reports for `volume`, or 0 when this caller may not read it (the
/// device open needs an administrator).
std::uint64_t device_serial(const std::string& volume) {
    const auto v = win::read_ntfs_volume(volume, win::kNtfsVolumeDeadline);
    REQUIRE(v.status == BoundedStatus::Completed);
    if (v.win_error == 5)
        return 0;
    REQUIRE(v.win_error == 0);
    REQUIRE(v.ntfs);
    return v.volume_serial;
}

std::set<std::u16string> paths_of(const FileNameEntry& entry) {
    return {entry.paths.begin(), entry.paths.end()};
}

const std::vector<std::string> kThreeNames{"first.dat", "second.dat", "third.dat"};

/// Whether this process's token is elevated: the volume device open for the change journal needs it.
bool process_is_elevated() {
    HANDLE raw = nullptr;
    REQUIRE(::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw));
    const yuzu::agent::detail::ScopedWinHandle<&yuzu::agent::detail::close_handle_> token{raw};
    TOKEN_ELEVATION elevation{};
    DWORD got = 0;
    REQUIRE(::GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof elevation, &got));
    return elevation.TokenIsElevated != 0;
}

/// Reported with the case, never asserted on.
long long milliseconds_since(std::chrono::steady_clock::time_point started) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
}

} // namespace

TEST_CASE("the change journal reads of the system drive answer by this process's elevation",
          "[bounded_os_call][agent]") {
    const bool elevated = process_is_elevated();
    auto started = std::chrono::steady_clock::now();
    const auto at = win::read_usn_journal_position(system_drive(), win::kUsnJournalDeadline);
    WARN("journal position read: " << milliseconds_since(started) << " ms");
    REQUIRE(at.status == BoundedStatus::Completed);
    if (!elevated) {
        CHECK(at.end == win::UsnJournalEnd::access_denied);
        CHECK(at.win_error == 5);
        return;
    }
    REQUIRE(at.end == win::UsnJournalEnd::ok);
    CHECK(at.journal_id != 0);
    REQUIRE(at.first_usn < at.next_usn); // the system drive's journal holds records

    started = std::chrono::steady_clock::now();
    const auto batch = win::read_usn_journal(system_drive(), at.journal_id, at.first_usn, win::kUsnJournalDeadline);
    WARN("journal batch read: " << milliseconds_since(started) << " ms");
    REQUIRE(batch.status == BoundedStatus::Completed);
    // The oldest records can be overwritten between the two calls: that is the one other answer.
    CHECK((batch.end == win::UsnJournalEnd::ok || batch.end == win::UsnJournalEnd::entry_deleted));
    if (batch.end == win::UsnJournalEnd::ok) {
        CHECK(batch.next_usn > at.first_usn);
        CHECK_FALSE(batch.records.empty());
    }
}

TEST_CASE("read_ntfs_volume of the system drive answers with this host's rights",
          "[bounded_os_call][agent]") {
    const auto r = win::read_ntfs_volume(system_drive(), win::kNtfsVolumeDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    // 5 is the volume device open refused to a caller that is not an administrator.
    CHECK((r.win_error == 5 || (r.ntfs && r.volume_serial != 0)));
}

TEST_CASE("read_usn_enum_page from FRN 0 answers with this host's rights",
          "[bounded_os_call][agent]") {
    const auto r = win::read_usn_enum_page(system_drive(), 0, kRealPageDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK((r.win_error == 5 || (!r.records.empty() && r.next_frn > 0 && r.volume_serial != 0)));
    CHECK_FALSE(r.parse_error.has_value());
    // Where this caller may read the device, the page names the volume read_ntfs_volume names.
    if (r.win_error == 0)
        CHECK(r.volume_serial == device_serial(system_drive()));
}

TEST_CASE("read_usn_enum_page resumes from the next_frn of the page before it",
          "[bounded_os_call][agent]") {
    const auto first = win::read_usn_enum_page(system_drive(), 0, kRealPageDeadline);
    REQUIRE(first.status == BoundedStatus::Completed);
    if (first.win_error == 5)
        SKIP(kNeedsAdministrator);
    REQUIRE(first.win_error == 0);
    REQUIRE_FALSE(first.parse_error.has_value());
    REQUIRE_FALSE(first.records.empty());

    // The start id reaches the request: a page from where the first one stopped moves on.
    const auto second = win::read_usn_enum_page(system_drive(), first.next_frn, kRealPageDeadline);
    REQUIRE(second.status == BoundedStatus::Completed);
    REQUIRE(second.win_error == 0);
    REQUIRE_FALSE(second.parse_error.has_value());
    REQUIRE_FALSE(second.end);
    REQUIRE_FALSE(second.records.empty());
    CHECK(second.next_frn > first.next_frn);
    CHECK(second.volume_serial == first.volume_serial);
    CHECK((second.records.front().frn_lo != first.records.front().frn_lo ||
           second.records.front().frn_hi != first.records.front().frn_hi));
}

TEST_CASE("read_usn_enum_page past the last record answers end with no records",
          "[bounded_os_call][agent]") {
    const auto r = win::read_usn_enum_page(system_drive(), UINT64_MAX, kRealPageDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    if (r.win_error == 5)
        SKIP(kNeedsAdministrator);
    // ERROR_HANDLE_EOF is the walk's end, not an error.
    REQUIRE(r.win_error == 0);
    CHECK(r.end);
    CHECK(r.records.empty());
    CHECK(r.volume_serial != 0); // an end page still names its volume
}

TEST_CASE("read_file_names_by_id returns every hard link of a scratch file",
          "[bounded_os_call][agent]") {
    const std::string drive = temp_ntfs_drive();
    if (drive.empty())
        SKIP(kNotLetteredNtfs);
    const LinkedFile file{drive, kThreeNames};
    const auto r = win::read_file_names_by_id(file.volume, {file.id}, win::kFileNamesDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.win_error == 0);
    CHECK(r.processed == 1);
    // Read from the volume root handle, which needs no administrator; equal to the device's where
    // this caller may read that.
    CHECK(r.volume_serial != 0);
    if (const std::uint64_t device = device_serial(file.volume); device != 0)
        CHECK(r.volume_serial == device);
    REQUIRE(r.entries.size() == 1);
    CHECK(r.entries[0].win_error == 0);
    CHECK_FALSE(r.entries[0].truncated);
    CHECK(r.entries[0].paths.size() == file.names.size());
    CHECK(paths_of(r.entries[0]) == file.expected_paths());
}

TEST_CASE("read_file_names_by_id names a directory in the volume root with a leading separator only",
          "[bounded_os_call][agent]") {
    const std::string drive = temp_ntfs_drive();
    if (drive.empty())
        SKIP(kNotLetteredNtfs);
    std::error_code ec;
    const auto real = std::filesystem::canonical(std::filesystem::temp_directory_path(ec), ec);
    REQUIRE(!ec);
    if (real.relative_path().empty())
        SKIP("the temp directory is the volume root, so there is no top-level directory to name");
    // The first component below the root (for example "Users"): its one link sits in the root
    // directory, so this is the case that measures the root's own parent path: it must join to one
    // separator plus the name, never a doubled separator or a dropped link. The expected name is
    // the one canonical() read back from the volume.
    const std::filesystem::path top = *real.relative_path().begin();
    const auto r = win::read_file_names_by_id(drive, {file_id_of(real.root_path() / top)},
                                              win::kFileNamesDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.win_error == 0);
    REQUIRE(r.entries.size() == 1);
    CHECK(r.entries[0].win_error == 0);
    CHECK_FALSE(r.entries[0].truncated);
    CHECK(paths_of(r.entries[0]).contains(u"\\" + top.u16string()));
}

TEST_CASE("read_file_names_by_id answers the root directory's own id with one separator",
          "[bounded_os_call][agent]") {
    const std::string drive = temp_ntfs_drive();
    if (drive.empty())
        SKIP(kNotLetteredNtfs);
    const auto r = win::read_file_names_by_id(drive, {file_id_of(drive + "\\")},
                                              win::kFileNamesDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.win_error == 0);
    REQUIRE(r.entries.size() == 1);
    CHECK(r.entries[0].win_error == 0);
    CHECK_FALSE(r.entries[0].truncated);
    REQUIRE(r.entries[0].paths.size() == 1);
    CHECK(r.entries[0].paths[0] == u"\\");
}

TEST_CASE("read_file_names_by_id answers an id with a high half 87 and the ids beside it in order",
          "[bounded_os_call][agent]") {
    const std::string drive = temp_ntfs_drive();
    if (drive.empty())
        SKIP(kNotLetteredNtfs);
    const LinkedFile file{drive, kThreeNames};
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

TEST_CASE("read_file_names_by_id keeps the first 64 names of a file whose links overflow the buffer",
          "[bounded_os_call][agent]") {
    const std::string drive = temp_ntfs_drive();
    if (drive.empty())
        SKIP(kNotLetteredNtfs);
    // 260 links of 120-unit names are about 69 KB of FILE_LINKS_INFORMATION, over the 64 KiB buffer,
    // and every path stays under MAX_PATH, so the fixture needs no long-path support.
    const LinkedFile file{drive, link_names(260, 120)};
    const auto r = win::read_file_names_by_id(file.volume, {file.id}, win::kFileNamesDeadline);
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.win_error == 0);
    REQUIRE(r.entries.size() == 1);
    // The overflow answers the links that fit: names and `truncated`, not an error code.
    CHECK(r.entries[0].win_error == 0);
    CHECK(r.entries[0].truncated);
    CHECK(r.entries[0].paths.size() == 64);
    const auto expected = file.expected_paths();
    for (const std::u16string& path : r.entries[0].paths)
        CHECK(expected.contains(path));
}

#endif
