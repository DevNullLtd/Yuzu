/**
 * test_imprint_fs_win.cpp -- the Windows shell of the Imprint baseline (imprint_fs_win.cpp) over a real
 * directory: what a stamp reads and refuses, which entries are never opened, and the thread scope. The
 * decisions on top of it are tested over fakes in test_imprint_baseline.cpp; the shared Windows leg's own
 * rules are tested with it. What is here is what the OS says to the shell's calls.
 *
 * The body is Windows-only; one always-run case keeps the TU from being empty elsewhere. Cases that need
 * NTFS (hard links, the tag chain) say so and skip with a message on another filesystem; none passes by skipping silently.
 *
 * MUTATION NOTES (each case FAILS if the named production rule is removed):
 *  - stamp: reading the id from anything but the opened handle, or opening a file whose listing carries a
 *    recall bit, fails the hard-link and the placeholder cases (the placeholder's name does not exist, so
 *    an open would answer unreadable); judging the handle's attributes again fails the junction case.
 *  - device: a stamp that spells the device differently from the listing (a 32-bit volume serial against the 64-bit one)
 *    fails the listing-device case: the row would read volume_mismatch and no file would be hashed.
 *  - scope: not ending background mode on release fails the scope case (a second BEGIN is refused while
 *    the first is in force).
 *  - change journal: reading a volume that is not an NTFS drive root fails the no-journal case; a journal page and a
 *    names answer decoded into anything but that one directory fails the seam case.
 *  - tags: dropping the key or the read flag between Boundary::open_unit and the WalkVolume fails the
 *    production-chain case (no attribute is written, or the stamp carries no lead); a tag leg that runs on
 *    an empty UnitTags fails its last two checks.
 */
#include <catch2/catch_test_macros.hpp>

#include "imprint_fs.hpp"
#include "test_helpers.hpp"
#include "win_junction_test_support.hpp"

#include <win_upcase.hpp>

#include <yuzu/agent/win_file_hash.hpp>
#include <yuzu/agent/win_ntfs_enum.hpp>

#include <ntfs_usn_parsers.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#if !defined(_WIN32)

TEST_CASE("imprint fs win: the body is Windows-only", "[imprint][fs]") {
    SUCCEED("the Windows shell cases run on a Windows host");
}

#else

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "guard_win_handle.hpp" // agents/core/src

namespace {

using namespace yuzu::imprint;
namespace fsw = yuzu::shared::fs_walk;
namespace stdfs = std::filesystem;

/// A temp directory reached by its canonical path, with the unit that walks its drive.
struct WinTree : yuzu::test::TempDir {
    stdfs::path root;
    /// `want_ntfs`: when the temp directory is not on NTFS, root the tree under %ProgramData% (the system volume, NTFS)
    /// under the same salted name. A host with neither leaves the tree where it was and `on_ntfs()` reports false.
    explicit WinTree(bool want_ntfs = false) : yuzu::test::TempDir("yuzu_test_imprint_fs_") {
        if (want_ntfs && !volume_is_ntfs(stdfs::temp_directory_path())) {
            if (const char* pd = yuzu::test::get_env("ProgramData"); pd != nullptr && *pd != '\0' &&
                                                              volume_is_ntfs(stdfs::path{pd})) {
                const stdfs::path moved = stdfs::path{pd} / path.filename();
                std::error_code ec;
                stdfs::create_directories(moved, ec);
                if (!ec)
                    path = moved; // an unwritable %ProgramData% leaves the tree in the temp directory
            }
        }
        stdfs::create_directories(path);
        root = stdfs::canonical(path);
    }
    [[nodiscard]] static bool volume_is_ntfs(const stdfs::path& p) {
        wchar_t name[MAX_PATH + 1] = {};
        std::error_code ec;
        const stdfs::path abs = stdfs::weakly_canonical(p, ec);
        const std::wstring volume = (ec ? p : abs).root_path().wstring();
        return ::GetVolumeInformationW(volume.c_str(), nullptr, 0, nullptr, nullptr, nullptr, name, MAX_PATH) != 0 &&
               std::wstring{name} == L"NTFS";
    }
    [[nodiscard]] static std::string walk(const stdfs::path& p) { return fsw::walk_path_from_native(p.string()); }
    [[nodiscard]] std::string drive_root() const { return walk(root.root_path()); }
    [[nodiscard]] bool on_ntfs() const { return volume_is_ntfs(root); }
    [[nodiscard]] ImprintUnit unit() const {
        const std::string drive = drive_root();
        return {"test-volume", drive, on_ntfs() ? "NTFS" : "other", drive, {}};
    }
    void write(const stdfs::path& rel, std::string_view bytes = "x") const {
        stdfs::create_directories((root / rel).parent_path());
        std::ofstream(root / rel, std::ios::binary) << bytes;
    }
};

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

fsw::DirEntry file_entry(std::string name, std::uint64_t leg_hint = 0) {
    fsw::DirEntry e;
    e.name = std::move(name);
    e.type = fsw::DirEntry::Type::file;
    e.leg_hint = leg_hint;
    return e;
}

} // namespace

TEST_CASE("imprint fs win: every answer of the bounded handle hash maps to its own verdict, none to a digest",
          "[imprint][fs]") {
    using yuzu::agent::BoundedStatus;
    using yuzu::agent::win::HandleHashOutcome;
    using yuzu::agent::win::HandleHashResult;
    const auto of = [](BoundedStatus status, HandleHashOutcome outcome) {
        HandleHashResult r;
        r.status = status;
        r.outcome = outcome;
        return yuzu::agent::walk_hash_kind_of(r);
    };
    // the call did not complete: the file stays pending for a later batch, or timed out
    CHECK(of(BoundedStatus::TimedOut, HandleHashOutcome::ok) == HashKind::timeout);
    CHECK(of(BoundedStatus::Busy, HandleHashOutcome::ok) == HashKind::busy);
    CHECK(of(BoundedStatus::Abandoned, HandleHashOutcome::ok) == HashKind::busy);
    CHECK(of(BoundedStatus::Rejected, HandleHashOutcome::ok) == HashKind::busy);
    // the call completed: each outcome keeps its own cause
    constexpr auto kDone = BoundedStatus::Completed;
    CHECK(of(kDone, HandleHashOutcome::ok) == HashKind::ok);
    CHECK(of(kDone, HandleHashOutcome::cancelled) == HashKind::interrupted);
    CHECK(of(kDone, HandleHashOutcome::timeout) == HashKind::timeout);
    CHECK(of(kDone, HandleHashOutcome::not_regular) == HashKind::not_regular);
    CHECK(of(kDone, HandleHashOutcome::link) == HashKind::link);
    CHECK(of(kDone, HandleHashOutcome::placeholder) == HashKind::placeholder);
    CHECK(of(kDone, HandleHashOutcome::changed) == HashKind::changed);
    CHECK(of(kDone, HandleHashOutcome::sharing_violation) == HashKind::sharing_violation);
    CHECK(of(kDone, HandleHashOutcome::access_denied) == HashKind::access_denied);
    for (const auto other : {HandleHashOutcome::oversize, HandleHashOutcome::read_failed, HandleHashOutcome::reopen_failed,
                             HandleHashOutcome::unsupported, HandleHashOutcome::unknown})
        CHECK(of(kDone, other) == HashKind::read_failure);
}

TEST_CASE("imprint fs win: a file is stamped from its own handle", "[imprint][fs]") {
    WinTree t;
    t.write("a.txt", "hello");
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const StampAnswer a = fs.stamp(WinTree::walk(t.root), file_entry("a.txt"));
    REQUIRE(a.kind == StampAnswer::Kind::stamped);
    CHECK(a.stamp.size == 5);
    CHECK(a.stamp.id != 0);
    CHECK(a.stamp.mtime_s > 0);
}

TEST_CASE("imprint fs win: two hard links stamp one file id", "[imprint][fs]") {
    WinTree t;
    if (!t.on_ntfs()) {
        SKIP("hard links need NTFS and the temp directory is on another filesystem");
    }
    t.write("one", "same bytes");
    REQUIRE(::CreateHardLinkW((t.root / "two").c_str(), (t.root / "one").c_str(), nullptr) != 0);
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const StampAnswer a = fs.stamp(WinTree::walk(t.root), file_entry("one"));
    const StampAnswer b = fs.stamp(WinTree::walk(t.root), file_entry("two"));
    REQUIRE(a.kind == StampAnswer::Kind::stamped);
    REQUIRE(b.kind == StampAnswer::Kind::stamped);
    CHECK(a.stamp.id == b.stamp.id);
    CHECK(a.stamp.dev == b.stamp.dev);
}

TEST_CASE("imprint fs win: a junction is typed a link and is never stamped", "[imprint][fs]") {
    WinTree t;
    t.write("target/inner.txt");
    REQUIRE(yuzu::test::create_junction(t.root / "junction", t.root / "target"));
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const fsw::ListResult r = fs.ops.list(WinTree::walk(t.root), 100);
    REQUIRE_FALSE(r.error);
    const auto it = std::ranges::find(r.entries, "junction", &fsw::DirEntry::name);
    REQUIRE(it != r.entries.end());
    CHECK(it->type == fsw::DirEntry::Type::link);
    // The listing said "file" (an entry swapped after it): the open's own answer decides, and it is a link.
    CHECK(fs.stamp(WinTree::walk(t.root), file_entry("junction")).kind == StampAnswer::Kind::link);
    // a plain directory at a file's name is not a regular file and not a link
    t.write("dir/inner.txt");
    CHECK(fs.stamp(WinTree::walk(t.root), file_entry("dir")).kind == StampAnswer::Kind::unreadable);
}

TEST_CASE("imprint fs win: an entry the listing marks recall-on-data-access is a placeholder and is not opened",
          "[imprint][fs]") {
    WinTree t;
    constexpr std::uint64_t kRecallOnDataAccess = 0x00400000; // FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    // The name does not exist: an open would answer unreadable, so a placeholder answer proves none was made.
    const StampAnswer a = fs.stamp(WinTree::walk(t.root), file_entry("never-opened", kRecallOnDataAccess << 32));
    CHECK(a.kind == StampAnswer::Kind::placeholder);
    CHECK(fs.stamp(WinTree::walk(t.root), file_entry("never-opened")).kind == StampAnswer::Kind::unreadable);
}

TEST_CASE("imprint fs win: a listing names the entries by type and the directory's own identity", "[imprint][fs]") {
    WinTree t;
    t.write("b.txt");
    t.write("a.txt");
    stdfs::create_directories(t.root / "d");
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const fsw::ListResult page = fs.ops.list_page(WinTree::walk(t.root), {}, 100, [] { return false; });
    REQUIRE_FALSE(page.error);
    REQUIRE(page.entries.size() == 3);
    CHECK(page.entries[0].name == "a.txt");
    CHECK(page.entries[1].name == "b.txt");
    CHECK(page.entries[2].type == fsw::DirEntry::Type::dir);
    // The directory's own id is stable, so reported, only on NTFS (`stable_id`); any other filesystem the
    // temp root can sit on answers 0 = unknown: the walker still lists it, and imprint treats a 0 root id as
    // unknown.
    CHECK((page.file_id != 0) == t.on_ntfs());
}

TEST_CASE("imprint fs win: the scope enters background mode and leaves it", "[imprint][fs]") {
    {
        const ScopeGuard scope = make_fs_scope();
        // a second BEGIN is refused while the scope's is in force
        CHECK(::SetThreadPriority(::GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) == 0);
    }
    REQUIRE(::SetThreadPriority(::GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) != 0); // the scope ended its own
    CHECK(::SetThreadPriority(::GetCurrentThread(), THREAD_MODE_BACKGROUND_END) != 0);
}

TEST_CASE("imprint fs win: a volume that is not an NTFS drive root has no journal read", "[imprint][fs][notify]") {
    const ImprintUnit refs{"refs", "R:/", "ReFS", "R:/", {}};
    const NotifyCapture none = notify_capture_of_unit(refs);
    CHECK(none.kind == NotifyCapture::Kind::unavailable);
    CHECK(none.cause == kNotifyCauseVolume);
    const NotifyBatch read = notify_read_of_unit(
        refs, encode_notify_position({7, 100}), [](std::string_view) { return false; }, [] { return false; });
    CHECK(read.kind == NotifyBatch::Kind::gap);
    CHECK(read.cause == kNotifyCauseVolume);
}

TEST_CASE("imprint fs win: the system drive's journal is captured and read by this process's elevation",
          "[imprint][fs][notify]") {
    char windows[MAX_PATH] = {};
    REQUIRE(::GetWindowsDirectoryA(windows, MAX_PATH) >= 2);
    const std::string drive = std::string(windows, 2) + "/";
    const ImprintUnit system{"system", drive, "NTFS", drive, {}};
    const bool elevated = process_is_elevated();

    auto started = std::chrono::steady_clock::now();
    const NotifyCapture capture = notify_capture_of_unit(system);
    WARN("journal capture: " << milliseconds_since(started) << " ms");
    if (!elevated) {
        CHECK(capture.kind == NotifyCapture::Kind::unavailable);
        CHECK(capture.cause == "access_denied");
        CHECK(capture.position.empty()); // nothing to read from
        return;
    }
    REQUIRE(capture.kind == NotifyCapture::Kind::captured);

    started = std::chrono::steady_clock::now();
    const NotifyBatch read = notify_read_of_unit(
        system, capture.position, [](std::string_view) { return false; }, [] { return false; });
    WARN("journal read with its names: " << milliseconds_since(started) << " ms");
    // Nothing is lost from a position captured a moment earlier: the answer is changes, or `stalled` where the first
    // record has no place yet. A gap here is a read that does not work.
    INFO("cause: " << read.cause);
    CHECK((read.kind == NotifyBatch::Kind::changes || read.kind == NotifyBatch::Kind::stalled));
}

TEST_CASE("imprint fs win: a journal page and a names answer through agent core's seams give the directory to list",
          "[imprint][fs][notify]") {
    namespace win = yuzu::agent::win;
    namespace ntfs = yuzu::shared::ntfs;
    // One USN_RECORD_V2 of a created file "a" (USN 150, parent 5), after the next USN 400.
    std::vector<std::byte> page(8 + 64);
    const auto put = [&page](std::size_t at, std::uint64_t value, std::size_t bytes) {
        for (std::size_t i = 0; i < bytes; ++i)
            page[at + i] = static_cast<std::byte>(value >> (8 * i));
    };
    put(0, 400, 8);
    put(8 + ntfs::kUsnLengthOffset, 64, 4);
    put(8 + ntfs::kUsnMajorOffset, 2, 2);
    put(8 + ntfs::kUsnV2FrnOffset, 41, 8);
    put(8 + ntfs::kUsnV2ParentOffset, 5, 8);
    put(8 + ntfs::kUsnV2UsnOffset, 150, 8);
    put(8 + ntfs::kUsnV2ReasonOffset, ntfs::kUsnReasonFileCreate, 4);
    put(8 + ntfs::kUsnV2NameLengthOffset, 2, 2);
    put(8 + ntfs::kUsnV2NameOffsetOffset, ntfs::kUsnV2HeaderSize, 2);
    put(8 + ntfs::kUsnV2HeaderSize, u'a', 2);
    const NotifyBatch batch = notify_read_of(
        encode_notify_position({7, 100}),
        [&](std::uint64_t journal, std::uint64_t usn) {
            return win::read_usn_journal_for_test(
                "C:", journal, usn, std::chrono::seconds{10},
                [](const std::string&, win::UsnJournalPosition& at) -> std::uint32_t {
                    at.journal_id = 7;
                    at.next_usn = 400;
                    return 0;
                },
                [page](std::uint64_t, std::uint64_t, std::span<std::byte> out, std::uint32_t& got) -> std::uint32_t {
                    std::copy(page.begin(), page.end(), out.begin());
                    got = static_cast<std::uint32_t>(page.size());
                    return 0;
                });
        },
        [](const std::vector<win::NtfsFileId>& ids) {
            return win::read_file_names_by_id_for_test(
                "C:", ids, std::chrono::seconds{10},
                [](const std::string&, const std::vector<win::NtfsFileId>& asked) {
                    win::FileNames out;
                    out.processed = static_cast<std::uint32_t>(asked.size());
                    out.entries.resize(asked.size());
                    for (auto& e : out.entries)
                        e.paths.emplace_back(u"\\dir");
                    return out;
                });
        },
        [](std::string_view) { return false; }, [] { return false; });
    REQUIRE(batch.kind == NotifyBatch::Kind::changes);
    CHECK(batch.scopes == std::vector<NotifyScope>{{"dir", false}});
    CHECK(decode_notify_position(batch.next_position) == NotifyPosition{7, 400});
}

TEST_CASE("imprint fs win: the boundary plans this device", "[imprint][fs]") {
    const ImprintPlan plan = plan_of_host();
    CHECK(plan.ok);
    const Boundary boundary = make_boundary({}, {}, [](std::chrono::milliseconds) {}, [] { return std::optional<int64_t>{}; },
                                            std::make_shared<std::atomic<bool>>(false));
    CHECK(boundary.notify_capture);
    CHECK(boundary.notify_read);
    for (const auto& u : plan.units) { // a unit is walked from a drive root, in the walk's spelling
        CHECK(fsw::is_drive_root_walk_path(u.walk_root));
        CHECK_FALSE(u.volume_key.empty());
    }
}

// ---- hashing ----

namespace {

constexpr std::string_view kAbcSha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

std::string hex_of(const Sha256Digest& d) {
    std::string out;
    for (const auto b : d)
        out += std::format("{:02x}", b);
    return out;
}


/// A file held open for writing with no sharing: a second open for data is refused with a sharing violation.
struct HeldNoSharing {
    HANDLE h;
    explicit HeldNoSharing(const stdfs::path& p)
        : h(::CreateFileW(p.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)) {}
    ~HeldNoSharing() {
        if (h != INVALID_HANDLE_VALUE)
            ::CloseHandle(h);
    }
    HeldNoSharing(const HeldNoSharing&) = delete;
    HeldNoSharing& operator=(const HeldNoSharing&) = delete;
};

} // namespace

TEST_CASE("imprint fs win: the digest of a file is its SHA-256 and the stamps around the read are equal",
          "[imprint][fs][hash]") {
    WinTree t;
    t.write("abc", "abc");
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const HashAnswer a = fs.hash(WinTree::walk(t.root / "abc"), std::chrono::seconds{10});
    REQUIRE(a.kind == HashKind::ok);
    CHECK(hex_of(a.sha256) == kAbcSha256);
    CHECK(a.before == a.after);
    CHECK(a.before.size == 3);
    // the same file as the enumeration stamp saw it: classify takes the digest for the row
    const StampAnswer enumerated = fs.stamp(WinTree::walk(t.root), file_entry("abc"));
    REQUIRE(enumerated.kind == StampAnswer::Kind::stamped);
    CHECK(a.before.id == enumerated.stamp.id);
}

TEST_CASE("imprint fs win: a file the listing names and the boundary stamps and hashes is on the listing's device",
          "[imprint][fs][hash]") {
    WinTree t;
    t.write("abc", "abc");
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const fsw::ListResult listing = fs.ops.list(WinTree::walk(t.root), 100);
    REQUIRE_FALSE(listing.error);
    REQUIRE(listing.dev != 0);
    const StampAnswer enumerated = fs.stamp(WinTree::walk(t.root), file_entry("abc"));
    REQUIRE(enumerated.kind == StampAnswer::Kind::stamped);
    const HashAnswer a = fs.hash(WinTree::walk(t.root / "abc"), std::chrono::seconds{10});
    REQUIRE(a.kind == HashKind::ok);
    const FileInfo stored = file_info_of(0, enumerated.stamp);
    PendingFile row;
    row.file_id = stored.file_id;
    row.incarnation = stored.incarnation;
    row.incarnation_known = stored.incarnation_known;
    row.continuity = stored.continuity;
    // the baseline judges every stamp and every digest against the device the volume's listing named
    CHECK_FALSE(judge_before_hash(row, enumerated, listing.dev).has_value());
    const Verdict v = classify(row, a, listing.dev);
    CHECK(v.reason != "volume_mismatch");
    CHECK(v.kind == Verdict::Kind::hashed);
}

TEST_CASE("imprint fs win: a file another handle holds with no sharing is a sharing violation and stays pending",
          "[imprint][fs][hash]") {
    WinTree t;
    t.write("held", "data");
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const StampAnswer enumerated = fs.stamp(WinTree::walk(t.root), file_entry("held"));
    REQUIRE(enumerated.kind == StampAnswer::Kind::stamped);
    const HeldNoSharing held{t.root / "held"};
    REQUIRE(held.h != INVALID_HANDLE_VALUE);
    const HashAnswer a = fs.hash(WinTree::walk(t.root / "held"), std::chrono::seconds{10});
    CHECK(a.kind == HashKind::sharing_violation);
    PendingFile row;
    row.file_id = file_id_of(enumerated.stamp.id);
    row.size = static_cast<int64_t>(enumerated.stamp.size);
    const Verdict v = classify(row, a, enumerated.stamp.dev);
    CHECK(v.kind == Verdict::Kind::pending);
    CHECK(v.reason == "sharing_violation");
}

TEST_CASE("imprint fs win: the cancel flag ends a hash with no digest", "[imprint][fs][hash]") {
    WinTree t;
    t.write("abc", "abc");
    // the plugin's cancel flag reaches the bounded call, which reads it before its first query
    const auto cancel = std::make_shared<std::atomic<bool>>(true);
    const HashAnswer a = make_unit_fs(t.unit(), UnitTags{}, cancel).hash(WinTree::walk(t.root / "abc"), std::chrono::seconds{10});
    CHECK(a.kind == HashKind::interrupted);
    CHECK(hex_of(a.sha256) == std::string(64, '0'));
}

TEST_CASE("imprint fs win: a directory junction at a file's name, and a missing name, are refused with no digest",
          "[imprint][fs][hash]") {
    WinTree t;
    t.write("target/inner.txt");
    REQUIRE(yuzu::test::create_junction(t.root / "junction", t.root / "target"));
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    // The one open is attribute-only and refuses a directory reparse point: the refused open is told apart
    // from a refused right by opening the name as a directory, so the junction is a link and nothing is read.
    const HashAnswer junction = fs.hash(WinTree::walk(t.root / "junction"), std::chrono::seconds{10});
    CHECK(junction.kind == HashKind::link);
    CHECK(hex_of(junction.sha256) == std::string(64, '0'));
    CHECK(fs.hash(WinTree::walk(t.root / "target"), std::chrono::seconds{10}).kind == HashKind::not_regular);
    CHECK(fs.hash(WinTree::walk(t.root / "gone"), std::chrono::seconds{10}).kind == HashKind::read_failure);
}

TEST_CASE("imprint fs win: a file symbolic link is a link and is never read", "[imprint][fs][hash]") {
    WinTree t;
    t.write("target.txt", "abc");
    std::error_code ec;
    stdfs::create_symlink(t.root / "target.txt", t.root / "link", ec);
    if (ec)
        SKIP("a symbolic link needs the create-symbolic-link privilege or developer mode: " << ec.message());
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const HashAnswer a = fs.hash(WinTree::walk(t.root / "link"), std::chrono::seconds{10});
    CHECK(a.kind == HashKind::link);
    CHECK(hex_of(a.sha256) == std::string(64, '0'));
}

TEST_CASE("imprint fs win: the boundary's production chain tags a real file after its hash and reads the tag back as a lead",
          "[imprint][fs][tag]") {
    using namespace std::chrono_literals;
    WinTree t{true};
    if (!t.on_ntfs()) {
        SKIP("a tag is an NTFS extended attribute and neither the temp directory nor %ProgramData% is on NTFS");
    }
    yuzu::test::TempDir data{"yuzu_test_imprint_keydir_"};
    stdfs::create_directories(data.path);
    // The same Boundary the plugin builds: its key open and its unit open, never unit_fs_of directly.
    const Boundary b = make_boundary(std::vector<std::string>{}, data.path, [](std::chrono::milliseconds) {},
                                     [] { return std::optional<std::int64_t>{1}; }, nullptr);
    REQUIRE(b.open_tag_key);
    const TagKeyOpened opened = b.open_tag_key();
    REQUIRE(opened.state == "ready");
    REQUIRE(opened.key);
    t.write("a.txt", "hello");
    t.write("b.txt", "world");
    const ImprintUnit unit = t.unit();
    const std::string dir = WinTree::walk(t.root);
    const std::string a_path = WinTree::walk(t.root / "a.txt");

    const UnitFs tagged = b.open_unit(unit, UnitTags{opened.key, true});
    const HashAnswer first = tagged.hash(a_path, 10s);
    REQUIRE(first.kind == HashKind::ok);
    CHECK(first.tag == "written");
    // The next stamp is the stamp the hash answered: the file's own tag write is not a change of it.
    const StampAnswer stamped = tagged.stamp(dir, file_entry("a.txt"));
    REQUIRE(stamped.kind == StampAnswer::Kind::stamped);
    CHECK(continuity_of(stamped.stamp) == continuity_of(first.before));
    REQUIRE(stamped.lead.has_value());
    CHECK(*stamped.lead == first.sha256);
    // Hashed again, the attribute already holds the right bytes: nothing is set and the change time does not move.
    const HashAnswer second = tagged.hash(a_path, 10s);
    REQUIRE(second.kind == HashKind::ok);
    CHECK(second.tag == "kept");
    CHECK(continuity_of(second.before) == continuity_of(first.before));

    // The same calls with an empty UnitTags leave a file with no attribute and no lead.
    const UnitFs plain = b.open_unit(unit, UnitTags{});
    const HashAnswer untagged = plain.hash(WinTree::walk(t.root / "b.txt"), 10s);
    REQUIRE(untagged.kind == HashKind::ok);
    CHECK(untagged.tag == "none");
    CHECK_FALSE(tagged.stamp(dir, file_entry("b.txt")).lead.has_value()); // nothing was written, so nothing leads
    CHECK_FALSE(plain.stamp(dir, file_entry("a.txt")).lead.has_value());  // and an empty UnitTags reads no tag
}

TEST_CASE("imprint fs win: the name fold is the shared windows_upcase and folds the same names as the file search",
          "[imprint][fs]") {
    // The expected spellings are the ones the file search pins for its own name rule
    // (test_file_search_win_shell.cpp): the two compare names through one function.
    const auto fold = fold_for(Os::windows);
    CHECK(fold("Report.docx") == "REPORT.DOCX");
    CHECK(fold("caf\xC3\xA9") == "CAF\xC3\x89");
    CHECK(fold("caf\xC3\x89") == fold("caf\xC3\xA9"));
    CHECK(fold("\xCE\xB1\xCE\xB2") == "\xCE\x91\xCE\x92");
    const std::string broken = "a\xC3";
    CHECK(fold(broken) == broken);
    CHECK(fold("").empty());
    for (const std::string_view name : {"Report.docx", "caf\xC3\xA9", "\xCE\xB1\xCE\xB2"})
        CHECK(fold(name) == yuzu::shared::windows_upcase(name));
}

#endif // _WIN32
