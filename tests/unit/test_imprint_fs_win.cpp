/**
 * test_imprint_fs_win.cpp -- the Windows shell of the Imprint baseline (imprint_fs_win.cpp) over a real
 * directory: what a stamp reads and refuses, which entries are never opened, and the thread scope. The
 * decisions on top of it are tested over fakes in test_imprint_baseline.cpp; the shared Windows leg's own
 * rules are tested with it. What is here is what the OS says to the shell's calls.
 *
 * The body is Windows-only; one always-run case keeps the TU from being empty elsewhere. Cases that need
 * NTFS (hard links) say so and skip with a message on another filesystem; none passes by skipping silently.
 *
 * MUTATION NOTES (each case FAILS if the named production rule is removed):
 *  - stamp: reading the id from anything but the opened handle, or opening a file whose listing carries a
 *    recall bit, fails the hard-link and the placeholder cases (the placeholder's name does not exist, so
 *    an open would answer unreadable); judging the handle's attributes again fails the junction case.
 *  - device: a stamp that spells the device differently from the listing (a 32-bit volume serial against the 64-bit one)
 *    fails the listing-device case: the row would read volume_mismatch and no file would be hashed.
 *  - scope: not ending background mode on release fails the scope case (a second BEGIN is refused while
 *    the first is in force).
 */
#include <catch2/catch_test_macros.hpp>

#include "imprint_fs.hpp"
#include "test_helpers.hpp"
#include "win_junction_test_support.hpp"

#include <win_upcase.hpp>

#include <yuzu/agent/win_file_hash.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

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

namespace {

using namespace yuzu::imprint;
namespace fsw = yuzu::shared::fs_walk;
namespace stdfs = std::filesystem;

/// A temp directory reached by its canonical path, with the unit that walks its drive.
struct WinTree : yuzu::test::TempDir {
    stdfs::path root;
    WinTree() : yuzu::test::TempDir("yuzu_test_imprint_fs_") {
        stdfs::create_directories(path);
        root = stdfs::canonical(path);
    }
    [[nodiscard]] static std::string walk(const stdfs::path& p) { return fsw::walk_path_from_native(p.string()); }
    [[nodiscard]] std::string drive_root() const { return walk(root.root_path()); }
    [[nodiscard]] bool on_ntfs() const {
        wchar_t name[MAX_PATH + 1] = {};
        const std::wstring volume = root.root_path().wstring();
        return ::GetVolumeInformationW(volume.c_str(), nullptr, 0, nullptr, nullptr, nullptr, name, MAX_PATH) != 0 &&
               std::wstring{name} == L"NTFS";
    }
    [[nodiscard]] ImprintUnit unit() const {
        const std::string drive = drive_root();
        return {"test-volume", drive, on_ntfs() ? "NTFS" : "other", drive, {}};
    }
    void write(const stdfs::path& rel, std::string_view bytes = "x") const {
        stdfs::create_directories((root / rel).parent_path());
        std::ofstream(root / rel, std::ios::binary) << bytes;
    }
};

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

TEST_CASE("imprint fs win: the boundary plans this device", "[imprint][fs]") {
    const ImprintPlan plan = plan_of_host();
    CHECK(plan.ok);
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
