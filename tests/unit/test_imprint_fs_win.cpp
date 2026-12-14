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
 *  - scope: not ending background mode on release fails the scope case (a second BEGIN is refused while
 *    the first is in force).
 */
#include <catch2/catch_test_macros.hpp>

#include "imprint_fs.hpp"
#include "test_helpers.hpp"
#include "win_junction_test_support.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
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

TEST_CASE("imprint fs win: a file is stamped from its own handle", "[imprint][fs]") {
    WinTree t;
    t.write("a.txt", "hello");
    const UnitFs fs = make_unit_fs(t.unit(), nullptr);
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
    const UnitFs fs = make_unit_fs(t.unit(), nullptr);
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
    const UnitFs fs = make_unit_fs(t.unit(), nullptr);
    const fsw::ListResult r = fs.ops.list(WinTree::walk(t.root), 100);
    REQUIRE_FALSE(r.error);
    const auto it = std::ranges::find(r.entries, "junction", &fsw::DirEntry::name);
    REQUIRE(it != r.entries.end());
    CHECK(it->type == fsw::DirEntry::Type::link);
    // The listing said "file" (an entry swapped after it): the handle's own tag decides.
    CHECK(fs.stamp(WinTree::walk(t.root), file_entry("junction")).kind == StampAnswer::Kind::unreadable);
}

TEST_CASE("imprint fs win: an entry the listing marks recall-on-data-access is a placeholder and is not opened",
          "[imprint][fs]") {
    WinTree t;
    constexpr std::uint64_t kRecallOnDataAccess = 0x00400000; // FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
    const UnitFs fs = make_unit_fs(t.unit(), nullptr);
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
    const UnitFs fs = make_unit_fs(t.unit(), nullptr);
    const fsw::ListResult page = fs.ops.list_page(WinTree::walk(t.root), {}, 100, [] { return false; });
    REQUIRE_FALSE(page.error);
    REQUIRE(page.entries.size() == 3);
    CHECK(page.entries[0].name == "a.txt");
    CHECK(page.entries[1].name == "b.txt");
    CHECK(page.entries[2].type == fsw::DirEntry::Type::dir);
    CHECK(page.file_id != 0);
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

#endif // _WIN32
