/**
 * test_imprint_fs_posix.cpp -- the POSIX shell of the Imprint baseline (imprint_fs_posix.cpp) over a real
 * directory: what a stamp reads and refuses, the mounts a unit never opens, and the disk-priority scope.
 * The decisions on top of it are tested over fakes in test_imprint_baseline.cpp; what is here is what the
 * kernel says to the shell's calls, so a fake could only restate the code.
 *
 * Every case builds its tree under a salted yuzu_test_imprint_fs_ directory, reached by its canonical path
 * (the shell never follows a link, and the temp root of some hosts is one). No process is started and nothing
 * waits: a case that could block (a FIFO) runs under must_return_within.
 *
 * MUTATION NOTES (each case FAILS if the named production rule is removed):
 *  - stamp: following a link at the leaf, or opening a FIFO blocking, fails the refusal case (the FIFO
 *    would never return); reading the id from the path instead of the open descriptor fails the hard-link
 *    case when the two names stamp differently.
 *  - pruned mounts: listing a pruned mount point, or opening a hop below it, fails the pruned case through
 *    the access log.
 *  - scope: not restoring the priority on release fails the scope case.
 */
#ifndef _WIN32

#include <catch2/catch_test_macros.hpp>

#include "imprint_fs.hpp"
#include "test_bounded_return.hpp"
#include "test_helpers.hpp"

#if defined(__linux__)
#include <tag_key_format.hpp>
#include <yuzu/agent/tag_key_store.hpp>
#endif

#include <algorithm>
#include <chrono>
#include <future>
#include <filesystem>
#include <atomic>
#include <format>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include <sys/stat.h>
#if defined(__APPLE__)
#include <sys/mount.h>
#include <sys/resource.h>
#elif defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace {

using namespace std::chrono_literals;
using namespace yuzu::imprint;
namespace fsw = yuzu::shared::fs_walk;
namespace stdfs = std::filesystem;

/// A temp directory reached by its canonical path, with the unit that walks it.
struct RealTree : yuzu::test::TempDir {
    stdfs::path root;
    RealTree() : yuzu::test::TempDir("yuzu_test_imprint_fs_") {
        stdfs::create_directories(path);
        root = stdfs::canonical(path);
    }
    [[nodiscard]] std::string walk(const stdfs::path& p) const { return p.generic_string(); }
    [[nodiscard]] ImprintUnit unit(std::vector<std::string> prune = {}) const {
        const std::string r = walk(root);
        return {"test\x1f/\x1f" + r, r, "ext4", r, std::move(prune)};
    }
    void write(const stdfs::path& rel, std::string_view bytes = "x") const {
        stdfs::create_directories((root / rel).parent_path());
        std::ofstream(root / rel, std::ios::binary) << bytes;
    }
};

fsw::DirEntry file_entry(std::string name) {
    fsw::DirEntry e;
    e.name = std::move(name);
    e.type = fsw::DirEntry::Type::file;
    return e;
}

#if defined(__linux__)
/// A device tag key over an in-memory `tag.key`: Linux keeps none, so a unit can hold one only through the test seam.
std::shared_ptr<const yuzu::agent::TagKey> in_memory_tag_key() {
    namespace tk = yuzu::shared::tag_key;
    tk::Key raw{};
    for (std::size_t i = 0; i < raw.size(); ++i)
        raw[i] = static_cast<unsigned char>(i + 1);
    const std::string payload(tk::encode_payload(0, raw).view());
    yuzu::agent::TagKeyOps ops;
    ops.check_volume = [](const stdfs::path&) { return yuzu::agent::TagKeyReason::none; };
    ops.read_file = [&payload](const stdfs::path&) {
        yuzu::agent::TagKeyFileRead out;
        out.bytes.assign(payload);
        return out;
    };
    ops.random = [](unsigned char*, std::size_t) { return false; };
    ops.write_temp = [](const stdfs::path&, std::string_view) { return yuzu::agent::TagKeyTempWrite{}; };
    ops.publish = [](const stdfs::path&, const stdfs::path&, bool) { return yuzu::agent::TagKeyPublish::failed; };
    ops.remove_temp = [](const stdfs::path&) {};
    auto opened = yuzu::agent::TagKey::open_or_create_for_test("fake-data-dir", ops);
    REQUIRE(opened.key.has_value());
    return std::make_shared<const yuzu::agent::TagKey>(std::move(*opened.key));
}
#endif

} // namespace

TEST_CASE("imprint fs posix: a regular file is stamped from its own open", "[imprint][fs]") {
    RealTree t;
    t.write("a.txt", "hello");
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const StampAnswer a = fs.stamp(t.walk(t.root), file_entry("a.txt"));
    REQUIRE(a.kind == StampAnswer::Kind::stamped);
    CHECK(a.stamp.size == 5);
    CHECK(a.stamp.id != 0);
    CHECK(a.stamp.dev != 0);
    CHECK(a.stamp.mtime_s > 0);
}

TEST_CASE("imprint fs posix: two hard links stamp one file", "[imprint][fs]") {
    RealTree t;
    t.write("one", "same bytes");
    stdfs::create_hard_link(t.root / "one", t.root / "two");
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const StampAnswer a = fs.stamp(t.walk(t.root), file_entry("one"));
    const StampAnswer b = fs.stamp(t.walk(t.root), file_entry("two"));
    REQUIRE(a.kind == StampAnswer::Kind::stamped);
    REQUIRE(b.kind == StampAnswer::Kind::stamped);
    CHECK(a.stamp.id == b.stamp.id);
    CHECK(a.stamp.dev == b.stamp.dev);
    REQUIRE(a.stamp.links);
    CHECK(*a.stamp.links == 2);
}

TEST_CASE("imprint fs posix: a FIFO and a link leaf are not stamped and nothing blocks", "[imprint][fs]") {
    RealTree t;
    t.write("target", "data");
    stdfs::create_symlink(t.root / "target", t.root / "link");
    REQUIRE(::mkfifo((t.root / "pipe").c_str(), 0600) == 0);
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    // The listing said "file" for both (a swap after the listing): the stamp's own open decides.
    yuzu::test::must_return_within(10s, "the stamps of a FIFO and a link", [&] {
        CHECK(fs.stamp(t.walk(t.root), file_entry("pipe")).kind == StampAnswer::Kind::unreadable);
        CHECK(fs.stamp(t.walk(t.root), file_entry("link")).kind == StampAnswer::Kind::unreadable);
    });
    CHECK(fs.stamp(t.walk(t.root), file_entry("missing")).kind == StampAnswer::Kind::unreadable);
}

TEST_CASE("imprint fs posix: a listing names the entries by type, in name order", "[imprint][fs]") {
    RealTree t;
    t.write("b.txt");
    t.write("a.txt");
    stdfs::create_directories(t.root / "d");
    stdfs::create_symlink(t.root / "a.txt", t.root / "l");
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const fsw::ListResult r = fs.ops.list(t.walk(t.root), 100);
    REQUIRE_FALSE(r.error);
    std::vector<std::string> names;
    for (const auto& e : r.entries)
        names.push_back(e.name);
    CHECK(names == std::vector<std::string>{"a.txt", "b.txt", "d", "l"});
    const auto type_of = [&](std::string_view n) {
        return std::ranges::find(r.entries, n, &fsw::DirEntry::name)->type;
    };
    CHECK(type_of("a.txt") == fsw::DirEntry::Type::file);
    CHECK(type_of("d") == fsw::DirEntry::Type::dir);
    CHECK(type_of("l") == fsw::DirEntry::Type::link);
    CHECK(r.file_id != 0); // the directory's own identity, which the volume's continuity is judged from
}

#if defined(__linux__)
TEST_CASE("imprint fs posix: a directory of a refused filesystem is not listed whatever the plan said",
          "[imprint][fs]") {
    const ImprintUnit proc{"test\x1f/\x1f/proc", "/proc", "ext4", "/proc", {}};
    const fsw::ListResult page = make_unit_fs(proc, UnitTags{}, nullptr).ops.list_page("/proc", {}, 100, [] { return false; });
    CHECK(page.error);
    CHECK(page.entries.empty());
    // an entry of it is not stamped either: the opened file's filesystem is judged
    CHECK(make_unit_fs(proc, UnitTags{}, nullptr).stamp("/proc", file_entry("version")).kind == StampAnswer::Kind::unreadable);
}
#endif

TEST_CASE("imprint fs posix: a pruned mount point is not listed and nothing under it is opened",
          "[imprint][fs]") {
    RealTree t;
    t.write("keep.txt");
    t.write("mnt/inner.txt");
    const std::string pruned = t.walk(t.root / "mnt");
    const UnitFs fs = make_unit_fs(t.unit({pruned}), UnitTags{}, nullptr);

    const fsw::ListResult whole = fs.ops.list(t.walk(t.root), 100);
    const fsw::ListResult page = fs.ops.list_page(t.walk(t.root), {}, 100, [] { return false; });
    for (const fsw::ListResult* r : {&whole, &page}) {
        REQUIRE_FALSE(r->error);
        REQUIRE(r->entries.size() == 1);
        CHECK(r->entries.front().name == "keep.txt"); // the pruned point is the plan's to record, not the walk's
    }
    CHECK(fs.stamp(pruned, file_entry("inner.txt")).kind == StampAnswer::Kind::unreadable);
    CHECK(fs.unanswered() == Unanswered::none);
}

namespace {

/// The calling thread's disk priority: a number whose equality is all the case needs.
int io_priority_now() {
#if defined(__linux__)
    return static_cast<int>(::syscall(SYS_ioprio_get, 1, 0));
#elif defined(__APPLE__)
    return ::getiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD);
#else
    return 0;
#endif
}

} // namespace

TEST_CASE("imprint fs posix: the scope lowers the disk priority and gives it back", "[imprint][fs]") {
#if defined(__linux__) || defined(__APPLE__)
    const int before = io_priority_now();
    int inside = before;
    {
        const ScopeGuard scope = make_fs_scope();
        inside = io_priority_now();
    }
    CHECK(inside != before);
    CHECK(io_priority_now() == before);
#else
    SUCCEED("no disk-priority scope on this OS");
#endif
}

TEST_CASE("imprint fs posix: the boundary plans this device and carries its own clock and load reader",
          "[imprint][fs]") {
    const Boundary b = make_boundary({"/store"}, "/yuzu_test_imprint_no_such_data_dir", [](std::chrono::milliseconds) {}, [] { return std::optional<int64_t>{1}; },
                                     nullptr);
    REQUIRE(b.plan);
    const ImprintPlan plan = b.plan();
    CHECK(plan.ok);
    CHECK(b.store_dirs == std::vector<std::string>{"/store"});
    CHECK(static_cast<bool>(b.load));
    CHECK(static_cast<bool>(b.fs_scope));
    CHECK_FALSE(static_cast<bool>(b.notify_capture)); // no change notifications are read on this OS
    CHECK_FALSE(static_cast<bool>(b.notify_read));
    CHECK(b.free_disk().value_or(0) == 1);
    CHECK(b.now() <= b.now() + 1ms);
    for (const auto& u : plan.units) { // a unit is walked from a mount of this device, in the walk's spelling
        CHECK(u.walk_root.starts_with('/'));
        CHECK_FALSE(u.volume_key.empty());
    }
}

TEST_CASE("imprint fs posix: a stamp that does not come back is unanswered, never an unreadable file",
          "[imprint][fs]") {
    static std::shared_future<void> gate;
    std::promise<void> release;
    gate = release.get_future().share();
    RealTree t;
    t.write("a.txt");
    const auto cancel = std::make_shared<std::atomic<bool>>(true); // a set flag ends the wait after the grace
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, cancel);
    fsw::DirEntry entry;
    entry.name = "a.txt";
    entry.type = fsw::DirEntry::Type::file;
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] { gate.wait(); });
    yuzu::test::must_return_within(60s, "a stalled stamp", [&] {
        CHECK(fs.stamp(t.walk(t.root), entry).kind == StampAnswer::Kind::unreadable);
    });
    yuzu::agent::detail::set_walk_read_hook_for_test(nullptr);
    release.set_value();
    CHECK(fs.unanswered() == Unanswered::timed_out);
    const UnitFs again = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    CHECK(yuzu::test::spin_until(
        [&] { return again.stamp(t.walk(t.root), entry).kind == StampAnswer::Kind::stamped; }));
}

TEST_CASE("imprint fs posix: a listing that does not come back is unanswered, never an empty directory",
          "[imprint][fs]") {
    static std::shared_future<void> gate;
    std::promise<void> release;
    gate = release.get_future().share();
    RealTree t;
    t.write("a.txt");
    const auto cancel = std::make_shared<std::atomic<bool>>(true); // a set flag ends the wait after the grace
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, cancel);
    CHECK(fs.unanswered() == Unanswered::none);
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] { gate.wait(); });
    yuzu::test::must_return_within(60s, "a stalled listing", [&] {
        CHECK(fs.ops.list_page(t.walk(t.root), {}, 100, [] { return false; }).error);
    });
    yuzu::agent::detail::set_walk_read_hook_for_test(nullptr);
    release.set_value();
    CHECK(fs.unanswered() == Unanswered::timed_out);
    const UnitFs again = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    CHECK(yuzu::test::spin_until([&] { return !again.ops.list_page(t.walk(t.root), {}, 100, [] { return false; }).error; }));
}

TEST_CASE("imprint fs posix: a read past its deadline stays the unit's answer after one that never started",
          "[imprint][fs]") {
    static std::shared_future<void> gate;
    std::promise<void> release;
    gate = release.get_future().share();
    RealTree t;
    t.write("a.txt");
    const auto cancel = std::make_shared<std::atomic<bool>>(true); // a set flag ends the wait after the grace
    fsw::DirEntry entry;
    entry.name = "a.txt";
    entry.type = fsw::DirEntry::Type::file;
    yuzu::agent::detail::set_walk_read_hook_for_test(+[] { gate.wait(); });
    // the first unit's stamp holds the volume's stamp slot with a worker that does not come back
    const UnitFs holder = make_unit_fs(t.unit(), UnitTags{}, cancel);
    yuzu::test::must_return_within(60s, "a stalled stamp", [&] { (void)holder.stamp(t.walk(t.root), entry); });
    // the second unit's stamp finds the slot held and never starts; its listing then runs past its deadline
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, cancel);
    (void)fs.stamp(t.walk(t.root), entry);
    CHECK(fs.unanswered() == Unanswered::not_asked);
    yuzu::test::must_return_within(60s, "a stalled listing", [&] {
        CHECK(fs.ops.list_page(t.walk(t.root), {}, 100, [] { return false; }).error);
    });
    yuzu::agent::detail::set_walk_read_hook_for_test(nullptr);
    release.set_value();
    CHECK(fs.unanswered() == Unanswered::timed_out);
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


} // namespace

TEST_CASE("imprint fs posix: the digest of a file is its SHA-256 and the stamps around the read are equal",
          "[imprint][fs][hash]") {
    RealTree t;
    t.write("abc", "abc");
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const HashAnswer a = fs.hash(t.walk(t.root / "abc"), 10s);
    REQUIRE(a.kind == HashKind::ok);
    CHECK(hex_of(a.sha256) == kAbcSha256);
    CHECK(a.before == a.after);
    CHECK(a.before.size == 3);
    // the same file is stamped the same way by the enumeration's own stamp
    CHECK(a.before == fs.stamp(t.walk(t.root), file_entry("abc")).stamp);
}

TEST_CASE("imprint fs posix: the cancel flag ends a hash with no digest", "[imprint][fs][hash]") {
    RealTree t;
    t.write("big", std::string(std::size_t{1} << 20, 'z'));
    const auto cancel = std::make_shared<std::atomic<bool>>(true);
    const HashAnswer a = make_unit_fs(t.unit(), UnitTags{}, cancel).hash(t.walk(t.root / "big"), 10s);
    CHECK(a.kind == HashKind::interrupted);
    CHECK(hex_of(a.sha256) == std::string(64, '0'));
}

namespace {

std::atomic<int> g_file_reads{0};

/// Counts the reads the hash worker makes of a file's bytes, while it is in scope.
struct CountedReads {
    CountedReads() {
        g_file_reads = 0;
        yuzu::agent::detail::set_walk_file_read_hook_for_test(+[] { ++g_file_reads; });
    }
    ~CountedReads() { yuzu::agent::detail::set_walk_file_read_hook_for_test(nullptr); }
    CountedReads(const CountedReads&) = delete;
    CountedReads& operator=(const CountedReads&) = delete;
};

} // namespace

TEST_CASE("imprint fs posix: a deadline that has passed answers timeout and reads nothing", "[imprint][fs][hash]") {
    RealTree t;
    t.write("abc", "abc");
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const CountedReads reads;
    CHECK(fs.hash(t.walk(t.root / "abc"), 10s).kind == HashKind::ok);
    CHECK(g_file_reads.load() > 0); // the count sees a read that is made
    g_file_reads = 0;
    CHECK(fs.hash(t.walk(t.root / "abc"), 0ms).kind == HashKind::timeout);
    CHECK(g_file_reads.load() == 0);
}

TEST_CASE("imprint fs posix: a file replaced after the enumeration stamp is a different file",
          "[imprint][fs][hash]") {
    RealTree t;
    t.write("f", "first");
    t.write("other", "second");
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const StampAnswer enumerated = fs.stamp(t.walk(t.root), file_entry("f"));
    REQUIRE(enumerated.kind == StampAnswer::Kind::stamped);
    stdfs::rename(t.root / "other", t.root / "f"); // the name belongs to another file from here on

    const HashAnswer a = fs.hash(t.walk(t.root / "f"), 10s);
    REQUIRE(a.kind == HashKind::ok);
    CHECK(a.before.id != enumerated.stamp.id);
    PendingFile row;
    row.file_id = file_id_of(enumerated.stamp.id);
    row.size = static_cast<int64_t>(enumerated.stamp.size);
    const Verdict v = classify(row, a, enumerated.stamp.dev);
    CHECK(v.kind == Verdict::Kind::pending);
    CHECK(v.reason == "identity_mismatch");
}

TEST_CASE("imprint fs posix: what is not a plain local file is refused with no read", "[imprint][fs][hash]") {
    RealTree t;
    t.write("target", "data");
    t.write("mnt/inner", "data");
    stdfs::create_symlink(t.root / "target", t.root / "link");
    stdfs::create_directories(t.root / "dir");
    REQUIRE(::mkfifo((t.root / "pipe").c_str(), 0600) == 0);
    const UnitFs fs = make_unit_fs(t.unit({t.walk(t.root / "mnt")}), UnitTags{}, nullptr);
    const CountedReads reads;
    yuzu::test::must_return_within(10s, "the refusals", [&] {
        CHECK(fs.hash(t.walk(t.root / "link"), 10s).kind == HashKind::link);
        CHECK(fs.hash(t.walk(t.root / "pipe"), 10s).kind == HashKind::not_regular);
        CHECK(fs.hash(t.walk(t.root / "dir"), 10s).kind == HashKind::not_regular);
        CHECK(fs.hash(t.walk(t.root / "mnt" / "inner"), 10s).kind == HashKind::mount_refused);
        CHECK(fs.hash(t.walk(t.root / "gone"), 10s).kind == HashKind::read_failure);
    });
    CHECK(g_file_reads.load() == 0);

}

TEST_CASE("imprint fs posix: every tag outcome of agent core maps to one stored tag state", "[imprint][fs][tag]") {
    using K = yuzu::agent::WalkTagKind;
    struct Row {
        K kind;
        std::string_view state;
    };
    // Every WalkTagKind, once: a state a stored digest can carry, or `none`.
    const std::vector<Row> table{
        {K::none, "none"},
        {K::written, "written"},
        {K::kept, "kept"},
        {K::changed, "none"},
        {K::interrupted, "none"},
        {K::timeout, "timeout"},
        {K::busy, "busy"},
        {K::access_denied, "access_denied"},
        {K::read_only, "read_only"},
        {K::ea_limit, "ea_limit"},
        {K::unsupported, "unsupported"},
        {K::failed, "failed"},
        {K::lead, "none"},
        {K::absent, "none"},
        {K::mismatch, "none"},
    };
    CHECK(table.size() == static_cast<std::size_t>(K::mismatch) + 1);
    for (const auto& row : table)
        CHECK(tag_state_of(row.kind) == row.state);
    // The refusals the volume counts are the tag writes that set no tag: a timeout and a busy slot included.
    CHECK(is_tag_refusal(tag_state_of(K::access_denied)));
    CHECK(is_tag_refusal(tag_state_of(K::failed)));
    CHECK(is_tag_refusal(tag_state_of(K::timeout)));
    CHECK(is_tag_refusal(tag_state_of(K::busy)));
    CHECK_FALSE(is_tag_refusal(tag_state_of(K::written)));
    CHECK_FALSE(is_tag_refusal(tag_state_of(K::kept)));
    CHECK_FALSE(is_tag_refusal(tag_state_of(K::none)));
}

#if defined(__linux__)
TEST_CASE("imprint fs posix (Linux): the boundary's tag key open answers unsupported and names no file",
          "[imprint][fs][tag]") {
    const stdfs::path dir = stdfs::path{yuzu::test::unique_temp_path("yuzu_test_imprint_nokey_")};
    const Boundary b = make_boundary({"/store"}, dir, [](std::chrono::milliseconds) {},
                                     [] { return std::optional<int64_t>{1}; }, nullptr);
    REQUIRE(b.open_tag_key);
    const TagKeyOpened opened = b.open_tag_key();
    CHECK(opened.state == "unsupported");
    CHECK_FALSE(opened.key);
    CHECK_FALSE(stdfs::exists(dir)); // nothing was created, not the directory and not a key file
}
#endif

TEST_CASE("imprint fs posix: a unit opened with no tag key stamps with no lead and hashes with no tag state",
          "[imprint][fs][tag]") {
    RealTree t;
    t.write("a.txt", "abc");
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{}, nullptr);
    const StampAnswer stamped = fs.stamp(t.walk(t.root), file_entry("a.txt"));
    REQUIRE(stamped.kind == StampAnswer::Kind::stamped);
    CHECK_FALSE(stamped.lead.has_value());
    const HashAnswer hashed = fs.hash(t.walk(t.root / "a.txt"), 10s);
    REQUIRE(hashed.kind == HashKind::ok);
    CHECK(hashed.tag == "none");
}

#if defined(__APPLE__)
TEST_CASE("imprint fs posix (macOS): the boundary's tag key open creates the key file and answers ready",
          "[imprint][fs][tag]") {
    yuzu::test::TempDir data{"yuzu_test_imprint_keydir_"};
    stdfs::create_directories(data.path);
    const Boundary b = make_boundary({"/store"}, data.path, [](std::chrono::milliseconds) {},
                                     [] { return std::optional<int64_t>{1}; }, nullptr);
    REQUIRE(b.open_tag_key);
    const TagKeyOpened opened = b.open_tag_key();
    CHECK(opened.state == "ready");
    CHECK(opened.key);
    CHECK(stdfs::is_regular_file(data.path / "tag.key"));
}

TEST_CASE("imprint fs posix (macOS): the boundary's production chain tags a real file after its hash and reads the "
          "tag back as a lead",
          "[imprint][fs][tag]") {
    RealTree t;
    struct statfs sf {};
    REQUIRE(::statfs(t.root.c_str(), &sf) == 0);
    if (std::string_view{sf.f_fstypename} != "apfs")
        SKIP("a tag is an APFS extended attribute and the temp directory is on " << sf.f_fstypename);
    yuzu::test::TempDir data{"yuzu_test_imprint_keydir_"};
    stdfs::create_directories(data.path);
    // The same Boundary the plugin builds: its key open and its unit open, never unit_fs_of directly.
    const Boundary b = make_boundary({}, data.path, [](std::chrono::milliseconds) {},
                                     [] { return std::optional<int64_t>{1}; }, nullptr);
    const TagKeyOpened opened = b.open_tag_key();
    REQUIRE(opened.state == "ready");
    REQUIRE(opened.key);
    t.write("a.txt", "hello");
    t.write("b.txt", "world");
    const ImprintUnit unit = t.unit();
    const std::string dir = t.walk(t.root);
    const std::string a_path = t.walk(t.root / "a.txt");

    const UnitFs tagged = b.open_unit(unit, UnitTags{opened.key, true});
    const HashAnswer first = tagged.hash(a_path, 10s);
    REQUIRE(first.kind == HashKind::ok);
    CHECK(first.tag == "written");
    // The stamp the next walk builds is the stamp the hash answered: the file's own tag set is not a change of it.
    const StampAnswer stamped = tagged.stamp(dir, file_entry("a.txt"));
    REQUIRE(stamped.kind == StampAnswer::Kind::stamped);
    CHECK(continuity_of(stamped.stamp) == continuity_of(first.after));
    REQUIRE(stamped.lead.has_value());
    CHECK(*stamped.lead == first.sha256);
    // Hashed again, the attribute already holds the right bytes: nothing is set and the stamp does not move.
    const HashAnswer second = tagged.hash(a_path, 10s);
    REQUIRE(second.kind == HashKind::ok);
    CHECK(second.tag == "kept");
    CHECK(continuity_of(second.after) == continuity_of(first.after));

    // The same calls with an empty UnitTags leave a file with no attribute and no lead.
    const UnitFs plain = b.open_unit(unit, UnitTags{});
    const HashAnswer untagged = plain.hash(t.walk(t.root / "b.txt"), 10s);
    REQUIRE(untagged.kind == HashKind::ok);
    CHECK(untagged.tag == "none");
    CHECK_FALSE(tagged.stamp(dir, file_entry("b.txt")).lead.has_value()); // nothing was written, so nothing leads
    CHECK_FALSE(plain.stamp(dir, file_entry("a.txt")).lead.has_value());  // and an empty UnitTags reads no tag
}
#endif

#if defined(__linux__)
TEST_CASE("imprint fs posix (Linux): a unit handed a tag key stamps with no lead and hashes with no tag call",
          "[imprint][fs][tag]") {
    RealTree t;
    t.write("a.txt", "abc");
    static std::atomic<int> tag_phases;
    tag_phases = 0;
    yuzu::agent::detail::set_walk_tag_hook_for_test(+[](yuzu::agent::detail::WalkTagPhase) { ++tag_phases; });
    const yuzu::test::ScopeExit unhook{[] { yuzu::agent::detail::set_walk_tag_hook_for_test(nullptr); }};
    const UnitFs fs = make_unit_fs(t.unit(), UnitTags{in_memory_tag_key(), true}, nullptr);
    const StampAnswer stamped = fs.stamp(t.walk(t.root), file_entry("a.txt"));
    REQUIRE(stamped.kind == StampAnswer::Kind::stamped);
    CHECK_FALSE(stamped.lead.has_value());
    const HashAnswer hashed = fs.hash(t.walk(t.root / "a.txt"), 10s);
    REQUIRE(hashed.kind == HashKind::ok);
    CHECK(hashed.tag == "none");
    CHECK(tag_phases.load() == 0);
}
#endif

#endif // !_WIN32
