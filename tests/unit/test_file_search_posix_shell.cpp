/**
 * test_file_search_posix_shell.cpp -- the pieces of the files plugin that bind the operating system:
 * the thread-capability planner and (Linux, where the capability is permitted) its system calls and the
 * plugin's own worker environment and lookup hook, the macOS name rule and mount-table converter, and the
 * extents of real files. The driver, the volume plan and the rows are pure and are tested beside it
 * (test_file_search_driver.cpp and siblings) over fakes; the whole plugin, loaded, is
 * test_file_search_local_dispatcher.cpp.
 *
 * REAL FILES. The extent cases need a real filesystem: what a file's extents are is a fact of the volume it
 * is on. They live under the canonical build root (MESON_BUILD_ROOT, so not under /tmp, which is often tmpfs
 * on Linux and a link on macOS) in a yuzu_test_ directory that is removed afterwards. Where the volume does
 * not report extents the case says so and checks only that the answer is `unsupported`, never `failed`.
 * The package_files probe cases are real-disk for the same reason, and for one more: the probe's whole job
 * is what the kernel says to a no-follow open of a hop and a fstatat of a leaf, so a fake could only
 * restate the code. Each builds a small tree (a file, directories, a file link, a directory link, a FIFO)
 * in its own salted yuzu_test_ directory and drives os_make_package_probe() directly; no process is
 * started and nothing waits. Only Linux has a probe: elsewhere the factory is empty and only that is
 * asserted. The alias accept and reject rule is pure and is pinned in test_file_search_package.cpp.
 *
 * MUTATION NOTES (each case FAILS if the named production rule is removed):
 *  - planner: dropping the permitted bit along with the effective one, raising a bit that is not permitted,
 *    or using the wrong word for a capability above 31 fails the planner cases.
 *  - macOS converter: reading a name field past its end, sign-extending the filesystem id, or keeping an
 *    entry with no mount point fails the converter cases; the plan case fails if the data volume stops being
 *    refused as firmlinks_only.
 *  - macOS names: skipping the NFC step, the case fold or the byte fallback for invalid UTF-8 fails the name
 *    cases; the matcher case fails if a pattern and a name no longer canonicalise to the same bytes.
 *  - extents: mapping a hole to an allocated extent, losing the compressed flag's role, or reading a
 *    failure as `unsupported` fails the shell cases; reporting `shared` for a file that is not a clone, or
 *    not reporting it for one, fails the clone case.
 *  - package probe (Linux): following a link, at a hop or at the leaf, answers `file` for the link cases;
 *    mapping ENOENT, ENOTDIR, EACCES or a FIFO to another kind fails the kind cases (that a FIFO is not
 *    even opened is not visible from outside: the shared open refuses a non-regular file as well); keeping
 *    a stale hop for a sibling directory, or not dropping the hops a shorter path does not share, fails the
 *    stack case through the size of the file reached; dropping the descriptor fstat loses the identity and
 *    the extents; reading a link for a name outside the six, or a link text that does not equal an
 *    independent readlink, fails the link-text case. The denied case needs an account the kernel refuses
 *    (not root, no capability the hook could raise) and says so when it is skipped.
 *  - capability scope (Linux, bit permitted): not dropping the bit, or a raise that outlives its scope,
 *    fails the thread case; dropping it on every thread instead of the caller's fails the other-thread
 *    check. The worker case runs the plugin's own runner and hook (run_on_worker, around_lookup_hook): it
 *    fails if the worker environment stops dropping the bit, if the hook stops raising it or leaves it
 *    raised, or if the environment changes the calling thread's set.
 */
#include <catch2/catch_test_macros.hpp>

#include "file_search_execute.hpp"
#include "file_search_legs.hpp"
#include "file_search_test_support.hpp"
#include "file_search_volumes.hpp"
#include "test_helpers.hpp"

#include <file_search_query.hpp>
#include <linux_thread_caps.hpp>
#include <macos_network_mounts.hpp>
#include <network_fstype.hpp>
#include <sha256.hpp>
#include <yuzu/agent/scoped_fd.hpp>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#if defined(__APPLE__)
#include <sys/clonefile.h>
#endif
#if defined(__linux__)
#include <thread>
#endif

namespace fs = std::filesystem;
using namespace yuzu::file_search;
using yuzu::file_search_test::Fixture;
namespace caps = yuzu::shared::thread_caps;

// ---- the thread-capability planner (pure: runs on every host) ----

TEST_CASE("file_search thread caps: dropping clears only the effective bit and keeps it permitted",
          "[file_search][file_search_shell][file_search_caps]") {
    caps::ThreadCaps c;
    c.effective.set(caps::kCapDacReadSearch);
    c.permitted.set(caps::kCapDacReadSearch);
    c.effective.set(1); // another capability, untouched
    c.permitted.set(1);
    c.inheritable.set(caps::kCapDacReadSearch);

    CHECK(caps::plan_drop(c, caps::kCapDacReadSearch));
    CHECK_FALSE(c.effective.has(caps::kCapDacReadSearch));
    CHECK(c.permitted.has(caps::kCapDacReadSearch)); // kept permitted: this is hygiene, not a boundary
    CHECK(c.inheritable.has(caps::kCapDacReadSearch));
    CHECK(c.effective.has(1));
    CHECK(c.permitted.has(1));

    CHECK_FALSE(caps::plan_drop(c, caps::kCapDacReadSearch)); // already clear: nothing changed
}

TEST_CASE("file_search thread caps: a raise needs the bit permitted and changes only the effective set",
          "[file_search][file_search_shell][file_search_caps]") {
    caps::ThreadCaps none; // not permitted
    CHECK_FALSE(caps::plan_raise(none, caps::kCapDacReadSearch));
    CHECK_FALSE(none.effective.has(caps::kCapDacReadSearch));

    caps::ThreadCaps c;
    c.permitted.set(caps::kCapDacReadSearch);
    CHECK(caps::plan_raise(c, caps::kCapDacReadSearch));
    CHECK(c.effective.has(caps::kCapDacReadSearch));
    CHECK(c.permitted.has(caps::kCapDacReadSearch));
    CHECK_FALSE(caps::plan_raise(c, caps::kCapDacReadSearch)); // already effective: not this call's to undo
}

TEST_CASE("file_search thread caps: a capability above 31 lives in the second word, and an unknown one is inert",
          "[file_search][file_search_shell][file_search_caps]") {
    caps::CapBits b;
    b.set(33);
    CHECK(b.has(33));
    CHECK(b.word[0] == 0);
    CHECK(b.word[1] == (std::uint32_t{1} << 1));
    b.clear(33);
    CHECK_FALSE(b.has(33));

    b.set(64); // outside the two words: nothing is written and nothing reads as set
    CHECK_FALSE(b.has(64));
    CHECK(b.word[0] == 0);
    CHECK(b.word[1] == 0);
}

#if defined(__linux__)
TEST_CASE("file_search thread caps: on a thread the bit is dropped outside a raise and the other threads keep it",
          "[file_search][file_search_shell][file_search_caps]") {
    // The system calls act on the calling thread, so the cases run on a thread of their own and report
    // plain booleans back (Catch2 assertions are made on the test's own thread).
    const auto main_before = caps::detail::read_caps();
    REQUIRE(main_before.has_value());
    if (!main_before->permitted.has(caps::kCapDacReadSearch)) {
        WARN("file_search thread caps: CAP_DAC_READ_SEARCH is not permitted here, the capability system calls are not exercised");
        return;
    }

    struct Seen {
        bool dropped{false};
        bool clear_after_drop{false};
        bool permitted_after_drop{false};
        bool raised{false};
        bool set_inside{false};
        bool nested_raised{true};
        bool clear_after_scope{false};
        bool permitted_after_scope{false};
    } seen;
    std::thread worker([&seen] {
        seen.dropped = caps::drop_effective(caps::kCapDacReadSearch);
        if (const auto c = caps::detail::read_caps()) {
            seen.clear_after_drop = !c->effective.has(caps::kCapDacReadSearch);
            seen.permitted_after_drop = c->permitted.has(caps::kCapDacReadSearch);
        }
        {
            const caps::ScopedCapRaise raise;
            seen.raised = raise.raised();
            if (const auto c = caps::detail::read_caps())
                seen.set_inside = c->effective.has(caps::kCapDacReadSearch);
            const caps::ScopedCapRaise nested; // already effective: this one raises nothing and drops nothing
            seen.nested_raised = nested.raised();
        }
        if (const auto c = caps::detail::read_caps()) {
            seen.clear_after_scope = !c->effective.has(caps::kCapDacReadSearch);
            seen.permitted_after_scope = c->permitted.has(caps::kCapDacReadSearch);
        }
    });
    worker.join();

    CHECK(seen.dropped);
    CHECK(seen.clear_after_drop);
    CHECK(seen.permitted_after_drop);
    CHECK(seen.raised);
    CHECK(seen.set_inside);
    CHECK_FALSE(seen.nested_raised);
    CHECK(seen.clear_after_scope);
    CHECK(seen.permitted_after_scope);

    const auto main_after = caps::detail::read_caps();
    REQUIRE(main_after.has_value());
    CHECK(main_after->effective.has(caps::kCapDacReadSearch) == main_before->effective.has(caps::kCapDacReadSearch));
}

TEST_CASE("file_search worker environment: the plugin's own runner drops the bit and its own hook raises it for a lookup only",
          "[file_search][file_search_shell][file_search_caps]") {
    // What the plugin does on its worker, not what the primitives can do: the work function runs through
    // run_on_worker (the environment the driver's BoundedRunner is bound to) and the lookup through
    // around_lookup_hook (the hook the search leg is given). Everything is read from inside the worker and
    // handed back as plain booleans (Catch2 assertions are made on the test's own thread).
    const auto main_before = caps::detail::read_caps();
    REQUIRE(main_before.has_value());
    if (!main_before->permitted.has(caps::kCapDacReadSearch)) {
        WARN("file_search worker environment: CAP_DAC_READ_SEARCH is not permitted here, the capability scope is not exercised");
        return;
    }
    const auto hook = around_lookup_hook();
    REQUIRE(static_cast<bool>(hook));

    struct Seen {
        bool reads_ok{true}; // every capget the worker made answered
        bool clear_before_lookup{false};
        bool permitted_before_lookup{false};
        bool set_inside_lookup{false};
        bool clear_after_lookup{false};
        bool permitted_after_lookup{false};
    };
    const auto seen = std::make_shared<Seen>(); // co-owned: a worker that timed out would outlive this frame
    const auto out = run_on_worker(std::chrono::seconds{60}, [seen, hook]() -> WorkResult {
        const auto read = [&seen] { // a failed capget reads as empty sets and clears reads_ok
            const auto c = caps::detail::read_caps();
            if (!c)
                seen->reads_ok = false;
            return c.value_or(caps::ThreadCaps{});
        };
        const caps::ThreadCaps before = read();
        seen->clear_before_lookup = !before.effective.has(caps::kCapDacReadSearch);
        seen->permitted_before_lookup = before.permitted.has(caps::kCapDacReadSearch);
        hook([&] { seen->set_inside_lookup = read().effective.has(caps::kCapDacReadSearch); });
        const caps::ThreadCaps after = read();
        seen->clear_after_lookup = !after.effective.has(caps::kCapDacReadSearch);
        seen->permitted_after_lookup = after.permitted.has(caps::kCapDacReadSearch);
        return WorkResult{};
    });

    REQUIRE(out.status == RunStatus::completed);
    REQUIRE(out.value.has_value());
    CHECK_FALSE(out.value->threw);
    CHECK(seen->reads_ok);
    CHECK(seen->clear_before_lookup);
    CHECK(seen->permitted_before_lookup);
    CHECK(seen->set_inside_lookup);
    CHECK(seen->clear_after_lookup);
    CHECK(seen->permitted_after_lookup);

    const auto main_after = caps::detail::read_caps();
    REQUIRE(main_after.has_value());
    CHECK(main_after->effective.has(caps::kCapDacReadSearch) == main_before->effective.has(caps::kCapDacReadSearch));
}
#endif

#if !defined(_WIN32)

namespace {

void write_file(const fs::path& p, std::size_t bytes) {
    std::ofstream out(p, std::ios::binary);
    const std::string block(4096, 'x');
    for (std::size_t done = 0; done < bytes; done += block.size())
        out.write(block.data(), static_cast<std::streamsize>(std::min(block.size(), bytes - done)));
}

/// The extents of `p`, read exactly as the match path reads them: opened without following a link and
/// without blocking, never read.
FileExtents extents_of(const fs::path& p) {
    const int fd = ::open(p.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    REQUIRE(fd >= 0);
    struct stat st {};
    REQUIRE(::fstat(fd, &st) == 0);
    FileExtents x = read_file_extents(fd, st);
    ::close(fd);
    return x;
}

bool on_apfs(const fs::path& p) {
#if defined(__APPLE__)
    struct statfs s {};
    return ::statfs(p.c_str(), &s) == 0 && std::string_view{s.f_fstypename} == "apfs";
#else
    (void)p;
    return false;
#endif
}

std::uint64_t listed_length(const FileExtents& x) {
    std::uint64_t sum = 0;
    for (const auto& e : x.extents)
        sum += e.length;
    return sum;
}

} // namespace

// ---- an environment that did not take ----

TEST_CASE("file_search worker environment: the work does not run when the read environment did not take",
          "[file_search][file_search_shell]") {
    const auto ran = std::make_shared<std::atomic<int>>(0); // co-owned: a worker that timed out would outlive this frame
    const auto work = [ran]() -> WorkResult {
        ran->fetch_add(1);
        return WorkResult{};
    };
    {
        set_worker_environment_failure_for_test(true);
        const yuzu::test::ScopeExit restore{[] { set_worker_environment_failure_for_test(false); }};
        const auto refused = run_on_worker(std::chrono::seconds{60}, work);
        REQUIRE(refused.status == RunStatus::completed);
        REQUIRE(refused.value.has_value());
        CHECK(refused.value->threw);
        CHECK(ran->load() == 0);
    }
    const auto taken = run_on_worker(std::chrono::seconds{60}, work);
    REQUIRE(taken.status == RunStatus::completed);
    REQUIRE(taken.value.has_value());
    CHECK_FALSE(taken.value->threw);
    CHECK(ran->load() == 1);
}

TEST_CASE("file_search shell: the search leg opens no file for a reader", "[file_search][file_search_shell]") {
    Fixture fx{"yuzu_test_fs_noopen_"};
    std::ofstream(fx.root / "real.bin") << "x";
    CHECK_FALSE(os_make_leg(Unit{}).ops.open_file((fx.root / "real.bin").string()).has_value());
}

#if defined(__APPLE__)
TEST_CASE("file_search worker environment: dataless materialisation is off for the work and left as it was for the caller",
          "[file_search][file_search_shell]") {
    const auto policy = [] {
        return ::getiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD);
    };
    const int before = policy();
    REQUIRE(before >= 0);
    const auto inside = std::make_shared<std::atomic<int>>(-1);
    const auto out = run_on_worker(std::chrono::seconds{60}, [inside, policy]() -> WorkResult {
        inside->store(policy());
        return WorkResult{};
    });
    REQUIRE(out.status == RunStatus::completed);
    REQUIRE(out.value.has_value());
    CHECK_FALSE(out.value->threw);
    CHECK(inside->load() == IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
    CHECK(policy() == before);
}
#endif

// ---- the worker's I/O class ----

TEST_CASE("file_search worker environment: the work function runs at the background I/O class",
          "[file_search][file_search_shell][file_search_io]") {
    // The class is a per-thread setting made with bare numbers, so a wrong one would run fleet searches at
    // normal priority with nothing to show it. Read it back from inside the work function, and hand it out
    // as a plain int (Catch2 assertions are made on the test's own thread).
    const auto seen = std::make_shared<int>(-1);
    const auto out = run_on_worker(std::chrono::seconds{60}, [seen]() -> WorkResult {
#if defined(__linux__)
        const long v = ::syscall(SYS_ioprio_get, 1 /* IOPRIO_WHO_PROCESS */, 0 /* the calling thread */);
        *seen = v < 0 ? -1 : static_cast<int>(v >> 13); // the class bits of the priority value
#else
        *seen = ::getiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD);
#endif
        return WorkResult{};
    });
    REQUIRE(out.status == RunStatus::completed);
    REQUIRE(out.value.has_value());
    CHECK_FALSE(out.value->threw);
    if (*seen < 0) {
        WARN("file_search worker environment: the I/O class could not be read here, it is not checked");
        return;
    }
#if defined(__linux__)
    CHECK(*seen == 3); // IOPRIO_CLASS_IDLE
#else
    CHECK(*seen == IOPOL_THROTTLE);
#endif
}

// ---- the extents shell over real descriptors ----

TEST_CASE("file_search extents shell: the state follows the errno of the call and, on macOS, the compressed flag",
          "[file_search][file_search_shell][file_search_extents]") {
    // A character device has no extents: the call answers ENOTTY (Linux) or ENOTSUP (macOS), the filesystem
    // not reporting them. A descriptor that is not open answers EBADF, a real failure.
    const int dev_null = ::open("/dev/null", O_RDONLY);
    REQUIRE(dev_null >= 0);
    struct stat st {};
    st.st_size = 10;
    CHECK(read_file_extents(dev_null, st).state == ExtentsState::unsupported);
#if defined(__APPLE__)
    // ENOTSUP on a file the filesystem keeps compressed is `compressed`, not `unsupported`.
    st.st_flags = UF_COMPRESSED;
    CHECK(read_file_extents(dev_null, st).state == ExtentsState::compressed);
    st.st_flags = 0;
#endif
    ::close(dev_null);

    const FileExtents bad = read_file_extents(-1, st);
    CHECK(bad.state == ExtentsState::failed);
    CHECK(bad.extents.empty());
    CHECK(bad.total == 0);
}

TEST_CASE("file_search extents shell: a dense, an empty and a sparse file read as the volume lays them out",
          "[file_search][file_search_shell][file_search_extents]") {
    Fixture fx{"yuzu_test_fs_shell_"};
    const fs::path dense = fx.root / "dense.bin";
    const fs::path empty = fx.root / "empty.bin";
    const fs::path hole = fx.root / "hole.bin";
    const fs::path sparse = fx.root / "sparse.bin";
    constexpr std::size_t kDense = 1024 * 1024;
    constexpr std::uintmax_t kLong = 64u * 1024 * 1024; // long enough that a volume keeps the gap as a hole
    write_file(dense, kDense);
    write_file(empty, 0);
    write_file(hole, 0);
    fs::resize_file(hole, kLong); // all hole: no byte was ever written
    write_file(sparse, 0);
    fs::resize_file(sparse, kLong);
    {
        std::fstream out(sparse, std::ios::in | std::ios::out | std::ios::binary); // 4 KiB written in the middle
        out.seekp(static_cast<std::streamoff>(kLong / 2));
        out << std::string(4096, 'y');
    }

    const FileExtents d = extents_of(dense);
    REQUIRE((d.state == ExtentsState::ok || d.state == ExtentsState::unsupported));
    if (d.state == ExtentsState::unsupported) {
        WARN("file_search extents: this volume does not report extents; the dense, empty and sparse checks are skipped");
        return;
    }
    CHECK(d.total >= 1);
    CHECK(d.total_exact);
    REQUIRE_FALSE(d.extents.empty());
    CHECK(d.extents.front().logical == 0);
    CHECK((d.extents.front().flags & kUnallocated) == 0);
    CHECK(listed_length(d) >= kDense); // allocation rounds up to blocks on some filesystems, never down
#if defined(__APPLE__)
    CHECK(listed_length(d) == kDense); // the macOS answer is the file's own byte range
#endif

    const FileExtents e = extents_of(empty);
    CHECK(e.state == ExtentsState::ok);
    CHECK(e.total == 0);
    CHECK(e.total_exact);
    CHECK(e.extents.empty());

    const FileExtents h = extents_of(hole);
    REQUIRE(h.state == ExtentsState::ok);
    CHECK(h.total_exact);
    const FileExtents s = extents_of(sparse);
    REQUIRE(s.state == ExtentsState::ok);
    CHECK(s.total_exact);
    CHECK(s.total >= 1);
    CHECK(std::ranges::any_of(s.extents, [](const Extent& x) { return (x.flags & kUnallocated) == 0; }));
    if (on_apfs(fx.root)) {
        // APFS reports the holes. A file never written is one unallocated extent over its whole length with
        // no physical offset; the written block splits the sparse file's range around allocated extents,
        // and the extents together cover the whole file.
        REQUIRE(h.extents.size() == 1);
        CHECK(h.total == 1);
        CHECK((h.extents[0].flags & kUnallocated) != 0);
        CHECK(h.extents[0].physical == 0);
        CHECK(h.extents[0].length == kLong);
        CHECK(std::ranges::any_of(s.extents, [](const Extent& x) { return (x.flags & kUnallocated) != 0; }));
        for (const auto& x : s.extents)
            if ((x.flags & kUnallocated) != 0)
                CHECK(x.physical == 0);
        CHECK(listed_length(s) == kLong);
    }
#if defined(__linux__)
    // Linux's interface lists data extents only: a file never written has none.
    CHECK(h.total == 0);
#endif
}

#if defined(__linux__)
TEST_CASE("file_search extents shell: a file with more extents than one request holds reports their count",
          "[file_search][file_search_shell][file_search_extents]") {
    Fixture fx{"yuzu_test_fs_shell_"};
    const fs::path many = fx.root / "many.bin";
    constexpr std::size_t kBlocks = kMaxExtents + 8;
    constexpr off_t kStride = 1024 * 1024; // the gap after each block keeps it an extent of its own
    {
        const yuzu::agent::ScopedFd fd{::open(many.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600)};
        REQUIRE(fd.valid());
        REQUIRE(::ftruncate(fd.get(), static_cast<off_t>(kBlocks) * kStride) == 0);
        const std::string block(4096, 'z');
        for (std::size_t i = 0; i < kBlocks; ++i)
            REQUIRE(::pwrite(fd.get(), block.data(), block.size(), static_cast<off_t>(i) * kStride) ==
                    static_cast<ssize_t>(block.size()));
        REQUIRE(::fsync(fd.get()) == 0); // the blocks are allocated before the extents are read
    }

    const FileExtents x = extents_of(many);
    REQUIRE((x.state == ExtentsState::ok || x.state == ExtentsState::unsupported));
    if (x.state == ExtentsState::unsupported) {
        WARN("file_search extents: this volume does not report extents; the count past one request is not checked");
        return;
    }
    CHECK(x.total == kBlocks);
    CHECK(x.total_exact);
    CHECK(x.extents.size() == kMaxExtents);
}
#endif

#if defined(__APPLE__)
TEST_CASE("file_search extents shell: a clone shares all its blocks and a plain file shares none",
          "[file_search][file_search_shell][file_search_extents]") {
    Fixture fx{"yuzu_test_fs_shell_"};
    const fs::path original = fx.root / "original.bin";
    const fs::path plain = fx.root / "plain.bin";
    const fs::path clone = fx.root / "clone.bin";
    write_file(original, 256 * 1024);
    write_file(plain, 256 * 1024);

    const FileExtents before = extents_of(original);
    REQUIRE((before.state == ExtentsState::ok || before.state == ExtentsState::unsupported));
    if (before.state != ExtentsState::ok || ::clonefile(original.c_str(), clone.c_str(), 0) != 0) {
        WARN("file_search extents: this volume cannot clone or does not report extents; the shared check is skipped");
        return;
    }
    for (const auto* p : {&original, &clone}) {
        const FileExtents x = extents_of(*p);
        REQUIRE(x.state == ExtentsState::ok);
        REQUIRE_FALSE(x.extents.empty());
        for (const auto& e : x.extents)
            CHECK((e.flags & kShared) != 0);
    }
    const FileExtents p = extents_of(plain);
    REQUIRE(p.state == ExtentsState::ok);
    for (const auto& e : p.extents)
        CHECK((e.flags & kShared) == 0);
}
#endif

// ---- the package_files probe over a real tree ----

namespace {

#if defined(__linux__)
constexpr bool kLinuxHost = true;
#else
constexpr bool kLinuxHost = false;
#endif

/// The components of an absolute path below "/", as the probe takes them.
std::vector<std::string> components_of(const fs::path& p) {
    std::vector<std::string> out;
    for (const auto& part : p)
        if (part != "/")
            out.push_back(part.string());
    return out;
}

ProbeResult look_at_path(const PackageProbe& probe, const fs::path& p) {
    return probe.look(components_of(p));
}

/// Restores the owner's rights on a directory the case locked, so the fixture can remove it.
struct Unlock {
    fs::path path;
    ~Unlock() {
        std::error_code ec;
        fs::permissions(path, fs::perms::owner_all, ec);
    }
};

} // namespace

TEST_CASE("file_search package probe: only Linux has a leg",
          "[file_search][file_search_shell][file_search_package_probe]") {
    CHECK(static_cast<bool>(os_make_package_probe()) == kLinuxHost);
}

TEST_CASE("file_search package probe: a file whose identity cannot be read is unreadable, with no facts",
          "[file_search][file_search_shell][file_search_package_probe]") {
    Fixture fx{"yuzu_test_fs_pkgstat_"};
    write_file(fx.root / "a.bin", 4096);

    int files_asked = 0;
    const PackageProbe failing = make_posix_package_probe([&files_asked](int fd, struct stat& st) {
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
            return ::fstat(fd, &st);
        ++files_asked;
        return -1;
    });
    const ProbeResult refused = look_at_path(failing, fx.root / "a.bin");
    CHECK(files_asked == 1);
    CHECK(refused.kind == ProbeKind::unreadable);
    CHECK_FALSE(refused.file.facts.opened);
    CHECK(refused.file.facts.size == 0);
    CHECK(refused.file.extents.extents.empty());
    CHECK(refused.id.file_id == 0);

    const ProbeResult read = look_at_path(make_posix_package_probe(), fx.root / "a.bin");
    CHECK(read.kind == ProbeKind::file);
    CHECK(read.file.facts.opened);
    CHECK(read.file.facts.size == 4096);
    CHECK(read.id.file_id != 0);
}

TEST_CASE("file_search package probe: a held directory is reused only while its name still leads to it",
          "[file_search][file_search_shell][file_search_package_probe]") {
    Fixture fx{"yuzu_test_fs_pkgheld_"};
    fs::create_directory(fx.root / "d");
    write_file(fx.root / "d" / "f.bin", 4096);
    const auto inode_of = [](const fs::path& p) {
        struct stat st {};
        REQUIRE(::stat(p.c_str(), &st) == 0);
        return static_cast<std::uint64_t>(st.st_ino);
    };

    int stats = 0; // one per directory opened, and one per file looked at
    const PackageProbe probe = make_posix_package_probe([&stats](int fd, struct stat& st) {
        ++stats;
        return ::fstat(fd, &st);
    });
    const ProbeResult first = look_at_path(probe, fx.root / "d" / "f.bin");
    REQUIRE(first.kind == ProbeKind::file);
    REQUIRE(first.id.file_id == inode_of(fx.root / "d" / "f.bin"));

    stats = 0;
    CHECK(look_at_path(probe, fx.root / "d" / "f.bin").id.file_id == first.id.file_id);
    CHECK(stats == 1); // every directory was held: only the file is statted

    fs::rename(fx.root / "d", fx.root / "old");
    fs::create_directory(fx.root / "d");
    write_file(fx.root / "d" / "f.bin", 8192);
    stats = 0;
    const ProbeResult replaced = look_at_path(probe, fx.root / "d" / "f.bin");
    REQUIRE(replaced.kind == ProbeKind::file);
    CHECK(replaced.id.file_id == inode_of(fx.root / "d" / "f.bin"));
    CHECK(replaced.id.file_id != first.id.file_id);
    CHECK(replaced.file.facts.size == 8192);
    CHECK(stats == 2); // the new directory and its file
}

TEST_CASE("file_search package probe: a directory whose identity cannot be read is unreadable",
          "[file_search][file_search_shell][file_search_package_probe]") {
    Fixture fx{"yuzu_test_fs_pkgdirstat_"};
    write_file(fx.root / "a.bin", 4096);
    bool fail_directories = true;
    const PackageProbe probe = make_posix_package_probe([&fail_directories](int fd, struct stat& st) {
        if (::fstat(fd, &st) != 0)
            return -1;
        return fail_directories && S_ISDIR(st.st_mode) ? -1 : 0;
    });
    const ProbeResult refused = look_at_path(probe, fx.root / "a.bin");
    CHECK(refused.kind == ProbeKind::unreadable);
    CHECK_FALSE(refused.file.facts.opened);

    fail_directories = false;
    const ProbeResult read = look_at_path(probe, fx.root / "a.bin");
    CHECK(read.kind == ProbeKind::file);
    CHECK(read.file.facts.size == 4096);
}

TEST_CASE("file_search package probe: a file, a directory, a link, a missing name and a FIFO each answer what they are",
          "[file_search][file_search_shell][file_search_package_probe]") {
    const PackageProbeFactory make = os_make_package_probe();
    if (!make)
        return; // off Linux, asserted by the case above
    Fixture fx{"yuzu_test_fs_pkgprobe_"};
    write_file(fx.root / "reg.bin", 5000);
    fs::create_directory(fx.root / "dir");
    fs::create_symlink(fx.root / "reg.bin", fx.root / "leaf_link");
    REQUIRE(::mkfifo((fx.root / "fifo").c_str(), 0600) == 0);
    const PackageProbe probe = make();

    // A regular file: the facts are those of the opened descriptor, the identity is the filesystem's own.
    struct stat st {};
    REQUIRE(::stat((fx.root / "reg.bin").c_str(), &st) == 0);
    const ProbeResult reg = look_at_path(probe, fx.root / "reg.bin");
    CHECK(reg.kind == ProbeKind::file);
    CHECK(reg.file.facts.opened);
    CHECK(reg.file.facts.size == 5000);
    REQUIRE(reg.file.facts.mtime.has_value());
    CHECK(*reg.file.facts.mtime == static_cast<std::int64_t>(st.st_mtime));
    CHECK(reg.id.dev == static_cast<std::uint64_t>(st.st_dev));
    CHECK(reg.id.file_id == static_cast<std::uint64_t>(st.st_ino));
    // `failed` is what the extents stay when no descriptor fact was read, so ok or unsupported shows they ran.
    CHECK((reg.file.extents.state == ExtentsState::ok || reg.file.extents.state == ExtentsState::unsupported));

    const ProbeResult dir = look_at_path(probe, fx.root / "dir");
    CHECK(dir.kind == ProbeKind::directory);
    CHECK_FALSE(dir.file.facts.opened);

    // A link at the leaf is counted as a link: its target is never looked at.
    const ProbeResult leaf_link = look_at_path(probe, fx.root / "leaf_link");
    CHECK(leaf_link.kind == ProbeKind::link);
    CHECK_FALSE(leaf_link.first_hop_link);
    CHECK_FALSE(leaf_link.file.facts.opened);

    // Absent names are definitive answers: a missing leaf, a missing hop and a hop that is a file (ENOTDIR).
    CHECK(look_at_path(probe, fx.root / "nothing.bin").kind == ProbeKind::missing);
    CHECK(look_at_path(probe, fx.root / "nodir" / "x.bin").kind == ProbeKind::missing);
    CHECK(look_at_path(probe, fx.root / "reg.bin" / "x").kind == ProbeKind::missing);

    // Neither a regular file nor a directory nor a link: refused.
    const ProbeResult fifo = look_at_path(probe, fx.root / "fifo");
    CHECK(fifo.kind == ProbeKind::unreadable);
    CHECK_FALSE(fifo.file.facts.opened);

    CHECK(probe.look({}).kind == ProbeKind::unreadable); // the probe is told a path has a component
}

TEST_CASE("file_search package probe: a link on the way is counted and nothing beneath it is opened",
          "[file_search][file_search_shell][file_search_package_probe]") {
    const PackageProbeFactory make = os_make_package_probe();
    if (!make)
        return;
    Fixture fx{"yuzu_test_fs_pkgprobe_"};
    fs::create_directory(fx.root / "dir");
    write_file(fx.root / "dir" / "inner.bin", 11);
    fs::create_directory_symlink(fx.root / "dir", fx.root / "hop_link");
    const PackageProbe probe = make();

    // The target of the link holds the file, so a followed link would answer `file`.
    const ProbeResult through = look_at_path(probe, fx.root / "hop_link" / "inner.bin");
    CHECK(through.kind == ProbeKind::link);
    CHECK_FALSE(through.first_hop_link); // the link is not the first component of this path
    CHECK_FALSE(through.file.facts.opened);
    CHECK(through.file.facts.size == 0);

    // A refused look leaves the probe usable.
    const ProbeResult direct = look_at_path(probe, fx.root / "dir" / "inner.bin");
    CHECK(direct.kind == ProbeKind::file);
    CHECK(direct.file.facts.size == 11);

    // The first component as a link (the merged-usr shape): flagged, on a host whose /bin is a link.
    std::error_code ec;
    if (fs::is_symlink("/bin", ec)) {
        const ProbeResult bin = probe.look({"bin", "sh"});
        CHECK(bin.kind == ProbeKind::link);
        CHECK(bin.first_hop_link);
        CHECK_FALSE(bin.file.facts.opened);
    }
}

TEST_CASE("file_search package probe: paths under one directory share its descriptor and a sibling directory does not inherit it",
          "[file_search][file_search_shell][file_search_package_probe]") {
    const PackageProbeFactory make = os_make_package_probe();
    if (!make)
        return;
    Fixture fx{"yuzu_test_fs_pkgprobe_"};
    fs::create_directory(fx.root / "dir");
    fs::create_directory(fx.root / "dir2");
    write_file(fx.root / "reg.bin", 5000);
    write_file(fx.root / "dir" / "inner.bin", 11);
    write_file(fx.root / "dir" / "second.bin", 22);
    write_file(fx.root / "dir2" / "other.bin", 33);
    const PackageProbe probe = make();

    // Every answer is checked by the size of the file reached, which names the directory it came from.
    const auto size_of = [&](const fs::path& p) {
        const ProbeResult r = look_at_path(probe, p);
        return r.kind == ProbeKind::file ? static_cast<std::int64_t>(r.file.facts.size) : std::int64_t{-1};
    };
    CHECK(size_of(fx.root / "dir" / "inner.bin") == 11);
    CHECK(size_of(fx.root / "dir" / "second.bin") == 22);   // the held directory is reused
    CHECK(size_of(fx.root / "dir2" / "other.bin") == 33);   // a sibling: the stale hop is dropped
    CHECK(size_of(fx.root / "dir" / "other.bin") == -1);    // and `dir` is not inherited by the sibling's file
    CHECK(size_of(fx.root / "dir" / "inner.bin") == 11);    // back again
    CHECK(size_of(fx.root / "reg.bin") == 5000);            // a shorter path drops every hop it does not share
    CHECK(look_at_path(probe, fx.root / "dir" / "nothing").kind == ProbeKind::missing);
    CHECK(size_of(fx.root / "dir2" / "other.bin") == 33);   // a miss does not poison the next look
}

TEST_CASE("file_search package probe: a directory the account cannot enter is denied, not missing",
          "[file_search][file_search_shell][file_search_package_probe]") {
    const PackageProbeFactory make = os_make_package_probe();
    if (!make)
        return;
    Fixture fx{"yuzu_test_fs_pkgprobe_"};
    const fs::path locked = fx.root / "locked";
    fs::create_directory(locked);
    Unlock restore{locked};
    fs::permissions(locked, fs::perms::none);
    // The case holds only where the refusal is real for this account: not root, and no capability the
    // probe's lookup hook could raise.
    bool refused = false;
    {
        const yuzu::agent::ScopedFd entered{::open(locked.c_str(), O_RDONLY | O_DIRECTORY)};
        refused = !entered && errno == EACCES; // errno is read while the owner is alive: its destructor may close
    }
#if defined(__linux__)
    const auto own = caps::detail::read_caps();
    refused = refused && own.has_value() && !own->permitted.has(caps::kCapDacReadSearch);
#endif
    if (!refused) {
        WARN("file_search package probe: this account can enter a directory with no rights, the denied check is skipped");
        return;
    }
    const PackageProbe probe = make();
    CHECK(look_at_path(probe, locked / "child").kind == ProbeKind::denied);
}

TEST_CASE("file_search package probe: the alias link text is read as written, never followed, only for the six names",
          "[file_search][file_search_shell][file_search_package_probe]") {
    const PackageProbeFactory make = os_make_package_probe();
    if (!make)
        return;
    const PackageProbe probe = make();
    for (const char* name : {"bin", "sbin", "lib", "lib32", "lib64", "libx32"}) {
        // An independent read of the same link: its text, or nothing when it is no link on this host.
        std::error_code ec;
        const fs::path text = fs::read_symlink(fs::path{"/"} / name, ec);
        const std::string expected = text.string();
        const auto got = probe.link_text(name);
        INFO("name: " << name);
        if (!ec && !expected.empty() && expected.size() < 64)
            CHECK(got == std::optional<std::string>{expected});
        else
            CHECK_FALSE(got.has_value());
    }
    // Only the six names are read: /proc/self is a link on every Linux host, and a name outside the six that
    // names it is refused before any read.
    std::error_code ec;
    if (fs::is_symlink("/proc/self", ec))
        CHECK_FALSE(probe.link_text("proc/self").has_value());
}

// ---- the name rule of each OS ----

TEST_CASE("file_search names: the rule of this OS is named and compiles a pattern",
          "[file_search][file_search_shell][file_search_names]") {
    const fsr::NameSemantics sem = os_name_semantics();
#if defined(__APPLE__)
    CHECK(sem.id == "macos_nfc_casefold_v1");
#else
    CHECK(sem.id == "bytes");
    // Byte for byte: a case difference is a different name.
    const auto p = fsr::Pattern::compile("yuzu-fs-ctl*", sem);
    REQUIRE(p.has_value());
    CHECK(p->evaluate("yuzu-fs-ctl-1") == fsr::Match::yes);
    CHECK(p->evaluate("Yuzu-fs-ctl-1") == fsr::Match::no);
#endif
}

// ---- the walk and the plan's network spellings ----

TEST_CASE("file_search walk: no hop looks up a share the plan pruned, however the path spells it",
          "[file_search][file_search_shell][firmlinks]") {
    const Fixture fx{"yuzu_test_fs_share"};
    const std::string top = fx.root.string();
    fs::create_directories(fx.root / "nas" / "inner");
    fs::create_directories(fx.root / "keep");
    const std::string data = "/System/Volumes/Data";
#if defined(__APPLE__)
    const std::vector<std::string> shares{"/nas", "/NAS"}; // the second in another case than the directory
    const std::vector<std::string> forms{"", data};
#else
    const std::vector<std::string> shares{"/nas"};
    const std::vector<std::string> forms{""}; // no Data volume to walk
#endif
    for (const std::string& share : shares) {
        for (const std::string& form : forms) {
          for (const std::string& listed : {top + share, data + top + share}) {
            CAPTURE(listed, form);
            yuzu::file_search_test::Mounts m;
            m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1").add(data, "apfs", "1:5", "/", "/dev/disk3s5");
            m.add(listed, "nfs4", "9:9", "/", "server:/share");
            const VolumePlan plan = build_plan(m.table(), form + top, Os::macos);
            REQUIRE(plan.units.size() == 1);
            const Unit& unit = plan.units[0];
            const std::string hop = unit.walk_root + "/nas";
            std::vector<std::string> log;
            auto leg = fsw::make_search_leg(
                unit.prune, [&log](const std::string& path) { log.push_back(path); }, {}, {}, unit.network);
            const auto top_listing = leg.ops.list(unit.walk_root, 100);
            REQUIRE_FALSE(top_listing.error);
            // the directory spelled as the share is pruned silently; spelled otherwise it is a gap, never entered
            REQUIRE(top_listing.entries.size() == (share == "/nas" ? 1u : 2u));
            CHECK(top_listing.entries[0].name == "keep");
            if (share != "/nas")
                CHECK(top_listing.entries[1].gap == fsr::GapCause::network_mount);
            CHECK(leg.ops.list(hop, 100).error);
            CHECK(leg.ops.list(hop + "/inner", 100).error);
            CHECK(leg.root_state(hop) != fsw::RootState::ok);
            CHECK(std::ranges::none_of(log, [&](const std::string& s) { return s.starts_with(hop); }));
            CHECK(os_make_leg(unit).ops.list(hop, 100).error); // the shell's own leg is given the same set
          }
        }
    }
}

TEST_CASE("file_search posix: a directory skipped only through the typed root's spelling is a gap",
          "[file_search][file_search_shell]") {
    // The table lists the mount under NAS and the search names nas: on a case-sensitive volume nas/disk is a
    // directory of its own, so leaving it out has to be said.
    yuzu::test::TempDir tmp;
    fs::create_directories(tmp.path);
    const std::string top = fs::canonical(tmp.path).string();
    fs::create_directories(top + "/nas/disk/inner");
    fs::create_directories(top + "/nas/keep");
    for (const std::string fstype : {"apfs", "exfat", "nfs4"}) {
        CAPTURE(fstype);
        yuzu::file_search_test::Mounts m;
        m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1").add(top + "/NAS/disk", fstype, "9:9", "/", "/dev/disk9s1");
        const VolumePlan plan = build_plan(m.table(), top + "/nas", Os::macos);
        REQUIRE(plan.units.size() >= 1);
        const Unit& unit = plan.units[0];
        REQUIRE(unit.walk_root == top + "/nas");
        REQUIRE(unit.respelled == std::vector<std::string>{top + "/nas/disk"});
        // only a mount a search enters is answered for: a refused one's entry is a gap with nothing of it read
        const bool admitted = fstype == "apfs";
        REQUIRE(unit.answered == (admitted ? unit.respelled : std::vector<std::string>{}));
        std::vector<std::string> asked;
        fsw::SearchHooks hooks;
        if (!admitted) // would answer another device, which would leave the entry out
            hooks.device = [&asked](const std::string& path) {
                asked.push_back(path);
                return std::uint64_t{1};
            };
        auto leg = fsw::make_search_leg(unit.prune, {}, std::move(hooks), {}, unit.network, unit.respelled, unit.answered);
        const auto listing = leg.ops.list(unit.walk_root, 100);
        REQUIRE_FALSE(listing.error);
        CHECK(asked.empty());
        REQUIRE(listing.entries.size() == 2);
#if defined(__APPLE__)
        const auto cause = fstype == "nfs4" ? fsr::GapCause::network_mount : fsr::GapCause::other_device;
#else
        const auto cause = fsr::GapCause::other_device; // only Apple builds fold the walk's mount spellings
#endif
        for (const auto& e : listing.entries)
            CHECK(e.gap == (e.name == "disk" ? std::optional{cause} : std::nullopt));
        CHECK(leg.ops.list(top + "/nas/disk", 100).error); // still never entered
        CHECK(os_make_leg(unit).ops.list(top + "/nas/disk", 100).error);
        const auto shell = os_make_leg(unit).ops.list(unit.walk_root, 100); // the shell passes `respelled` on
        CHECK(std::ranges::count_if(shell.entries, [](const auto& e) { return e.gap.has_value(); }) == 1);
    }
}

TEST_CASE("file_search posix: a respelled entry on another device is the listed mount and is left out",
          "[file_search][file_search_shell]") {
    yuzu::test::TempDir tmp;
    fs::create_directories(tmp.path);
    const std::string top = fs::canonical(tmp.path).string();
    fs::create_directories(top + "/disk/inner");
    fs::create_directories(top + "/keep");
    const std::string entry = top + "/disk";
    struct Case {
        std::uint64_t device; // what the entry's device read answers; the directory's own is never 1
        bool network;
        bool answered;
        std::optional<fsr::GapCause> gap; // nullopt: left out
    };
    for (const Case c : {Case{1, false, true, std::nullopt}, Case{0, false, true, fsr::GapCause::other_device},
                         Case{1, true, true, fsr::GapCause::network_mount},
                         Case{1, false, false, fsr::GapCause::other_device}}) {
        CAPTURE(c.device, c.network, c.answered);
        std::vector<std::string> log, asked;
        fsw::SearchHooks hooks;
        hooks.device = [&](const std::string& path) {
            asked.push_back(path);
            return c.device;
        };
        auto leg = fsw::make_search_leg({entry}, [&log](const std::string& p) { log.push_back(p); }, std::move(hooks),
                                        {}, c.network ? std::vector<std::string>{entry} : std::vector<std::string>{},
                                        {entry}, c.answered ? std::vector<std::string>{entry} : std::vector<std::string>{});
        const auto listing = leg.ops.list(top, 100);
        REQUIRE_FALSE(listing.error);
        CHECK(listing.entries.size() == (c.gap ? 2u : 1u));
        for (const auto& e : listing.entries)
            CHECK(e.gap == (e.name == "disk" ? c.gap : std::nullopt));
        // a network spelling is answered before anything of it is read; of the others only an answered one is read
        const bool read = c.answered && !c.network;
        CHECK(asked == (read ? std::vector<std::string>{entry} : std::vector<std::string>{}));
        CHECK(std::ranges::count(log, entry) == (read ? 1 : 0));
        CHECK(std::ranges::none_of(log, [&](const std::string& p) { return p.starts_with(entry + "/"); }));
        CHECK(leg.ops.list(entry, 100).error);
    }
}

#if defined(__APPLE__)
TEST_CASE("file_search posix: a root typed in another case over a mount its unit searches leaves no gap",
          "[file_search][file_search_shell]") {
    yuzu::test::TempDir tmp;
    fs::create_directories(tmp.path);
    const std::string top = fs::canonical(tmp.path).string();
    fs::create_directories(top + "/nas/disk/inner");
    fs::create_directories(top + "/nas/keep");
    yuzu::file_search_test::Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1").add(top + "/nas/disk", "apfs", "9:9", "/", "/dev/disk9s1");
    const VolumePlan plan = build_plan(m.table(), top + "/NAS", Os::macos);
    REQUIRE(plan.units.size() == 2); // the containing volume and the mount, which is searched as its own unit
    const Unit& unit = plan.units[0];
    REQUIRE(unit.walk_root == top + "/NAS");
    REQUIRE(unit.respelled == std::vector<std::string>{top + "/NAS/disk"});
    REQUIRE(unit.answered == unit.respelled);
    fsw::SearchHooks hooks; // the temp tree is one device: the seam answers for the volume mounted there
    hooks.device = [](const std::string&) { return std::uint64_t{1}; };
    auto leg =
        fsw::make_search_leg(unit.prune, {}, std::move(hooks), {}, unit.network, unit.respelled, unit.answered);
    std::vector<std::string> seen;
    const auto res = fsw::walk_ordered(
        unit.walk_root, {}, {}, leg.ops, std::chrono::steady_clock::time_point::max(),
        [&seen](const std::string&, const fsw::DirEntry& e, std::uint64_t) {
            seen.push_back(e.name);
            return true;
        });
    CHECK(res.gaps.empty());
    CHECK(res.stop == fsw::Stop::complete);
    CHECK(seen == std::vector<std::string>{"keep"});
}

TEST_CASE("file_search posix: the plugin's leg leaves out a mount below a root typed in another case",
          "[file_search][file_search_shell]") {
    // /System/Volumes/VM is a volume of every macOS install: a second device, which no temp tree holds.
    yuzu::file_search_test::Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1").add("/System/Volumes/VM", "apfs", "1:6", "/", "/dev/disk3s6");
    const VolumePlan plan = build_plan(m.table(), "/system/volumes", Os::macos);
    REQUIRE_FALSE(plan.units.empty());
    const Unit& unit = plan.units[0];
    REQUIRE(unit.answered == std::vector<std::string>{"/system/volumes/VM"});
    const auto listing = os_make_leg(unit).ops.list(unit.walk_root, 100);
    REQUIRE_FALSE(listing.error);
    CHECK(std::ranges::none_of(listing.entries, [](const auto& e) { return e.name == "VM"; }));
}

TEST_CASE("file_search posix: a share's Data spelling is named only where it is listed, and never read",
          "[file_search][file_search_shell][firmlinks]") {
    yuzu::test::TempDir tmp;
    fs::create_directories(tmp.path);
    const std::string top = fs::canonical(tmp.path).string(); // under /private, which the Data volume holds
    const std::string data = "/System/Volumes/Data";
    // case bit 0: the directory is there; bit 1: a partly verified firmlink list, no pair of which covers the share
    for (const int variant : {0, 1, 2, 3}) {
        const bool listed = (variant & 1) == 0;
        CAPTURE(listed, variant);
        const std::string name = listed ? "/share" : "/gone";
        if (listed)
            fs::create_directories(top + name + "/inner");
        yuzu::file_search_test::Mounts m;
        m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1")
            .add(data, "apfs", "1:5", "/", "/dev/disk3s5")
            .add(top + name, "nfs4", "0:9", "/", "nas:/x");
        auto table = m.table();
        if (variant >= 2)
            table.firmlinks = std::vector<yuzu::shared::Firmlink>{{"/Users", "Users"}};
        const VolumePlan plan = build_plan(table, data + top, Os::macos);
        REQUIRE(plan.units.size() == 1);
        const Unit& unit = plan.units[0];
        CHECK(unit.answered.empty());
        const std::string other = data + top + name;
        CHECK(std::ranges::none_of(plan.refused, [&](const auto& r) { return r.mount_point == other; }));
        std::vector<std::string> log;
        auto leg = fsw::make_search_leg(
            unit.prune, [&log](const std::string& path) { log.push_back(path); }, {}, {}, unit.network, unit.respelled,
            unit.answered);
        const auto listing = leg.ops.list(unit.walk_root, 100);
        REQUIRE_FALSE(listing.error);
        const auto named = std::ranges::count_if(
            listing.entries, [](const auto& e) { return e.gap == fsr::GapCause::network_mount; });
        CHECK(named == (listed ? 1 : 0));
        CHECK(leg.ops.list(other, 100).error);
        CHECK(std::ranges::none_of(log, [&](const std::string& p) { return p == other || p.starts_with(other + "/"); }));
    }
}

TEST_CASE("file_search posix: with no firmlink list the Data tree's leg never opens a refused mount's Data spelling",
          "[file_search][file_search_shell][firmlinks]") {
    yuzu::test::TempDir tmp;
    fs::create_directories(tmp.path);
    const std::string top = fs::canonical(tmp.path).string(); // under /private, which the Data volume holds
    fs::create_directories(top + "/disk/inner");
    const std::string data = "/System/Volumes/Data";
    yuzu::file_search_test::Mounts m;
    m.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1")
        .add(data, "apfs", "1:5", "/", "/dev/disk3s5")
        .add(top + "/disk", "exfat", "9:9", "/", "/dev/disk9s1");
    const VolumePlan plan = build_plan(m.table(), data + top, Os::macos);
    REQUIRE(plan.units.size() == 1);
    const Unit& unit = plan.units[0];
    const std::string left_out = data + top + "/disk";
    REQUIRE(unit.respelled == std::vector<std::string>{left_out});
    CHECK(unit.answered.empty());
    std::vector<std::string> log, asked;
    fsw::SearchHooks hooks; // would answer another device: nothing answers for this spelling, so it is not asked
    hooks.device = [&asked](const std::string& path) {
        asked.push_back(path);
        return std::uint64_t{1};
    };
    auto leg = fsw::make_search_leg(
        unit.prune, [&log](const std::string& path) { log.push_back(path); }, std::move(hooks), {}, unit.network,
        unit.respelled, unit.answered);
    const auto listing = leg.ops.list(unit.walk_root, 100);
    REQUIRE_FALSE(listing.error);
    REQUIRE(listing.entries.size() == 1);
    CHECK(listing.entries[0].gap == fsr::GapCause::other_device);
    CHECK(asked.empty());
    CHECK(leg.ops.list(left_out, 100).error);
    CHECK(std::ranges::none_of(log, [&](const std::string& p) { return p.starts_with(left_out); }));
    CHECK(os_make_leg(unit).ops.list(left_out, 100).error);
}
#endif

TEST_CASE("file_search posix: the mount read answers nothing once the stop flag is set",
          "[file_search][file_search_shell]") {
    CHECK_FALSE(os_read_mounts("/", [] { return true; }, false));
#if defined(__APPLE__)
    int polls = 0; // set after the table read: the firmlink read is not made
    CHECK_FALSE(os_read_mounts("/", [&polls] { return ++polls > 1; }, false));
    CHECK(polls == 2);
#elif defined(__linux__)
    REQUIRE(os_read_mounts("/", [] { return false; }, false).has_value()); // positive control
    int polls = 0; // set at the second poll, the one before the first read of the table
    CHECK_FALSE(os_read_mounts("/", [&polls] { return ++polls > 1; }, false));
    CHECK(polls == 2);
#endif
}

// ---- the digest hook ----

namespace {

std::atomic<int> g_chunks{0};

/// What agent core's seam serves: a three-byte file, device 7, file 9.
yuzu::shared::fs_read::Chunk abc_chunk(const std::string&, std::uint64_t offset, std::size_t) {
    ++g_chunks;
    yuzu::shared::fs_read::Chunk c;
    c.status = yuzu::shared::fs_read::ReadStatus::ok;
    c.stamp = {7, 9, 3, 0, 0, 0, 0};
    c.bytes = yuzu::shared::SecretBytes(std::string_view{"abc"}.substr(std::min<std::uint64_t>(offset, 3)));
    c.eof = true;
    return c;
}

const ReservedCheck kNotReserved = [](const std::string&) { return false; };

fsw::DirEntry named(const char* name) {
    fsw::DirEntry e;
    e.name = name;
    return e;
}

} // namespace

TEST_CASE("file_search digest: the hook refuses the unit's network spellings on its own open",
          "[file_search][file_search_shell][file_search_digest]") {
    // Refused on the path, before any open, so nothing need exist and no mount table is read.
    const std::string top = "/yuzu_test_digest_no_such_dir";
    Unit unit;
    unit.walk_root = top;
    unit.network = {top + "/share", top + "/caf\xC3\xA9"};
    const auto cause = [](const Unit& u, const std::string& dir) {
        const DigestFacts d = os_make_leg(u).digest(dir, named("f"), {}, kNotReserved, {});
        CHECK(d.digest.read.end == yuzu::shared::fs_read::StreamEnd::unreadable);
        return d.digest.read.cause;
    };
    using yuzu::shared::fs_read::ReadStatus;
    CHECK(cause(unit, top + "/share") == ReadStatus::mount_refused);
#if defined(__APPLE__)
    CHECK(cause(unit, top + "/SHARE") == ReadStatus::mount_refused);      // a case twin
    CHECK(cause(unit, top + "/cafe\xCC\x81") == ReadStatus::mount_refused); // the decomposed spelling
    CHECK(cause(unit, "/System/Volumes/Data" + top + "/share") == ReadStatus::mount_refused); // the Data volume's
#endif
    unit.network.clear(); // the control: with no list the same path is only not found
    CHECK(cause(unit, top + "/share") == ReadStatus::not_found);
}

TEST_CASE("file_search digest: the hook hashes agent core's chunks, holds them to the listed identity and reads no "
          "reserved file",
          "[file_search][file_search_shell][file_search_digest]") {
    using yuzu::shared::fs_read::StreamEnd;
    const yuzu::test::ScopeExit restore{[] { yuzu::agent::detail::set_file_content_for_test(nullptr, false); }};
    yuzu::agent::detail::set_file_content_for_test(&abc_chunk, true);
    const UnitLeg leg = os_make_leg(Unit{});
    const DigestFacts read = leg.digest("/d", named("f"), {7, 9}, kNotReserved, {});
    CHECK_FALSE(read.reserved);
    REQUIRE(read.digest.read.end == StreamEnd::ok);
    yuzu::shared::Sha256 abc;
    abc.update("abc", 3);
    CHECK(read.digest.sha256 == abc.hex_digest());
    CHECK(leg.digest("/d", named("f"), {7, 10}, kNotReserved, {}).digest.read.end == StreamEnd::changed);
    CHECK(leg.digest("/d", named("f"), {7, 9}, kNotReserved, [] { return true; }).digest.read.end ==
          StreamEnd::stopped);

    g_chunks = 0;
    CHECK(leg.digest("/d", named("f"), {7, 9}, [](const std::string& p) { return p == "/d/f"; }, {}).reserved);
    CHECK(leg.digest("/d", named("f"), {7, 9}, ReservedCheck{}, {}).reserved); // no check: refused
    CHECK(g_chunks.load() == 0);
}

#if defined(__APPLE__)
TEST_CASE("file_search names: macOS folds ASCII inline and normalises and folds everything else",
          "[file_search][file_search_shell][file_search_names]") {
    CHECK(macos_canonical_name("Yuzu-FS-Ctl.BIN") == "yuzu-fs-ctl.bin");
    CHECK(macos_canonical_name("") == "");

    // NFC and NFD spellings of one name, in either case, compare as the same bytes.
    const std::string nfc = "Caf\xC3\xA9";        // e acute, one scalar
    const std::string nfd = "Cafe\xCC\x81";       // e then a combining acute
    const std::string upper = "CAF\xC3\x89";      // E acute, upper case
    CHECK(macos_canonical_name(nfc) == macos_canonical_name(nfd));
    CHECK(macos_canonical_name(nfc) == macos_canonical_name(upper));
    CHECK(macos_canonical_name(nfc) != nfc.substr(0, 3));

    // Not well-formed UTF-8 compares as the bytes it is, in any case.
    const std::string broken = "AB\xFF\xFE" "cd";
    CHECK(macos_canonical_name(broken) == broken);

    // The canonicaliser adds no wildcard: a name with none yields none.
    for (const auto& n : {nfc, nfd, upper, std::string{"a b"}}) {
        const std::string c = macos_canonical_name(n);
        CHECK(c.find('*') == std::string::npos);
        CHECK(c.find('?') == std::string::npos);
    }
}

TEST_CASE("file_search names: a macOS pattern in one spelling and case matches a name in another",
          "[file_search][file_search_shell][file_search_names]") {
    const fsr::NameSemantics sem = os_name_semantics();
    const auto p = fsr::Pattern::compile("CAF\xC3\x89-yuzu-ctl*", sem); // upper case, composed
    REQUIRE(p.has_value());
    CHECK(p->evaluate("cafe\xCC\x81-yuzu-ctl-1.bin") == fsr::Match::yes); // lower case, decomposed
    CHECK(p->evaluate("Caf\xC3\xA9-yuzu-ctl") == fsr::Match::yes);
    CHECK(p->evaluate("cafe-yuzu-ctl-1.bin") == fsr::Match::no); // no accent: a different name
    CHECK(p->semantics_id() == "macos_nfc_casefold_v1");
}

// ---- the mount table of macOS as plan input ----

namespace {

void fill_field(char* field, std::size_t size, const char* text) {
    std::memset(field, 0, size);
    std::strncpy(field, text, size - 1);
}

struct statfs entry(const char* on, const char* type, const char* from, std::int32_t fsid0, std::int32_t fsid1,
                    std::uint32_t flags = 0) {
    struct statfs s {};
    s.f_flags = flags;
    fill_field(s.f_mntonname, sizeof s.f_mntonname, on);
    fill_field(s.f_fstypename, sizeof s.f_fstypename, type);
    fill_field(s.f_mntfromname, sizeof s.f_mntfromname, from);
    s.f_fsid.val[0] = fsid0;
    s.f_fsid.val[1] = fsid1;
    return s;
}

} // namespace

TEST_CASE("file_search macOS mounts: statfs entries become mount rows in table order, with the id read unsigned",
          "[file_search][file_search_shell][file_search_mounts]") {
    struct statfs t[3] = {entry("/", "apfs", "/dev/disk3s1s1", 0x1000010, 0x19),
                          entry("/System/Volumes/Data", "apfs", "/dev/disk3s5", -2, 0x19), entry("", "apfs", "x", 1, 1)};
    const yuzu::shared::MountTable m = yuzu::shared::macos_mount_entries(t, 3);
    REQUIRE(m.entries.size() == 2);
    CHECK(m.malformed == 1); // the entry with no mount point yields no row
    CHECK(m.entries[0].mount_point == "/");
    CHECK(m.entries[0].root == "/");
    CHECK(m.entries[0].fstype == "apfs");
    CHECK(m.entries[0].source == "/dev/disk3s1s1");
    CHECK(m.entries[0].dev_major == 0x1000010u);
    CHECK(m.entries[0].dev_minor == 0x19u);
    CHECK(m.entries[1].mount_point == "/System/Volumes/Data");
    CHECK(m.entries[1].dev_major == 0xFFFFFFFEu); // zero-extended, never sign-extended into a 64-bit value
}

TEST_CASE("file_search macOS mounts: a name field with no terminator is read to its end and no further",
          "[file_search][file_search_shell][file_search_mounts]") {
    struct statfs t[1] = {};
    std::memset(t[0].f_mntonname, 'a', sizeof t[0].f_mntonname); // every byte set: no NUL
    t[0].f_mntonname[0] = '/';
    std::strcpy(t[0].f_fstypename, "apfs");
    const yuzu::shared::MountTable m = yuzu::shared::macos_mount_entries(t, 1);
    REQUIRE(m.entries.size() == 1);
    CHECK(m.entries[0].mount_point.size() == sizeof t[0].f_mntonname);
}

TEST_CASE("file_search macOS mounts: a realistic table plans the system volume and refuses the data volume as firmlinks_only",
          "[file_search][file_search_shell][file_search_mounts]") {
    struct statfs t[4] = {entry("/", "apfs", "/dev/disk3s1s1", 0x1000010, 0x19),
                          entry("/System/Volumes/Data", "apfs", "/dev/disk3s5", 0x1000011, 0x19),
                          entry("/System/Volumes/VM", "apfs", "/dev/disk3s6", 0x1000012, 0x19),
                          entry("/dev", "devfs", "devfs", 0x1000013, 0x13)};
    const VolumePlan plan = build_plan(yuzu::shared::macos_mount_entries(t, 4), "/", Os::macos);
    REQUIRE(plan.valid);
    REQUIRE(plan.units.size() == 1); // the system volume and the VM volume are one disk container: one unit
    CHECK(plan.units[0].mount_point == "/");
    REQUIRE(plan.units[0].more.size() == 1);
    CHECK(plan.units[0].more[0].mount_point == "/System/Volumes/VM");
    REQUIRE(plan.refused.size() == 2);
    for (const auto& r : plan.refused) {
        if (r.mount_point == "/System/Volumes/Data")
            CHECK(r.reason == fsr::Reason::firmlinks_only);
        else
            CHECK(r.reason == fsr::Reason::fstype_not_allowed);
    }
}

TEST_CASE("file_search macOS mounts: the removable and do-not-browse flags of the kernel become the entry's two booleans",
          "[file_search][file_search_shell][file_search_mounts]") {
    struct statfs t[3] = {entry("/", "apfs", "/dev/disk3s1s1", 1, 1, 0x4480d001),
                          entry("/System/Volumes/Hardware", "apfs", "/dev/disk1s3", 2, 1, MNT_DONTBROWSE | MNT_LOCAL),
                          entry("/Volumes/img", "apfs", "/dev/disk6s1", 3, 1, MNT_REMOVABLE | MNT_LOCAL)};
    const yuzu::shared::MountTable m = yuzu::shared::macos_mount_entries(t, 3);
    REQUIRE(m.entries.size() == 3);
    CHECK_FALSE(m.entries[0].removable);
    CHECK_FALSE(m.entries[0].hidden);
    CHECK_FALSE(m.entries[1].removable);
    CHECK(m.entries[1].hidden);
    CHECK(m.entries[2].removable);
    CHECK_FALSE(m.entries[2].hidden);
}

TEST_CASE("file_search macOS mounts: the table measured on a Mac with two APFS containers and two attached disk images "
          "plans the boot container as one unit and refuses the rest",
          "[file_search][file_search_shell][file_search_mounts]") {
    // Every field is as getmntinfo_r_np(MNT_NOWAIT) answered: the mount-from and mount-on names, the type, the id and
    // the flags. Container 3 holds the sealed system volume and Data; container 1 is the firmware container; the hfs
    // volume is an installer image and the last apfs volume an image attached with hdiutil.
    constexpr std::uint32_t kSystem = 0x4480d001, kHiddenVolume = 0x04909000, kHiddenNoExec = 0x14909004,
                            kData = 0x04909080, kHiddenAuto = 0x04500000, kImageHfs = 0x04309219, kImageApfs = 0x04a09218;
    struct statfs t[13] = {
        entry("/", "apfs", "/dev/disk3s1s1", 16777235, 26, kSystem),
        entry("/dev", "devfs", "devfs", -697486939, 19, 0x04101000),
        entry("/System/Volumes/VM", "apfs", "/dev/disk3s6", 16777231, 26, kHiddenNoExec),
        entry("/System/Volumes/Preboot", "apfs", "/dev/disk3s2", 16777230, 26, kHiddenVolume),
        entry("/System/Volumes/Update", "apfs", "/dev/disk3s4", 16777234, 26, kHiddenVolume),
        entry("/System/Volumes/xarts", "apfs", "/dev/disk1s2", 16777221, 26, kHiddenNoExec),
        entry("/System/Volumes/iSCPreboot", "apfs", "/dev/disk1s1", 16777222, 26, kHiddenVolume),
        entry("/System/Volumes/Hardware", "apfs", "/dev/disk1s3", 16777224, 26, kHiddenVolume),
        entry("/System/Volumes/Data", "apfs", "/dev/disk3s5", 16777233, 26, kData),
        entry("/System/Volumes/Data/home", "autofs", "map auto_home", 889192451, 29, kHiddenAuto),
        entry("/Volumes/Recovery", "apfs", "/dev/disk3s3", 16777232, 26, kHiddenVolume),
        entry("/private/var/folders/hq/T/com.docker.install/DockerDesktop-1", "hfs", "/dev/disk4s2", 16777238, 25, kImageHfs),
        entry("/Volumes/YzProbeA", "apfs", "/dev/disk6s1", 16777242, 26, kImageApfs)};
    yuzu::shared::MountTable table = yuzu::shared::macos_mount_entries(t, 13);
    REQUIRE(table.entries.size() == 13);
    for (const std::string root : {std::string("/"), std::string(fsr::kAllVolumesRoot)}) {
        const VolumePlan plan = build_plan(table, root, Os::macos);
        REQUIRE(plan.valid);
        REQUIRE(plan.units.size() == 1); // the boot container; no other volume is a unit of its own
        CHECK(plan.units[0].mount_point == "/");
        CHECK(plan.units[0].container == "apfs:3");
        std::vector<std::string> more;
        for (const Unit& u : plan.units[0].more)
            more.push_back(u.mount_point);
        CHECK(more == std::vector<std::string>{"/System/Volumes/Preboot", "/System/Volumes/Update", "/System/Volumes/VM",
                                               "/Volumes/Recovery"});
        std::map<std::string, std::pair<fsr::Reason, std::string>> why;
        for (const auto& r : plan.refused)
            why[r.mount_point] = {r.reason, r.fstype};
        // the data volume is refused here only because the fixture carries no verified firmlinks
        CHECK(why.at("/System/Volumes/Data").first == fsr::Reason::firmlinks_only);
        CHECK(why.at("/dev").first == fsr::Reason::fstype_not_allowed);
        CHECK(why.at("/System/Volumes/Data/home").first == fsr::Reason::network_mount);
        for (const char* other : {"/System/Volumes/xarts", "/System/Volumes/iSCPreboot", "/System/Volumes/Hardware"}) {
            CHECK(why.at(other).first == fsr::Reason::fstype_not_allowed);
            CHECK(why.at(other).second == "nobrowse");
        }
        for (const char* image : {"/private/var/folders/hq/T/com.docker.install/DockerDesktop-1", "/Volumes/YzProbeA"}) {
            CHECK(why.at(image).first == fsr::Reason::fstype_not_allowed);
            CHECK(why.at(image).second == "removable");
        }
        CHECK(plan.refused.size() == 8);
    }
    // a root the operator names on an image is searched: the mount that holds the root is never refused for what it is
    const VolumePlan named = build_plan(table, "/Volumes/YzProbeA/work", Os::macos);
    REQUIRE(named.units.size() == 1);
    CHECK(named.units[0].mount_point == "/Volumes/YzProbeA");
    CHECK(named.refused.empty());
}

namespace {

const auto kNeverStop = [] { return false; };

[[nodiscard]] bool names_users_pair(const yuzu::shared::MountTable& t) {
    return t.firmlinks && std::ranges::any_of(*t.firmlinks, [](const yuzu::shared::Firmlink& l) {
               return l.system == "/Users" && l.data == "Users";
           });
}

} // namespace

TEST_CASE("file_search macOS mounts: the table of `/` and of every volume carries the verified firmlinks",
          "[file_search][file_search_shell][file_search_mounts][firmlinks]") {
    // The bounded read is real (the host's own list and directories). A slow host can time a call out, which leaves
    // the list absent, so the case asks again until one answers; a call that never answers fails the case.
    for (const std::string root : {std::string{"/"}, std::string{fsr::kAllVolumesRoot}}) {
        CAPTURE(root);
        std::optional<yuzu::shared::MountTable> table;
        CHECK(yuzu::test::spin_until([&] {
            table = os_read_mounts(root, kNeverStop, false);
            return table && table->firmlinks;
        }));
        REQUIRE(table);
        REQUIRE(table->firmlinks);
        CHECK(names_users_pair(*table));
        // A verified pair is one the system and the data side agree on: none names a path outside the Data volume.
        for (const yuzu::shared::Firmlink& l : *table->firmlinks) {
            CHECK(l.system.starts_with('/'));
            CHECK_FALSE(l.data.starts_with('/'));
        }
    }
}

TEST_CASE("file_search macOS mounts: a root outside `/`, every volume and the Data volume carries no firmlinks",
          "[file_search][file_search_shell][file_search_mounts][firmlinks]") {
    for (const char* root : {"/System", "/Users", "/tmp"}) {
        CAPTURE(root);
        const auto table = os_read_mounts(root, kNeverStop, false);
        REQUIRE(table);
        CHECK_FALSE(table->firmlinks.has_value());
    }
}
#endif // __APPLE__

#endif // !_WIN32
