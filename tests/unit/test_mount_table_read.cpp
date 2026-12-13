// Pure tests for the keep-and-bound rule of a mount-table read (agents/shared/mount_table_read.hpp): parsed entries
// in, kept entries out, no read and no OS call.
#include <catch2/catch_test_macros.hpp>

#include <mount_table_read.hpp>
#include <network_fstype.hpp>

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

#if !defined(_WIN32)

using namespace yuzu::shared;
using namespace yuzu::shared::fs_walk;

namespace {

MountEntry mount(const std::string& point, const std::string& fstype = "ext4") {
    MountEntry e;
    e.mount_point = point;
    e.fstype = fstype;
    return e;
}

MountTable batch_of(std::size_t first, std::size_t count) {
    MountTable t;
    for (std::size_t i = 0; i < count; ++i)
        t.entries.push_back(mount("/m" + std::to_string(first + i)));
    return t;
}

} // namespace

TEST_CASE("keep_mounts: the 16,384th distinct mount point is kept and the 16,385th is a refusal",
          "[mount_table_read]") {
    static_assert(kMaxKeptMounts == 16'384);
    KeptMounts kept;
    CHECK(keep_mounts(kept, batch_of(0, kMaxKeptMounts), {}, kMaxKeptMounts));
    CHECK(kept.table.entries.size() == kMaxKeptMounts);
    CHECK_FALSE(keep_mounts(kept, batch_of(kMaxKeptMounts, 1), {}, kMaxKeptMounts));

    KeptMounts over;
    CHECK_FALSE(keep_mounts(over, batch_of(0, kMaxKeptMounts + 1), {}, kMaxKeptMounts));
}

TEST_CASE("keep_mounts: a mount point listed twice counts once, and the later entry replaces the earlier",
          "[mount_table_read]") {
    KeptMounts kept;
    MountTable twice;
    twice.entries = {mount("/a", "ext4"), mount("/b"), mount("/a", "nfs4")};
    REQUIRE(keep_mounts(kept, std::move(twice), {}, 2)); // two distinct points fit a bound of two
    REQUIRE(kept.table.entries.size() == 2);
    CHECK(kept.table.entries[0].mount_point == "/a");
    CHECK(kept.table.entries[0].fstype == "nfs4"); // an overmount shadows what it covers
    CHECK(kept.table.entries[1].mount_point == "/b");

    MountTable again; // across batches too
    again.entries = {mount("/b", "tmpfs")};
    CHECK(keep_mounts(kept, std::move(again), {}, 2));
    CHECK(kept.table.entries.size() == 2);
    CHECK(kept.table.entries[1].fstype == "tmpfs");

    MountTable third;
    third.entries = {mount("/c")};
    CHECK_FALSE(keep_mounts(kept, std::move(third), {}, 2)); // a third distinct point is the refusal
}

TEST_CASE("keep_mounts: an entry the predicate refuses is never counted, and malformed lines add up",
          "[mount_table_read]") {
    KeptMounts kept;
    const MountKeep only_nfs = [](const MountEntry& e) { return e.fstype == "nfs4"; };
    MountTable t;
    t.entries = {mount("/a", "ext4"), mount("/b", "nfs4"), mount("/c", "tmpfs")};
    t.malformed = 2;
    REQUIRE(keep_mounts(kept, std::move(t), only_nfs, 1)); // one kept point fits a bound of one
    REQUIRE(kept.table.entries.size() == 1);
    CHECK(kept.table.entries[0].mount_point == "/b");
    CHECK(kept.table.malformed == 2);

    MountTable more;
    more.malformed = 3;
    CHECK(keep_mounts(kept, std::move(more), only_nfs, 1));
    CHECK(kept.table.malformed == 5);
}

TEST_CASE("keep_mounts: a kept entry holds no super-options, whether it is new or replaces an earlier one",
          "[mount_table_read]") {
    KeptMounts kept;
    MountTable first;
    first.entries = {mount("/a", "overlay")};
    first.entries[0].super_options = std::string(100'000, 'x');
    REQUIRE(keep_mounts(kept, std::move(first), {}, 4));
    CHECK(kept.table.entries[0].super_options.empty());
    CHECK(kept.table.entries[0].super_options.capacity() < 100'000); // released, not just emptied

    MountTable again;
    again.entries = {mount("/a", "overlay")};
    again.entries[0].super_options = "rw,lowerdir=/x";
    REQUIRE(keep_mounts(kept, std::move(again), {}, 4));
    CHECK(kept.table.entries[0].super_options.empty());
}

#endif // !defined(_WIN32)
