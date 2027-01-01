// Tests for the bounded reading of a mount table (agents/shared/mount_table_read.hpp): the keep-and-bound rule (parsed
// entries in, kept entries out, no read and no OS call), the strict stream reader over a scripted ReadChunk, and one
// smoke case on the host's own table.
#include <catch2/catch_test_macros.hpp>

#include "mount_table_fixtures.hpp"
#include "test_helpers.hpp"

#include <mount_table_read.hpp>
#include <network_fstype.hpp>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if !defined(_WIN32)

#include <unistd.h>

using namespace yuzu::shared;
using namespace yuzu::shared::fs_walk;

namespace {

MountEntry mount(const std::string& point, const std::string& fstype = "ext4") {
    MountEntry e;
    e.mount_point = point;
    e.fstype = fstype;
    return e;
}

// A table served in reads of at most `slice` bytes, then end of table (err == 0) or a failed read with errno = err.
[[nodiscard]] ReadChunk serve(std::string table, std::size_t slice, int err = 0) {
    return [table = std::move(table), pos = std::size_t{0}, slice, err](char* buf, std::size_t len) mutable -> ssize_t {
        if (pos >= table.size()) {
            if (err == 0)
                return 0;
            errno = err;
            return -1;
        }
        const std::size_t n = std::min({slice, len, table.size() - pos});
        std::memcpy(buf, table.data() + pos, n);
        pos += n;
        return static_cast<ssize_t>(n);
    };
}

// A table served one line per read, so no line shares a chunk with another, then end of table or a failed read.
[[nodiscard]] ReadChunk one_line_per_call(std::string table, int err = 0) {
    return [table = std::move(table), pos = std::size_t{0}, err](char* buf, std::size_t len) mutable -> ssize_t {
        if (pos >= table.size()) {
            if (err == 0)
                return 0;
            errno = err;
            return -1;
        }
        const auto nl = table.find('\n', pos);
        const std::size_t end = nl == std::string::npos ? table.size() : nl + 1;
        const std::size_t n = std::min(len, end - pos);
        std::memcpy(buf, table.data() + pos, n);
        pos += n;
        return static_cast<ssize_t>(n);
    };
}

// The strict rule over the parsed table of `text`, entry for entry and asked once at the end: the answer a stream reader
// gives on a table whose every line parses, whatever the chunking.
[[nodiscard]] std::vector<std::string> strict_of(const std::string& text) {
    StrictNetworkMounts rule;
    for (const auto& e : mount_entries(text).entries)
        rule.add(e);
    return rule.finish();
}

const std::string kOverlayOverNfs =
    "35 22 0:30 / /var/lib/ctr rw - overlay overlay rw,lowerdir=/mnt/nfs/lower:/ro,upperdir=/var/up,workdir=/var/w\n";
const std::string kNfs = "30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw\n";
const std::string kLocal = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n";

// A well-formed network mount line of exactly `n` bytes before its newline: the super-options carry the padding.
std::string line_of(std::size_t n) {
    std::string line = "30 22 0:25 / /mnt/big rw - nfs4 srv:/e rw,";
    line.append(n - line.size(), 'x');
    return line;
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

TEST_CASE("keep_mounts: a refused entry mounted over a kept one removes the entry it covers",
          "[mount_table_read]") {
    KeptMounts kept;
    const MountKeep only_fuse = [](const MountEntry& e) { return e.fstype == "fuse.sshfs"; };
    MountTable t;
    t.entries = {mount("/a", "fuse.sshfs"), mount("/b", "fuse.sshfs"), mount("/a", "ext4"), mount("/c", "fuse.sshfs")};
    REQUIRE(keep_mounts(kept, std::move(t), only_fuse, 8));
    REQUIRE(kept.table.entries.size() == 2); // /a is covered by a local mount
    CHECK(kept.table.entries[0].mount_point == "/b");
    CHECK(kept.table.entries[1].mount_point == "/c");
    CHECK(kept.at.at("/b") == 0);
    CHECK(kept.at.at("/c") == 1);
    CHECK(kept.at.count("/a") == 0);

    MountTable later; // across batches too: the covered point is gone, and a new one at it is kept again
    later.entries = {mount("/b", "ext4"), mount("/a", "fuse.sshfs")};
    REQUIRE(keep_mounts(kept, std::move(later), only_fuse, 8));
    REQUIRE(kept.table.entries.size() == 2);
    CHECK(kept.table.entries[0].mount_point == "/c");
    CHECK(kept.table.entries[1].mount_point == "/a");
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

TEST_CASE("keep_mounts: a kept entry holds no super-options but an overlay's, new or replacing an earlier one",
          "[mount_table_read]") {
    KeptMounts kept;
    MountTable first;
    first.entries = {mount("/a", "overlay"), mount("/", "overlay"), mount("/b", "ext4")};
    for (auto& e : first.entries)
        e.super_options = std::string(100'000, 'x');
    REQUIRE(keep_mounts(kept, std::move(first), {}, 4));
    REQUIRE(kept.table.entries.size() == 3);
    CHECK(kept.table.entries[0].super_options.size() == 100'000); // an overlay the root's layers may rest on
    CHECK(kept.table.entries[1].super_options.size() == 100'000);     // the root overlay's, whole
    CHECK(kept.table.entries[2].super_options.empty());               // another type at another point

    // a later entry replaces its mount point and follows the same rule
    MountTable again;
    again.entries = {mount("/a", "overlay"), mount("/", "ext4")};
    again.entries[0].super_options = "rw,lowerdir=/x";
    again.entries[1].super_options = "rw,lowerdir=/x";
    REQUIRE(keep_mounts(kept, std::move(again), {}, 5)); // three points and the two covered overlays
    CHECK(kept.table.entries[0].super_options == "rw,lowerdir=/x");
    CHECK(kept.table.entries[1].super_options.empty()); // `/` is not an overlay: its options are dropped
    CHECK(kept.table.entries.size() == 3);
    CHECK(kept.table.covered_network == std::set<std::string>{"/", "/a"});
}

TEST_CASE("keep_mounts: overlay options past the table's byte budget are dropped, the root overlay's never",
          "[mount_table_read]") {
    KeptMounts kept;
    MountTable batch;
    batch.entries = {mount("/a", "overlay"), mount("/b", "overlay"), mount("/", "overlay")};
    batch.entries[0].super_options = std::string(kMaxOverlayOptionBytes, 'x');
    batch.entries[1].super_options = std::string(100'000, 'x');
    batch.entries[2].super_options = std::string(100'000, 'x');
    REQUIRE(keep_mounts(kept, std::move(batch), {}, 4));
    CHECK(kept.table.entries[0].super_options.size() == kMaxOverlayOptionBytes);
    CHECK(kept.table.entries[1].super_options.empty());
    CHECK(kept.table.entries[1].super_options.capacity() < 100'000); // released, not just emptied
    CHECK(kept.table.entries[2].super_options.size() == 100'000);
}

TEST_CASE("keep_mounts: a covered overlay returns its option bytes to the budget, replaced or removed",
          "[mount_table_read]") {
    const auto overlay = [](const std::string& point, std::size_t bytes) {
        MountEntry e = mount(point, "overlay");
        e.super_options = std::string(bytes, 'x');
        return e;
    };
    const MountKeep not_tmpfs = [](const MountEntry& e) { return e.fstype != "tmpfs"; };
    KeptMounts kept;
    MountTable t;
    t.entries = {overlay("/a", 100), overlay("/b", 30), overlay("/", 500)};
    REQUIRE(keep_mounts(kept, std::move(t), not_tmpfs, 8));
    CHECK(kept.overlay_bytes == 130); // the root overlay's are not counted

    MountTable replace;
    replace.entries = {overlay("/a", 7), mount("/", "ext4")};
    REQUIRE(keep_mounts(kept, std::move(replace), not_tmpfs, 8));
    CHECK(kept.overlay_bytes == 37);

    MountTable erase; // an entry the rule refuses covers the overlay
    erase.entries = {mount("/a", "tmpfs")};
    REQUIRE(keep_mounts(kept, std::move(erase), not_tmpfs, 8));
    CHECK(kept.overlay_bytes == 30);
}

TEST_CASE("keep_mounts: an overlay at the full option budget is covered and a later overlay keeps its options",
          "[mount_table_read]") {
    KeptMounts kept;
    MountTable t;
    t.entries = {mount("/a", "overlay"), mount("/a", "ext4"), mount("/b", "overlay")};
    t.entries[0].super_options = std::string(kMaxOverlayOptionBytes, 'x');
    t.entries[2].super_options = "rw,lowerdir=/x";
    REQUIRE(keep_mounts(kept, std::move(t), {}, 4));
    REQUIRE(kept.table.entries.size() == 2);
    CHECK(kept.table.entries[1].super_options == "rw,lowerdir=/x");
}

TEST_CASE("keep_mounts: a covered network mount point is recorded once and the last entry holds the point",
          "[mount_table_read]") {
    const std::set<std::string> at_n{"/n"};
    for (const std::string network : {"nfs4", "fuse"}) { // a listed type, and one only the strict reading names
        CAPTURE(network);
        KeptMounts replaced;
        MountTable t;
        t.entries = {mount("/n", network), mount("/n", "ext4")};
        REQUIRE(keep_mounts(replaced, std::move(t), {}, 4));
        CHECK(replaced.table.covered_network == at_n);
        REQUIRE(replaced.table.entries.size() == 1);
        CHECK(replaced.table.entries[0].fstype == "ext4");

        KeptMounts erased;
        const MountKeep not_tmpfs = [](const MountEntry& e) { return e.fstype != "tmpfs"; };
        MountTable over;
        over.entries = {mount("/n", network), mount("/n", "tmpfs")};
        REQUIRE(keep_mounts(erased, std::move(over), not_tmpfs, 4));
        CHECK(erased.table.covered_network == at_n);
        CHECK(erased.table.entries.empty());
    }
    KeptMounts twice; // nfs, ext4, nfs, ext4 at one point stays inside a bound of two
    MountTable t;
    t.entries = {mount("/n", "nfs4"), mount("/n"), mount("/n", "nfs4"), mount("/n")};
    REQUIRE(keep_mounts(twice, std::move(t), {}, 2));
    CHECK(twice.table.covered_network == at_n);

    KeptMounts shares; // a share over a share covers nothing
    MountTable two;
    two.entries = {mount("/n", "nfs4"), mount("/n", "cifs")};
    REQUIRE(keep_mounts(shares, std::move(two), {}, 2));
    CHECK(shares.table.covered_network.empty());
}

TEST_CASE("keep_mounts: a covered autofs trigger leaves no covered point and takes no room in the bound",
          "[mount_table_read]") {
    KeptMounts replaced;
    MountTable t;
    t.entries = {mount("/n", "autofs"), mount("/n")};
    REQUIRE(keep_mounts(replaced, std::move(t), {}, 1));
    CHECK(replaced.table.covered_network.empty());

    KeptMounts erased;
    const MountKeep not_tmpfs = [](const MountEntry& e) { return e.fstype != "tmpfs"; };
    MountTable over;
    over.entries = {mount("/n", "autofs"), mount("/n", "tmpfs"), mount("/b")};
    REQUIRE(keep_mounts(erased, std::move(over), not_tmpfs, 1));
    CHECK(erased.table.covered_network.empty());

    KeptMounts share; // a share over the trigger is kept as the point's entry
    MountTable two;
    two.entries = {mount("/n", "autofs"), mount("/n", "nfs4")};
    REQUIRE(keep_mounts(share, std::move(two), {}, 1));
    CHECK(share.table.covered_network.empty());
    REQUIRE(share.table.entries.size() == 1);
    CHECK(share.table.entries[0].fstype == "nfs4");
}

TEST_CASE("keep_mounts: a share or an overlay under an autofs trigger keeps its mount point",
          "[mount_table_read][overlay]") {
    MountEntry reader = mount("/r", "overlay"); // an overlay whose layer is below /n
    reader.super_options = "rw,lowerdir=/n/lower,upperdir=/u,workdir=/w";
    MountEntry overlay = mount("/n", "overlay");
    overlay.super_options = "rw,lowerdir=/var/l,upperdir=/u,workdir=/w";
    for (const MountEntry& first : {mount("/n", "nfs4"), overlay}) {
        CAPTURE(first.fstype);
        KeptMounts kept;
        MountTable t;
        t.entries = {first, mount("/n", "autofs"), mount("/n")};
        REQUIRE(keep_mounts(kept, std::move(t), {}, 2)); // one entry, and the point once
        CHECK(kept.table.covered_network == std::set<std::string>{"/n"});
        REQUIRE(kept.table.entries.size() == 1);
        CHECK(kept.table.entries[0].fstype == "ext4");
        CHECK(overlay_backing(reader, kept.table) == OverlayBacking::network);
    }
}

TEST_CASE("keep_mounts: a covered overlay keeps its mount point, and a layer below it is not local",
          "[mount_table_read][overlay]") {
    const std::set<std::string> at_o{"/o"};
    const auto overlay = [](const std::string& point) {
        MountEntry e = mount(point, "overlay");
        e.super_options = "rw,lowerdir=/var/l,upperdir=/u,workdir=/w";
        return e;
    };
    MountEntry reader = overlay("/r"); // an overlay whose layer is below /o
    reader.super_options = "rw,lowerdir=/o/lower,upperdir=/u,workdir=/w";
    const MountKeep not_tmpfs = [](const MountEntry& e) { return e.fstype != "tmpfs"; };
    for (const char* over : {"ext4", "tmpfs"}) { // the covering entry is kept (replace) or refused (erase)
        CAPTURE(over);
        KeptMounts kept;
        MountTable t;
        t.entries = {overlay("/o"), mount("/o", over)};
        REQUIRE(keep_mounts(kept, std::move(t), not_tmpfs, 4));
        CHECK(kept.table.covered_network == at_o);
        CHECK(overlay_backing(reader, kept.table) == OverlayBacking::network);
    }
    KeptMounts full; // the point counts against the bound
    MountTable t;
    t.entries = {overlay("/o"), mount("/o")};
    CHECK_FALSE(keep_mounts(full, std::move(t), {}, 1));

    KeptMounts share; // a share over an overlay is kept as the point's entry
    MountTable two;
    two.entries = {overlay("/o"), mount("/o", "nfs4")};
    REQUIRE(keep_mounts(share, std::move(two), {}, 1));
    CHECK(share.table.covered_network.empty());
}

TEST_CASE("keep_mounts: the covered network points count against the bound on every path", "[mount_table_read]") {
    const auto batch = [](std::vector<MountEntry> entries) {
        MountTable t;
        t.entries = std::move(entries);
        return t;
    };
    KeptMounts replace; // a replace at capacity has no room for the covered point
    REQUIRE(keep_mounts(replace, batch({mount("/n", "nfs4"), mount("/a")}), {}, 2));
    CHECK_FALSE(keep_mounts(replace, batch({mount("/n")}), {}, 2));

    const MountKeep not_tmpfs = [](const MountEntry& e) { return e.fstype != "tmpfs"; };
    KeptMounts erase; // an erase at capacity trades the entry for the point, and the next new point is refused
    REQUIRE(keep_mounts(erase, batch({mount("/n", "nfs4"), mount("/a")}), not_tmpfs, 2));
    REQUIRE(keep_mounts(erase, batch({mount("/n", "tmpfs")}), not_tmpfs, 2));
    CHECK(erase.table.covered_network.size() == 1);
    CHECK_FALSE(keep_mounts(erase, batch({mount("/b")}), not_tmpfs, 2));

    KeptMounts insert; // one entry and one covered point fill a bound of two
    REQUIRE(keep_mounts(insert, batch({mount("/n", "nfs4"), mount("/n")}), {}, 2));
    CHECK_FALSE(keep_mounts(insert, batch({mount("/b")}), {}, 2));
}

// ---- the stop poll of the listed stream reader ----

TEST_CASE("read_mount_entries_stream: a stop set ends the read, with no further read made", "[mount_table_read][stop]") {
    const std::string table = kLocal + kNfs;
    int reads = 0;
    bool stopped = false;
    int stop_in_read = 0; // the read that sets the flag (0: none)
    const auto counting = [&](std::size_t slice) -> ReadChunk {
        return [&, inner = serve(table, slice)](char* buf, std::size_t len) -> ssize_t {
            if (++reads == stop_in_read)
                stopped = true;
            return inner(buf, len);
        };
    };
    const std::function<bool()> stop = [&stopped] { return stopped; };
    const auto read = [&](std::size_t slice) {
        reads = 0;
        return read_mount_entries_stream(counting(slice), {}, kMaxMountTable, kMaxKeptMounts, stop);
    };

    // positive control: the flag is never set, and the table is read whole
    const auto whole = read(16);
    REQUIRE(whole.has_value());
    REQUIRE(whole->entries.size() == 2);
    CHECK(whole->entries[0].mount_point == "/");
    CHECK(whole->entries[1].mount_point == "/mnt/nfs");

    stopped = true; // set before the first read
    CHECK_FALSE(read(16).has_value());
    CHECK(reads == 0);

    stopped = false;
    stop_in_read = 2; // the second of several chunks
    CHECK_FALSE(read(16).has_value());
    CHECK(reads == 2);

    stopped = false;
    stop_in_read = 1; // in the middle of the first line
    CHECK_FALSE(read(7).has_value());
    CHECK(reads == 1);
}

// ---- the strict stream reader ----

TEST_CASE("read_strict_network_mounts_stream: an overlay listed in an earlier chunk than its NFS backing mount is reported",
          "[mount_table_read][strict]") {
    const std::vector<std::string> want{"/mnt/nfs", "/var/lib/ctr"};
    // one line per read: the overlay is wholly delivered, and handed to the rule, before its backing mount is seen
    CHECK(read_strict_network_mounts_stream(one_line_per_call(kLocal + kOverlayOverNfs + kNfs)) == want);
    // and the other way round
    CHECK(read_strict_network_mounts_stream(one_line_per_call(kLocal + kNfs + kOverlayOverNfs)) == want);
    // with no backing mount in the table the overlay is a local one
    const auto none = read_strict_network_mounts_stream(one_line_per_call(kLocal + kOverlayOverNfs));
    REQUIRE(none.has_value());
    CHECK(none->empty());
}

TEST_CASE("read_strict_network_mounts_stream: the outer overlay served in an earlier read than the inner one is reported",
          "[mount_table_read][strict]") {
    const std::string outer = "36 22 0:31 / /outer rw - overlay overlay rw,lowerdir=/inner/l,upperdir=/u2,workdir=/w2\n";
    const std::string inner = "35 22 0:30 / /inner rw - overlay overlay rw,lowerdir=/mnt/nfs/l,upperdir=/u1,workdir=/w1\n";
    const std::vector<std::string> want{"/mnt/nfs", "/inner", "/outer"};
    CHECK(read_strict_network_mounts_stream(one_line_per_call(kLocal + outer + inner + kNfs)) == want);
    CHECK(read_strict_network_mounts_stream(serve(kLocal + outer + inner + kNfs, 7)) == want);
}

TEST_CASE("read_strict_network_mounts_stream: a failed read is nullopt, never the part read so far",
          "[mount_table_read][strict]") {
    // the overlay line was read, then the table failed: the mount it may sit over was not seen
    CHECK_FALSE(read_strict_network_mounts_stream(one_line_per_call(kOverlayOverNfs, EIO)).has_value());
    CHECK_FALSE(read_strict_network_mounts_stream(one_line_per_call(kNfs + kOverlayOverNfs, EIO)).has_value());
    CHECK_FALSE(read_strict_network_mounts_stream(serve("", 4096, EIO)).has_value());
    // the same tables read to their end are answered
    CHECK(read_strict_network_mounts_stream(one_line_per_call(kOverlayOverNfs)).has_value());
    // EINTR is retried
    bool interrupted = false;
    ReadChunk inner = serve(kNfs, 4096);
    const ReadChunk eintr_once = [&](char* buf, std::size_t len) -> ssize_t {
        if (!interrupted) {
            interrupted = true;
            errno = EINTR;
            return -1;
        }
        return inner(buf, len);
    };
    CHECK(read_strict_network_mounts_stream(eintr_once) == std::vector<std::string>{"/mnt/nfs"});
}

TEST_CASE("read_strict_network_mounts_stream: the byte bound and the line bound are refusals", "[mount_table_read][strict]") {
    const std::string table = kLocal + kNfs;
    CHECK(read_strict_network_mounts_stream(serve(table, 7), table.size()).has_value());
    CHECK_FALSE(read_strict_network_mounts_stream(serve(table, 7), table.size() - 1).has_value());
    constexpr std::size_t kMiB = 1024 * 1024;
    // a well-formed line of exactly 1 MiB is read; one byte more is a refusal
    const auto exact = read_strict_network_mounts_stream(serve(line_of(kMiB) + "\n" + kNfs, 64 * 1024));
    CHECK(exact == std::vector<std::string>{"/mnt/big", "/mnt/nfs"});
    CHECK_FALSE(read_strict_network_mounts_stream(serve(line_of(kMiB + 1) + "\n" + kNfs, 64 * 1024)).has_value());
    CHECK_FALSE(read_strict_network_mounts_stream(serve(kNfs + std::string(kMiB + 1, 'x'), 64 * 1024)).has_value());
}

TEST_CASE("read_strict_network_mounts_stream: a row the parser refuses is a refusal of the table, in whatever batch it "
          "arrives",
          "[mount_table_read][strict]") {
    // the network mount was parsed and handed to the rule before the bad row arrived in a later batch
    CHECK_FALSE(read_strict_network_mounts_stream(one_line_per_call(kLocal + kNfs + "no separator here\n")).has_value());
    CHECK_FALSE(read_strict_network_mounts_stream(one_line_per_call(kNfs + "40 22 8:x / /mnt/x rw - nfs4 s rw\n" + kLocal)).has_value());
    // an unterminated last line is a table cut short
    CHECK_FALSE(read_strict_network_mounts_stream(serve(kLocal + kNfs + "50 22 0:50 / /mnt/last rw - nfs4 srv:/e rw", 4096)).has_value());
    // a blank line is not a row
    CHECK(read_strict_network_mounts_stream(serve(kLocal + "\n" + kNfs, 4096)) == std::vector<std::string>{"/mnt/nfs"});
}

TEST_CASE("read_strict_network_mounts_stream: the rule over the parsed table on every well-formed mountinfo fixture, "
          "however it is read",
          "[mount_table_read][strict]") {
    const std::vector<std::string> fixtures{
        // the real-shape table of the mount_entries tests
        "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw,errors=remount-ro\n"
        "30 22 8:1 / /boot/efi rw,relatime shared:7 master:2 - vfat /dev/sda1 rw,fmask=0077\n"
        "31 22 0:25 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw\n"
        "40 22 0:40 / /mnt/my\\040share rw,relatime shared:20 - nfs4 srv:/export/my\\040share rw,vers=4.2\n"
        "41 22 0:41 / /var/lib/docker/overlay2/x/merged rw,relatime - overlay overlay rw,lowerdir=/a\n"
        "42 22 8:2 /sub /bind rw,relatime shared:1 - ext4 /dev/sda2 rw\n"
        "43 22 0:44 /@home /home rw,relatime shared:30 - btrfs /dev/nvme0n1p3 rw,subvol=/@home\n",
        // the certificates protocols leg's strict table
        "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        "36 22 0:30 / /mnt/nfs rw,relatime shared:1 - nfs4 server:/export rw,vers=4.2\n"
        "40 22 0:35 / /mnt/fuse rw - fuse.unknownfs unknown rw\n"
        "41 22 0:36 / /var/lib/overlay rw - overlay overlay rw,lowerdir=/mnt/nfs/lower,upperdir=/var/u,workdir=/var/w\n",
        // the strict rule's own table: every kind of FUSE client and three overlays
        "30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw\n"
        "31 22 0:26 / /mnt/gcs rw - fuse.gcsfuse bucket rw\n"
        "32 22 0:27 / /mnt/unknown rw - fuse.chaosfs chaos rw\n"
        "33 22 0:28 / /mnt/plain rw - fuse plain rw\n"
        "34 22 0:29 / /run/portal rw - fuse.portal portal rw\n" + kOverlayOverNfs +
            "36 22 0:31 / /var/lib/ok rw - overlay overlay rw,lowerdir=/usr/share/lower,upperdir=/var/up2,workdir=/var/w2\n"
            "37 22 0:32 / /srv/uponfs rw - overlay overlay rw,lowerdir=/ro,upperdir=/mnt/nfs/up,workdir=/mnt/nfs/w\n",
        // the path guard's own table
        "30 1 0:27 / / rw - ext4 /dev/sda1 rw\n41 30 0:38 / /mnt/share rw - nfs4 srv:/export rw\n",
        kOverlayOverNfs + kNfs,
    };
    for (const auto& text : fixtures) {
        INFO(text);
        const auto want = strict_of(text);
        CHECK(read_strict_network_mounts_stream(serve(text, 4096)) == want);
        CHECK(read_strict_network_mounts_stream(serve(text, 1)) == want);
        CHECK(read_strict_network_mounts_stream(serve(text, 7)) == want);
        CHECK(read_strict_network_mounts_stream(one_line_per_call(text)) == want);
    }
}

TEST_CASE("both stream readers: a table that yields no entry is nullopt under every chunking, one local line is a table",
          "[mount_table_read][strict]") {
    for (const std::string& text : {std::string{}, std::string{"\n\n"}, std::string{"no separator here\n\n"},
                                    std::string{"40 22 8:x / /m rw - nfs4 srv:/e rw\n"}}) {
        INFO(text);
        // a fresh served table for each reader: a ReadChunk is spent once read
        for (int shape = 0; shape < 4; ++shape) {
            const auto fresh = [&] {
                return shape == 0 ? serve(text, 4096) : shape == 1 ? serve(text, 1) : shape == 2 ? serve(text, 7)
                                                                                                : one_line_per_call(text);
            };
            CHECK_FALSE(read_strict_network_mounts_stream(fresh()).has_value());
            CHECK_FALSE(read_mount_entries_stream(fresh(), keeps_network_mount).has_value());
        }
    }
    // one well-formed local line is a table: the listed read is complete with no mounts, the strict one has none
    const auto listed = network_mounts_of(read_mount_entries_stream(serve(kLocal, 4096), keeps_network_mount));
    CHECK(listed.complete);
    CHECK(listed.mounts.empty());
    const auto strict = read_strict_network_mounts_stream(serve(kLocal, 4096));
    REQUIRE(strict.has_value());
    CHECK(strict->empty());
}

TEST_CASE("read_strict_network_mounts_stream: a table with a row the parser refuses is nullopt under every chunking",
          "[mount_table_read][strict]") {
    // lines the line parser refuses and lines only a lenient reading names, an unterminated last line, blanks
    const std::string text =
        "40 22 8:x / /mnt/nfs rw - nfs4 srv:/e rw\n\nno separator here\n41 22 0:9 / rw - ext4 /dev/sda1 rw\n"
        "50 22 0:50 / /mnt/last rw - nfs4 srv:/e rw";
    CHECK_FALSE(read_strict_network_mounts_stream(serve(text, 4096)).has_value());
    CHECK_FALSE(read_strict_network_mounts_stream(serve(text, 1)).has_value());
    CHECK_FALSE(read_strict_network_mounts_stream(serve(text, 7)).has_value());
    CHECK_FALSE(read_strict_network_mounts_stream(one_line_per_call(text)).has_value());
}

// ---- the hidepid judgement of the streamed table ----

namespace {
const std::string kRoot = "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
[[nodiscard]] std::string proc_line(const std::string& options, const std::string& fstype = "proc") {
    return "23 28 0:21 / /proc rw,nosuid shared:5 - " + fstype + " proc " + options + "\n";
}
} // namespace

TEST_CASE("read_proc_visibility_stream: hidepid absent, 0, off, 1 and noaccess are visible", "[mount_table_read][proc_visibility]") {
    CHECK(read_proc_visibility_stream(serve(kRoot + proc_line("rw"), 4096)) == ProcVisibility::visible);
    for (const char* v : {"rw,hidepid=0", "rw,hidepid=off", "rw,hidepid=1", "rw,hidepid=noaccess"})
        CHECK(read_proc_visibility_stream(serve(kRoot + proc_line(v), 4096)) == ProcVisibility::visible);
}

TEST_CASE("read_proc_visibility_stream: a caller that reads process files counts hidepid 1 and noaccess as hidden",
          "[mount_table_read][proc_visibility]") {
    for (const char* v : {"rw,hidepid=1", "rw,hidepid=noaccess"})
        CHECK(read_proc_visibility_stream(serve(kRoot + proc_line(v), 4096), kMaxMountTable, true) ==
              ProcVisibility::hidden);
    for (const char* v : {"rw", "rw,hidepid=0", "rw,hidepid=off"})
        CHECK(read_proc_visibility_stream(serve(kRoot + proc_line(v), 4096), kMaxMountTable, true) ==
              ProcVisibility::visible);
}

TEST_CASE("read_proc_visibility_stream: hidepid 2, invisible, 4, ptraceable and an unknown value are hidden",
          "[mount_table_read][proc_visibility]") {
    for (const char* v : {"rw,hidepid=2", "rw,hidepid=invisible", "rw,hidepid=4", "rw,hidepid=ptraceable",
                          "rw,hidepid=something_new"})
        CHECK(read_proc_visibility_stream(serve(kRoot + proc_line(v), 4096)) == ProcVisibility::hidden);
}

TEST_CASE("read_proc_visibility_stream: the last /proc line decides, in both orders", "[mount_table_read][proc_visibility]") {
    const std::string visible = proc_line("rw");
    const std::string hidden = proc_line("rw,hidepid=2");
    CHECK(read_proc_visibility_stream(one_line_per_call(kRoot + hidden + visible)) == ProcVisibility::visible);
    CHECK(read_proc_visibility_stream(one_line_per_call(kRoot + visible + hidden)) == ProcVisibility::hidden);
}

TEST_CASE("read_proc_visibility_stream: only a proc filesystem at /proc is judged", "[mount_table_read][proc_visibility]") {
    CHECK(read_proc_visibility_stream(serve(kRoot + proc_line("rw,hidepid=2", "tmpfs"), 4096)) == ProcVisibility::unknown);
    CHECK(read_proc_visibility_stream(serve(kRoot, 4096)) == ProcVisibility::unknown); // no /proc line
    CHECK(read_proc_visibility_stream(serve(kRoot + "40 23 0:35 / /proc/sys/fs/binfmt_misc rw - binfmt_misc b rw,hidepid=2\n", 4096)) ==
          ProcVisibility::unknown);
}

TEST_CASE("read_proc_visibility_stream: a row the parser refuses, anywhere, is unknown", "[mount_table_read][proc_visibility]") {
    const std::string bad = "no separator here\n";
    CHECK(read_proc_visibility_stream(one_line_per_call(kRoot + proc_line("rw") + bad)) == ProcVisibility::unknown);
    CHECK(read_proc_visibility_stream(one_line_per_call(bad + kRoot + proc_line("rw,hidepid=2"))) == ProcVisibility::unknown);
    // an unterminated last line is refused by the parser, well-formed or not
    CHECK(read_proc_visibility_stream(serve(kRoot + proc_line("rw") + "50 22 0:50 / /mnt/x rw - nfs4 s rw", 7)) ==
          ProcVisibility::unknown);
}

TEST_CASE("read_proc_visibility_stream: a failed read is unknown, never the part read so far", "[mount_table_read][proc_visibility]") {
    CHECK(read_proc_visibility_stream(one_line_per_call(kRoot + proc_line("rw,hidepid=2"), EIO)) == ProcVisibility::unknown);
    CHECK(read_proc_visibility_stream(serve("", 4096, EIO)) == ProcVisibility::unknown);
    CHECK(read_proc_visibility_stream(serve("", 4096)) == ProcVisibility::unknown); // no bytes: no entry
}

TEST_CASE("read_proc_visibility_stream: a table past the bound is unknown, one exactly at it is judged",
          "[mount_table_read][proc_visibility]") {
    const std::string table = kRoot + proc_line("rw,hidepid=2");
    CHECK(read_proc_visibility_stream(serve(table, 7), table.size()) == ProcVisibility::hidden);
    CHECK(read_proc_visibility_stream(serve(table, 7), table.size() - 1) == ProcVisibility::unknown);
}

TEST_CASE("read_proc_visibility_stream: one line per read answers as one whole read", "[mount_table_read][proc_visibility]") {
    const std::string table = kRoot + proc_line("rw,hidepid=2") + "30 22 0:25 / /mnt/n rw - nfs4 srv:/e rw\n";
    CHECK(read_proc_visibility_stream(one_line_per_call(table)) == read_proc_visibility_stream(serve(table, 1 << 16)));
    CHECK(read_proc_visibility_stream(serve(table, 1)) == ProcVisibility::hidden);
}

#if defined(__linux__)
// read_proc_visibility(int, cap) over a temp directory standing in for /proc: <getpid()>/mountinfo reached by descriptor.
namespace {
void write_mountinfo_under(const std::filesystem::path& proc, const std::string& table) {
    const auto mine = proc / std::to_string(::getpid());
    std::filesystem::create_directories(mine);
    std::ofstream(mine / "mountinfo", std::ios::binary) << table;
}
} // namespace

TEST_CASE("read_proc_visibility on a descriptor: a hidepid=2 /proc line is hidden, a missing pid directory is unknown, "
          "a cap below the file size is unknown",
          "[mount_table_read][proc_visibility][linux]") {
    const std::string table = kRoot + proc_line("rw,hidepid=2");
    SECTION("hidepid=2 under <pid>/mountinfo") {
        yuzu::test::TempDir dir{"yuzu_test_proc_visibility_hidden_"};
        write_mountinfo_under(dir.path, table);
        const auto proc = open_dir_no_follow(dir.path.string());
        REQUIRE(proc.opened());
        CHECK(read_proc_visibility(proc.dir.fd()) == ProcVisibility::hidden);
    }
    SECTION("no <pid> directory") {
        yuzu::test::TempDir dir{"yuzu_test_proc_visibility_nopid_"};
        std::filesystem::create_directories(dir.path);
        const auto proc = open_dir_no_follow(dir.path.string());
        REQUIRE(proc.opened());
        CHECK(read_proc_visibility(proc.dir.fd()) == ProcVisibility::unknown);
    }
    SECTION("cap one byte below the file size") {
        yuzu::test::TempDir dir{"yuzu_test_proc_visibility_cap_"};
        write_mountinfo_under(dir.path, table);
        const auto proc = open_dir_no_follow(dir.path.string());
        REQUIRE(proc.opened());
        CHECK(read_proc_visibility(proc.dir.fd(), table.size()) == ProcVisibility::hidden);
        CHECK(read_proc_visibility(proc.dir.fd(), table.size() - 1) == ProcVisibility::unknown);
    }
}
#endif // __linux__

// ---- the network-mount reduction ----

TEST_CASE("network_mounts_of: a failed read is incomplete and holds no mounts", "[mount_table_read][network_mounts]") {
    const auto got = network_mounts_of(std::nullopt);
    CHECK_FALSE(got.complete);
    CHECK(got.mounts.empty());
}

TEST_CASE("network_mounts_of: a line the parser refused leaves the mounts it parsed and makes the answer incomplete",
          "[mount_table_read][network_mounts]") {
    MountTable table;
    table.entries = {mount("/mnt/nfs", "nfs4"), mount("/srv/share", "cifs")};
    table.malformed = 1;
    const auto got = network_mounts_of(table);
    CHECK_FALSE(got.complete);
    CHECK(got.mounts == std::vector<std::string>{"/mnt/nfs", "/srv/share"});
}

TEST_CASE("network_mounts_of: a table with no malformed line is complete, empty or not",
          "[mount_table_read][network_mounts]") {
    MountTable table;
    table.entries = {mount("/mnt/nfs", "nfs4")};
    const auto got = network_mounts_of(table);
    CHECK(got.complete);
    CHECK(got.mounts == std::vector<std::string>{"/mnt/nfs"});
    const auto none = network_mounts_of(MountTable{});
    CHECK(none.complete);
    CHECK(none.mounts.empty());
}

TEST_CASE("whole_mounts: an incomplete read answers nothing, a complete one its mounts", "[mount_table_read][network_mounts]") {
    NetworkMounts incomplete;
    incomplete.mounts = {"/mnt/nfs"}; // parsed before a line the parser refused
    incomplete.complete = false;
    CHECK_FALSE(whole_mounts(incomplete).has_value());
    CHECK_FALSE(whole_mounts(NetworkMounts{}).has_value()); // a failed read: no mounts and not complete

    NetworkMounts complete;
    complete.mounts = {"/mnt/nfs", "/srv/share"};
    complete.complete = true;
    CHECK(whole_mounts(complete) == std::vector<std::string>{"/mnt/nfs", "/srv/share"});
    NetworkMounts none;
    none.complete = true;
    const auto empty = whole_mounts(none);
    REQUIRE(empty.has_value());
    CHECK(empty->empty());
}

// ---- the host's own table ----

TEST_CASE("the listed read at the kept-mount cap: 16,384 network mounts are whole, 16,385 are a failed read",
          "[mount_table_read][network_mounts]") {
    using yuzu::test::listed_read_of;
    using yuzu::test::network_mount_lines;
    const auto at = listed_read_of(network_mount_lines(kMaxKeptMounts));
    CHECK(at.complete);
    CHECK(at.mounts.size() == kMaxKeptMounts);
    CHECK(whole_mounts(at).has_value());

    const auto over = listed_read_of(network_mount_lines(kMaxKeptMounts + 1));
    CHECK_FALSE(over.complete);
    CHECK(over.mounts.empty());
    CHECK_FALSE(whole_mounts(over).has_value());

    // the bound counts distinct mount points kept: one point listed 16,385 times is one, and mounts the keep rule
    // refuses are not counted at all
    std::string repeated;
    for (std::size_t i = 0; i <= kMaxKeptMounts; ++i)
        repeated += "30 22 0:25 / /mnt/same rw - nfs4 srv:/e rw\n";
    const auto same = listed_read_of(repeated);
    CHECK(same.complete);
    CHECK(same.mounts == std::vector<std::string>{"/mnt/same"});

    std::string local;
    for (std::size_t i = 0; i < 20'000; ++i)
        local += "22 1 8:1 / /l" + std::to_string(i) + " rw - ext4 /dev/sda1 rw\n";
    const auto mixed = listed_read_of(local + network_mount_lines(1));
    CHECK(mixed.complete);
    CHECK(mixed.mounts == std::vector<std::string>{"/mnt/n0"});
}

TEST_CASE("the kept-mount bound counts covered points: 16,384 covered shares are read, 16,385 are a failed read",
          "[mount_table_read][network_mounts]") {
    // each share is covered by a local mount the network-only keep rule refuses: nothing is kept but its point
    const auto covered = [](std::size_t count) {
        std::string text;
        for (std::size_t i = 0; i < count; ++i) {
            text += yuzu::test::network_mount_lines(1, i);
            text += "22 1 8:1 / /mnt/n" + std::to_string(i) + " rw - ext4 /dev/sda1 rw\n";
        }
        return text;
    };
    const auto at = read_mount_entries_stream(serve(covered(kMaxKeptMounts), 65536), keeps_network_mount);
    REQUIRE(at.has_value());
    CHECK(at->entries.size() == 0);
    CHECK(at->covered_network.size() == kMaxKeptMounts);
    CHECK_FALSE(read_mount_entries_stream(serve(covered(kMaxKeptMounts + 1), 65536), keeps_network_mount).has_value());
    // the network-mount read records no covered point, as its answer holds none: they take no room in the bound
    const auto dropped = read_network_mounts_stream(serve(covered(1) + yuzu::test::network_mount_lines(kMaxKeptMounts, 1),
                                                          65536));
    CHECK(dropped.complete);
    CHECK(dropped.mounts.size() == kMaxKeptMounts);

    // a point that is both kept and covered counts twice: one fills a bound of two
    const std::string twice = kNfs + "22 1 8:1 / /mnt/nfs rw - ext4 /dev/sda1 rw\n";
    const auto one = read_mount_entries_stream(serve(twice, 4096), {}, kMaxMountTable, 2);
    REQUIRE(one.has_value());
    CHECK(one->entries.size() == 1);
    CHECK(one->covered_network == std::set<std::string>{"/mnt/nfs"});
    CHECK_FALSE(read_mount_entries_stream(serve(twice + kLocal, 4096), {}, kMaxMountTable, 2).has_value());
}

TEST_CASE("both stream readers: a row that holds a NUL or a carriage return refuses the table",
          "[mount_table_read][strict]") {
    using namespace std::string_literals;
    for (const std::string& row : {"22 1 8:2 / /m\0x rw - ext4 /dev/sda rw\n"s, "22 1 8:2 / /m rw - ext4 /dev/sda rw\r\n"s,
                                   "22 1 8:2 / /m\\000 rw - ext4 /dev/sda rw\n"s}) {
        const std::string text = kLocal + kNfs + row;
        CHECK_FALSE(read_strict_network_mounts_stream(serve(text, 4096)).has_value());
        const auto listed = network_mounts_of(read_mount_entries_stream(serve(text, 4096), keeps_network_mount));
        CHECK_FALSE(listed.complete); // the rows that did parse are kept, and the answer is not whole
        CHECK_FALSE(whole_mounts(listed).has_value());
    }
}

TEST_CASE("read_mount_table and read_strict_network_mounts: the host's table lists its root mount", "[mount_table_read][host]") {
#if defined(__linux__)
    // The probe is independent of the reader under test: a host that exposes no table is a skip, not a failure.
    if (::access("/proc/self/mountinfo", R_OK) != 0)
        SKIP("this host exposes no /proc/self/mountinfo");
#endif
    const auto all = read_mount_table({});
    REQUIRE(all.has_value());
    CHECK(std::any_of(all->entries.begin(), all->entries.end(), [](const MountEntry& e) { return e.mount_point == "/"; }));
    for (const auto& e : all->entries)
        if (e.fstype != "overlay") // an overlay keeps its options
            CHECK(e.super_options.empty());

    const auto none = read_mount_table([](const MountEntry&) { return false; });
    REQUIRE(none.has_value());
    CHECK(none->entries.empty());

    // a bound of zero kept mounts refuses a table that has a root mount; a keep rule that accepts only the root fits
    // a bound of one and not a bound of zero (the macOS read answers the same, the Linux one streams the table)
    CHECK_FALSE(read_mount_table({}, 0).has_value());
    const MountKeep root_only = [](const MountEntry& e) { return e.mount_point == "/"; };
    const auto one = read_mount_table(root_only, 1);
    REQUIRE(one.has_value());
    CHECK(one->entries.size() == 1);
    CHECK_FALSE(read_mount_table(root_only, 0).has_value());

    CHECK(read_strict_network_mounts().has_value());
}

#endif // !defined(_WIN32)
