/**
 * test_dex_linux_proc.cpp — pure Linux /proc parsers (dex_linux_proc).
 *
 * The sibling of test_dex_perf_breach / test_dex_win_poll: /proc/stat, /proc/meminfo
 * and /proc/mounts parsing is pure text handling, so it runs on EVERY host against
 * captured fixtures. The statvfs read and the poll thread (dex_linux_collector) are
 * exercised on a real Linux box via the live pipeline, not here.
 */

#include "dex_linux_proc.hpp"

#include "dex_event.hpp"         // signal_detail_json — prove no path PII reaches the wire payload
#include "dex_linux_storage.hpp" // storage_low_observation — the exact chokepoint the collector calls
#include "dex_win_poll.hpp"      // DiskLevel

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_floating_point.hpp>

#include <string>
#include <string_view>

using namespace yuzu::agent;
using namespace yuzu::agent::lnx;
using Catch::Matchers::WithinAbs;

namespace {
// A near-full local volume (100 GiB total, 1 GiB free = 99% used) — trips storage.low.
win::DiskLevel near_full() {
    win::DiskLevel d;
    d.valid = true;
    d.total_bytes = 100ULL * 1024 * 1024 * 1024;
    d.free_bytes = 1ULL * 1024 * 1024 * 1024;
    return d;
}
} // namespace

TEST_CASE("parse_proc_stat reads the aggregate cpu line", "[guardian][dex][linux][proc]") {
    const std::string s = "cpu  2180059 2396 206543 27474468 18799 0 3876 0 0 0\n"
                          "cpu0 1090000 1200 103000 13700000 9000 0 1900 0 0 0\n"
                          "intr 12345\n";
    const CpuJiffies j = parse_proc_stat(s);
    REQUIRE(j.valid);
    // total = first 8 fields only (guest/guest_nice excluded — folded into user/nice)
    CHECK(j.total == 2180059ULL + 2396 + 206543 + 27474468 + 18799 + 0 + 3876 + 0);
    CHECK(j.idle == 27474468ULL + 18799); // idle + iowait
}

TEST_CASE("parse_proc_stat rejects missing/short/malformed", "[guardian][dex][linux][proc]") {
    CHECK_FALSE(parse_proc_stat("").valid);
    CHECK_FALSE(parse_proc_stat("cpu0 1 2 3 4 5\nintr 9\n").valid); // per-core only, no aggregate
    CHECK_FALSE(parse_proc_stat("cpu 1 2\n").valid);                // fewer than 4 fields
    CHECK_FALSE(parse_proc_stat("cpu 100 200 xx 400 500\n").valid); // non-numeric token, never throws
}

TEST_CASE("parse_proc_stat tolerates a pre-2.6.11 5-field line", "[guardian][dex][linux][proc]") {
    // user nice system idle iowait — no irq/softirq/steal
    const CpuJiffies j = parse_proc_stat("cpu 10 0 5 80 5\n");
    REQUIRE(j.valid);
    CHECK(j.total == 100); // 10+0+5+80+5
    CHECK(j.idle == 85);   // 80 + 5
}

TEST_CASE("cpu_busy_pct derives the busy fraction", "[guardian][dex][linux][proc]") {
    // dt = 1000, di (idle delta) = 400 → 60% busy
    const auto pct = cpu_busy_pct(CpuJiffies{true, 1000, 800}, CpuJiffies{true, 2000, 1200});
    REQUIRE(pct.has_value());
    CHECK_THAT(*pct, WithinAbs(60.0, 1e-9));
}

TEST_CASE("cpu_busy_pct guards invalid/regressed/zero-elapsed", "[guardian][dex][linux][proc]") {
    CHECK_FALSE(cpu_busy_pct(CpuJiffies{false, 0, 0}, CpuJiffies{true, 2000, 1200}).has_value());
    CHECK_FALSE(cpu_busy_pct(CpuJiffies{true, 2000, 1200}, CpuJiffies{true, 1000, 800})
                    .has_value()); // total regression (reboot)
    CHECK_FALSE(
        cpu_busy_pct(CpuJiffies{true, 1000, 800}, CpuJiffies{true, 1000, 800}).has_value()); // dt=0
}

TEST_CASE("parse_commit_pct = Committed_AS / CommitLimit", "[guardian][dex][linux][proc]") {
    const std::string s = "MemTotal:       11034524 kB\n"
                          "MemAvailable:    9141240 kB\n"
                          "CommitLimit:     9711560 kB\n"
                          "Committed_AS:    7532440 kB\n";
    const auto pct = parse_commit_pct(s);
    REQUIRE(pct.has_value());
    CHECK_THAT(*pct, WithinAbs(100.0 * 7532440.0 / 9711560.0, 1e-6)); // ~77.56%
}

TEST_CASE("parse_commit_pct guards missing/zero limit", "[guardian][dex][linux][proc]") {
    CHECK_FALSE(parse_commit_pct("Committed_AS: 100 kB\n").has_value());            // no limit
    CHECK_FALSE(parse_commit_pct("CommitLimit: 0 kB\nCommitted_AS: 5 kB\n").has_value()); // zero
    CHECK_FALSE(parse_commit_pct("CommitLimit: 100 kB\n").has_value());            // no committed
    // exact-key match: "CommitLimit" must not be read as "Committed_AS"
    CHECK_FALSE(parse_commit_pct("CommitLimit: 100 kB\nCommitLimitFoo: 1 kB\n").has_value());
}

TEST_CASE("parse_commit_pct clamps heuristic overcommit to 100", "[guardian][dex][linux][proc]") {
    const auto pct = parse_commit_pct("CommitLimit: 100 kB\nCommitted_AS: 150 kB\n");
    REQUIRE(pct.has_value());
    CHECK_THAT(*pct, WithinAbs(100.0, 1e-9));
}

TEST_CASE("parse_mem_used_pct = 100 * (MemTotal - MemAvailable) / MemTotal",
          "[guardian][dex][linux][proc]") {
    const std::string s = "MemTotal:       11034524 kB\n"
                          "MemFree:         1203408 kB\n"
                          "MemAvailable:    9141240 kB\n"
                          "CommitLimit:     9711560 kB\n"
                          "Committed_AS:    7532440 kB\n";
    const auto pct = parse_mem_used_pct(s);
    REQUIRE(pct.has_value());
    CHECK_THAT(*pct, WithinAbs(100.0 * (11034524.0 - 9141240.0) / 11034524.0, 1e-6)); // ~17.16%
}

TEST_CASE("parse_mem_used_pct guards missing/zero fields and clamps", "[guardian][dex][linux][proc]") {
    CHECK_FALSE(parse_mem_used_pct("MemTotal: 100 kB\nMemFree: 50 kB\n").has_value()); // no MemAvailable
    CHECK_FALSE(parse_mem_used_pct("MemAvailable: 50 kB\n").has_value());              // no MemTotal
    CHECK_FALSE(parse_mem_used_pct("MemTotal: 0 kB\nMemAvailable: 0 kB\n").has_value());
    CHECK(parse_mem_used_pct("MemTotal: 100 kB\nMemAvailable: 150 kB\n") == 0.0);
}

TEST_CASE("overcommit_is_always detects mode 1 only", "[guardian][dex][linux][proc]") {
    CHECK(overcommit_is_always("1\n"));
    CHECK(overcommit_is_always("1"));
    CHECK_FALSE(overcommit_is_always("0\n")); // heuristic (default)
    CHECK_FALSE(overcommit_is_always("2\n")); // strict — CommitLimit is hard, keep the signal
    CHECK_FALSE(overcommit_is_always(""));     // unreadable → keep the signal (fail-safe)
    CHECK_FALSE(overcommit_is_always("10\n")); // must be exactly "1", not a prefix
}

TEST_CASE("parse_storage_mounts whitelists local fs, skips pseudo/ro/snap",
          "[guardian][dex][linux][proc]") {
    const std::string m = "sysfs /sys sysfs rw,nosuid 0 0\n"
                          "/dev/sda1 / ext4 rw,relatime 0 0\n"
                          "/dev/sdb1 /data xfs rw 0 0\n"
                          "/dev/loop0 /snap/core squashfs ro,nodev 0 0\n"
                          "tmpfs /run tmpfs rw,nosuid 0 0\n"
                          "/dev/sdc1 /mnt/ro ext4 ro,relatime 0 0\n"
                          "server:/export /nfs nfs rw 0 0\n";
    const auto mounts = parse_storage_mounts(m);
    REQUIRE(mounts.size() == 2);
    CHECK(mounts[0].path == "/");
    CHECK(mounts[0].fstype == "ext4");
    CHECK(mounts[1].path == "/data");
    CHECK(mounts[1].fstype == "xfs");
}

TEST_CASE("parse_storage_mounts dedups by backing device", "[guardian][dex][linux][proc]") {
    const std::string m = "/dev/sda1 / ext4 rw 0 0\n"
                          "/dev/sda1 /mnt/bind ext4 rw 0 0\n";
    CHECK(parse_storage_mounts(m).size() == 1);
}

TEST_CASE("parse_storage_mounts decodes octal-escaped mount paths",
          "[guardian][dex][linux][proc]") {
    // A mount point containing a space: the kernel writes it as \040 in /proc/mounts.
    // Without decoding, statvfs would be handed the wrong spelling and silently skip it.
    const auto mounts = parse_storage_mounts("/dev/sdb1 /mnt/My\\040Backup ext4 rw 0 0\n");
    REQUIRE(mounts.size() == 1);
    CHECK(mounts[0].path == "/mnt/My Backup");
    // The DEVICE field is decoded too (it is the dedup key + the device_label source).
    const auto dev = parse_storage_mounts("/dev/My\\040Disk / ext4 rw 0 0\n");
    REQUIRE(dev.size() == 1);
    CHECK(dev[0].device == "/dev/My Disk");
    CHECK(device_label(dev[0].device) == "My Disk");
    // A truncated escape at end-of-field is copied verbatim, never read out of bounds.
    const auto trunc = parse_storage_mounts("/dev/sda1 /mnt/x\\04 ext4 rw 0 0\n");
    REQUIRE(trunc.size() == 1);
    CHECK(trunc[0].path == "/mnt/x\\04");
}

TEST_CASE("parse_storage_mounts keeps the rw mount when an ro mount of the same device precedes it",
          "[guardian][dex][linux][proc]") {
    // The reviewer's LOW edge: ro-first, rw-second. The ro filter runs BEFORE the dedup,
    // so the ro mount never occupies the dedup slot and the writable mount is the one kept.
    const auto mounts = parse_storage_mounts("/dev/sda1 /snap/x ext4 ro 0 0\n"
                                             "/dev/sda1 / ext4 rw 0 0\n");
    REQUIRE(mounts.size() == 1);
    CHECK(mounts[0].path == "/"); // the rw mount, not the ro one
}

TEST_CASE("device_label is the backing-device basename, never a path component",
          "[guardian][dex][linux][proc][privacy]") {
    CHECK(device_label("/dev/sda1") == "sda1");
    CHECK(device_label("/dev/nvme0n1p2") == "nvme0n1p2");
    CHECK(device_label("/dev/mapper/vg0-root") == "vg0-root"); // LVM friendly name = infra config
    CHECK(device_label("sda1") == "sda1");                     // already a basename
    CHECK(device_label("") == "disk");                         // empty → safe fallback
    CHECK(device_label("/dev/") == "disk");                    // trailing slash → empty basename
    // ZFS dataset: /proc/mounts source is the dataset PATH, not a /dev node, and the
    // canonical layout puts the user/tenant in the LEAF — so the label must be the POOL
    // (first segment), NEVER the basename (which would leak the leaf). (Gate-2 HIGH.)
    CHECK(device_label("tank/home/alice") == "tank");
    CHECK(device_label("rpool/USERDATA/alice_a1b2c3") == "rpool"); // zsys real-world form
    CHECK(device_label("tank") == "tank");                         // pool root mounted directly
}

TEST_CASE("storage.low carries the device label, NEVER the mount path (edge-privacy)",
          "[guardian][dex][linux][proc][privacy]") {
    // A mount path laden with a username + tenant/project name — the exact content the
    // DEX edge-privacy contract forbids leaving the device.
    const auto mounts = parse_storage_mounts("/dev/sdb1 /home/alice/Acquisition-X ext4 rw 0 0\n");
    REQUIRE(mounts.size() == 1);
    CHECK(mounts[0].path == "/home/alice/Acquisition-X"); // retained ONLY for the local statvfs()

    // Call the SAME chokepoint the collector calls (dex_linux_collector.cpp:
    //   lnx::storage_low_observation(m, level)) — so this is a regression guard on the
    // collector's wiring, not just a re-composition of the expression.
    const auto obs = storage_low_observation(mounts[0], near_full());
    REQUIRE(obs);
    CHECK(obs->subject == "sdb1");

    // No path component may appear in ANY emitted surface: the subject, the sentence
    // (→ detected_value / the event name), or the structured detail_json (→ wire + dashboard).
    const std::string detail = signal_detail_json(*obs);
    for (const std::string_view leak : {"alice", "Acquisition", "/home", "home/"}) {
        CHECK(obs->subject.find(leak) == std::string_view::npos);
        CHECK(obs->sentence.find(leak) == std::string_view::npos);
        CHECK(detail.find(leak) == std::string_view::npos);
    }
}

TEST_CASE("storage.low on a ZFS dataset emits the POOL, never the per-user leaf (edge-privacy)",
          "[guardian][dex][linux][proc][privacy]") {
    // ZFS's /proc/mounts source is the dataset PATH; the canonical layout puts the
    // user/tenant in the LEAF. Both real-world forms must reduce to the pool, with no
    // leaf token reaching subject / sentence / detail_json. (Gate-2 HIGH regression guard.)
    const auto check_pool = [](const char* mounts_line, const char* pool, const char* leak) {
        const auto mounts = parse_storage_mounts(mounts_line);
        REQUIRE(mounts.size() == 1);
        const auto obs = storage_low_observation(mounts[0], near_full());
        REQUIRE(obs);
        CHECK(obs->subject == pool); // the pool (infra config), not the dataset leaf
        const std::string detail = signal_detail_json(*obs);
        CHECK(obs->subject.find(leak) == std::string::npos);
        CHECK(obs->sentence.find(leak) == std::string::npos);
        CHECK(detail.find(leak) == std::string::npos);
    };
    check_pool("tank/home/alice /home/alice zfs rw 0 0\n", "tank", "alice");
    check_pool("rpool/USERDATA/alice_a1b2c3 /home/alice zfs rw 0 0\n", "rpool", "alice");
}

TEST_CASE("parse_proc_uptime: first token is the uptime in seconds",
          "[guardian][dex][linux][proc]") {
    const auto up = parse_proc_uptime("12345.67 8901.23\n");
    REQUIRE(up.has_value());
    CHECK_THAT(*up, WithinAbs(12345.67, 1e-6));
}

TEST_CASE("parse_proc_uptime: rejects malformed / non-finite / negative",
          "[guardian][dex][linux][proc]") {
    CHECK_FALSE(parse_proc_uptime("").has_value());
    CHECK_FALSE(parse_proc_uptime("not-a-number\n").has_value());
    CHECK_FALSE(parse_proc_uptime("-5.0 1.0\n").has_value()); // negative
    CHECK_FALSE(parse_proc_uptime("inf 1.0\n").has_value());  // non-finite
    CHECK_FALSE(parse_proc_uptime("1e300 1.0\n").has_value()); // finite-but-huge → guards int64 cast
    // A large-but-plausible uptime (~31 years, well under the 1e12 s ceiling) is kept.
    CHECK(parse_proc_uptime("999999999.0 1.0\n").has_value());
}

// ── /proc/diskstats → disk latency (perf.disk_latency_high) ──────────────────────

TEST_CASE("diskstats: is_whole_disk includes physical disks, excludes partitions/virtual",
          "[guardian][dex][linux][proc][diskstats]") {
    CHECK(is_whole_disk("sda"));      // SATA/SCSI whole disk
    CHECK(is_whole_disk("vda"));      // virtio
    CHECK(is_whole_disk("xvdb"));     // Xen
    CHECK(is_whole_disk("nvme0n1"));  // NVMe namespace = whole disk
    CHECK(is_whole_disk("mmcblk0"));  // eMMC/SD whole disk
    CHECK_FALSE(is_whole_disk("sda1"));      // partition (would double-count its parent)
    CHECK_FALSE(is_whole_disk("nvme0n1p1")); // NVMe partition
    CHECK_FALSE(is_whole_disk("mmcblk0p1")); // eMMC partition
    CHECK_FALSE(is_whole_disk("loop0"));     // pseudo
    CHECK_FALSE(is_whole_disk("ram0"));
    CHECK_FALSE(is_whole_disk("zram0"));
    CHECK_FALSE(is_whole_disk("sr0"));       // optical
    CHECK_FALSE(is_whole_disk("dm-0"));      // LVM/crypt mapper (aggregates members)
    CHECK_FALSE(is_whole_disk("md0"));       // software RAID (aggregates members)
}

TEST_CASE("diskstats: parse_diskstats sums whole disks only (real field layout)",
          "[guardian][dex][linux][proc][diskstats]") {
    // Real /proc/diskstats layout: major minor name reads rd_merged sectors_rd ms_read
    // writes wr_merged sectors_wr ms_write … (the trailing discard/flush fields ignored).
    // sda: reads=100 ms_read=500 writes=50 ms_write=250 → ios 150, time 750.
    // nvme0n1: reads=200 ms_read=1000 writes=100 ms_write=600 → ios 300, time 1600.
    // loop0 / sda1 / dm-0 are excluded.
    const std::string ds =
        "   7       0 loop0 15 0 42 10 0 0 0 0 0 10 10 0 0 0 0 0 0\n"
        "   8       0 sda 100 0 2000 500 50 0 800 250 0 700 750 0 0 0 0 0 0\n"
        "   8       1 sda1 90 0 1800 450 40 0 700 200 0 650 690 0 0 0 0 0 0\n"
        " 259       0 nvme0n1 200 0 4000 1000 100 0 1600 600 0 1500 1600 0 0 0 0 0 0\n"
        " 259       1 nvme0n1p1 10 0 20 5 5 0 8 3 0 8 8 0 0 0 0 0 0\n"
        " 253       0 dm-0 999 0 9 9 999 0 9 9 0 9 9 0 0 0 0 0 0\n";
    const DiskIoTotals t = parse_diskstats(ds);
    REQUIRE(t.valid);
    CHECK(t.ios == 450);      // 150 (sda) + 300 (nvme0n1)
    CHECK(t.time_ms == 2350); // 750 (sda) + 1600 (nvme0n1)
}

TEST_CASE("diskstats: parse_diskstats with no whole disk is invalid (re-baseline, not 0)",
          "[guardian][dex][linux][proc][diskstats]") {
    CHECK_FALSE(parse_diskstats("   7  0 loop0 1 0 2 3 0 0 0 0 0 3 3 0 0 0 0 0 0\n").valid);
    CHECK_FALSE(parse_diskstats("").valid);
}

TEST_CASE("diskstats: a short row (<11 fields) is skipped, not parsed",
          "[guardian][dex][linux][proc][diskstats]") {
    // A truncated/garbage line must never index past the available tokens. A whole-disk
    // row with fewer than the 11 base fields is skipped; a valid full row in the same
    // file is still summed (the short row must not poison the aggregate).
    const std::string ds =
        "   8   0 sda 100\n"                                  // truncated sda → skipped
        "   8   0 sda 100 0 2000 500 50 0 800 250 0 700 750\n" // full sda → counted
        "   8   1 sdb garbage x y z\n";                        // non-numeric short → skipped
    const DiskIoTotals t = parse_diskstats(ds);
    REQUIRE(t.valid);
    CHECK(t.ios == 150);      // only the full sda row (100 reads + 50 writes)
    CHECK(t.time_ms == 750);  // 500 ms_read + 250 ms_write
}

TEST_CASE("diskstats: disk_await_ms is ms-per-IO over the interval",
          "[guardian][dex][linux][proc][diskstats]") {
    const DiskIoTotals prev{true, 450, 2350};
    // +100 IOs took +2000 ms → 20 ms/IO (a slow disk: above the 15 ms exit, below 25 enter).
    CHECK_THAT(disk_await_ms(prev, DiskIoTotals{true, 550, 4350}).value(), WithinAbs(20.0, 1e-9));
    // No I/O this interval → 0 ms (idle disk is healthy, not slow).
    CHECK_THAT(disk_await_ms(prev, DiskIoTotals{true, 450, 2350}).value(), WithinAbs(0.0, 1e-9));
    // Counter regression (reboot / hotplug) → nullopt (re-baseline, never a garbage rate).
    CHECK_FALSE(disk_await_ms(prev, DiskIoTotals{true, 400, 2000}).has_value());
    // An invalid reading on either side → nullopt.
    CHECK_FALSE(disk_await_ms(DiskIoTotals{}, DiskIoTotals{true, 550, 4350}).has_value());
    CHECK_FALSE(disk_await_ms(prev, DiskIoTotals{}).has_value());
}
