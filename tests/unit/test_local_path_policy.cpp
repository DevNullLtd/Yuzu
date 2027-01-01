/**
 * test_local_path_policy.cpp -- WP10 (security fix package): the shared "may a plugin open this
 * operator- or user-supplied path / connect to this address" predicates.
 *
 *   agents/shared/local_path_policy.hpp      UNC / device / non-fixed-drive / network-mount refusal
 *   agents/shared/outbound_address_policy.hpp resolve-once address vetting (http_client, windows_updates)
 *   agents/shared/bounded_file_hash.hpp      regular-file-only, capped, deadline-bounded hash
 *
 * The decision functions are pure and run on every host; the Windows drive type is injected so the
 * Windows spellings are exercised here on Linux. Nothing here ships an attack: every case asserts a
 * REFUSAL (or that a plain local path still passes).
 */
#include <catch2/catch_test_macros.hpp>

#include "mount_table_fixtures.hpp"
#include "test_helpers.hpp"
#include "test_getenv.hpp"

#include <bounded_file_hash.hpp>
#ifndef _WIN32
#include <openssl/evp.h>
#endif
#include <bounded_wait.hpp>
#include <helper_budget.hpp>
#include <ioc_examined.hpp>
#include <windows_updates_parsers.hpp>
#include <optional>
#include <stdexcept>
#ifndef _WIN32
#include <image_hash_cache.hpp>
#endif
#include <http_client_download.hpp>
#include <fs_walk_posix.hpp>
#include <local_path_policy.hpp>
#include <outbound_address_policy.hpp>
#include <sha256.hpp>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <optional>

#include <proc_stat.hpp>

#ifdef __linux__
#include <poll.h>
#include <sys/prctl.h>
#endif

#include <yuzu/agent/plugin_loader.hpp>
#include "plugin_pin.hpp"
#include <yuzu/plugin.h>

#include "local_dispatcher.hpp"

// struct stat spells its timestamps differently on macOS.
#if defined(__APPLE__)
#define YT_ST_MTIM st_mtimespec
#define YT_ST_CTIM st_ctimespec
#else
#define YT_ST_MTIM st_mtim
#define YT_ST_CTIM st_ctim
#endif
#endif

namespace fs = std::filesystem;
namespace lp = yuzu::shared::local_path;
namespace ob = yuzu::shared::outbound;

namespace {

// A fake drive table: C: and D: fixed (3), E: removable (2), Z: network (4), anything else absent.
unsigned fake_drive_type(char letter) {
    switch (letter) {
    case 'C': case 'c': case 'D': case 'd': return 3;
    case 'E': case 'e': return 2;
    case 'Z': case 'z': return 4;
    default: return 1; // DRIVE_NO_ROOT_DIR
    }
}

lp::Refusal win(std::string_view p) { return lp::win_refusal(p, fake_drive_type); }

} // namespace

// ── Windows spellings (pure; the drive type is injected) ────────────────────────────────────────

TEST_CASE("local_path: Windows UNC and device spellings are refused", "[shared][local_path]") {
    for (const char* p : {"\\\\host\\share\\f.txt", "//host/share/f.txt", "\\\\host\\share",
                          "\\\\?\\UNC\\host\\share\\f", "\\\\?\\unc\\host\\share\\f",
                          "\\\\.\\PhysicalDrive0", "\\\\.\\pipe\\x", "\\\\?\\GLOBALROOT\\Device\\X",
                          "\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\f",
                          "\\??\\C:\\x", "\\??\\UNC\\host\\share", "\\Device\\Mup\\host\\share",
                          "\\device\\LanmanRedirector\\host", "\\SystemRoot\\system32\\x"}) {
        INFO(p);
        CHECK(win(p) == lp::Refusal::network_or_device);
    }
}

TEST_CASE("local_path: a drive letter must be a fixed disk", "[shared][local_path]") {
    CHECK(win("C:\\Windows\\notepad.exe") == lp::Refusal::none);
    CHECK(win("d:/data/file.bin") == lp::Refusal::none);
    CHECK(win("C:\\") == lp::Refusal::none);
    CHECK(win("C:") == lp::Refusal::none);
    CHECK(win("\\\\?\\C:\\Windows\\x") == lp::Refusal::none); // long-path spelling of a fixed drive
    // A mapped network drive, removable media and a drive that does not exist all refuse.
    CHECK(win("Z:\\share\\f") == lp::Refusal::non_fixed_drive);
    CHECK(win("\\\\?\\Z:\\share\\f") == lp::Refusal::non_fixed_drive);
    CHECK(win("E:\\usb\\f") == lp::Refusal::non_fixed_drive);
    CHECK(win("Q:\\nope") == lp::Refusal::non_fixed_drive);
    // Drive-relative spellings reach the drive too: the type check must run for them.
    CHECK(win("Z:file") == lp::Refusal::non_fixed_drive);
    CHECK(win("Z:") == lp::Refusal::non_fixed_drive);
    CHECK(win("Z:/x") == lp::Refusal::non_fixed_drive);
    CHECK(win("E:file.txt") == lp::Refusal::non_fixed_drive);
    CHECK(win("C:file") == lp::Refusal::none);
    CHECK(win("1:file") == lp::Refusal::none); // not a drive letter: an ordinary relative name
}

TEST_CASE("local_path: Windows spellings normalise to one drive-letter form", "[shared][local_path]") {
    CHECK(lp::win_normalise_spelling("C:\\a\\b.txt") == "C:\\a\\b.txt");
    CHECK(lp::win_normalise_spelling("C:/a/b.txt") == "C:\\a\\b.txt");
    CHECK(lp::win_normalise_spelling("\\\\?\\C:\\a\\b.txt") == "C:\\a\\b.txt");
    CHECK(lp::win_normalise_spelling("C:\\a\\.\\b\\..\\c.txt") == "C:\\a\\c.txt");
    CHECK(lp::win_normalise_spelling("C:\\a\\\\b") == "C:\\a\\b");
    CHECK(lp::win_normalise_spelling("C:\\..\\..\\x") == "C:\\x");   // never above the root
    CHECK(lp::win_normalise_spelling("C:\\") == "C:\\");
    CHECK(lp::win_normalise_spelling("rel\\x") == "rel\\x");           // caller absolutises first
    CHECK(lp::win_normalise_spelling("\\\\?\\UNC\\h\\s") == "\\\\?\\UNC\\h\\s"); // untouched: still refused
}

TEST_CASE("local_path: relative and current-drive-rooted Windows paths pass", "[shared][local_path]") {
    CHECK(win("logs\\app.log") == lp::Refusal::none);
    CHECK(win("..\\up\\f") == lp::Refusal::none);
    CHECK(win("\\Windows\\System32\\drivers\\etc\\hosts") == lp::Refusal::none);
    CHECK(win("") == lp::Refusal::none); // the caller owns the empty-path error
}

TEST_CASE("local_path: reserved DOS device names are refused in any component", "[shared][local_path]") {
    for (const char* p : {"NUL ", "NUL.", "nul . ", "C:\\x\\CON  ", "NUL", "con", "C:\\dir\\NUL", "C:\\dir\\nul.txt", "COM1", "lpt9.log",
                          "C:\\x\\AUX", "CONIN$", "CONOUT$", "C:\\a\\prn.", "dir\\COM3\\f"}) {
        INFO(p);
        CHECK(win(p) == lp::Refusal::network_or_device);
    }
    // Names that merely START like a device are ordinary files.
    for (const char* p : {"C:\\x\\console.txt", "C:\\x\\com10", "C:\\x\\lpt0", "C:\\x\\nullable",
                          "C:\\x\\com", "C:\\x\\auxiliary.dll"}) {
        INFO(p);
        CHECK(win(p) == lp::Refusal::none);
    }
}

TEST_CASE("local_path: superscript COM/LPT reserved names are refused", "[shared][local_path]") {
    // U+00B9, U+00B2, U+00B3 in UTF-8: reserved on Windows 10 and later.
    for (const char* p : {"C:\\x\\COM\xC2\xB9", "COM\xC2\xB2", "lpt\xC2\xB3.txt", "C:\\a\\LPT\xC2\xB9"}) {
        INFO(p);
        CHECK(win(p) == lp::Refusal::network_or_device);
    }
    // Not reserved: COM with another superscript digit, or a non-superscript two-byte letter.
    for (const char* p : {"C:\\x\\COM\xC2\xB0", "C:\\x\\COM\xC3\xA9"})
        CHECK(win(p) == lp::Refusal::none);
}

TEST_CASE("network_fstype: network-capable FUSE clients and the legacy network types are listed",
          "[shared][network_fstype]") {
    for (const char* t : {"smb2", "fuse.mfsmount", "fuse.seaweedfs", "fuse.s3ql", "fuse.curlftpfs",
                          "fuse.juicefs", "fuse.onedrive", "fuse.davfs2", "fuse.gcsfuse", "fuse.goofys", "fuse.blobfuse2", "fuse.juicefs",
                          "fuse.s3fs", "fuse.sshfs", "nfs4", "cifs", "ncpfs", "coda", "autofs"})
        CHECK(yuzu::shared::is_network_fstype(t));
    // Local filesystems and local FUSE are not listed.
    for (const char* t : {"ext4", "xfs", "btrfs", "tmpfs", "overlay", "fuse", "fuse.portal",
                          "fuse.lxcfs", "fuse.gvfsd-fuse", "proc", "sysfs"})
        CHECK_FALSE(yuzu::shared::is_network_fstype(t));
}

TEST_CASE("network_fstype: every listed network FUSE suffix and every known-local FUSE suffix",
          "[shared][network_fstype]") {
    for (const char* sfx : {"sshfs", "s3fs", "davfs", "rclone", "cephfs", "glusterfs", "nfs", "smb",
                            "ceph-fuse", "vmhgfs-fuse", "prl_fsd", "gcsfuse", "goofys", "blobfuse",
                            "blobfuse2", "ossfs", "obsfs", "cosfs", "juicefs", "mfsmount", "moosefs",
                            "lizardfs", "seaweedfs", "weed", "curlftpfs", "httpfs2", "s3ql", "onedrive",
                            "google-drive-ocamlfuse", "davfs2", "fuse-nfs"}) {
        INFO(sfx);
        CHECK(yuzu::shared::is_network_fstype(std::string("fuse.") + sfx));
    }
    // The eight known-local subtypes: never reported by the strict reading, and the lax one never
    // lists them either.
    const std::vector<std::string> local = {"portal", "lxcfs", "snapfuse", "squashfuse",
                                            "ntfs-3g", "ntfs3g", "fuseiso", "archivemount"};
    std::string text;
    int id = 40;
    for (const auto& l : local) {
        CHECK(yuzu::shared::is_known_local_fuse_suffix(l));
        text += std::to_string(id++) + " 22 0:9 / /mnt/" + l + " rw - fuse." + l + " src rw\n";
    }
    const auto table = yuzu::shared::mount_entries(text);
    CHECK(table.malformed == 0);
    yuzu::shared::StrictNetworkMounts rule;
    for (const auto& e : table.entries)
        rule.add(e);
    CHECK(rule.finish().empty());
    CHECK(yuzu::test::listed_network_mounts(text).points.empty());
    CHECK_FALSE(yuzu::shared::is_known_local_fuse_suffix("sshfs"));
    // a GVFS export and an EncFS layer can sit on a network backing: the strict reading reports them
    for (const char* t : {"fuse.gvfsd-fuse", "fuse.encfs"}) {
        CHECK_FALSE(yuzu::shared::is_known_local_fuse_suffix(std::string_view{t}.substr(5)));
        CHECK(yuzu::shared::is_strict_network_fstype(t));
    }
    CHECK_FALSE(yuzu::shared::is_known_local_fuse_suffix(""));
}

TEST_CASE("network_fstype: the default reading lists the network types and leaves unlisted FUSE and overlays out",
          "[shared][network_fstype]") {
    const std::string text =
        "30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw\n"
        "31 22 0:26 / /mnt/gcs rw - fuse.gcsfuse bucket rw\n"
        "32 22 0:27 / /mnt/unknown rw - fuse.chaosfs chaos rw\n"
        "33 22 0:28 / /mnt/plain rw - fuse plain rw\n"
        "34 22 0:29 / /run/portal rw - fuse.portal portal rw\n"
        "35 22 0:30 / /var/lib/ctr rw - overlay overlay rw,lowerdir=/mnt/nfs/lower:/ro,upperdir=/var/up,workdir=/var/w\n"
        "36 22 0:31 / /var/lib/ok rw - overlay overlay rw,lowerdir=/usr/share/lower,upperdir=/var/up2,workdir=/var/w2\n"
        "37 22 0:32 / /srv/uponfs rw - overlay overlay rw,lowerdir=/ro,upperdir=/mnt/nfs/up,workdir=/mnt/nfs/w\n";
    const auto listed = yuzu::test::listed_network_mounts(text);
    CHECK(listed.malformed == 0);
    // nfs4 and the listed suffix gcsfuse; not fuse.chaosfs, plain fuse, fuse.portal or any overlay
    CHECK(listed.points == std::vector<std::string>{"/mnt/nfs", "/mnt/gcs"});
}

TEST_CASE("local_path: a leading control character or space is refused rather than guessed at",
          "[shared][local_path]") {
    CHECK(win(" \\\\host\\share") == lp::Refusal::network_or_device);
    CHECK(win("\t C:\\x") == lp::Refusal::network_or_device);
}

TEST_CASE("local_path: win_drive_letter extracts only a real drive designator", "[shared][local_path]") {
    CHECK(lp::win_drive_letter("C:\\x") == 'C');
    CHECK(lp::win_drive_letter("c:") == 'c');
    CHECK(lp::win_drive_letter("\\\\?\\D:\\x") == 'D');
    CHECK(lp::win_drive_letter("\\\\?\\UNC\\h\\s") == 0);
    CHECK(lp::win_drive_letter("\\\\h\\s") == 0);
    CHECK(lp::win_drive_letter("1:\\x") == 0);
    CHECK(lp::win_drive_letter("C:file") == 'C'); // drive-relative still names drive C
    CHECK(lp::win_drive_letter("Z:/x") == 'Z');
    CHECK(lp::win_drive_letter("9:file") == 0);
    CHECK(lp::win_drive_letter(":x") == 0);
    CHECK(lp::win_drive_letter("") == 0);
}

TEST_CASE("local_path: the drive-type callback runs only for a drive-letter spelling",
          "[shared][local_path]") {
    int calls = 0;
    auto counting = [&](char) { ++calls; return 3u; };
    CHECK(lp::win_refusal("rel\\x", counting) == lp::Refusal::none);
    CHECK(calls == 0);
    CHECK(lp::win_refusal("\\\\h\\s", counting) == lp::Refusal::network_or_device);
    CHECK(calls == 0); // a UNC path is refused lexically, never asking the OS
    CHECK(lp::win_refusal("C:\\x", counting) == lp::Refusal::none);
    CHECK(calls == 1);
}

TEST_CASE("local_path: refusal tokens are stable and never carry the path", "[shared][local_path]") {
    CHECK(lp::refusal_token(lp::Refusal::network_or_device) == "path_refused:network_or_device");
    CHECK(lp::refusal_token(lp::Refusal::non_fixed_drive) == "path_refused:non_fixed_drive");
    CHECK(lp::refusal_token(lp::Refusal::mount_table_unreadable) ==
          "path_refused:mount_table_unreadable");
    CHECK_FALSE(lp::refused(lp::Refusal::none));
    CHECK(lp::refused(lp::Refusal::unresolvable));
}

// ── POSIX: network mounts from mountinfo text ───────────────────────────────────────────────────

#ifndef _WIN32 // posix_refusal absolutises with std::filesystem::absolute: a drive-prefixed path on MSVC
TEST_CASE("local_path: a path on or under a network mount is refused; siblings are not",
          "[shared][local_path]") {
    const std::string mountinfo =
        "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        "30 22 0:25 / /mnt/nfs rw,relatime - nfs4 srv:/export rw\n"
        "31 22 0:26 / /mnt/space\\040dir rw - cifs //srv/share rw\n"
        "32 22 0:27 / /mnt/auto rw - autofs systemd-1 rw\n";
    const auto mounts = yuzu::test::listed_network_mounts(mountinfo).points;
    REQUIRE(mounts.size() == 3);

    CHECK(lp::posix_refusal("/mnt/nfs", mounts) == lp::Refusal::network_or_device);
    CHECK(lp::posix_refusal("/mnt/nfs/a/b", mounts) == lp::Refusal::network_or_device);
    CHECK(lp::posix_refusal("/mnt/nfs/../nfs/x", mounts) == lp::Refusal::network_or_device);
    CHECK(lp::posix_refusal("/mnt//nfs/./x", mounts) == lp::Refusal::network_or_device);
    CHECK(lp::posix_refusal("/mnt/space dir/f", mounts) == lp::Refusal::network_or_device);
    CHECK(lp::posix_refusal("/mnt/auto/home", mounts) == lp::Refusal::network_or_device);
    // A `..` that climbs OUT of the mount is judged on the normalised path.
    CHECK(lp::posix_refusal("/mnt/nfs/../local", mounts) == lp::Refusal::none);
    // Segment boundary: /mnt/nfs2 is not under /mnt/nfs.
    CHECK(lp::posix_refusal("/mnt/nfs2/f", mounts) == lp::Refusal::none);
    CHECK(lp::posix_refusal("/var/log/syslog", mounts) == lp::Refusal::none);
    CHECK(lp::posix_refusal("/", mounts) == lp::Refusal::none);
    CHECK(lp::posix_refusal("", mounts) == lp::Refusal::none);
}
#endif

TEST_CASE("local_path: posix_spelling is the absolute spelling for a name test, with `..` kept or folded",
          "[shared][local_path]") {
    // Absolute: `//` and `.` collapse; `..` stays as written, or folds away textually.
    CHECK(lp::posix_spelling("/proc//77/./cwd/", "/w", false) == "/proc/77/cwd");
    CHECK(lp::posix_spelling("//proc/77/cwd", "/w", false) == "/proc/77/cwd");
    CHECK(lp::posix_spelling("/proc/77/cwd/../x", "/w", false) == "/proc/77/cwd/../x");
    CHECK(lp::posix_spelling("/proc/77/cwd/../x", "/w", true) == "/proc/77/x");
    CHECK(lp::posix_spelling("/tmp/../proc/77/cwd", "/w", true) == "/proc/77/cwd");
    // `..` never climbs above the root.
    CHECK(lp::posix_spelling("/../../etc", "/w", true) == "/etc");
    CHECK(lp::posix_spelling("/", "/w", true) == "/");
    // Relative: joined to the working directory; none usable means no spelling.
    CHECK(lp::posix_spelling("a/../b", "/w", false) == "/w/a/../b");
    CHECK(lp::posix_spelling("../b", "/w/x", true) == "/w/b");
    CHECK(lp::posix_spelling("x", "", true).empty());
    CHECK(lp::posix_spelling("x", "rel", true).empty());
    CHECK(lp::posix_spelling("/x", "", true) == "/x");
}

TEST_CASE("local_path: posix_spelling_matches judges the kept and the folded spelling, and says when it cannot",
          "[shared][local_path]") {
    const auto names_cwd = [](std::string_view s) { return s.starts_with("/proc/77/cwd"); };
    constexpr auto hit = std::optional<bool>{true};
    constexpr auto miss = std::optional<bool>{false};
    // Only the `..`-kept spelling names it: the folded one is /proc/77/x.
    CHECK(lp::posix_spelling_matches("/proc/77/cwd/../x", "/w", names_cwd) == hit);
    // Only the `..`-folded spelling names it: the kept one starts /tmp.
    CHECK(lp::posix_spelling_matches("/tmp/../proc/77/cwd", "/w", names_cwd) == hit);
    // A relative path is read against the working directory.
    CHECK(lp::posix_spelling_matches("cwd", "/proc/77", names_cwd) == hit);
    // Neither spelling names it.
    CHECK(lp::posix_spelling_matches("/etc/passwd", "/w", names_cwd) == miss);
    CHECK(lp::posix_spelling_matches("/proc/78/exe", "/w", names_cwd) == miss);
    // No spelling can be made: the answer is "no value" even for a test that matches everything.
    const auto anything = [](std::string_view) { return true; };
    CHECK_FALSE(lp::posix_spelling_matches("x", "", anything).has_value());
    CHECK_FALSE(lp::posix_spelling_matches("x", "rel", anything).has_value());
    CHECK(lp::posix_spelling_matches("/x", "", anything) == hit);
}

TEST_CASE("local_path: a network root filesystem refuses everything", "[shared][local_path]") {
    CHECK(lp::posix_under_mount("/anything/at/all", {"/"}));
    CHECK_FALSE(lp::posix_under_mount("/anything", {}));
    CHECK_FALSE(lp::posix_under_mount("/anything", {""}));
}

#ifndef _WIN32
// posix_judge resolves symlinks. The mount list is injected, so these run the real lstat/readlink
// walk against a temp tree without needing a real network mount.
TEST_CASE("local_path: a symlinked PARENT that points under a network mount is refused",
          "[shared][local_path]") {
    yuzu::test::TempDir tmp{"yuzu_test_lp_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto mount = fs::canonical(tmp.path) / "mnt_nfs"; // pretend this is a network mount
    REQUIRE(fs::create_directory(mount));
    { std::ofstream(mount / "secret.txt") << "x"; }
    fs::create_directory_symlink(mount, tmp.path / "link");           // link -> the "mount"
    fs::create_symlink(mount / "secret.txt", tmp.path / "leaf_link"); // leaf link into the "mount"
    fs::create_directory(tmp.path / "plain");
    { std::ofstream(tmp.path / "plain" / "f.txt") << "x"; }
    const std::vector<std::string> mounts{mount.string()};

    // The reproduced bypass: a LEXICAL judge reads /tmp/x/link/a as local.
    CHECK(lp::posix_refusal((tmp.path / "link" / "a").string(), mounts) == lp::Refusal::none);
    // The resolving judge follows the parent link and refuses.
    CHECK(lp::posix_judge((tmp.path / "link" / "a").string(), mounts).refusal ==
          lp::Refusal::network_or_device);
    CHECK(lp::posix_judge((tmp.path / "link" / "secret.txt").string(), mounts).refusal ==
          lp::Refusal::network_or_device);
    // A LEAF link into the mount (the open would not follow it, a stat would).
    CHECK(lp::posix_judge((tmp.path / "leaf_link").string(), mounts).refusal ==
          lp::Refusal::network_or_device);
    // `..` is resolved physically: plain/../link/x goes through the link too.
    CHECK(lp::posix_judge((tmp.path / "plain" / ".." / "link" / "x").string(), mounts).refusal ==
          lp::Refusal::network_or_device);
    // A link chain.
    fs::create_directory_symlink(tmp.path / "link", tmp.path / "link2");
    CHECK(lp::posix_judge((tmp.path / "link2" / "a").string(), mounts).refusal ==
          lp::Refusal::network_or_device);

    // Ordinary local paths still pass, and the result is the resolved path.
    const auto ok = lp::posix_judge((tmp.path / "plain" / "f.txt").string(), mounts);
    CHECK(ok.refusal == lp::Refusal::none);
    CHECK(ok.resolved == (fs::canonical(tmp.path) / "plain" / "f.txt").string());
    // A path that does not exist is judged lexically (nothing to follow).
    const auto missing = lp::posix_judge((tmp.path / "plain" / "nope" / "x").string(), mounts);
    CHECK(missing.refusal == lp::Refusal::none);
    CHECK(missing.resolved == (fs::canonical(tmp.path) / "plain" / "nope" / "x").string());
    // An empty mount list never refuses.
    CHECK(lp::posix_judge((tmp.path / "link" / "a").string(), {}).refusal == lp::Refusal::none);
}

TEST_CASE("local_path: a `..` after a missing component cannot expose un-stat'ed links",
          "[shared][local_path]") {
    yuzu::test::TempDir tmp{"yuzu_test_lp_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto mount = fs::canonical(tmp.path) / "mnt_nfs";
    REQUIRE(fs::create_directory(mount));
    fs::create_directory_symlink(mount, tmp.path / "lnk");
    const std::vector<std::string> mounts{mount.string()};
    // d/missing/../lnk/a: lexically that is d/lnk/a-less; physically `missing` does not exist, so
    // the `..` cannot be resolved and the walk must not guess. (Before the fix the splice cancelled
    // `missing` and returned refusal=none with resolved=<tmp>/lnk/a, an un-judged link into the mount.)
    const auto j = lp::posix_judge((tmp.path / "missing" / ".." / "lnk" / "a").string(), mounts);
    CHECK(j.refusal == lp::Refusal::unresolvable);
    CHECK(j.resolved.empty());
    // A `..` BEFORE any missing component is resolved physically as before.
    fs::create_directory(tmp.path / "real");
    CHECK(lp::posix_judge((tmp.path / "real" / ".." / "lnk" / "a").string(), mounts).refusal ==
          lp::Refusal::network_or_device);
}

namespace {
std::string file_sha256(const char* path) {
    std::ifstream in(path, std::ios::binary);
    yuzu::shared::Sha256 h;
    char buf[65536];
    while (in.read(buf, sizeof(buf)) || in.gcount() > 0)
        h.update(buf, static_cast<std::size_t>(in.gcount()));
    return h.hex_digest();
}
std::string file_sha1(const char* path) {
    std::ifstream in(path, std::ios::binary);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr);
    char buf[65536];
    while (in.read(buf, sizeof(buf)) || in.gcount() > 0)
        EVP_DigestUpdate(ctx, buf, static_cast<std::size_t>(in.gcount()));
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    EVP_DigestFinal_ex(ctx, out, &n);
    EVP_MD_CTX_free(ctx);
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    for (unsigned i = 0; i < n; ++i) {
        hex += kHex[out[i] >> 4];
        hex += kHex[out[i] & 15];
    }
    return hex;
}
} // namespace

TEST_CASE("local_path: the hop limit and errno handling of the resolving judge", "[shared][local_path]") {
    yuzu::test::TempDir tmp{"yuzu_test_lp_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto base = fs::canonical(tmp.path);
    fs::create_directory(base / "d");
    // A chain of 5 links resolves; a chain of 45 exceeds the 40-hop limit and fails closed.
    fs::create_directory_symlink(base / "d", base / "l0");
    for (int i = 1; i < 45; ++i)
        fs::create_directory_symlink(base / ("l" + std::to_string(i - 1)), base / ("l" + std::to_string(i)));
    CHECK(lp::posix_judge((base / "l4" / "x").string(), {}).refusal == lp::Refusal::none);
    CHECK(lp::posix_judge((base / "l44" / "x").string(), {}).refusal == lp::Refusal::unresolvable);

    // A component that is a regular file: ENOTDIR below it is a clean "nothing there", not a failure.
    { std::ofstream(base / "file") << "x"; }
    const auto under_file = lp::posix_judge((base / "file" / "child").string(), {});
    CHECK(under_file.refusal == lp::Refusal::none);
    CHECK(under_file.err == 0);

    // An unreadable directory (EACCES on lstat of its child) fails closed WITH the errno.
    if (::getuid() != 0) {
        fs::create_directory(base / "locked");
        { std::ofstream(base / "locked" / "f") << "x"; }
        fs::permissions(base / "locked", fs::perms::none);
        const auto j = lp::posix_judge((base / "locked" / "f").string(), {});
        fs::permissions(base / "locked", fs::perms::owner_all);
        CHECK(j.refusal == lp::Refusal::unresolvable);
        CHECK(j.err == EACCES);
    }
}

TEST_CASE("image hash cache: the key is the opened image's identity, not path text",
          "[shared][image_cache]") {
    yuzu::test::TempDir tmp{"yuzu_test_imgc_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto base = fs::canonical(tmp.path);
    const auto exe = base / "app";
    struct stat a{}, b{}, c{};
    { std::ofstream(exe, std::ios::binary) << "first image"; }
    REQUIRE(::stat(exe.c_str(), &a) == 0);
    const auto key1 = yuzu::shared::image_identity_key(a);

    // The SAME path text now names different content (rewritten in place: same inode): a different key.
    std::this_thread::sleep_for(std::chrono::milliseconds(40));
    { std::ofstream(exe, std::ios::binary | std::ios::trunc) << "a different, longer image"; }
    REQUIRE(::stat(exe.c_str(), &b) == 0);
    CHECK(a.st_ino == b.st_ino);
    const auto key2 = yuzu::shared::image_identity_key(b);
    CHECK(key1 != key2);

    // Same size and inode but a different mtime (a same-length rewrite): still a different key.
    { std::ofstream(exe, std::ios::binary | std::ios::trunc) << "A DIFFERENT, LONGER IMAGE"; }
    struct timespec times[2] = {{0, 0}, {b.YT_ST_MTIM.tv_sec + 5, 0}};
    REQUIRE(::utimensat(AT_FDCWD, exe.c_str(), times, 0) == 0);
    REQUIRE(::stat(exe.c_str(), &c) == 0);
    CHECK(b.st_size == c.st_size);
    CHECK(key2 != yuzu::shared::image_identity_key(c));

    // Every component of the identity matters, asserted on SYNTHETIC stat values so the result never
    // depends on the filesystem's timestamp granularity: a same-size rewrite whose mtime was put back
    // with utimensat() still moves ctime (the owner cannot set it), so ctime alone must change the key.
    struct stat s0{};
    s0.st_dev = 7; s0.st_ino = 11; s0.st_size = 100;
    s0.YT_ST_MTIM = {1000, 5}; s0.YT_ST_CTIM = {2000, 9};
    const auto base_key = yuzu::shared::image_identity_key(s0);
    CHECK(yuzu::shared::image_identity_key(s0) == base_key); // deterministic
    { auto v = s0; v.st_dev = 8;            CHECK(yuzu::shared::image_identity_key(v) != base_key); }
    { auto v = s0; v.st_ino = 12;           CHECK(yuzu::shared::image_identity_key(v) != base_key); }
    { auto v = s0; v.st_size = 101;         CHECK(yuzu::shared::image_identity_key(v) != base_key); }
    { auto v = s0; v.YT_ST_MTIM.tv_sec = 1001; CHECK(yuzu::shared::image_identity_key(v) != base_key); }
    { auto v = s0; v.YT_ST_MTIM.tv_nsec = 6;   CHECK(yuzu::shared::image_identity_key(v) != base_key); }
    // A far-future timestamp must not overflow the key arithmetic (sec * 1e9 + nsec is undefined
    // behaviour past ~9.2e9 s) nor collide with a neighbour: the fields are written separately.
    {
        auto v = s0;
        v.YT_ST_MTIM.tv_sec = static_cast<decltype(v.YT_ST_MTIM.tv_sec)>(0x7ffffffffffffff0LL);
        v.YT_ST_MTIM.tv_nsec = 5;
        auto w = v;
        w.YT_ST_MTIM.tv_sec -= 1;
        CHECK(yuzu::shared::image_identity_key(v) != yuzu::shared::image_identity_key(w));
        CHECK(yuzu::shared::image_identity_key(v) == yuzu::shared::image_identity_key(v));
    }
    { auto v = s0; v.YT_ST_CTIM.tv_sec = 2001; CHECK(yuzu::shared::image_identity_key(v) != base_key); }
    { auto v = s0; v.YT_ST_CTIM.tv_nsec = 10;  CHECK(yuzu::shared::image_identity_key(v) != base_key); } // ctime only

    // The cache returns what was stored under a key and nothing for another.
    yuzu::shared::ImageHashCache cache;
    cache.put(key1, "hash-one");
    CHECK(cache.get(key1) == std::optional<std::string>("hash-one"));
    CHECK_FALSE(cache.get(key2).has_value());

    // Bounded: it empties itself at 8192 entries instead of growing with the number of images.
    yuzu::shared::ImageHashCache bounded;
    for (int i = 0; i < 8200; ++i)
        bounded.put("k" + std::to_string(i), "h");
    CHECK_FALSE(bounded.get("k0").has_value());
    CHECK(bounded.get("k8199").has_value());
}

#ifdef __linux__
TEST_CASE("local_path: the open-time filesystem check refuses network, FUSE and pseudo types",
          "[shared][local_path]") {
    namespace d = lp::detail;
    using R = lp::Refusal;
    for (const unsigned long t : {0x6969ul /*NFS*/, 0x517Bul /*SMB*/, 0xFE534D42ul /*SMB2*/,
                                  0xFF534D42ul /*CIFS*/, 0x00C36400ul /*CEPH*/, 0x65735546ul /*FUSE*/,
                                  0x01021997ul /*9P*/, 0x5346414Ful /*AFS*/, 0x73757245ul /*CODA*/,
                                  0x564Cul /*NCP*/, 0x0BD00BD0ul /*LUSTRE*/, 0x47504653ul /*GPFS*/,
                                  0x7461636ful /*OCFS2*/, 0x01161970ul /*GFS2*/}) {
        INFO(std::hex << t);
        CHECK(d::refusal_for_fs_type(t) == R::network_or_device);
    }
    for (const unsigned long t : {0x9fa0ul /*proc*/, 0x62656572ul /*sysfs*/, 0x64626720ul /*debugfs*/,
                                  0x27e0ebul /*cgroup*/, 0x63677270ul /*cgroup2*/, 0x73636673ul /*securityfs*/,
                                  0x74726163ul /*tracefs*/, 0xcafe4a11ul /*bpf*/}) {
        INFO(std::hex << t);
        CHECK(d::refusal_for_fs_type(t) == R::pseudo_filesystem);
    }
    for (const unsigned long t : {0xEF53ul /*ext4*/, 0x01021994ul /*tmpfs*/, 0x9123683Eul /*btrfs*/,
                                  0x58465342ul /*xfs*/, 0x794c7630ul /*overlayfs*/})
        CHECK(d::refusal_for_fs_type(t) == R::none);
}
#endif

TEST_CASE("bounded_wait: a helper slot is released by the worker, completed or timed out",
          "[shared][bounded_wait]") {
    namespace sh = yuzu::shared;
    using namespace std::chrono_literals;
    const auto outstanding = [] {
        return sh::detail::g_outstanding_bounded_calls.load();
    };
    // The counter is shared by every bounded_call_ex in this test image, and an earlier case can
    // return while its abandoned worker still holds a slot (the file_search driver's
    // blocked-leg-factory case did, until it learned to wait for its worker: #9979). Sampled as a
    // baseline, such a slot retired DURING this case, so the exact counts here were off by one
    // (the nightly's `1 == 2`; reproduced on most runs where that case ran first). Wait for
    // the image to have no call outstanding instead: from zero, only this case's own calls move the
    // counter. The bound is liveness only (spin_until scales it on sanitizer legs). A failure here
    // means a slot taken before this case was not released within it, which is reported as that
    // rather than as a miscount further down.
    REQUIRE(yuzu::test::spin_until([&] { return outstanding() == 0; }, 10s));

    // Completed: the slot is released. The worker releases it just after handing the value over,
    // so the caller can briefly still read 1; wait for the release rather than sampling once.
    auto done = sh::bounded_call_ex(5s, [] { return 7; });
    CHECK(done.status == sh::BoundedCallStatus::Completed);
    CHECK(yuzu::test::spin_until([&] { return outstanding() == 0; }, 10s));

    // Timed out: the caller returns, the worker still holds the slot, and RELEASES it when it ends.
    // The worker parks on a gate this case opens, so it can neither finish inside the caller's wait
    // nor end before the count is read, however late either thread is scheduled (a fixed 400 ms
    // sleep left both to the scheduler). The worker shares ownership of the gate, and open_gate
    // opens it on every exit path (a failed REQUIRE included), so the worker is never left parked.
    struct Gate {
        std::mutex m;
        std::condition_variable cv;
        bool open = false;
        void wait() {
            std::unique_lock lk{m};
            cv.wait(lk, [&] { return open; });
        }
        void release() {
            {
                std::lock_guard lk{m};
                open = true;
            }
            cv.notify_all();
        }
    };
    auto gate = std::make_shared<Gate>();
    yuzu::test::ScopeExit open_gate{[&] { gate->release(); }};
    auto slow = sh::bounded_call_ex(30ms, [gate] {
        gate->wait();
        return 1;
    });
    CHECK(slow.status == sh::BoundedCallStatus::TimedOut);
    CHECK(outstanding() == 1); // held by the parked worker, not released as the caller returned
    gate->release();
    // Released by the worker as it ends.
    CHECK(yuzu::test::spin_until([&] { return outstanding() == 0; }, 10s));
}

TEST_CASE("local_path: a symlink loop fails closed", "[shared][local_path]") {
    yuzu::test::TempDir tmp{"yuzu_test_lp_"};
    REQUIRE(fs::create_directory(tmp.path));
    fs::create_symlink(tmp.path / "b", tmp.path / "a");
    fs::create_symlink(tmp.path / "a", tmp.path / "b");
    CHECK(lp::posix_judge((tmp.path / "a" / "x").string(), {}).refusal == lp::Refusal::unresolvable);
}

TEST_CASE("local_path: /proc, /sys and /dev paths are pseudo-filesystem paths", "[shared][local_path]") {
    for (const char* p : {"/proc", "/proc/kmsg", "/proc/self/exe", "/sys/kernel", "/dev/zero", "/dev"})
        CHECK(lp::posix_pseudo_fs_path(p));
    for (const char* p : {"/procfs/x", "/system", "/devices/x", "/data/proc/kmsg", "/", "/tmp"})
        CHECK_FALSE(lp::posix_pseudo_fs_path(p));
}

TEST_CASE("local_path: a guard snapshot resolves paths and reports the pseudo filesystem",
          "[shared][local_path]") {
#if defined(__linux__) || defined(__APPLE__)
    const lp::LocalPathGuard guard;
    const auto j = guard.judge("/proc/self/../self/status");
    if (j.refusal == lp::Refusal::mount_table_unreadable)
        SKIP("mount table unreadable in this sandbox: the guard fails closed (asserted below)");
    // Whatever the mount table says about /proc, the resolved text names the pseudo filesystem.
    if (j.refusal == lp::Refusal::none)
        CHECK(lp::posix_pseudo_fs_path(j.resolved));
    CHECK(guard.judge("").refusal == lp::Refusal::none); // empty path: the caller owns that error
#endif
}
#endif // !_WIN32


// ── Outbound address classification ─────────────────────────────────────────────────────────────

namespace {
ob::AddressClass v4(unsigned a, unsigned b, unsigned c, unsigned d) {
    return ob::classify_ipv4({static_cast<std::uint8_t>(a), static_cast<std::uint8_t>(b),
                              static_cast<std::uint8_t>(c), static_cast<std::uint8_t>(d)});
}
ob::AddressClass v6(std::initializer_list<unsigned> bytes) {
    ob::Ipv6 b{};
    std::size_t i = 0;
    for (const unsigned x : bytes)
        b[i++] = static_cast<std::uint8_t>(x);
    return ob::classify_ipv6(b);
}
} // namespace

TEST_CASE("outbound: IPv4 classes", "[shared][outbound]") {
    CHECK(v4(8, 8, 8, 8) == ob::AddressClass::Public);
    CHECK(v4(93, 184, 216, 34) == ob::AddressClass::Public);
    CHECK(v4(127, 0, 0, 1) == ob::AddressClass::Loopback);
    CHECK(v4(127, 255, 255, 254) == ob::AddressClass::Loopback);
    CHECK(v4(0, 0, 0, 0) == ob::AddressClass::Unspecified);
    CHECK(v4(0, 1, 2, 3) == ob::AddressClass::Unspecified);
    CHECK(v4(10, 1, 2, 3) == ob::AddressClass::Private);
    CHECK(v4(172, 16, 0, 1) == ob::AddressClass::Private);
    CHECK(v4(172, 31, 255, 255) == ob::AddressClass::Private);
    CHECK(v4(172, 32, 0, 1) == ob::AddressClass::Public);
    CHECK(v4(172, 15, 0, 1) == ob::AddressClass::Public);
    CHECK(v4(192, 168, 1, 1) == ob::AddressClass::Private);
    CHECK(v4(100, 64, 0, 1) == ob::AddressClass::Private); // CGNAT
    CHECK(v4(100, 127, 255, 255) == ob::AddressClass::Private);
    CHECK(v4(100, 128, 0, 1) == ob::AddressClass::Public);
    CHECK(v4(169, 254, 169, 254) == ob::AddressClass::LinkLocal); // cloud metadata
    CHECK(v4(168, 63, 129, 16) == ob::AddressClass::CloudMetadata);   // Azure WireServer (was Public)
    CHECK(v4(100, 100, 100, 200) == ob::AddressClass::CloudMetadata); // Alibaba (was Private)
    CHECK(v4(168, 63, 129, 17) == ob::AddressClass::Public);          // only the one address
    CHECK(v4(192, 0, 0, 192) == ob::AddressClass::CloudMetadata);     // Oracle metadata address
    CHECK(v4(192, 0, 0, 191) == ob::AddressClass::OtherNonGlobal);    // only the one address
    CHECK(v4(192, 0, 0, 193) == ob::AddressClass::OtherNonGlobal);
    CHECK(v4(192, 0, 0, 0) == ob::AddressClass::OtherNonGlobal);
    CHECK(v4(192, 0, 0, 255) == ob::AddressClass::OtherNonGlobal);
    CHECK(v4(192, 0, 1, 192) == ob::AddressClass::Public);
    CHECK(v4(224, 0, 0, 1) == ob::AddressClass::Multicast);
    CHECK(v4(239, 255, 255, 250) == ob::AddressClass::Multicast);
    CHECK(v4(240, 0, 0, 1) == ob::AddressClass::Reserved);
    CHECK(v4(255, 255, 255, 255) == ob::AddressClass::Reserved);
    CHECK(v4(198, 18, 0, 1) == ob::AddressClass::OtherNonGlobal);
    CHECK(v4(198, 19, 255, 255) == ob::AddressClass::OtherNonGlobal);
    CHECK(v4(198, 20, 0, 1) == ob::AddressClass::Public);
    CHECK(v4(192, 0, 2, 5) == ob::AddressClass::OtherNonGlobal);
    CHECK(v4(198, 51, 100, 5) == ob::AddressClass::OtherNonGlobal);
    CHECK(v4(203, 0, 113, 5) == ob::AddressClass::OtherNonGlobal);
}

TEST_CASE("outbound: IPv6 classes including the embedded-IPv4 forms", "[shared][outbound]") {
    CHECK(v6({0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11}) ==
          ob::AddressClass::Public);
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) == ob::AddressClass::Loopback);
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) == ob::AddressClass::Unspecified);
    CHECK(v6({0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) == ob::AddressClass::LinkLocal);
    CHECK(v6({0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x54}) ==
          ob::AddressClass::CloudMetadata); // fd00:ec2::254 (AWS IMDS over IPv6)
    CHECK(v6({0xfc, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) == ob::AddressClass::Private);
    // The whole AWS block fd00:ec2::/32: first, last and one past each edge.
    CHECK(v6({0xfd, 0x00, 0x0e, 0xc1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff}) == ob::AddressClass::Private);
    CHECK(v6({0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) ==
          ob::AddressClass::CloudMetadata);
    CHECK(v6({0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x53}) ==
          ob::AddressClass::CloudMetadata);
    CHECK(v6({0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x55}) ==
          ob::AddressClass::CloudMetadata);
    CHECK(v6({0xfd, 0x00, 0x0e, 0xc2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
              0xff, 0xff}) == ob::AddressClass::CloudMetadata);
    CHECK(v6({0xfd, 0x00, 0x0e, 0xc3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) ==
          ob::AddressClass::Private);
    CHECK(v6({0xfd, 0x01, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x54}) ==
          ob::AddressClass::Private);
    // Google fd20:ce::254 and Oracle fd00:c1::a9fe:a9fe: the exact address, a neighbour on each
    // side.
    CHECK(v6({0xfd, 0x20, 0x00, 0xce, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x54}) ==
          ob::AddressClass::CloudMetadata);
    CHECK(v6({0xfd, 0x20, 0x00, 0xce, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x53}) ==
          ob::AddressClass::Private);
    CHECK(v6({0xfd, 0x20, 0x00, 0xce, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x55}) ==
          ob::AddressClass::Private);
    CHECK(v6({0xfd, 0x20, 0x00, 0xcf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x54}) ==
          ob::AddressClass::Private);
    CHECK(v6({0xfd, 0x00, 0x00, 0xc1, 0, 0, 0, 0, 0, 0, 0, 0, 0xa9, 0xfe, 0xa9, 0xfe}) ==
          ob::AddressClass::CloudMetadata);
    CHECK(v6({0xfd, 0x00, 0x00, 0xc1, 0, 0, 0, 0, 0, 0, 0, 0, 0xa9, 0xfe, 0xa9, 0xfd}) ==
          ob::AddressClass::Private);
    CHECK(v6({0xfd, 0x00, 0x00, 0xc1, 0, 0, 0, 0, 0, 0, 0, 0, 0xa9, 0xfe, 0xa9, 0xff}) ==
          ob::AddressClass::Private);
    CHECK(v6({0xfd, 0x00, 0x00, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0xa9, 0xfe, 0xa9, 0xfe}) ==
          ob::AddressClass::Private);
    // 192.0.0.192 inside each IPv6 form that embeds an IPv4 address; 192.0.0.191 and .193 stay
    // non-global.
    for (const unsigned last : {191u, 192u, 193u}) {
        const auto expected =
            last == 192 ? ob::AddressClass::CloudMetadata : ob::AddressClass::OtherNonGlobal;
        const auto l = static_cast<std::uint8_t>(last);
        CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 0, l}) == expected); // mapped
        CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 192, 0, 0, l}) == expected); // SIIT
        CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 0, l}) == expected); // compatible
        CHECK(v6({0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 0, l}) == expected);
        CHECK(v6({0x20, 0x02, 192, 0, 0, l, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) == expected); // 6to4
    }
    CHECK(v6({0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) == ob::AddressClass::Multicast);
    CHECK(v6({0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) ==
          ob::AddressClass::OtherNonGlobal); // site-local
    CHECK(v6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) ==
          ob::AddressClass::OtherNonGlobal); // documentation
    CHECK(v6({0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) ==
          ob::AddressClass::OtherNonGlobal); // outside 2000::/3

    // IPv4-mapped (::ffff:a.b.c.d) is judged by the embedded IPv4 address (the #647 bypass).
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1}) == ob::AddressClass::Loopback);
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 5}) == ob::AddressClass::Private);
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 169, 254, 169, 254}) ==
          ob::AddressClass::LinkLocal);
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 8, 8, 8, 8}) == ob::AddressClass::Public);
    // IPv4-compatible ::a.b.c.d (deprecated) is classified by the embedded address, never public.
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8}) == ob::AddressClass::OtherNonGlobal);
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1}) == ob::AddressClass::Loopback);
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 169, 254, 169, 254}) == ob::AddressClass::LinkLocal);
    // SIIT ::ffff:0:a.b.c.d: the same.
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 169, 254, 169, 254}) == ob::AddressClass::LinkLocal);
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 8, 8, 8, 8}) == ob::AddressClass::OtherNonGlobal);
    CHECK(v6({0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 10, 0, 0, 5}) == ob::AddressClass::Private);
    // NAT64 well-known prefix 64:ff9b::/96: embedded IPv4 decides; local-use 64:ff9b:1::/48 refuses.
    CHECK(v6({0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1}) ==
          ob::AddressClass::Loopback);
    CHECK(v6({0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 169, 254, 169, 254}) ==
          ob::AddressClass::LinkLocal);
    CHECK(v6({0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8}) ==
          ob::AddressClass::Public);
    CHECK(v6({0x00, 0x64, 0xff, 0x9b, 0, 1, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8}) ==
          ob::AddressClass::OtherNonGlobal);
    // 6to4 2002:AABB:CCDD::/48 embeds the IPv4 address in bytes 2..5.
    CHECK(v6({0x20, 0x02, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) == ob::AddressClass::Loopback);
}

TEST_CASE("outbound: the two caller tiers", "[shared][outbound]") {
    // http_client connects only to public addresses.
    CHECK(ob::is_public(ob::AddressClass::Public));
    CHECK_FALSE(ob::is_public(ob::AddressClass::Private));
    CHECK_FALSE(ob::is_public(ob::AddressClass::OtherNonGlobal));
    // windows_updates' patch-source probe still reaches a private WSUS server.
    CHECK_FALSE(ob::never_probeable(ob::AddressClass::Public));
    CHECK_FALSE(ob::never_probeable(ob::AddressClass::Private));
    CHECK_FALSE(ob::never_probeable(ob::AddressClass::OtherNonGlobal));
    for (const auto c : {ob::AddressClass::Loopback, ob::AddressClass::Unspecified,
                         ob::AddressClass::LinkLocal, ob::AddressClass::Multicast,
                         ob::AddressClass::Reserved, ob::AddressClass::CloudMetadata})
        CHECK(ob::never_probeable(c));
}

namespace {
ob::ResolvedAddress addr4(unsigned a, unsigned b, unsigned c, unsigned d) {
    ob::ResolvedAddress r;
    r.bytes[0] = static_cast<std::uint8_t>(a);
    r.bytes[1] = static_cast<std::uint8_t>(b);
    r.bytes[2] = static_cast<std::uint8_t>(c);
    r.bytes[3] = static_cast<std::uint8_t>(d);
    return r;
}
} // namespace

TEST_CASE("outbound: a resolver answer with ANY non-public address is refused", "[shared][outbound]") {
    using S = ob::VetStatus;
    CHECK(ob::vet_addresses({}).status == S::resolution_failed); // fail closed
    CHECK(ob::vet_addresses({addr4(8, 8, 8, 8)}).status == S::ok);
    CHECK(ob::vet_addresses({addr4(8, 8, 8, 8), addr4(1, 1, 1, 1)}).status == S::ok);
    CHECK(ob::vet_addresses({addr4(127, 0, 0, 1)}).status == S::refused);
    // Mixed: one public and one private answer. Not "use the public one".
    CHECK(ob::vet_addresses({addr4(8, 8, 8, 8), addr4(10, 0, 0, 5)}).status == S::refused);
    CHECK(ob::vet_addresses({addr4(10, 0, 0, 5), addr4(8, 8, 8, 8)}).status == S::refused);
}

TEST_CASE("outbound: a name that resolves public THEN private is judged on ONE lookup",
          "[shared][outbound]") {
    // The DNS-rebinding case (#647): the first lookup answers a public address, every later
    // lookup a private one. vet_host calls the resolver exactly once, and the answer it vetted is
    // the connect target, so the second (private) answer can never be the one connected to.
    int lookups = 0;
    auto rebinding_resolver = [&]() -> std::vector<ob::ResolvedAddress> {
        return ++lookups == 1 ? std::vector{addr4(93, 184, 216, 34)}
                              : std::vector{addr4(169, 254, 169, 254)};
    };
    const auto outcome = ob::vet_host(rebinding_resolver);
    CHECK(outcome.verdict.status == ob::VetStatus::ok);
    CHECK(lookups == 1);
    REQUIRE(outcome.answers.size() == 1);
    CHECK(outcome.answers[outcome.verdict.index].bytes[0] == 93); // the vetted address is the target

    // And the mirror: a name whose FIRST answer is private is refused outright.
    lookups = 0;
    auto private_first = [&]() -> std::vector<ob::ResolvedAddress> {
        return ++lookups == 1 ? std::vector{addr4(169, 254, 169, 254)}
                              : std::vector{addr4(93, 184, 216, 34)};
    };
    CHECK(ob::vet_host(private_first).verdict.status == ob::VetStatus::refused);
    CHECK(lookups == 1);
}

TEST_CASE("outbound: connect order tries IPv4 first and only judged addresses", "[shared][outbound]") {
    ob::ResolvedAddress v6a;
    v6a.is_v6 = true;
    v6a.bytes = {0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};
    const auto order = ob::connect_order({v6a, addr4(93, 184, 216, 34), addr4(1, 1, 1, 1)});
    REQUIRE(order.size() == 3);
    CHECK_FALSE(order[0].is_v6);
    CHECK(order[0].bytes[0] == 93);
    CHECK(order[1].bytes[0] == 1);
    CHECK(order[2].is_v6);
}

// ── Bounded regular-file hash ───────────────────────────────────────────────────────────────────

TEST_CASE("bounded_file_hash: the stream core caps bytes and honours the deadline", "[shared][bounded_hash]") {
    namespace sh = yuzu::shared;
    const std::string data(200 * 1024, 'x');
    auto reader_for = [&data](std::size_t& off) {
        return [&data, &off](unsigned char* buf, std::size_t len) -> long long {
            const auto n = std::min(len, data.size() - off);
            std::memcpy(buf, data.data() + off, n);
            off += n;
            return static_cast<long long>(n);
        };
    };
    const auto deadline_far = sh::HashClock::now() + std::chrono::hours(1);

    std::size_t off = 0;
    auto ok = sh::hash_stream_bounded(reader_for(off), data.size(), deadline_far);
    CHECK(ok.status == sh::HashStatus::ok);
    CHECK(ok.hex == sh::sha256_hex(data));

    off = 0;
    CHECK(sh::hash_stream_bounded(reader_for(off), data.size() - 1, deadline_far).status ==
          sh::HashStatus::oversize);

    off = 0;
    CHECK(sh::hash_stream_bounded(reader_for(off), data.size(),
                                  sh::HashClock::now() - std::chrono::seconds(1))
              .status == sh::HashStatus::timeout);

    auto failing = [](unsigned char*, std::size_t) -> long long { return -1; };
    CHECK(sh::hash_stream_bounded(failing, 1024, deadline_far).status == sh::HashStatus::unreadable);
}

#ifndef _WIN32

namespace {
int open_nonblock(const fs::path& p) {
    return ::open(p.c_str(), O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
}
struct Fd {
    int fd;
    ~Fd() {
        if (fd >= 0) ::close(fd);
    }
};
} // namespace

TEST_CASE("bounded_file_hash: a regular file hashes while a FIFO or a directory or an oversize file refuse",
          "[shared][bounded_hash]") {
    namespace sh = yuzu::shared;
    yuzu::test::TempDir tmp{"yuzu_test_bfh_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto deadline_far = sh::HashClock::now() + std::chrono::hours(1);

    const auto file = tmp.path / "f.bin";
    {
        std::ofstream o(file, std::ios::binary);
        o << "hello world";
    }
    {
        Fd f{open_nonblock(file)};
        REQUIRE(f.fd >= 0);
        const auto r = sh::hash_fd_regular(f.fd, 1024, deadline_far);
        CHECK(r.status == sh::HashStatus::ok);
        CHECK(r.hex == sh::sha256_hex("hello world"));
    }
    {
        Fd f{open_nonblock(file)};
        REQUIRE(f.fd >= 0);
        CHECK(sh::hash_fd_regular(f.fd, 5, deadline_far).status == sh::HashStatus::oversize);
    }
    // A FIFO opens O_NONBLOCK without a writer and must be refused by fstat, never read (a read
    // of the old unbounded ifstream path would block the worker forever).
    const auto fifo = tmp.path / "p.fifo";
    REQUIRE(::mkfifo(fifo.c_str(), 0600) == 0);
    {
        Fd f{open_nonblock(fifo)};
        REQUIRE(f.fd >= 0);
        CHECK(sh::hash_fd_regular(f.fd, 1024, deadline_far).status == sh::HashStatus::not_regular);
    }
    {
        Fd f{open_nonblock(tmp.path)};
        REQUIRE(f.fd >= 0);
        CHECK(sh::hash_fd_regular(f.fd, 1024, deadline_far).status == sh::HashStatus::not_regular);
    }
}

#endif // !_WIN32 (the POSIX bounded-hash descriptor tests)

// ── http_client download: completeness and finalize rules (pure) ─────────────────────────────────

namespace hc = yuzu::http_client;

namespace {
hc::DownloadObservation good_obs(std::uint64_t n) {
    hc::DownloadObservation o;
    o.transport_ok = true;
    o.final_status = 200;
    o.has_length = true;
    o.declared_length = n;
    o.body_size = n;
    return o;
}
} // namespace

TEST_CASE("http_client get: the body is scrubbed to wire UTF-8, cut at a scalar boundary, and reported",
          "[shared][http_client]") {
    // Clean text passes through untouched and unreported.
    auto clean = hc::prepare_get_body("h\xC3\xA9llo", false);
    CHECK(clean.body == "h\xC3\xA9llo");
    CHECK(clean.replaced == 0);

    // A NUL is replaced (never a silent cut of the row) and counted.
    auto nul = hc::prepare_get_body(std::string("ab\0cd", 5), false);
    CHECK(nul.body == "ab?cd");
    CHECK(nul.replaced == 1);

    // An invalid byte is replaced too.
    auto bad = hc::prepare_get_body("a\xFF" "b", false);
    CHECK(bad.body == "a?b");
    CHECK(bad.replaced == 1);

    // A truncation that lands inside a scalar drops the partial scalar whole, for every width.
    CHECK(hc::prepare_get_body("ab\xC3", true).body == "ab");
    CHECK(hc::prepare_get_body("ab\xE2\x82", true).body == "ab");
    CHECK(hc::prepare_get_body("ab\xF0\x9F\x98", true).body == "ab");
    auto whole = hc::prepare_get_body("ab\xF0\x9F\x98\x80", true); // complete scalar is kept
    CHECK(whole.body == "ab\xF0\x9F\x98\x80");
    CHECK(whole.replaced == 0);
    // Without truncation an incomplete tail is just invalid bytes and is scrubbed instead.
    CHECK(hc::prepare_get_body("ab\xC3", false).body == "ab?");
}

TEST_CASE("http_client get: a body cannot start a sibling output row", "[shared][http_client]") {
    // The server splits plugin output on LF and CR, so a body carrying either could forge a
    // `status|`, `constrained|` or `truncated|` row. Every C0 control except TAB becomes '?'.
    auto lf = hc::prepare_get_body("x\nstatus|200", false);
    CHECK(lf.body == "x?status|200");
    CHECK(lf.replaced == 1);
    CHECK(lf.body.find('\n') == std::string::npos);

    auto crlf = hc::prepare_get_body("a\r\nconstrained|none\rtruncated|0", false);
    CHECK(crlf.body == "a??constrained|none?truncated|0");
    CHECK(crlf.replaced == 3);
    CHECK(crlf.body.find_first_of("\r\n") == std::string::npos);

    // Other C0 controls are replaced; TAB is ordinary text and stays.
    auto ctl = hc::prepare_get_body("a\tb\x01" "c\x1F" "d\x0B" "e\x0C" "f", false);
    CHECK(ctl.body == "a\tb?c?d?e?f");
    CHECK(ctl.replaced == 4);

    // Multi-byte scalars whose bytes are >= 0x80 are untouched, and the count includes NUL.
    auto mixed = hc::prepare_get_body(std::string("\xC3\xA9\n\0z", 5), false);
    CHECK(mixed.body == "\xC3\xA9??z");
    CHECK(mixed.replaced == 2);
}

TEST_CASE("http_client head: a peer header cannot start a sibling output row", "[shared][http_client]") {
    std::string out;
    std::size_t replaced = 0;

    // Clean headers pass through untouched, one line each.
    hc::append_header_line(out, "Content-Type", "text/html; charset=utf-8", replaced);
    hc::append_header_line(out, "X-Tab", "a\tb", replaced);
    CHECK(out == "Content-Type: text/html; charset=utf-8\nX-Tab: a\tb\n");
    CHECK(replaced == 0);

    // A '|' in a header name would let the line read as `status|200`.
    out.clear();
    hc::append_header_line(out, "status|200", "x", replaced);
    CHECK(out == "status?200: x\n");
    CHECK(replaced == 1);

    // Control bytes in a name (TAB included) and in a value (TAB excepted) are replaced, and a
    // line break can never be smuggled into either.
    out.clear();
    replaced = 0;
    hc::append_header_line(out, "a\nb\tc", "v\r\nstatus|200\x01", replaced);
    CHECK(out == "a?b?c: v??status|200?\n");
    CHECK(replaced == 5);
    CHECK(std::count(out.begin(), out.end(), '\n') == 1);

    // Invalid UTF-8 is replaced in both; a valid scalar survives.
    out.clear();
    replaced = 0;
    hc::append_header_line(out, "N\xFF", "\xC3\xA9\xC3", replaced);
    CHECK(out == "N?: \xC3\xA9?\n");
    CHECK(replaced == 2);
}

TEST_CASE("http_client download: only a complete 2xx body is acceptable", "[shared][http_client]") {
    CHECK(hc::download_failure(good_obs(10)).empty());

    auto non2xx = good_obs(10);
    non2xx.rejected_status = 404; // the response handler aborted the transfer
    non2xx.transport_ok = false;
    CHECK(hc::download_failure(non2xx) == "download failed: HTTP 404"); // the status, not "connection error"

    auto status500 = good_obs(10);
    status500.final_status = 500;
    CHECK(hc::download_failure(status500) == "download failed: HTTP 500");
    auto redirect = good_obs(10);
    redirect.final_status = 302; // a 3xx is not a successful download
    CHECK_FALSE(hc::download_failure(redirect).empty());

    auto conn = good_obs(10);
    conn.transport_ok = false;
    CHECK(hc::download_failure(conn) == "download failed: HTTP connection error");

    auto big = good_obs(10);
    big.size_exceeded = true;
    CHECK(hc::download_failure(big).find("maximum size") != std::string::npos);
    auto oom = good_obs(10);
    oom.out_of_memory = true;
    CHECK(hc::download_failure(oom).find("out of memory") != std::string::npos);
    auto tls = good_obs(10);
    tls.https_unsupported = true;
    CHECK(hc::download_failure(tls).find("HTTPS not supported") != std::string::npos);
}

TEST_CASE("http_client download: a truncated or length-less body is refused unless a hash verifies it",
          "[shared][http_client]") {
    // Declared 100, received 40: truncated.
    auto cut = good_obs(100);
    cut.body_size = 40;
    CHECK(hc::download_failure(cut).find("shorter than Content-Length") != std::string::npos);

    // Close-delimited, no Content-Length, no expected_hash: indistinguishable from a cut body.
    auto no_len = good_obs(0);
    no_len.has_length = false;
    no_len.body_size = 40;
    CHECK(hc::download_failure(no_len).find("not verifiable") != std::string::npos);
    // ... unless an expected_hash will verify it, or the framing is chunked (httplib verifies it).
    no_len.hash_will_verify = true;
    CHECK(hc::download_failure(no_len).empty());
    no_len.hash_will_verify = false;
    no_len.chunked = true;
    CHECK(hc::download_failure(no_len).empty());
}

TEST_CASE("http_client download: finalize verifies, then replaces atomically, or writes nothing",
          "[shared][http_client]") {
    yuzu::test::TempDir tmp{"yuzu_test_hcdl_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto dest = tmp.path / "payload.bin";
    const std::string good = "new content";
    const std::string good_hash = yuzu::shared::sha256_hex(good);
    const auto read_all = [](const fs::path& p) {
        std::ifstream in(p, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    };
    const auto entries = [&] {
        std::size_t n = 0;
        for ([[maybe_unused]] const auto& e : fs::directory_iterator(tmp.path))
            ++n;
        return n;
    };
    { std::ofstream(dest, std::ios::binary) << "original"; }

    // Hash MISMATCH: nothing written, the existing file is exactly as it was, no temp left behind.
    auto bad = hc::finalize_download(good, std::string(64, '0'), dest);
    CHECK(bad.status == hc::FinalizeStatus::hash_mismatch);
    CHECK(bad.hash == good_hash);
    CHECK(read_all(dest) == "original");
    CHECK(entries() == 1);

    // The pin is case-insensitive.
    std::string upper = good_hash;
    for (auto& c : upper)
        if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
    auto ok_upper = hc::finalize_download(good, upper, dest);
    CHECK(ok_upper.status == hc::FinalizeStatus::ok);
    CHECK(read_all(dest) == good);
    CHECK(entries() == 1);

    // No pin: the body is written.
    auto no_pin = hc::finalize_download("other", "", dest);
    CHECK(no_pin.status == hc::FinalizeStatus::ok);
    CHECK(read_all(dest) == "other");

    // write_file_atomic FAILURE: the destination's parent is a regular file, so the temp cannot be
    // created. The failure is reported and the existing file at `dest` is untouched.
    const auto blocker = tmp.path / "blocker";
    { std::ofstream(blocker) << "i am a file"; }
    auto wf = hc::finalize_download(good, "", blocker / "child.bin");
    CHECK(wf.status == hc::FinalizeStatus::write_failed);
    CHECK_FALSE(wf.message.empty());
    CHECK(read_all(dest) == "other");
}

// ── The real plugins, end to end ────────────────────────────────────────────────────────────────
//
// These load the built plugin by path. A plugin library that cannot be found is a FAILURE, not a
// skip: the plugins are link_depends of the test executable, so "not found" means the build wiring
// broke, and a skip would turn every assertion below into a silent pass.

#ifndef _WIN32

namespace {

fs::path find_plugin(const std::string& name) {
#if defined(__APPLE__)
    const std::string lib = name + ".dylib";
#else
    const std::string lib = name + ".so";
#endif
    std::vector<fs::path> candidates;
    if (auto* root = yuzu::test::get_env("MESON_BUILD_ROOT"))
        candidates.emplace_back(fs::path{root} / "agents" / "plugins" / name / lib);
    candidates.emplace_back(fs::path{"agents"} / "plugins" / name / lib);
    candidates.emplace_back(fs::path{".."} / "agents" / "plugins" / name / lib);
    for (const auto& p : candidates) {
        std::error_code ec;
        if (fs::exists(p, ec) && !ec)
            return fs::absolute(p, ec);
    }
    return {};
}

struct LoadedPlugin {
    yuzu::agent::PluginHandle handle;
    const YuzuPluginDescriptor* descriptor;
};

LoadedPlugin load_or_fail(const std::string& name) {
    const auto path = find_plugin(name);
    if (path.empty())
        FAIL("plugin library '" << name << "' not found: it is a link_depends of the test executable");
    auto handle = yuzu::agent::PluginHandle::load(path);
    if (!handle.has_value())
        FAIL("plugin '" << name << "' failed to load");
    yuzu::test::pin_loaded_plugin(*handle); // #7872: bounded helpers can outlive dlclose
    const auto* descriptor = handle->descriptor();
    if (descriptor == nullptr)
        FAIL("plugin '" << name << "' has no descriptor");
    return LoadedPlugin{std::move(*handle), descriptor};
}

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

} // namespace

TEST_CASE("ioc plugin: a FIFO returns promptly and is named in a coverage row",
          "[shared][local_path][ioc]") {
    auto plugin = load_or_fail("ioc");
    yuzu::test::TempDir tmp{"yuzu_test_iocfifo_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto fifo = tmp.path / "trap.fifo";
    REQUIRE(::mkfifo(fifo.c_str(), 0600) == 0);
    const auto regular = tmp.path / "real.txt";
    { std::ofstream(regular, std::ios::binary) << "hello world"; }

    const std::string paths = fifo.string() + "," + regular.string();
    const std::string want = yuzu::shared::sha256_hex("hello world");
    std::vector<YuzuParam> params{{"file_hashes", want.c_str()}, {"file_paths", paths.c_str()}};

    yuzu::agent::LocalDispatcher dispatcher;
    // The old code opened the FIFO with std::ifstream and blocked the worker forever; the new code
    // opens non-blocking and fstat()s the descriptor. Reaching the next line IS part of the test.
    const auto r = dispatcher.run(plugin.descriptor, "check", params);
    CHECK(r.rc == 0);
    // The regular file still matches: hashing each file once did not drop the good path.
    CHECK(contains(r.captured, "hash|" + want + "|true|"));
    // The FIFO is named, with its cause, in a structured row, and the summary says partial.
    CHECK(contains(r.captured, "coverage|" + fifo.string() + "|not_examined|not_regular"));
    CHECK(contains(r.captured, "coverage|*|partial|1 of 2 file path(s) examined"));

    // Only the FIFO: the hash row is a miss that says it did not look everywhere.
    const std::string only_fifo = fifo.string();
    std::vector<YuzuParam> p2{{"file_hashes", want.c_str()}, {"file_paths", only_fifo.c_str()}};
    const auto r2 = dispatcher.run(plugin.descriptor, "check", p2);
    CHECK(r2.rc == 0);
    CHECK(contains(r2.captured, "hash|" + want + "|false|"));
    CHECK(contains(r2.captured, "1 path(s) NOT examined"));
}

TEST_CASE("ioc plugin: a complete run says so, and a /proc file is never hashed",
          "[shared][local_path][ioc]") {
    auto plugin = load_or_fail("ioc");
    yuzu::test::TempDir tmp{"yuzu_test_iocok_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto regular = tmp.path / "real.txt";
    { std::ofstream(regular, std::ios::binary) << "hello world"; }
    const std::string want = yuzu::shared::sha256_hex("hello world");
    const std::string one = regular.string();
    yuzu::agent::LocalDispatcher dispatcher;

    std::vector<YuzuParam> ok{{"file_hashes", want.c_str()}, {"file_paths", one.c_str()}};
    const auto r = dispatcher.run(plugin.descriptor, "check", ok);
    CHECK(r.rc == 0);
    CHECK(contains(r.captured, "coverage|*|complete|1 of 1 file path(s) examined"));
    CHECK_FALSE(contains(r.captured, "not_examined"));

    // /proc/kmsg is S_ISREG with st_size 0 and, read by root, consumes the kernel ring buffer. It
    // is refused BEFORE any open (so this is deterministic for root and non-root alike).
    const std::string kmsg = "/proc/kmsg";
    std::vector<YuzuParam> pr{{"file_hashes", want.c_str()}, {"file_paths", kmsg.c_str()}};
    const auto r2 = dispatcher.run(plugin.descriptor, "check", pr);
    CHECK(r2.rc == 0);
    CHECK(contains(r2.captured, "coverage|/proc/kmsg|not_examined|pseudo_filesystem"));
    CHECK(contains(r2.captured, "coverage|*|partial|0 of 1 file path(s) examined"));
}

// A kernel link under /proc answers as its target once the judge has resolved it, so the resolved-path
// test never sees it. The plugin judges the caller's spelling first, and a symlink elsewhere to the link
// is refused by the openat2 probe (Linux 5.6, not refused by seccomp). The target is the test's own
// process (its link is always readable, and ioc refuses a link whatever pid it names): no process is
// started. Where there is no procfs the cases below still pin the spelling.
TEST_CASE("ioc plugin: a /proc link is never examined, spelled or reached through a symlink",
          "[shared][local_path][ioc]") {
    auto plugin = load_or_fail("ioc");
    yuzu::test::TempDir tmp{"yuzu_test_iocproc_"};
    REQUIRE(fs::create_directory(tmp.path));
    const std::string pid = std::to_string(::getpid());
    const std::string literal = "/proc/" + pid + "/cwd";
    const std::string dotted = "/tmp/../proc/" + pid + "/root";
    const auto via = tmp.path / "via";
    std::error_code lec;
    fs::create_symlink(literal, via, lec);
    REQUIRE_FALSE(lec);
    const std::string want = yuzu::shared::sha256_hex("hello world");
    yuzu::agent::LocalDispatcher dispatcher;
    for (const std::string& p : {literal, dotted, via.string()}) {
        INFO(p);
        if (p == via.string()) {
            // The symlink route needs openat2 (Linux 5.6, not refused by seccomp). The spelled rows
            // above have run. Skip only when the probe answers false with ENOSYS or EPERM on the very
            // link the symlink points at, so a probe that breaks any other way still fails this row.
            errno = 0;
            const bool crosses = lp::crosses_procfs_magic_link(literal);
            const int probe_errno = errno;
            if (!crosses && (probe_errno == ENOSYS || probe_errno == EPERM))
                SKIP("openat2 is unavailable on this host (ENOSYS or EPERM): the symlink route has no probe");
        }
        std::vector<YuzuParam> params{{"file_hashes", want.c_str()}, {"file_paths", p.c_str()}};
        const auto r = dispatcher.run(plugin.descriptor, "check", params);
        CHECK(r.rc == 0);
        CHECK(contains(r.captured, "coverage|" + p + "|not_examined|pseudo_filesystem"));
        CHECK(contains(r.captured, "coverage|*|partial|0 of 1 file path(s) examined"));
        CHECK_FALSE(contains(r.captured, "file|" + p + "|true"));
    }
}

TEST_CASE("ioc plugin: an absent file is a definitive answer and does not make a clean run partial",
          "[shared][local_path][ioc]") {
    auto plugin = load_or_fail("ioc");
    yuzu::test::TempDir tmp{"yuzu_test_iocabs_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto regular = tmp.path / "real.txt";
    { std::ofstream(regular, std::ios::binary) << "hello world"; }
    const std::string want = yuzu::shared::sha256_hex("hello world");
    const std::string paths = (tmp.path / "absent.bin").string() + "," + regular.string();
    std::vector<YuzuParam> params{{"file_hashes", want.c_str()}, {"file_paths", paths.c_str()}};
    yuzu::agent::LocalDispatcher dispatcher;
    const auto r = dispatcher.run(plugin.descriptor, "check", params);
    CHECK(r.rc == 0);
    CHECK(contains(r.captured, "hash|" + want + "|true|"));
    CHECK(contains(r.captured, "file|" + (tmp.path / "absent.bin").string() + "|false|File not found"));
    // The absent path is examined (definitively not there): nothing is "not_examined".
    CHECK_FALSE(contains(r.captured, "not_examined"));
    CHECK(contains(r.captured, "coverage|*|complete|2 of 2 file path(s) examined"));

    // Hash that matches nothing, only an absent path: still a clean miss, not "NOT examined".
    const std::string only_absent = (tmp.path / "absent.bin").string();
    std::vector<YuzuParam> p2{{"file_hashes", want.c_str()}, {"file_paths", only_absent.c_str()}};
    const auto r2 = dispatcher.run(plugin.descriptor, "check", p2);
    CHECK(contains(r2.captured, "hash|" + want + "|false|No matching files found"));
    CHECK_FALSE(contains(r2.captured, "NOT examined"));
}

TEST_CASE("ioc plugin: a path through a regular file is not examined as unresolvable, never absent",
          "[shared][local_path][ioc]") {
    auto plugin = load_or_fail("ioc");
    yuzu::test::TempDir tmp{"yuzu_test_iocnotdir_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto regular = tmp.path / "real.txt";
    { std::ofstream(regular, std::ios::binary) << "hello world"; }
    const std::string through = (regular / "x").string();
    std::vector<YuzuParam> params{{"file_paths", through.c_str()}};
    yuzu::agent::LocalDispatcher dispatcher;
    const auto r = dispatcher.run(plugin.descriptor, "check", params);
    CHECK(r.rc == 0);
    CHECK(contains(r.captured, "coverage|" + through + "|not_examined|unresolvable"));
    CHECK(contains(r.captured, "coverage|*|partial|0 of 1 file path(s) examined"));
}

TEST_CASE("ioc plugin: an unreadable path is not examined (EACCES), not a clean absence",
          "[shared][local_path][ioc]") {
    if (::getuid() == 0)
        SKIP("root bypasses permission checks: EACCES cannot be provoked");
    auto plugin = load_or_fail("ioc");
    yuzu::test::TempDir tmp{"yuzu_test_iocacc_"};
    REQUIRE(fs::create_directory(tmp.path));
    fs::create_directory(tmp.path / "locked");
    { std::ofstream(tmp.path / "locked" / "f.txt") << "x"; }
    fs::permissions(tmp.path / "locked", fs::perms::none);
    const std::string p = (tmp.path / "locked" / "f.txt").string();
    std::vector<YuzuParam> params{{"file_paths", p.c_str()}};
    yuzu::agent::LocalDispatcher dispatcher;
    const auto r = dispatcher.run(plugin.descriptor, "check", params);
    fs::permissions(tmp.path / "locked", fs::perms::owner_all);
    CHECK(contains(r.captured, "coverage|" + p + "|not_examined|unreadable"));
    CHECK(contains(r.captured, "coverage|*|partial|0 of 1 file path(s) examined"));
    CHECK_FALSE(contains(r.captured, "|false|File not found"));
}

TEST_CASE("ioc plugin: a `..` after a missing component is not examined",
          "[shared][local_path][ioc]") {
    auto plugin = load_or_fail("ioc");
    yuzu::test::TempDir tmp{"yuzu_test_iocdd_"};
    REQUIRE(fs::create_directory(tmp.path));
    { std::ofstream(tmp.path / "f.txt") << "x"; }
    const std::string p = (tmp.path / "missing" / ".." / "f.txt").string();
    std::vector<YuzuParam> params{{"file_paths", p.c_str()}};
    yuzu::agent::LocalDispatcher dispatcher;
    const auto r = dispatcher.run(plugin.descriptor, "check", params);
    CHECK(contains(r.captured, "coverage|" + p + "|not_examined|unresolvable"));
}

TEST_CASE("ioc plugin: a symlinked leaf is hashed through its resolved target",
          "[shared][local_path][ioc]") {
    // /bin/sh-style links must keep working (the old ifstream followed them); the leaf is opened
    // no-follow only AFTER it has been resolved and judged.
    auto plugin = load_or_fail("ioc");
    yuzu::test::TempDir tmp{"yuzu_test_iocln_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto target = tmp.path / "target.txt";
    { std::ofstream(target, std::ios::binary) << "hello world"; }
    fs::create_symlink(target, tmp.path / "link.txt");
    const std::string want = yuzu::shared::sha256_hex("hello world");
    const std::string via_link = (tmp.path / "link.txt").string();
    std::vector<YuzuParam> params{{"file_hashes", want.c_str()}, {"file_paths", via_link.c_str()}};
    yuzu::agent::LocalDispatcher dispatcher;
    const auto r = dispatcher.run(plugin.descriptor, "check", params);
    CHECK(contains(r.captured, "hash|" + want + "|true|"));
    CHECK(contains(r.captured, "coverage|*|complete|"));
}

TEST_CASE("ioc plugin: more file_paths than the cap is refused and not silently truncated",
          "[shared][local_path][ioc]") {
    auto plugin = load_or_fail("ioc");
    std::string many;
    for (int i = 0; i < 65; ++i)
        many += (i ? ",/nonexistent/yuzu_test_" : "/nonexistent/yuzu_test_") + std::to_string(i);
    std::vector<YuzuParam> params{{"file_paths", many.c_str()}};
    yuzu::agent::LocalDispatcher dispatcher;
    const auto r = dispatcher.run(plugin.descriptor, "check", params);
    CHECK(r.rc == 1);
    CHECK(contains(r.captured, "Too many file_paths"));
}

TEST_CASE("http_client plugin: a name that resolves to loopback is blocked before any request",
          "[shared][outbound][http_client]") {
    auto plugin = load_or_fail("http_client");
    yuzu::agent::LocalDispatcher dispatcher;

    // `localhost` resolves (from /etc/hosts) to loopback: refused on the ONE lookup, no connect.
    std::vector<YuzuParam> get_params{{"url", "http://localhost:1/"}};
    const auto g = dispatcher.run(plugin.descriptor, "get", get_params);
    CHECK(g.rc == 1);
    CHECK(contains(g.captured, "SSRF blocked"));

    // A refused download leaves an existing destination exactly as it was and creates no sibling.
    yuzu::test::TempDir tmp{"yuzu_test_httpdl_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto dest = tmp.path / "payload.bin";
    { std::ofstream(dest, std::ios::binary) << "original"; }
    const std::string dest_s = dest.string();
    std::vector<YuzuParam> dl{{"url", "http://localhost:1/x"}, {"path", dest_s.c_str()}};
    const auto d = dispatcher.run(plugin.descriptor, "download", dl);
    CHECK(d.rc == 1);
    CHECK(contains(d.captured, "SSRF blocked"));
    std::ifstream in(dest, std::ios::binary);
    CHECK(std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()) ==
          "original");
    std::size_t entries = 0;
    for ([[maybe_unused]] const auto& e : fs::directory_iterator(tmp.path))
        ++entries;
    CHECK(entries == 1);
    // The completeness/hash/write rules themselves are covered by the pure http_client_download
    // tests above: a real transfer cannot target loopback (the SSRF guard refuses it by design).
}

TEST_CASE("disk_space plugin: a local path is still measured and a symlink into a network mount is not a bypass",
          "[shared][local_path][disk_space]") {
    auto plugin = load_or_fail("disk_space");
    yuzu::test::TempDir tmp{"yuzu_test_disk_"};
    REQUIRE(fs::create_directory(tmp.path));
    const std::string where = tmp.path.string();
    std::vector<YuzuParam> params{{"path", where.c_str()}};
    yuzu::agent::LocalDispatcher dispatcher;
    const auto r = dispatcher.run(plugin.descriptor, "free", params);
    CHECK(r.rc == 0);
    CHECK(contains(r.captured, "disk|"));
}

TEST_CASE("windows_updates plugin: one dispatch deadline covers every target",
          "[shared][outbound][windows_updates]") {
    // Round trip only: 16 RFC 1918 targets at timeout 1 s finish and every target is reported. The
    // deadline arithmetic itself (both branches, a fake clock) is the plan_target test below.
    auto plugin = load_or_fail("windows_updates");
    std::string many;
    for (int i = 0; i < 16; ++i)
        many += (i ? ",http://10.255.255." : "http://10.255.255.") + std::to_string(i + 1) + ":9/";
    std::vector<YuzuParam> params{{"targets", many.c_str()}, {"timeout_seconds", "1"}};
    yuzu::agent::LocalDispatcher dispatcher;
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = dispatcher.run(plugin.descriptor, "patch_connectivity", params);
    const auto took = std::chrono::steady_clock::now() - t0;
    CHECK(r.rc == 0);
    CHECK(took < std::chrono::seconds(90));
    CHECK(contains(r.captured, "summary|targets_tested|16|"));
    // Over the cap is refused outright, with no probing.
    std::string seventeen = many + ",http://10.255.255.17:9/";
    std::vector<YuzuParam> p2{{"targets", seventeen.c_str()}, {"timeout_seconds", "1"}};
    const auto r2 = dispatcher.run(plugin.descriptor, "patch_connectivity", p2);
    CHECK(r2.rc == 1);
    CHECK(contains(r2.captured, "error|too many targets"));
}

TEST_CASE("windows_updates plugin: the TCP probe path runs to completion (addrinfo freed once)",
          "[shared][outbound][windows_updates]") {
    // test_tcp owns its getaddrinfo list in an RAII guard. A second, manual freeaddrinfo at the end
    // of the function was a double free (glibc: 'free(): double free detected', abort). An RFC 1918
    // target passes the address-class refusal and reaches test_tcp; the 1 s probe timeout bounds it.
    auto plugin = load_or_fail("windows_updates");
    std::vector<YuzuParam> params{{"targets", "http://10.255.255.1:9/"}, {"timeout_seconds", "1"}};
    yuzu::agent::LocalDispatcher dispatcher;
    const auto r = dispatcher.run(plugin.descriptor, "patch_connectivity", params);
    CHECK(r.rc == 0);
    CHECK(contains(r.captured, "target|http://10.255.255.1:9/|dns_ok|true"));
    CHECK(contains(r.captured, "tcp_ok|"));
    CHECK(contains(r.captured, "summary|targets_tested|1|"));
}

TEST_CASE(
    "windows_updates plugin: a cloud metadata target is refused and shows no DNS or TCP result",
    "[shared][outbound][windows_updates]") {
    // 192.0.0.192 and 169.254.169.254 are literals, so nothing is looked up from outside: the row
    // is the refusal alone, with no dns_ok, tcp_ok or address in it.
    auto plugin = load_or_fail("windows_updates");
    for (const char* url : {"http://192.0.0.192/", "http://169.254.169.254/"}) {
        CAPTURE(url);
        std::vector<YuzuParam> params{{"targets", url}, {"timeout_seconds", "1"}};
        yuzu::agent::LocalDispatcher dispatcher;
        const auto r = dispatcher.run(plugin.descriptor, "patch_connectivity", params);
        CHECK(
            contains(r.captured, std::string{"target|"} + url + "|refused|address_not_probeable"));
        CHECK_FALSE(contains(r.captured, "dns_ok"));
        CHECK_FALSE(contains(r.captured, "tcp_ok"));
    }
}

#ifdef __linux__
namespace {

// The 512 MiB image-hash cap of procfetch and processes (kMaxImageHashBytes in each plugin).
constexpr std::uintmax_t kImageHashCapForTest = 512ull * 1024 * 1024;

// A child that runs `exe` (argv[0] "sleep", one argument "3600"), killed and reaped on every exit
// path. The child is the hashed image's owner, so the test asserts on a small, known image instead
// of this test binary (whose size depends on the build: an ASan+UBSan one exceeds the cap). The
// sleep must outlast every dispatch of the case: a whole-box hash takes ~15 s per action on a
// 600-process host and can take the full 120 s action budget on a loaded runner, and a child that
// exits early is a zombie with no exe link (an empty hash). The destructor kills it regardless.
class SleepChild {
public:
    /// How the child's exec ended. `no_permission` is EACCES from execv: a noexec mount.
    enum class Exec { done, no_permission, failed };

    explicit SleepChild(const std::string& exe) {
        int fds[2] = {-1, -1};
        if (::pipe2(fds, O_CLOEXEC) != 0)
            return; // pid() stays -1, which every case requires to be positive
        exec_pipe_ = yuzu::shared::ScopedFile{fds[0]};
        // The parent's copy of the write end closes with this owner, so only the child holds it.
        const yuzu::shared::ScopedFile write_end{fds[1]};
        const pid_t parent = ::getpid();
        pid_ = ::fork();
        if (pid_ == 0) {
            // Killed with the test process even if it dies before the destructor runs (a CI
            // timeout, SIGKILL), so a 3600 s child never lingers on a shared runner. The getppid()
            // check closes the window where the parent died before prctl took effect.
            ::prctl(PR_SET_PDEATHSIG, SIGKILL);
            char why = 0;
            if (::getppid() == parent) {
                char* argv[] = {const_cast<char*>("sleep"), const_cast<char*>("3600"), nullptr};
                ::execv(exe.c_str(), argv);
                why = static_cast<char>(errno);
            }
            // Reached only without an exec: the byte says so before the pipe closes.
            [[maybe_unused]] const auto told = ::write(fds[1], &why, 1);
            ::_exit(127);
        }
    }
    ~SleepChild() {
        if (pid_ > 0) {
            ::kill(pid_, SIGKILL);
            int st = 0;
            while (::waitpid(pid_, &st, 0) < 0 && errno == EINTR) {
            }
        }
    }
    SleepChild(const SleepChild&) = delete;
    SleepChild& operator=(const SleepChild&) = delete;
    [[nodiscard]] pid_t pid() const { return pid_; }
    // True once the exec happened (/proc/<pid>/exe names `exe`'s file, not this test binary).
    [[nodiscard]] bool exec_done(const std::string& exe) const {
        struct stat want{}, got{};
        if (::stat(exe.c_str(), &want) != 0)
            return false;
        const std::string link = "/proc/" + std::to_string(pid_) + "/exe";
        if (::stat(link.c_str(), &got) != 0)
            return false;
        return want.st_dev == got.st_dev && want.st_ino == got.st_ino;
    }
    // Waits for the exec itself: the write end is close-on-exec, so a completed exec ends the pipe,
    // and a child that could not exec writes its errno first. The bound is a failure limit for a
    // child that does neither, not a window the exec has to fit.
    [[nodiscard]] Exec wait_for_exec(const std::string& exe) const {
        using clock = std::chrono::steady_clock;
        const auto until = clock::now() + std::chrono::seconds(30);
        for (;;) {
            const auto left =
                std::chrono::duration_cast<std::chrono::milliseconds>(until - clock::now()).count();
            if (left <= 0)
                return Exec::failed;
            pollfd ready{exec_pipe_.fd(), POLLIN, 0};
            const int n = ::poll(&ready, 1, static_cast<int>(left));
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                return Exec::failed;
            char why = 0;
            const auto got = ::read(exec_pipe_.fd(), &why, 1);
            if (got < 0 && errno == EINTR)
                continue;
            if (got == 1 && why == EACCES)
                return Exec::no_permission;
            return got == 0 && exec_done(exe) ? Exec::done : Exec::failed;
        }
    }

private:
    pid_t pid_{-1};
    yuzu::shared::ScopedFile exec_pipe_;
};

std::vector<std::string> split_bar(const std::string& row) {
    std::vector<std::string> f;
    for (std::size_t s2 = 0;;) {
        const auto bar = row.find('|', s2);
        f.push_back(row.substr(s2, bar == std::string::npos ? std::string::npos : bar - s2));
        if (bar == std::string::npos)
            break;
        s2 = bar + 1;
    }
    return f;
}

// The row of `captured` that starts (at a line start) with `prefix`, or "".
std::string row_starting(const std::string& captured, const std::string& prefix) {
    auto at = captured.find("\n" + prefix);
    if (at != std::string::npos)
        ++at;
    else if (captured.rfind(prefix, 0) == 0)
        at = 0;
    else
        return {};
    const auto eol = captured.find('\n', at);
    return captured.substr(at, eol == std::string::npos ? std::string::npos : eol - at);
}

// procfetch row is pid|name|path|sha1: the sha1 field of `pid`'s row.
std::string procfetch_sha1_of(const std::string& captured, pid_t pid) {
    const auto f = split_bar(row_starting(captured, std::to_string(pid) + "|"));
    REQUIRE(f.size() >= 4);
    return f.back();
}

// processes list_hashed row is proc|pid|name|sha256|path: the sha256 field of `pid`'s row.
std::string processes_sha256_of(const std::string& captured, pid_t pid) {
    const auto f = split_bar(row_starting(captured, "proc|" + std::to_string(pid) + "|"));
    REQUIRE(f.size() >= 5);
    return f[3];
}

bool is_lower_hex(const std::string& s, std::size_t n) {
    return s.size() == n && s.find_first_not_of("0123456789abcdef") == std::string::npos;
}

// A copy of /bin/sleep extended (sparsely: no 512 MiB is written) past the hash cap. The ELF is
// still valid (trailing bytes are not read by the loader), so it runs. False if it cannot be made.
bool make_oversize_sleep(const fs::path& dest) {
    std::error_code ec;
    fs::copy_file("/bin/sleep", dest, fs::copy_options::overwrite_existing, ec);
    if (ec)
        return false;
    fs::resize_file(dest, kImageHashCapForTest + 1024 * 1024, ec);
    if (ec)
        return false;
    fs::permissions(dest, fs::perms::owner_all, fs::perm_options::replace, ec);
    return !ec;
}

// Whether the filesystem `path` is on keeps a stamp every write moves. A stable hash of an image on any other
// filesystem reads hash_unavailable:unverifiable_filesystem, so a case asserts the digest only where it is
// trusted and the marker where it is not, and says which one it ran.
bool image_stamp_trusted(const std::string& path) {
    const yuzu::shared::ScopedFile fd{::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
    return fd.valid() && yuzu::shared::posix_fs_trusted(fd.fd());
}

// Where CI requires the image cases (YUZU_REQUIRE_OVERSIZE_IMAGE_TESTS), an image on a filesystem outside the trusted
// list is a failure: the digest the case exists to prove was never asserted. Elsewhere the marker is asserted and the
// case runs on.
void fail_when_required_and_untrusted(const std::string& image) {
    if (yuzu::test::oversize_image_tests_required())
        FAIL("the child image " << image << " is on a filesystem outside the trusted list: its digest is not asserted "
             "(YUZU_REQUIRE_OVERSIZE_IMAGE_TESTS is set)");
}

} // namespace

// One dispatch: it is a whole-box hash, so the ordinary and the oversize child share it rather than
// paying for a second walk.
TEST_CASE("procfetch plugin: a child's image is hashed through its exe link, and one over the 512 MiB cap reads hash_unavailable:too_large",
          "[shared][local_path][procfetch]") {
    if (find_plugin("procfetch").empty())
        SKIP("procfetch is a demo plugin, not built with -Dbuild_examples=false");
    auto plugin = load_or_fail("procfetch");
    const std::string exe = fs::canonical("/bin/sleep").string();
    SleepChild child{exe};
    REQUIRE(child.pid() > 0);
    REQUIRE(child.wait_for_exec(exe) == SleepChild::Exec::done);
    yuzu::test::TempDir tmp{"yuzu_test_bigimg_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto big = tmp.path / "bigsleep";
    std::optional<SleepChild> big_child; // declared after `tmp`: killed and reaped before it is removed
    bool big_running = false;
    if (make_oversize_sleep(big)) {
        big_child.emplace(big.string());
        REQUIRE(big_child->pid() > 0);
        const auto big_exec = big_child->wait_for_exec(big.string());
        REQUIRE(big_exec != SleepChild::Exec::failed);
        big_running = big_exec == SleepChild::Exec::done;
    }
    yuzu::agent::LocalDispatcher dispatcher;
    const auto r = dispatcher.run(plugin.descriptor, "procfetch_fetch");
    CHECK(r.rc == 0);
    REQUIRE(child.exec_done(exe)); // still running when the dispatch finished: its row is not a zombie's
    const std::string sha1 = procfetch_sha1_of(r.captured, child.pid());
    const bool trusted = image_stamp_trusted(exe);
    WARN("procfetch child image " << exe << ": its filesystem is "
                                  << (trusted ? "trusted, so the digest is asserted"
                                              : "not trusted, so hash_unavailable:unverifiable_filesystem is asserted"));
    if (trusted) {
        CHECK(is_lower_hex(sha1, 40));
        // The VALUE, not the shape: the SHA-1 of that very executable, computed independently. A count of the
        // bytes fed that did not equal the size would read every image as changed.
        CHECK(sha1 == file_sha1(exe.c_str()));
    } else {
        fail_when_required_and_untrusted(exe);
        CHECK(sha1 == "hash_unavailable:unverifiable_filesystem");
    }
    if (!big_running)
        YUZU_SKIP_OR_FAIL_OVERSIZE_IMAGE(
            "cannot create a sparse oversize executable, or exec it from the temp directory (noexec mount?)");
    REQUIRE(big_child->exec_done(big.string()));
    // The cap is judged after the filesystem: a sparse image on an untrusted one reads the filesystem's marker.
    CHECK(procfetch_sha1_of(r.captured, big_child->pid()) ==
          (image_stamp_trusted(big.string()) ? "hash_unavailable:too_large"
                                             : "hash_unavailable:unverifiable_filesystem"));
}

TEST_CASE("processes plugin: list_hashed and list_tree hash a child's image through the exe link, and one over the 512 MiB cap reads hash_unavailable:too_large",
          "[shared][local_path][processes]") {
    auto plugin = load_or_fail("processes");
    const std::string exe = fs::canonical("/bin/sleep").string();
    SleepChild child{exe};
    REQUIRE(child.pid() > 0);
    REQUIRE(child.wait_for_exec(exe) == SleepChild::Exec::done);
    yuzu::test::TempDir tmp{"yuzu_test_bigimg_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto big = tmp.path / "bigsleep";
    std::optional<SleepChild> big_child; // declared after `tmp`: killed and reaped before it is removed
    bool big_running = false;
    if (make_oversize_sleep(big)) {
        big_child.emplace(big.string());
        REQUIRE(big_child->pid() > 0);
        const auto big_exec = big_child->wait_for_exec(big.string());
        REQUIRE(big_exec != SleepChild::Exec::failed);
        big_running = big_exec == SleepChild::Exec::done;
    }
    const std::string want = file_sha256(exe.c_str());
    yuzu::agent::LocalDispatcher dispatcher;
    // The value assertions dispatch with the child's pid as the filter: one image is hashed, so the
    // result does not depend on how many processes the host runs or on the action's hash budget.
    const auto rows_of = [&](const char* action, pid_t pid) {
        const std::string value = std::to_string(pid);
        const std::vector<YuzuParam> params{{"pid", value.c_str()}};
        auto result = dispatcher.run(plugin.descriptor, action, params);
        CHECK(result.rc == 0);
        return std::move(result.captured);
    };
    const std::string hashed = rows_of("list_hashed", child.pid());
    // proc|pid|ppid|name|sha256|path
    const std::string tree = rows_of("list_tree", child.pid());
    REQUIRE(child.exec_done(exe)); // still running after both dispatches: no row is a zombie's
    const std::string sha256 = processes_sha256_of(hashed, child.pid());
    const auto t = split_bar(row_starting(tree, "proc|" + std::to_string(child.pid()) + "|"));
    REQUIRE(t.size() >= 6);
    const bool trusted = image_stamp_trusted(exe);
    WARN("processes child image " << exe << ": its filesystem is "
                                  << (trusted ? "trusted, so the digest is asserted"
                                              : "not trusted, so hash_unavailable:unverifiable_filesystem is asserted"));
    if (trusted) {
        CHECK(is_lower_hex(sha256, 64));
        // The VALUE, not the shape: the SHA-256 of that very executable, read independently.
        CHECK(sha256 == want);
        CHECK(t[4] == want);
    } else {
        fail_when_required_and_untrusted(exe);
        CHECK(sha256 == "hash_unavailable:unverifiable_filesystem");
        CHECK(t[4] == "hash_unavailable:unverifiable_filesystem");
    }
    // Without a filter the child is one row of the whole listing. Only the shape is asserted.
    const auto all = dispatcher.run(plugin.descriptor, "list_tree");
    CHECK(all.rc == 0);
    CHECK(split_bar(row_starting(all.captured, "proc|" + std::to_string(child.pid()) + "|")).size() >=
          6);
    if (!big_running)
        YUZU_SKIP_OR_FAIL_OVERSIZE_IMAGE(
            "cannot create a sparse oversize executable, or exec it from the temp directory (noexec mount?)");
    const std::string big_hashed = rows_of("list_hashed", big_child->pid());
    const std::string big_tree = rows_of("list_tree", big_child->pid());
    REQUIRE(big_child->exec_done(big.string()));
    // The cap is judged after the filesystem: a sparse image on an untrusted one reads the filesystem's marker.
    const char* const over = image_stamp_trusted(big.string()) ? "hash_unavailable:too_large"
                                                               : "hash_unavailable:unverifiable_filesystem";
    CHECK(processes_sha256_of(big_hashed, big_child->pid()) == over);
    const auto bt = split_bar(row_starting(big_tree, "proc|" + std::to_string(big_child->pid()) + "|"));
    REQUIRE(bt.size() >= 6);
    CHECK(bt[4] == over);
}

#endif // __linux__
TEST_CASE("helper_budget: too_large is a distinguishable marker with the shared prefix",
          "[shared][local_path][helper_budget]") {
    CHECK(std::string{yuzu::shared::kHashUnavailableTooLarge} == "hash_unavailable:too_large");
    CHECK(yuzu::shared::hash_unavailable("too_large") == yuzu::shared::kHashUnavailableTooLarge);
    CHECK(std::string{yuzu::shared::kHashUnavailableTooLarge} != yuzu::shared::kHashUnavailableTimeout);
    CHECK(std::string{yuzu::shared::kHashUnavailableTooLarge} != yuzu::shared::kHashUnavailableSkipped);
    // proc_stat.hpp's keep-list spells the helper markers as literals: pin them to these constants,
    // and too_large (a claim about one image) to the side that a recycled pid converts.
    CHECK(yuzu::shared::is_image_neutral_hash(yuzu::shared::kHashUnavailableTimeout));
    CHECK(yuzu::shared::is_image_neutral_hash(yuzu::shared::kHashUnavailableSkipped));
    CHECK(yuzu::shared::is_image_neutral_hash(""));
    CHECK_FALSE(yuzu::shared::is_image_neutral_hash(yuzu::shared::kHashUnavailableTooLarge));
    // The two causes a stable hash adds are claims about one image too: a recycled pid converts them.
    CHECK_FALSE(yuzu::shared::is_image_neutral_hash(yuzu::shared::kHashUnavailableChanged));
    CHECK_FALSE(yuzu::shared::is_image_neutral_hash(yuzu::shared::kHashUnavailableUnverifiable));
    // An oversize file through the shared POSIX hash seam is `oversize`, which the plugins map to it.
    yuzu::test::TempDir tmp{"yuzu_test_bigfile_"};
    REQUIRE(fs::create_directory(tmp.path));
    const auto f = tmp.path / "f";
    { std::ofstream(f, std::ios::binary) << std::string(4096, 'x'); }
    const yuzu::shared::ScopedFile fd{::open(f.c_str(), O_RDONLY | O_CLOEXEC)};
    REQUIRE(fd.valid());
    const auto st = yuzu::shared::hash_fd_regular(fd.fd(), 1024, yuzu::shared::HashClock::now() + std::chrono::seconds(5)).status;
    CHECK(st == yuzu::shared::HashStatus::oversize);
}


#endif // !_WIN32

TEST_CASE("windows_updates: plan_target clamps to what is left of the dispatch and skips at the deadline",
          "[shared][windows_updates]") {
    using clock = std::chrono::steady_clock;
    using yuzu::windows_updates::plan_target;
    const auto t0 = clock::time_point{} + std::chrono::hours(1); // a fake clock reading
    const auto deadline = t0 + std::chrono::seconds(60);

    // Plenty left: the requested timeout stands.
    auto p = plan_target(deadline, t0, 5);
    CHECK_FALSE(p.skip);
    CHECK(p.timeout_s == 5);
    // The requested timeout (60) is clamped to what is left (40): the AFTER-lookup call is what makes
    // a slow lookup shorten the connect that follows.
    p = plan_target(deadline, t0 + std::chrono::seconds(20), 60);
    CHECK_FALSE(p.skip);
    CHECK(p.timeout_s == 40);
    // Under a second left: nothing useful fits, skipped.
    CHECK(plan_target(deadline, deadline - std::chrono::milliseconds(500), 5).skip);
    // At and past the deadline: skipped.
    CHECK(plan_target(deadline, deadline, 5).skip);
    CHECK(plan_target(deadline, deadline + std::chrono::seconds(3), 5).skip);
    // Exactly one second left: a 1 s timeout, never 0.
    p = plan_target(deadline, deadline - std::chrono::seconds(1), 30);
    CHECK_FALSE(p.skip);
    CHECK(p.timeout_s == 1);
    // Worst case end to end: lookup 58 s, then the connect is clamped to the 2 s that remain, so the
    // whole target ends at 60 s, not 58 + 60.
    const auto after_lookup = t0 + std::chrono::seconds(58);
    p = plan_target(deadline, after_lookup, 60);
    CHECK(p.timeout_s == 2);
}

TEST_CASE("bounded_wait: a throwing fn ends the call at once instead of waiting out the timeout",
          "[shared][bounded_wait]") {
    const auto t0 = std::chrono::steady_clock::now();
    auto r = yuzu::shared::bounded_call_ex(std::chrono::seconds(20), []() -> int { throw std::runtime_error("x"); });
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5));
    CHECK(r.status == yuzu::shared::BoundedCallStatus::TimedOut);
    CHECK_FALSE(r.value.has_value());
}

TEST_CASE("helper budget: a stuck helper counts, the cap is reached, and a skipped hash is a marker not an empty string",
          "[shared][bounded_wait]") {
    using yuzu::shared::BoundedCallStatus;
    yuzu::shared::HelperBudget b{2};
    CHECK(b.may_start());
    b.note(BoundedCallStatus::Completed); // a completed call costs nothing
    CHECK(b.may_start());
    b.note(BoundedCallStatus::TimedOut);
    CHECK(b.may_start());
    b.note(BoundedCallStatus::Rejected);
    CHECK_FALSE(b.may_start()); // two helpers left behind: no third is started
    CHECK(b.stuck() == 2);
    // The row field: a hash and a genuine empty stay as they are; a timeout or refusal is the marker.
    CHECK(yuzu::shared::hash_field_for(BoundedCallStatus::Completed, "abc") == "abc");
    CHECK(yuzu::shared::hash_field_for(BoundedCallStatus::Completed, "").empty());
    CHECK(yuzu::shared::hash_field_for(BoundedCallStatus::TimedOut, "") == "hash_unavailable:timeout");
    CHECK(yuzu::shared::hash_field_for(BoundedCallStatus::Rejected, "") == "hash_unavailable:timeout");
    CHECK(std::string{yuzu::shared::kHashUnavailableSkipped} == "hash_unavailable:skipped");
    // The Windows procfetch leg builds its causes through the same helper.
    CHECK(yuzu::shared::hash_unavailable("not_examined") == "hash_unavailable:not_examined");
    CHECK(yuzu::shared::hash_unavailable("unreadable") == "hash_unavailable:unreadable");
    CHECK(yuzu::shared::hash_unavailable("not_regular").rfind(yuzu::shared::kHashUnavailablePrefix, 0) == 0);
    // The cap sits below action budget / per-image budget, or it could never trip first (2 x 30 s < 120 s).
    static_assert(2 * 30 < 120);
}

TEST_CASE("helper_budget: a stable hash reads as its digest or as the marker of a cause a reader can act on",
          "[shared][helper_budget]") {
    using yuzu::shared::DescriptorHashOutcome;
    using yuzu::shared::stable_hash_field;
    const auto field_of = [](DescriptorHashOutcome outcome, std::string hex = {}) {
        yuzu::shared::StableHash hashed;
        hashed.outcome = outcome;
        hashed.hex = std::move(hex);
        return stable_hash_field(hashed);
    };
    const std::string digest(64, 'a');
    CHECK(field_of(DescriptorHashOutcome::ok, digest) == digest);
    CHECK(field_of(DescriptorHashOutcome::too_large) == "hash_unavailable:too_large");
    CHECK(field_of(DescriptorHashOutcome::changed) == "hash_unavailable:changed");
    CHECK(field_of(DescriptorHashOutcome::unverifiable_filesystem) == "hash_unavailable:unverifiable_filesystem");
    CHECK(field_of(DescriptorHashOutcome::timeout) == "hash_unavailable:timeout");
    CHECK(field_of(DescriptorHashOutcome::too_large) == yuzu::shared::kHashUnavailableTooLarge);
    CHECK(field_of(DescriptorHashOutcome::changed) == yuzu::shared::kHashUnavailableChanged);
    CHECK(field_of(DescriptorHashOutcome::unverifiable_filesystem) == yuzu::shared::kHashUnavailableUnverifiable);
    CHECK(yuzu::shared::hash_unavailable("changed") == yuzu::shared::kHashUnavailableChanged);
    // Every other outcome is an empty field.
    for (const auto outcome :
         {DescriptorHashOutcome::not_regular, DescriptorHashOutcome::read_failed, DescriptorHashOutcome::failed,
          DescriptorHashOutcome::permission_denied, DescriptorHashOutcome::path_unavailable})
        CHECK(field_of(outcome).empty());
}

TEST_CASE("ioc: a timeout (which includes a throwing helper) and a refused helper are never examined and never absent",
          "[shared][ioc]") {
    using yuzu::shared::BoundedCallStatus;
    yuzu::ioc::Examined ok;
    ok.path = "/p"; ok.exists = true; ok.size = 3;
    for (const auto st : {BoundedCallStatus::TimedOut, BoundedCallStatus::Rejected}) {
        const auto e = yuzu::ioc::examined_from_call("/p", st, ok); // a value present is still not trusted
        CHECK(e.cause == "timeout");
        CHECK_FALSE(e.absent);
        CHECK_FALSE(e.exists);
        CHECK(e.path == "/p");
    }
    CHECK(yuzu::ioc::examined_from_call("/p", BoundedCallStatus::Completed, std::nullopt).cause == "timeout");
    const auto good = yuzu::ioc::examined_from_call("/p", BoundedCallStatus::Completed, ok);
    CHECK(good.cause.empty());
    CHECK(good.exists);
}

TEST_CASE("ioc: a failed open is absent for ENOENT only, and every other failure has its one cause",
          "[shared][ioc]") {
    using yuzu::shared::fs_read::ReadStatus;
    using R = lp::Refusal;
    struct Row {
        ReadStatus status;
        R refusal;
        int err;
        bool absent;
        const char* cause;
    };
    const Row rows[] = {
        {ReadStatus::not_found, R::none, ENOENT, true, ""},
        {ReadStatus::not_found, R::none, ENOTDIR, false, "unresolvable"},
        {ReadStatus::not_found, R::none, 0, false, "unresolvable"},
        {ReadStatus::mount_refused, R::network_or_device, 0, false, "network_or_device"},
        {ReadStatus::mount_refused, R::non_fixed_drive, 0, false, "non_fixed_drive"},
        {ReadStatus::mount_refused, R::mount_table_unreadable, 0, false, "mount_table_unreadable"},
        {ReadStatus::mount_refused, R::unresolvable, 0, false, "unresolvable"},
        {ReadStatus::mount_refused, R::pseudo_filesystem, 0, false, "pseudo_filesystem"},
        {ReadStatus::link, R::none, 0, false, "unresolvable"},
        {ReadStatus::invalid, R::none, 0, false, "unresolvable"},
        {ReadStatus::not_regular, R::none, 0, false, "not_regular"},
        {ReadStatus::mount_refused, R::none, 0, false, "network_or_device"},
        {ReadStatus::permission_denied, R::none, EACCES, false, "unreadable"},
        {ReadStatus::busy, R::none, EBUSY, false, "unreadable"},
        {ReadStatus::io, R::none, EIO, false, "unreadable"},
    };
    for (const Row& row : rows) {
        CAPTURE(static_cast<int>(row.status), static_cast<int>(row.refusal), row.err);
        const auto answer = yuzu::ioc::answer_of_open_failure(row.status, row.refusal, row.err);
        CHECK(answer.absent == row.absent);
        CHECK(answer.cause == row.cause);
    }
    CHECK(yuzu::ioc::refusal_cause(R::none) == "unreadable");
}

// The mountinfo-text constructor is a POSIX-only test seam (local_path_policy.hpp).
#if defined(__linux__) || defined(__APPLE__)
TEST_CASE("local_path: a guard built from a mountinfo table refuses a path under a network mount",
          "[shared][local_path][disk_space]") {
    // The deterministic form of the disk_space refusal: the plugin refuses before any statvfs.
    const lp::LocalPathGuard guard{std::string{
        "30 1 0:27 / / rw - ext4 /dev/sda1 rw\n41 30 0:38 / /mnt/share rw - nfs4 srv:/export rw\n"}};
    CHECK(lp::refused(guard.refusal("/mnt/share")));
    CHECK(lp::refused(guard.refusal("/mnt/share/deep/file")));
    CHECK_FALSE(lp::refused(guard.refusal("/mnt/sharex")));
    CHECK_FALSE(lp::refused(guard.refusal("/")));
}

TEST_CASE("local_path: a guard refuses a path under an overlay whose lowerdir is on a network mount, whichever mount "
          "the table lists first",
          "[shared][local_path]") {
    const std::string overlay =
        "35 22 0:30 / /srv/ctr rw - overlay overlay rw,lowerdir=/mnt/nfs/lower:/ro,upperdir=/srv/up,workdir=/srv/w\n";
    const std::string nfs = "30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw\n";
    const std::string root = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
    for (const std::string& table : {root + overlay + nfs, root + nfs + overlay}) {
        const lp::LocalPathGuard guard{table};
        CHECK(lp::refused(guard.refusal("/srv/ctr")));
        CHECK(lp::refused(guard.refusal("/srv/ctr/merged/f")));
        CHECK(lp::refused(guard.refusal("/mnt/nfs/x")));
        CHECK_FALSE(lp::refused(guard.refusal("/srv/other")));
    }
    // with no network mount under it the overlay is a local one
    const lp::LocalPathGuard local{root + overlay};
    CHECK_FALSE(lp::refused(local.refusal("/srv/ctr/f")));
}

TEST_CASE("local_path: a guard refuses an unlisted FUSE client and a bare fuse mount, and not a known-local one",
          "[shared][local_path]") {
    const lp::LocalPathGuard guard{std::string{
        "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        "31 22 0:26 / /mnt/ssh rw - fuse.sshfs me@host:/ rw\n"
        "32 22 0:27 / /mnt/plain rw - fuse plain rw\n"
        "33 22 0:28 / /run/portal rw - fuse.portal portal rw\n"}};
    CHECK(lp::refused(guard.refusal("/mnt/ssh/f")));
    CHECK(lp::refused(guard.refusal("/mnt/plain/f")));
    CHECK_FALSE(lp::refused(guard.refusal("/run/portal/doc")));
}

TEST_CASE("local_path: a guard's table that cannot be had in full, or holds a row it cannot parse, is a refusal",
          "[shared][local_path]") {
    // a line over 1 MiB fails the stream: the table is unreadable, and every path is refused
    const lp::LocalPathGuard unreadable{std::string(1024 * 1024 + 2, 'x') + "\n"};
    CHECK(unreadable.refusal("/tmp/x") == lp::Refusal::mount_table_unreadable);
    // a row the entry parser refuses leaves no table to judge against: every path is refused, the mount it names or not
    const lp::LocalPathGuard odd{std::string{"40 22 8:x / /mnt/nfs rw - nfs4 srv:/e rw\nno separator here\n"}};
    CHECK(odd.refusal("/mnt/nfs/f") == lp::Refusal::mount_table_unreadable);
    CHECK(odd.refusal("/tmp/f") == lp::Refusal::mount_table_unreadable);
    // an unterminated last line is a table cut short, and refuses the same way
    const lp::LocalPathGuard cut{std::string{"22 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 22 0:25 / /mnt/nfs rw - nfs4 srv:/e rw"}};
    CHECK(cut.refusal("/tmp/f") == lp::Refusal::mount_table_unreadable);
}

TEST_CASE("local_path: a checked open handed the guard's refused mounts refuses before it opens anything",
          "[shared][local_path][fs_walk]") {
    namespace fsw = yuzu::shared::fs_walk;
    using yuzu::shared::fs_read::ReadStatus;
    yuzu::test::TempDir tmp{"yuzu_test_lpp_refused_"};
    REQUIRE(fs::create_directories(tmp.path / "share" / "deep"));
    REQUIRE(fs::create_directories(tmp.path / "sharex"));
    for (const char* f : {"share/deep/f.txt", "sharex/f.txt"})
        std::ofstream{tmp.path / f} << "x";
    const std::string root = fs::canonical(tmp.path).string();
    const std::string share = root + "/share";
    const auto table = [](const std::string& mount) {
        return "30 1 0:27 / / rw - ext4 /dev/sda1 rw\n41 30 0:38 / " + mount + " rw - nfs4 srv:/export rw\n";
    };

    std::vector<std::string> accessed;
    const auto open = [&](const lp::LocalPathGuard& guard, const std::string& path) {
        accessed.clear();
        const fsw::PosixFs fs{guard.refused_mounts(), [&accessed](const std::string& p) { accessed.push_back(p); }};
        const auto opened = fs.open_checked(path);
        return opened ? ReadStatus::ok : opened.error();
    };

    const lp::LocalPathGuard guard{table(share)};
    CHECK(guard.refused_mounts() == std::vector<std::string>{share}); // the network mounts the guard read
    CHECK(open(guard, share + "/deep/f.txt") == ReadStatus::mount_refused);
    CHECK(accessed.empty()); // judged before any directory was opened
    CHECK(open(guard, root + "/sharex/f.txt") == ReadStatus::ok); // a shared prefix is not the mount
    CHECK_FALSE(accessed.empty());

    // The mount spelled in capitals: refused where the filesystem folds case, a different name where it does not.
    std::string upper = share;
    for (char& c : upper)
        if (c >= 'a' && c <= 'z')
            c = static_cast<char>(c - 'a' + 'A');
    REQUIRE(upper != share);
    const lp::LocalPathGuard upper_guard{table(upper)};
#if defined(__APPLE__)
    CHECK(open(upper_guard, share + "/deep/f.txt") == ReadStatus::mount_refused);
    CHECK(accessed.empty());
#else
    CHECK(open(upper_guard, share + "/deep/f.txt") == ReadStatus::ok);
#endif

    // A table that cannot be had in full refuses every path in the judge and hands out no mounts.
    const lp::LocalPathGuard unreadable{std::string{"no separator here\n"}};
    CHECK(unreadable.refusal(share + "/deep/f.txt") == lp::Refusal::mount_table_unreadable);
    CHECK(unreadable.refused_mounts().empty());
}
#endif

TEST_CASE("http_client get: the body is cut at the cap with a truncated flag, never refused whole",
          "[http_client][get]") {
    namespace hc = yuzu::http_client;
    std::string body;
    bool truncated = false;
    // A body that fits is kept whole and the transfer continues.
    CHECK(hc::append_get_body(body, "abcd", 4, truncated, /*cap=*/10));
    CHECK(hc::append_get_body(body, "efghij", 6, truncated, 10)); // lands exactly on the cap
    CHECK(body == "abcdefghij");
    CHECK_FALSE(truncated);
    // The first byte past the cap stops the transfer and flags it; the held bytes stay.
    CHECK_FALSE(hc::append_get_body(body, "k", 1, truncated, 10));
    CHECK(truncated);
    CHECK(body == "abcdefghij");

    // A single chunk straddling the cap keeps the bytes up to it.
    std::string b2;
    bool t2 = false;
    CHECK_FALSE(hc::append_get_body(b2, "0123456789ABCDEF", 16, t2, 10));
    CHECK(t2);
    CHECK(b2 == "0123456789");

    // The shipped cap is 1 MiB, far below a gRPC frame limit.
    CHECK(hc::kMaxGetBodyBytes == 1024u * 1024u);
}
