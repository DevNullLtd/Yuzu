/**
 * file_search_posix.cpp -- the POSIX shell of the files plugin: the live mount table, the leg of each
 * searched unit, the worker thread's environment, the cursor key's entropy draw and the name rule of each
 * OS, bound to the neutral shell through file_search_os.hpp. The slot, the stop flag, the search state, the
 * worker runner and the slice live once, in file_search_shell.cpp. Everything pure lives in the headers
 * beside this file; this one binds the operating system to them. Self-gated to non-Windows (empty there,
 * where file_search_win.cpp binds the same names).
 *
 * THE CURSOR KEY. 32 random bytes from getentropy (os_draw_cursor_key), drawn once per process by the
 * neutral shell and never written anywhere.
 *
 * THE WORKER'S ENVIRONMENT (WorkerEnvironment), set before the walk and gone with the thread:
 *   Linux  CAP_DAC_READ_SEARCH dropped from the thread's effective set (kept permitted) and raised only
 *          around the lookups that need it, through the leg's around_lookup hook (ScopedCapRaise); the idle
 *          I/O class. The capability scope is HYGIENE, NOT A BOUNDARY: the bit stays permitted on the
 *          thread, so code on it could raise it, and every other thread of the agent holds it effective
 *          (linux_thread_caps.hpp; docs/agent-privilege-model.md).
 *   macOS  dataless materialisation off for the whole walk (a dataless file or directory then fails its open
 *          instead of downloading inside a call the deadline cannot interrupt), and the throttled disk class.
 * The walk does not run when the drop (Linux) or the dataless policy (macOS) did not take: the worker's result
 * is a throw.
 *
 * A MATCHED FILE IS READ ONLY WHEN A FILTER ASKS. It is opened (O_RDONLY | O_NONBLOCK | O_NOFOLLOW) for its
 * size, time and extents and not read. With a `version` filter, one bounded agent-core call
 * (yuzu::agent::read_binary_version, made once, in os_make_leg) re-opens it and reads its executable header;
 * this plugin spells no read of its own and hashes nothing, and no file content is ever returned.
 *
 * THE PACKAGE PROBE (package_files, Linux only; file_search_package.hpp). The paths come from a package
 * database, already validated and mapped to a searched mount by the pure slice. Each is reached from "/" by
 * no-follow directory opens; the leaf is looked at without following it (one fstatat call site) and only a
 * regular file is opened, with the same flags as a search match. A file whose descriptor cannot be statted has no
 * identity to report and is an unreadable row. The ONE link text this plugin reads is the
 * merged-usr alias's, one readlinkat call site on the root descriptor for six fixed names.
 */
#include "file_search_execute.hpp"
#include "file_search_package.hpp" // is_alias_name

#if !defined(_WIN32)

#include <fs_walk_posix.hpp>

#include <linux_thread_caps.hpp>
#include <macos_dataless_off.hpp>
#include <macos_name_fold.hpp>
#include <posix_secure_read.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <yuzu/agent/macos_firmlinks_read.hpp>
#include <yuzu/agent/scoped_cfref.hpp>

#include <CoreFoundation/CoreFoundation.h>
#include <sys/param.h>
#include <sys/resource.h>
#elif defined(__linux__)
#include <sys/syscall.h>
#endif

namespace yuzu::file_search {

// ---- the platform ----

#if defined(__APPLE__)
const Os kOs = Os::macos;
// The exception provenance is a literal per OS: the catch-all must answer without allocating outside its own
// guarded calls.
const std::string_view kExceptionProvenance = "macos:files:exception";
#else
const Os kOs = Os::linux_os;
const std::string_view kExceptionProvenance = "linux:files:exception";
#endif

// ---- the mount table ----

namespace {

/// The mounts one search reads (fsr::kept_for_plan): those in scope of the root, every mount for the all-volumes
/// root, every network-type mount and, on macOS, those the Data tree reaches under their Data spelling.
[[nodiscard]] fsw::MountKeep keep_for(const std::string& root) {
    return [&root](const yuzu::shared::MountEntry& e) { return fsr::kept_for_plan(e, root, kOs); };
}

#if defined(__APPLE__)
/// The verified firmlinks of the host, in ONE bounded agent-core call (yuzu::agent::read_macos_firmlinks), asked for
/// only when fsr::firmlink_probe_for gives the mount paths: a search of `/`, of every volume or of a root on the Data
/// volume whose table holds a local mount at `/` and at the Data volume's mount point. Only a Completed answer
/// with a parsed list gives one; a timeout, a busy or abandoned slot, an unreadable list and a rejected admission all
/// leave it absent, and the plan then reads the Data volume as firmlinks_only.
[[nodiscard]] std::optional<std::vector<yuzu::shared::Firmlink>>
verified_firmlinks_of(const std::string& root, const yuzu::shared::MountTable& table) {
    const auto probe = yuzu::shared::file_search::firmlink_probe_for(root, table);
    if (!probe)
        return std::nullopt;
    auto answer =
        yuzu::agent::read_macos_firmlinks(probe->mounts, probe->pairs, yuzu::agent::kFirmlinksReadDeadline);
    if (answer.status != yuzu::agent::BoundedStatus::Completed)
        return std::nullopt;
    return std::move(answer.verified);
}
#endif

} // namespace

/// The host's mount table (fsw::read_mount_table: /proc/<pid>/mountinfo on Linux, getmntinfo_r_np on macOS), streamed
/// through the keep rule: the table is never held whole. nullopt when it cannot be had in full, and when `stop` answers
/// true. Linux asks it before the table read and before every read(2) of it. macOS asks it before the table read (one
/// kernel call) and before the firmlink read, and a call in flight there runs to its own end. On macOS, a table for
/// `/`, for every volume or for a root on the Data volume also carries the verified firmlinks when the bounded read
/// answered them.
std::optional<yuzu::shared::MountTable> os_read_mounts(const std::string& root,
                                                       const std::function<bool()>& stop, bool /*depth_limited*/) {
    if (stop && stop())
        return std::nullopt;
#if defined(__linux__)
    auto table = fsw::read_mount_table(keep_for(root), fsw::kMaxKeptMounts, stop);
#else
    auto table = fsw::read_mount_table(keep_for(root));
    if (table) {
        if (stop && stop())
            return std::nullopt;
        table->firmlinks = verified_firmlinks_of(root, *table);
    }
#endif
    return table;
}

// ---- the leg of one unit ----

/// The hook the leg wraps around every lookup that may need the capability. Linux: raise it for the lookup
/// and drop it after. macOS: none. Declared in file_search_execute.hpp: the shell test runs this one.
fsw::AroundLookup around_lookup_hook() {
#if defined(__linux__)
    return [](const std::function<void()>& lookup) {
        const yuzu::shared::thread_caps::ScopedCapRaise raise;
        lookup();
    };
#else
    return {};
#endif
}

UnitLeg os_make_leg(const Unit& unit) {
    // The cell the extent hook fills while the leaf is open; the facts wrapper below reads it back. One walk
    // runs one leg at a time on one worker, so no lock is needed.
    const auto cell = std::make_shared<FileExtents>();
    fsw::SearchHooks hooks;
    hooks.around_lookup = around_lookup_hook();
    hooks.read_extents = [cell](int fd, const struct stat& st) { *cell = read_file_extents(fd, st); };
    fsw::SearchLeg leg = fsw::make_search_leg(unit.prune, {}, std::move(hooks), {}, unit.network, unit.respelled,
                                               unit.answered);

    UnitLeg out;
    out.ops = std::move(leg.ops);
    out.root_state = std::move(leg.root_state);
    // The header read of a name match, when the search carries a filter: the absolute path and the identity the
    // listing gave the file, handed to the one bounded agent-core read, which re-opens the file itself.
    out.version = [](const std::string& dir, const fsw::DirEntry& entry, fsr::FileIdentity id) {
        yuzu::agent::BinaryVersionRequest request;
        request.path = fsw::walk_detail::join(dir, entry.name);
        request.expected_dev = id.dev;
        request.expected_id = id.file_id;
        return version_facts_of(yuzu::agent::read_binary_version(request, yuzu::agent::kBinaryVersionDeadline));
    };
    // The digest of a candidate: the path the walk listed, opened again hop by hop by agent core's bounded chunk
    // read. The unit's network spellings are its refused mounts, so a share's second spelling is refused on this
    // open as on the walk; no mount table is read here. The reserved check and each chunk run inside
    // around_lookup_hook(): the call's worker thread is made there, so it holds what the walk's lookups hold.
    out.digest = [network = unit.network](const std::string& dir, const fsw::DirEntry& entry, fsr::FileIdentity id,
                                          const ReservedCheck& reserved, const std::function<bool()>& stop) {
        const std::string path = fsw::walk_detail::join(dir, entry.name);
        const auto around = around_lookup_hook();
        const auto held = [&around](const std::function<void()>& call) { around ? around(call) : call(); };
        const ReservedCheck guarded = [&](const std::string& candidate) {
            bool is = true;
            held([&] { is = !reserved || reserved(candidate); });
            return is;
        };
        return search_digest(path, id, guarded, stop, [&](std::uint64_t offset, std::size_t max_bytes) {
            yuzu::agent::FileContentRead piece;
            held([&] {
                piece = yuzu::agent::read_file_content_chunk(path, network, offset, max_bytes,
                                                             yuzu::agent::kFileContentDeadline);
            });
            return piece;
        });
    };
    out.facts = [facts = std::move(leg.facts), cell](const std::string& dir, const fsw::DirEntry& entry) {
        *cell = FileExtents{};
        cell->state = ExtentsState::failed; // stays so when the leg never reached the extent reader
        FileFacts f;
        f.facts = facts(dir, entry.name);
        f.extents = std::move(*cell); // the leg owns its extents state: failed unless the reader ran
        return f;
    };
    return out;
}

// ---- the package probe ----

namespace {

/// The package_files probe of one slice. Directory hops are no-follow opens kept as a stack, so paths under one
/// directory open it once; a held directory is reused only while its name still leads to it. The leaf is looked
/// at without following it, and only a regular file is opened, for its size, time and extents, and never read.
/// No link is followed anywhere. Every lookup runs inside around_lookup_hook(); the extent request does not
/// (the search leg's rule). Only the Linux factory below makes one for the plugin; the class is plain POSIX and
/// compiles on macOS too.
class LinuxPackageProbe {
public:
    explicit LinuxPackageProbe(DescriptorStat descriptor_stat) : descriptor_stat_(std::move(descriptor_stat)) {}

    ProbeResult look(const std::vector<std::string>& components) {
        ProbeResult out;
        yuzu::shared::FileOpen leaf;
        under_hook([&] { out = lookup(components, leaf); });
        if (!leaf.opened())
            return out;
        struct stat st {};
        // No identity, no facts: an identity that was not read is the pair 0:0, the same for every such file.
        if (descriptor_stat_(leaf.file.fd(), st) != 0)
            return {.kind = ProbeKind::unreadable};
        out.file.facts = {.opened = true, .size = leaf.size, .mtime = static_cast<std::int64_t>(leaf.mtime.tv_sec)};
        out.id = {static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino)};
        out.file.extents = read_file_extents(leaf.file.fd(), st);
        return out;
    }

    /// The merged-usr alias rule's one read: the target TEXT of the link /<name>, for the six fixed names
    /// only. The link is never followed. nullopt unless the whole text fits the buffer.
    std::optional<std::string> link_text(const std::string& name) {
        std::optional<std::string> out;
        under_hook([&] {
            if (!is_alias_name(name) || !open_root())
                return;
            char text[64];
            const ssize_t n = ::readlinkat(root_.dir.fd(), name.c_str(), text, sizeof text);
            if (n > 0 && static_cast<std::size_t>(n) < sizeof text)
                out.emplace(text, static_cast<std::size_t>(n));
        });
        return out;
    }

private:
    /// Runs `call` inside around_lookup_hook(), which is empty on macOS.
    void under_hook(const std::function<void()>& call) { around_ ? around_(call) : call(); }

    /// A directory below "/" kept open, with the identity its descriptor gave when it was opened.
    struct Held {
        std::string name;
        yuzu::shared::ScopedDir dir;
        dev_t dev;
        ino_t ino;
    };

    [[nodiscard]] bool open_root() {
        if (!root_.opened())
            root_ = yuzu::shared::open_dir_no_follow("/");
        return root_.opened();
    }

    [[nodiscard]] static ProbeResult failed(int err) {
        if (err == ENOENT || err == ENOTDIR)
            return {.kind = ProbeKind::missing};
        if (err == EACCES || err == EPERM)
            return {.kind = ProbeKind::denied};
        return {.kind = ProbeKind::unreadable};
    }

    /// The ONE look at a name that does not open or follow it. 0, or the errno.
    [[nodiscard]] static int look_at(int parent, const std::string& name, struct stat& st) {
        return ::fstatat(parent, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 ? 0 : errno;
    }

    ProbeResult lookup(const std::vector<std::string>& components, yuzu::shared::FileOpen& leaf) {
        namespace sh = yuzu::shared;
        if (components.empty() || !open_root())
            return {.kind = ProbeKind::unreadable};
        const std::size_t hops = components.size() - 1;
        std::size_t held = 0;
        int parent = root_.dir.fd();
        struct stat st {};
        // A rename or a replacement since the open drops that directory and every hop below it.
        while (held < hops && held < stack_.size() && stack_[held].name == components[held] &&
               look_at(parent, components[held], st) == 0 && st.st_dev == stack_[held].dev &&
               st.st_ino == stack_[held].ino)
            parent = stack_[held++].dir.fd();
        stack_.erase(stack_.begin() + static_cast<std::ptrdiff_t>(held), stack_.end());
        for (std::size_t i = held; i < hops; ++i) {
            sh::DirOpen next = sh::open_dir_no_follow_at(parent, components[i].c_str());
            if (!next.opened()) {
                // A link under O_DIRECTORY | O_NOFOLLOW answers ENOTDIR, as a plain file does.
                if ((next.err == ENOTDIR || next.err == ELOOP) && look_at(parent, components[i], st) == 0 &&
                    S_ISLNK(st.st_mode))
                    return {.kind = ProbeKind::link, .first_hop_link = i == 0};
                return failed(next.err);
            }
            struct stat opened {};
            if (descriptor_stat_(next.dir.fd(), opened) != 0)
                return {.kind = ProbeKind::unreadable}; // nothing is held that could not be told apart later
            stack_.push_back({components[i], std::move(next.dir), opened.st_dev, opened.st_ino});
            parent = stack_.back().dir.fd();
        }
        if (const int err = look_at(parent, components.back(), st); err != 0)
            return failed(err);
        if (S_ISDIR(st.st_mode))
            return {.kind = ProbeKind::directory};
        if (S_ISLNK(st.st_mode))
            return {.kind = ProbeKind::link};
        // A FIFO, socket or device found by the typing is never opened. One swapped in after it reaches the shared
        // opener below: a FIFO or device is opened non-blocking and refused on its descriptor, a socket's open fails.
        if (!S_ISREG(st.st_mode))
            return {.kind = ProbeKind::unreadable};
        // The shared no-follow, non-blocking open refuses whatever was swapped in since the look.
        leaf = sh::open_file_no_follow_at(parent, components.back().c_str());
        if (leaf.opened())
            return {.kind = ProbeKind::file};
        if (leaf.error == sh::ReadError::symlink_refused)
            return {.kind = ProbeKind::link};
        return failed(leaf.err);
    }

    fsw::AroundLookup around_ = around_lookup_hook();
    DescriptorStat descriptor_stat_;
    yuzu::shared::DirOpen root_;
    std::vector<Held> stack_; // the open hops below "/"
};

} // namespace

PackageProbe make_posix_package_probe(DescriptorStat descriptor_stat) {
    if (!descriptor_stat)
        descriptor_stat = [](int fd, struct stat& st) { return ::fstat(fd, &st); };
    const auto probe = std::make_shared<LinuxPackageProbe>(std::move(descriptor_stat));
    PackageProbe out;
    out.look = [probe](const std::vector<std::string>& components) { return probe->look(components); };
    out.link_text = [probe](const std::string& name) { return probe->link_text(name); };
    return out;
}

PackageProbeFactory os_make_package_probe() {
#if defined(__linux__)
    return [] { return make_posix_package_probe(); };
#else
    return {}; // package_files is Linux only
#endif
}

// ---- the cursor key ----

bool os_draw_cursor_key(CursorKey& key) noexcept {
    return ::getentropy(key.data(), key.size()) == 0;
}

// ---- the worker ----

namespace {

std::atomic<bool> g_worker_environment_failure{false}; // the test seam of WorkerEnvironment::ok()

/// What the worker thread sets up before the walk. Linux settings die with the thread; the macOS dataless
/// guard is restored by its destructor, so it is held across the WHOLE walk by living in this object.
class WorkerEnvironment {
public:
    WorkerEnvironment() noexcept {
#if defined(__linux__)
        (void)yuzu::shared::thread_caps::drop_effective(yuzu::shared::thread_caps::kCapDacReadSearch);
        // read back, not drop_effective's answer, which is false both for "nothing to drop" and for a failure
        cap_dropped_ = yuzu::shared::thread_caps::effective_lacks(yuzu::shared::thread_caps::kCapDacReadSearch);
        // IOPRIO_WHO_PROCESS with who 0 is the calling thread; class IDLE (3) in the class bits.
        (void)::syscall(SYS_ioprio_set, 1, 0, 3 << 13);
#elif defined(__APPLE__)
        (void)::setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, IOPOL_THROTTLE);
#endif
    }

    /// false when what the walk depends on did not take: on Linux the capability is still effective, or the
    /// thread's set could not be read; on macOS dataless materialisation is still on.
    [[nodiscard]] bool ok() const noexcept {
        if (g_worker_environment_failure.load())
            return false;
#if defined(__APPLE__)
        return dataless_off_.ok();
#else
        return cap_dropped_;
#endif
    }

private:
#if defined(__APPLE__)
    yuzu::shared::DatalessMaterializationOff dataless_off_;
#else
    bool cap_dropped_{false};
#endif
};

} // namespace

void set_worker_environment_failure_for_test(bool fail) {
    g_worker_environment_failure.store(fail);
}

void os_in_worker_environment(const std::function<void()>& body) {
    const WorkerEnvironment environment;
    if (!environment.ok()) { // the worker's catch drops the message, so it is logged here
        spdlog::warn("files: the worker read environment did not take");
        throw std::runtime_error("files: the worker read environment did not take");
    }
    body();
}

// ---- names ----

#if defined(__APPLE__)

std::string macos_canonical_name(std::string_view name) {
    return yuzu::shared::macos_canonical_name(name);
}

fsr::NameSemantics os_name_semantics() {
    return {"macos_nfc_casefold_v1", [](std::string_view s) { return macos_canonical_name(s); }};
}

#else

fsr::NameSemantics os_name_semantics() {
    return fsr::byte_exact();
}

#endif

// ---- the root and the user directories ----

std::expected<std::string, RequestError> os_normalise_root(std::string_view raw) {
    return normalise_root(raw);
}

/// No unit of a POSIX plan takes the NTFS source (build_plan reads it from a Windows mount entry alone).
NtfsOps os_ntfs_ops(const Unit&) {
    return {};
}

/// A POSIX unit has no profile directories beyond the path rule of is_user_profile_path.
std::vector<std::string> os_user_roots(const Unit&) {
    return {};
}

/// The product name is a PE's alone: no POSIX header declares one.
bool os_product_filter_supported() noexcept {
    return false;
}

} // namespace yuzu::file_search

#endif // !_WIN32
