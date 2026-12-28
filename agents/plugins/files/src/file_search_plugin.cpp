/**
 * file_search_plugin.cpp -- the files plugin: on-demand, resumable search of the local disks by
 * leaf name, where one package's files are, and the actions on one path (files_actions.cpp).
 *
 * Actions:
 *   "search" -- root (mandatory: an absolute path, or * for every local volume), pattern (mandatory, leaf-name glob), kinds (files, directories
 *               or both), cursor (the token of the previous slice; empty for the first), and the optional
 *               filters version and product. One call is one slice of the search: the caller loops on the
 *               cursor until a slice answers with none.
 *   "find_by_hash" -- the same search with a digest filter: root, sha256 (mandatory, 64 hex digits), an
 *               optional pattern, and cursor. Only a file with that SHA-256 is a match.
 *   "search_dir" -- the same search by name with kinds defaulting to directories: root, pattern, kinds, cursor.
 *               search and search_dir also take regex, max_depth and base_dir.
 *   "package_files" -- package (mandatory, one name per call), offset and list (to continue a cut answer).
 *               The files the dpkg and rpm databases list for the package, each with its size, time and
 *               extents. Linux only: macOS and Windows answer unsupported. No cursor.
 *   "exists", "list_dir", "file_hash", "create_temp", "create_temp_dir", "read", "get_acl",
 *   "get_signature", "get_version_info", "search_content", "replace",
 *   "write_content", "append", "delete_lines" -- execute_file_action (files_actions.hpp), one call
 *               per command. init captures the agent's reserved paths before any of them can run.
 *
 * Wire rows (file_search_rows.hpp): match, extents, version (only with a filter), volume, gap, coverage and
 * cursor rows, then exactly one `search` trailer last; package_files adds package and files rows and has no
 * cursor row (file_search_package.hpp). Names, types, sizes, times and extents: a matched file is opened for
 * its facts and read only when a version or product filter is present, and then only its executable header,
 * through one bounded agent-core function; no file content is returned, and only find_by_hash hashes it (through
 * agent core's bounded chunk read).
 *
 * SHIPPED LEGS. search: Linux, macOS and Windows. package_files: Linux; its macOS and Windows legs are
 * declared planned. Every descriptor leg is declared unconditionally so the capability-matrix generator sees
 * a complete, stable shape. The plugin is ON by default on every OS (the
 * per-plugin kill switch still turns it off).
 *
 * THIS TU holds the four search descriptors (the path actions declare theirs in files_actions.cpp), init (the module pin and the context the heartbeat keys are written
 * through), shutdown (stop and a bounded quiesce) and the two hooks a finished slice triggers: the heartbeat
 * counters and the log line. The execute body and its one try/catch are in file_search_execute.hpp
 * (package_files: both in file_search_package.hpp), the search's state machine in file_search_driver.hpp,
 * the process-wide slot and the worker runner in file_search_shell.cpp and the operating system in
 * file_search_posix.cpp and file_search_win.cpp. The actions on one path are in files_actions.cpp; an
 * exception from one of them is contained here.
 *
 * THE MODULE PIN. A slice that times out leaves its worker thread running, and that worker runs this
 * plugin's own code (the walk is compiled into it). Unloading the module under it would unmap code that is
 * still executing, so init takes one extra reference on the module and never releases it (POSIX: dlopen with
 * RTLD_NODELETE; Windows: GetModuleHandleExW with the pin flag): the module stays mapped for the life of the
 * process, and the worker can finish on its own time. Init fails if the pin cannot be taken.
 *
 * SHUTDOWN. shutdown() clears the context pointer the heartbeat writes through, sets the stop flag (a
 * running walk ends at its next entry) and waits a short bounded quiesce for a call in flight. On the
 * orderly stop the agent drains its thread pool before it calls shutdown(), so the stop flag never meets a
 * running slice. When shutdown() runs first (the agent's exit path), a call still in flight when the
 * quiesce bound passes finishes on its pool thread, inside the pinned module: it releases the slot, records
 * its abandoned worker and writes its rows. An abandoned worker touches only state it co-owns.
 */

#include <yuzu/plugin.hpp>

#include "file_search_execute.hpp"
#include "file_search_package.hpp"
#include "files_actions.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>

#include <spdlog/spdlog.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace {

namespace fs_plugin = yuzu::file_search;

const YuzuActionDescriptor kActionDescriptors[] = {
    {
        /* .action      = */ "search",
        /* .linux_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "resumable sorted depth-first search of the requested root, one slice per call, through no-follow "
         "directory opens; the mount table from /proc/<pid>/mountinfo decides which mounts are searched; "
         "the extents of every matched regular file from FIEMAP; matched files are opened and read only "
         "when a version filter asks, by one bounded agent-core read of the executable header",
         "constrained: only local filesystem types on the allow-list are searched and every other mount is "
         "reported by its own row; a root of * is every local mount, planned as / is; the overlay mounted at / "
         "in a container is searched when every layer it names is a local directory, and is refused "
         "(network_mount, or fstype_not_allowed when a layer cannot be judged) otherwise; names compare byte "
         "for byte; a directory the agent cannot search is a "
         "gap, and the capability that lets the agent search directories of other accounts is held on the "
         "walking thread only around directory opens, directory listings and the leaf open (hygiene, not a "
         "boundary), and the same capability is raised for the open of a matched file's header when a "
         "version filter asks; an ELF matches a version filter only through a versioned SONAME (a numeric "
         "tail), and a PE's file version is read on every OS; a product filter is refused "
         "(product_unsupported); the verdict reads partial when any mount, directory or name was not "
         "searched"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "resumable sorted depth-first search of the requested root, one slice per call, through no-follow "
         "directory opens; the mount table from getmntinfo_r_np decides which mounts are searched, and a "
         "root of / or * adds one bounded agent-core read of the verified firmlinks; the "
         "extents of every matched regular file from F_LOG2PHYS_EXT; dataless files are never "
         "materialised; matched files are opened and read only when a version filter asks, by one bounded "
         "agent-core read of the executable header",
         "constrained: names compare by Unicode normalisation and case folding whatever the volume's own "
         "rule, so a case-sensitive volume can over-match, and a directory spelled as a share in another case is not "
         "entered (a network_mount gap); folders protected by the system's privacy "
         "controls are permission-denied gaps; a search rooted at / or * reaches the data volume through its "
         "firmlinks and searches the part of that volume no firmlink names, each file once (a root on the data "
         "volume reads the firmlink list too), and when the "
         "verified firmlinks are not read in time the data volume reads firmlinks_only and the verdict "
         "partial; the volumes of one APFS container are one unit, an APFS snapshot of a volume that "
         "does not hold the root is refused (snapshot), and so is a removable volume or attached disk image "
         "and a hidden volume of another APFS container (fstype_not_allowed); a version filter matches the version a file declares (a Mach-O's dylib "
         "current version, else its source version, or a PE's file version), and a product filter is refused "
         "(product_unsupported); the verdict reads partial when any mount, directory or name was not "
         "searched"},
        /* .windows_leg = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "resumable search of one fixed volume, or of every fixed volume in turn for a root of * (the volumes "
         "listed by one bounded agent-core read of their names, each queried by a bounded read of its facts), "
         "one slice per call: a whole-volume search of an NTFS volume by "
         "an elevated agent, on a device that reports no seek penalty and a bus that is reported and is not USB, "
         "FireWire, SD or MMC, enumerates the volume's NTFS file records through agent core and resolves every "
         "name of each match by file id; every other search is a sorted "
         "depth-first walk through parent-handle-relative no-reparse opens; the volume type and the drive type "
         "decide whether it is searched; the extents of every matched file from FSCTL_GET_RETRIEVAL_POINTERS on "
         "an attribute-only handle, after FSCTL_GET_EXTERNAL_BACKING rules out an externally backed file; "
         "matched files are opened for their attributes and read only when a version or product filter asks, by "
         "one bounded agent-core read that re-opens the file itself",
         "constrained: fixed NTFS, ReFS, FAT, FAT32 and exFAT volumes only; a root of * is every volume of the "
         "host and /C: names one by its label; the listing of the volumes and the query of each share one "
         "10 second budget, a host whose volumes do not all answer inside it ends the slice with "
         "mount_table_unreadable (search a volume by naming it as the root), and a volume that could not be queried is "
         "refused (volume_unreadable) while the others are searched; names compare upper-cased; the walk "
         "skips and counts links, junctions and mount points, and the NTFS enumeration matches a link as itself; "
         "a populated cloud-synced folder is searched; placeholder and offline files and folders are never "
         "opened (the NTFS enumeration counts such a file instead of naming it), except that each folder of the "
         "operator-named root's own path is opened (never listed) before any listing decision and that the NTFS "
         "enumeration opens the parent folder of a matched local file by id, for its attributes only (tracked in "
         "#8755); file ids are reported on NTFS only; a folder the agent's token is refused is a gap in the "
         "walk, while the NTFS enumeration lists names whatever a folder's access list says only while "
         "the backup privilege is enabled on that token (a name whose by-id open is refused is counted in "
         "gaps_dropped and not listed); with a filter, a "
         "link or other reparse-point file and a placeholder or offline file are never opened for data and are a "
         "version_unreadable gap, and the product filter is a name pattern (at most four *, and ?) matched without "
         "regard to ASCII case against the PE ProductName, a ProductName over 256 bytes being a "
         "version_unreadable gap; the search enables "
         "no extra privilege; the verdict reads partial when any volume, directory or name was not searched"},
    },
    {
        /* .action      = */ "package_files",
        /* .linux_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "the file lists of one package name from the dpkg and rpm databases through one bounded agent-core "
         "read; each listed path is reached from / through no-follow directory opens, with the extents of "
         "every regular file from FIEMAP; files are opened and never read",
         "constrained: dpkg and rpm only; a path on a mount a search would not walk is a gap and is never "
         "opened; links are counted and never followed, except that the merged-usr alias is read as text "
         "and a path is rewritten under /usr only when a top-level bin or lib link reads exactly usr/<same> "
         "or /usr/<same>; one package name per call, continued by offset and list; the verdict reads "
         "partial when a path was not checked"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_PLANNED, 1, "none yet",
         "planned: the action touches nothing and answers a partial coverage row and "
         "search|failed|unsupported"},
        /* .windows_leg = */
        {YUZU_SUPPORT_PLANNED, 1, "none yet",
         "planned: the action touches nothing and answers a partial coverage row and "
         "search|failed|unsupported"},
    },
    {
        /* .action      = */ "find_by_hash",
        /* .linux_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "the walk, mount rules and slices of search; each name-matched regular file is read through agent "
         "core's bounded chunk reads and hashed with SHA-256",
         "constrained: what search does not walk is not hashed; a file over 4 GiB or not hashed within 120 "
         "seconds, one that changed or could not be read, and the agent's own secrets are gaps and the verdict "
         "reads partial; the capability that reads other accounts' files is raised around each chunk read"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "the walk, mount rules and slices of search; each name-matched regular file is read through agent "
         "core's bounded chunk reads and hashed with SHA-256",
         "constrained: what search does not walk is not hashed; a file over 4 GiB or not hashed within 120 "
         "seconds, a dataless file, one that changed or could not be read, and the agent's own secrets are gaps "
         "and the verdict reads partial"},
        /* .windows_leg = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "the walk or NTFS records, volume rules and slices of search; each name-matched file is read through "
         "agent core's bounded chunk reads and hashed with SHA-256",
         "constrained: what search does not walk is not hashed; files on a volume with no drive letter are not "
         "read; a file over 4 GiB or not hashed within 120 seconds, a link, a placeholder or offline file, one "
         "that changed or could not be read, and the agent's own secrets are gaps and the verdict reads partial"},
    },
    {
        /* .action      = */ "search_dir",
        /* .linux_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "the walk, mount rules and slices of search, with kinds defaulting to directories",
         "constrained: as search; a slice that did not search everything answers a constrained status"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "the walk, mount rules and slices of search, with kinds defaulting to directories",
         "constrained: as search; a slice that did not search everything answers a constrained status"},
        /* .windows_leg = */
        {YUZU_SUPPORT_CONSTRAINED, 1,
         "the walk or NTFS records, volume rules and slices of search, with kinds defaulting to directories",
         "constrained: as search; a slice that did not search everything answers a constrained status"},
    },
};

/// The rows above, then the actions on one path, declared beside their code.
constexpr std::size_t kActionCount = std::size(kActionDescriptors) + yuzu::filesystem::kFileActionCount;

std::array<YuzuActionDescriptor, kActionCount> all_descriptors() noexcept {
    std::array<YuzuActionDescriptor, kActionCount> all{};
    const auto rest = yuzu::filesystem::file_action_descriptors();
    std::copy(rest.begin(), rest.end(),
              std::copy(std::begin(kActionDescriptors), std::end(kActionDescriptors), all.begin()));
    return all;
}

// ---- in-flight calls and the shutdown quiesce ----

std::atomic<int> g_in_flight{0};

struct InFlight {
    InFlight() noexcept { g_in_flight.fetch_add(1, std::memory_order_acq_rel); }
    ~InFlight() { g_in_flight.fetch_sub(1, std::memory_order_acq_rel); }
    InFlight(const InFlight&) = delete;
    InFlight& operator=(const InFlight&) = delete;
};

/// How long shutdown() waits for a call that is running to return. Bounded: a walk blocked in a system call
/// is not waited for; its worker finishes on its own time inside the pinned module.
constexpr std::chrono::milliseconds kShutdownQuiesce{3'000};

// ---- the heartbeat counters and the log line ----

// The plugin's own KV namespace, read by the agent on every heartbeat (docs/observability-conventions.md,
// "Plugin heartbeat-tag bridge"): at most eight keys, each a bounded counter of what slices did since the
// agent started.
constexpr std::array<const char*, 8> kHeartbeatKeys = {
    "heartbeat.slices",    "heartbeat.budget_stops", "heartbeat.stalled", "heartbeat.unstable",
    "heartbeat.timed_out", "heartbeat.rejected",     "heartbeat.failed",  "heartbeat.gaps"};

std::mutex g_heartbeat_mutex;              // guards the totals and the context pointer
std::array<std::uint64_t, 8> g_totals{};   // under g_heartbeat_mutex
YuzuPluginContext* g_plugin_ctx = nullptr; // under g_heartbeat_mutex; null before init and after shutdown

void publish_heartbeat(const fs_plugin::SliceCounters& c) {
    const std::array<std::uint64_t, 8> delta = {c.slices,    c.budget_stops, c.stalled, c.unstable,
                                                c.timed_out, c.rejected,     c.failed,  c.gaps};
    const std::lock_guard<std::mutex> lock(g_heartbeat_mutex);
    for (std::size_t i = 0; i < delta.size(); ++i) {
        if (delta[i] == 0)
            continue;
        g_totals[i] += delta[i];
        if (g_plugin_ctx != nullptr) {
            yuzu::PluginContext pctx{g_plugin_ctx};
            (void)pctx.storage_set(kHeartbeatKeys[i], std::to_string(g_totals[i]));
        }
    }
}

/// One WARN per slice that ended without a result (the action, the query prefix and the reason: never a path
/// or a pattern), one INFO per slice that stopped at a budget. A retryable slice logs here too: the search goes on
/// from the same cursor, and the reason says which kind it was. One INFO more for a slice the device load check
/// refused, ended early or slowed: the status it answered with, then the signals and the values of the last
/// reading judged busy. The WARN names the unit's source, and one INFO more says that a slice gave up on a read whose
/// slot stayed busy or abandoned.
void log_slice(std::string_view action, const fs_plugin::SliceResult& r) {
    if (const std::string failed = fs_plugin::failed_slice_log_text(action, r); !failed.empty())
        spdlog::warn("{}", failed);
    else if (r.counters.budget_stops != 0)
        spdlog::info("files: {} {} slice stopped at a budget: {}", action, r.query, r.reason);
    if (const std::string given_up = fs_plugin::given_up_log_text(action, r); !given_up.empty())
        spdlog::info("{}", given_up);
    if (const std::string busy = fs_plugin::fsr::load_log_text(r.load, fs_plugin::to_token(r.status));
        !busy.empty())
        spdlog::info("files: {} {} device busy, {}", action, r.query, busy);
}

/// The live slice with the actions' reserved check, so a digest never reads the agent's own secrets.
[[nodiscard]] fs_plugin::SliceResult run_slice_of(const fs_plugin::Request& req) {
    return fs_plugin::run_live_slice(req, &yuzu::filesystem::make_reserved_check);
}

void after_package_slice(const fs_plugin::SliceResult& r) {
    publish_heartbeat(r.counters);
    log_slice(fs_plugin::kPackageFilesAction, r);
}

void pin_anchor() noexcept {} // an address inside this module

/// Takes one extra reference on this module, once; never released. False if it cannot be taken, in which
/// case init fails and the plugin never runs.
[[nodiscard]] bool pin_module() noexcept {
#if defined(_WIN32)
    static bool pinned = false;
    if (pinned)
        return true;
    HMODULE module = nullptr;
    // With FROM_ADDRESS the "name" argument is an address inside the module, not a string; the pointer is
    // never read as wchar_t. The pin flag makes FreeLibrary unable to unmap the module for the life of the
    // process (the echo plugin's pin, echo_mapdrive_collector.cpp).
    pinned = ::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                                  reinterpret_cast<LPCWSTR>(&pin_anchor), &module) != 0;
    return pinned;
#else
    static void* handle = nullptr;
    if (handle != nullptr)
        return true;
    Dl_info info{};
    // dladdr takes any address inside this module: the function-to-object pointer conversion is the one POSIX
    // defines for dlsym and dladdr, and nothing is read through it.
    if (::dladdr(reinterpret_cast<const void*>(&pin_anchor), &info) == 0 || info.dli_fname == nullptr)
        return false;
    handle = ::dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD | RTLD_NODELETE);
    return handle != nullptr;
#endif
}

} // namespace

class FilesPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "files"; }
    std::string_view version() const noexcept override { return "1.0.0"; }
    std::string_view description() const noexcept override {
        return "Files on the local disks: a resumable search by name, the files of a Linux "
               "package, and reading, "
               "hashing and editing files by path";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"search",
                                     "package_files",
                                     "find_by_hash",
                                     "search_dir",
                                     "exists",
                                     "list_dir",
                                     "file_hash",
                                     "create_temp",
                                     "create_temp_dir",
                                     "read",
                                     "get_acl",
                                     "get_signature",
                                     "get_version_info",
                                     "search_content",
                                     "replace",
                                     "write_content",
                                     "append",
                                     "delete_lines",
                                     nullptr};
        return acts;
    }

    const YuzuActionDescriptor* action_descriptors() const noexcept override {
        static const auto all = all_descriptors();
        return all.data();
    }
    size_t action_descriptor_count() const noexcept override {
        return kActionCount;
    }

    yuzu::Result<void> init(yuzu::PluginContext& ctx) override {
        if (!pin_module())
            return std::unexpected(yuzu::PluginError{1, "files: the plugin module could not be pinned"});
        if (!fs_plugin::init_cursor_key())
            return std::unexpected(yuzu::PluginError{1, "files: the cursor key could not be drawn"});
        fs_plugin::clear_stop();
        // Before any dispatch: the file actions refuse the agent's own data, log and key paths.
        yuzu::filesystem::init_reserved_set(ctx);
        const std::lock_guard<std::mutex> lock(g_heartbeat_mutex);
        g_plugin_ctx = ctx.raw();
        // "Since the agent started": the KV is a file that outlives the process and the totals restart at
        // zero, so a key this process never counts would keep the last process's value. Delete them all: a
        // tag is absent until this process counts something (a counter that never fired is absent, not
        // zero). Through the C entry: init must not throw, and PluginContext::storage_delete builds a
        // std::string.
        g_totals.fill(0);
        for (const char* key : kHeartbeatKeys)
            (void)yuzu_ctx_storage_delete(g_plugin_ctx, key);
        return {};
    }

    // The reserved set is deliberately not cleared here: a call racing shutdown must still refuse.
    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override {
        {
            const std::lock_guard<std::mutex> lock(g_heartbeat_mutex);
            g_plugin_ctx = nullptr; // nothing below writes through a context again
        }
        fs_plugin::request_stop(); // a running walk ends at its next entry
        const auto give_up = std::chrono::steady_clock::now() + kShutdownQuiesce;
        while (g_in_flight.load(std::memory_order_acquire) != 0 && std::chrono::steady_clock::now() < give_up)
            std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }

    int execute(yuzu::CommandContext& ctx, std::string_view action, yuzu::Params params) override {
        const InFlight in_flight;
        if (action == fs_plugin::kPackageFilesAction)
            return fs_plugin::execute_package_files(ctx, params.get("package"), params.get("offset"),
                                                    params.get("list"), &fs_plugin::run_live_package_slice,
                                                    &after_package_slice, fs_plugin::kExceptionProvenance);
        const bool by_hash = action == fs_plugin::kFindByHashAction;
        const bool by_dir = action == fs_plugin::kSearchDirAction;
        if (action == fs_plugin::kSearchAction || by_hash || by_dir) {
            const auto after = [action](const fs_plugin::SliceResult& r) {
                publish_heartbeat(r.counters);
                log_slice(action, r);
            };
            // find_by_hash reads root, sha256, pattern and cursor alone; only search reads the header filters.
            const auto read_if = [&](bool reads, const char* key) {
                return reads ? params.get(key) : std::string_view{};
            };
            const bool filters = !by_hash && !by_dir;
            const fs_plugin::WalkOptions walk{.regex = read_if(!by_hash, "regex"),
                                              .max_depth = read_if(!by_hash, "max_depth"),
                                              .base_dir = read_if(!by_hash, "base_dir")};
            return fs_plugin::execute_search(
                ctx, action, params.get("root"), params.get("pattern"), read_if(!by_hash, "kinds"),
                params.get("cursor"), &fs_plugin::os_name_semantics, &run_slice_of, after,
                fs_plugin::kExceptionProvenance, &fs_plugin::os_normalise_root, read_if(filters, "version"),
                read_if(filters, "product"), fs_plugin::os_product_filter_supported(),
                params.get("approval_binding"), params.get("sha256"), walk);
        }
        try {
            return yuzu::filesystem::execute_file_action(ctx, action, params);
        } catch (...) { // no exception crosses the plugin ABI
            try {
                ctx.write_output("error|internal_error");
            } catch (...) {}
            return 1;
        }
    }
};

YUZU_PLUGIN_EXPORT(FilesPlugin)
