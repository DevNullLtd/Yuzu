/**
 * imprint_plugin.cpp -- Imprint, a retained file identity index (ADR-3019).
 *
 * The ABI shell. init opens the owner-only store in the agent's data directory and starts the
 * maintenance worker; shutdown sets the cancel flag, destroys the worker (which joins its thread) and
 * closes the store; execute() answers `configure`, the local switch, inside one containment that no
 * exception crosses. A store that cannot be opened leaves the plugin loaded: every action then answers
 * a failed status row naming the cause, and nothing is moved or recreated.
 *
 * With the switch on, the worker's tick enforces the byte budget and then runs one step of the
 * baseline (imprint_baseline.hpp): it lists the device's local volumes, records every file's identity
 * and, in the background, its SHA-256. The operating system's side is imprint_fs.hpp; the one worker
 * thread is the only thread, and a step yields to device load through the governor, so there is no
 * pace setting. Each step runs under a cancel flag of its own: a committed configure and shutdown set it, and a hash
 * in flight ends at its next read.
 *
 * Actions:
 *   "configure" -- reads or sets the local switch and the budget. Parameters (all optional):
 *       enabled, tags_enabled  "true" | "false"
 *       budget_bytes, free_disk_floor_bytes  whole bytes
 *       excluded_dirs  a JSON array of absolute directory paths (at most 256), "[]" clears it
 *     Every parameter is validated before any is stored. With no parameter it changes nothing.
 *     It answers one row per setting, then the indexing state and the store's size and entry count
 *     (the excluded_dirs row spells a `|` in a path as the JSON escape \u007c, so a row keeps
 *     its three columns):
 *       setting|<key>|<value>   indexing|state|<state>   store|<figure>|<n>
 *     (figure: data_bytes, physical_bytes, or entries; `unknown` when it could not be read)
 */

#include "imprint_baseline.hpp"
#include "imprint_db.hpp"
#include "imprint_exclusions.hpp"
#include "imprint_find.hpp"
#include "imprint_fs.hpp"
#include "imprint_maintenance.hpp"

#include <yuzu/agent/win_file_hash.hpp> // make_hash_cancel_flag: the cancel flag is agent-core's to make
#include <yuzu/plugin.hpp>
#include <yuzu/string_utils.hpp>
#include <utf8_path.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <expected>
#include <filesystem>
#include <format>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace imprint = yuzu::imprint;

const YuzuActionDescriptor kActionDescriptors[] = {
    {
        /* .action      = */ "configure",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sqlite",
         "the baseline reads the directories and files of the local filesystems on the allow-list from "
         "/proc/self/mountinfo through no-follow opens and hashes regular files under a held descriptor"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sqlite",
         "the baseline reads the directories and files of the local filesystems from the mount table through "
         "no-follow opens and hashes regular files under a held descriptor, never a dataless file"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sqlite",
         "the baseline reads the directories and files of the fixed NTFS drives through handle-relative opens "
         "and hashes regular files under a held handle, never a cloud placeholder; where it can open a volume's "
         "change journal, it lists again what the journal names"},
    },
    {
        /* .action      = */ "find",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sqlite",
         "answers from the stored index of the device's local volumes: the files whose stored digest equals each "
         "digest asked for, with coverage"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sqlite",
         "answers from the stored index of the device's local volumes: the files whose stored digest equals each "
         "digest asked for, with coverage"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sqlite",
         "answers from the stored index of the device's fixed NTFS volumes: the files whose stored digest equals "
         "each digest asked for, with coverage"},
    },
    {
        /* .action      = */ "status",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sqlite",
         "answers from the store: the indexing state, the store's size, why the baseline is not indexing, the "
         "excluded directories no walk has reached, and each local volume's state and coverage; no change "
         "notifications are read"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sqlite",
         "answers from the store: the indexing state, the store's size, why the baseline is not indexing, the "
         "excluded directories no walk has reached, and each local volume's state and coverage; no change "
         "notifications are read"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sqlite",
         "answers from the store: the indexing state, the store's size, why the baseline is not indexing, the "
         "excluded directories no walk has reached, and each fixed NTFS volume's state, coverage and whether a "
         "change-journal position is stored for it"},
    },
};

#if defined(_WIN32)
constexpr const char* kLegExceptionToken = "windows:leg:exception";
#elif defined(__linux__)
constexpr const char* kLegExceptionToken = "linux:leg:exception";
#else
constexpr const char* kLegExceptionToken = "macos:leg:exception";
#endif

std::optional<bool> parse_bool(std::string_view text) {
    if (text == "true")
        return true;
    if (text == "false")
        return false;
    return std::nullopt;
}

/// A whole number of bytes: digits only, no sign, and it fits an int64.
std::optional<int64_t> parse_bytes(std::string_view text) {
    int64_t value = 0;
    const auto* end = text.data() + text.size();
    const auto [p, ec] = std::from_chars(text.data(), end, value);
    if (text.empty() || ec != std::errc{} || p != end || text.front() == '+' || text.front() == '-')
        return std::nullopt;
    return value;
}

int64_t epoch_seconds_now() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

/// Free bytes on the volume holding the store, nullopt when the probe failed or did not complete (agent
/// core's bounded probe: a stalled data volume holds no tick and no shutdown).
std::optional<int64_t> free_disk_bytes(const std::filesystem::path& store,
                                       const std::shared_ptr<std::atomic<bool>>& cancel) {
    return yuzu::agent::read_free_space(store.parent_path(), cancel, yuzu::agent::kWalkSpaceDeadline).bytes;
}

/// What the worker keeps between ticks, in memory only. The boundary is built on the first tick that
/// needs it, so a throw while building it is contained by the worker like any other tick failure.
/// The latest baseline step's note, shared between the plugin and the worker's tick. A cell of its own, so the plugin
/// makes no shared atomic flag (the bounded-call gate reserves that for agent-core's cancel flags).
struct NoteCell {
    std::atomic<imprint::BaselineNote> value{imprint::BaselineNote::starting};
};

struct BaselineRun {
    std::optional<std::vector<std::string>> store_dirs;
    imprint::StepState step;
    imprint::StuckLog stuck_log;
};

/// A baseline run whose tag key state is published to `cell` and whose unstored losses to `losses`, which the run's
/// owner keeps for the answers.
std::shared_ptr<BaselineRun> make_run(const std::shared_ptr<imprint::TagKeyCell>& cell,
                                      const std::shared_ptr<imprint::LossCell>& losses) {
    auto run = std::make_shared<BaselineRun>();
    run->step.tag_key_cell = cell.get(); // the tick closure holds both cells as long as it holds the run
    run->step.loss_cell = losses.get();
    return run;
}

/// The store's own directory in every spelling the store is reached by (the one it was opened through and the one it
/// was configured under), normalised as the walk spells a path. It is never indexed, so a store whose directory
/// cannot be named in the walk's spelling leaves the baseline off rather than running without that rule.
std::expected<std::vector<std::string>, std::string> store_dirs_of(const imprint::ImprintDb& db) {
    std::vector<std::string> store_dirs;
    for (const auto& dir : {db.resolved_dir(), db.configured_dir()}) {
        // the walk's paths are UTF-8
        auto named = imprint::normalise_dir(yuzu::shared::path_to_utf8(dir));
        if (!named)
            return std::unexpected(std::move(named.error()));
        if (std::ranges::find(store_dirs, *named) == store_dirs.end())
            store_dirs.push_back(std::move(*named));
    }
    return store_dirs;
}

/// The tick's own work: the byte budget's maintenance, then one step of the baseline. A budget that still has
/// batches to run, or a store error, ends the tick before the baseline starts.
imprint::TickOutcome run_baseline_step(imprint::ImprintDb& db, BaselineRun& run, imprint::StepFlags& flags,
                                       std::atomic<imprint::BaselineNote>& note, const imprint::TickEnv& env) {
    // The step's flag is published before anything reads the settings: a configure that commits after that read
    // finds it and ends the step. The agent core makes it: a hash worker can outlive this plugin.
    const imprint::CancelFlag cancel = flags.begin(yuzu::agent::win::make_hash_cancel_flag());
    const auto stop = [cancel, &env] { return cancel->load() || env.stop_requested(); };
    const int64_t now = epoch_seconds_now();
    const auto outcome = imprint::run_tick(db, stop, now, run.stuck_log);
    if (outcome != imprint::TickOutcome::idle || stop())
        return outcome;
    if (!run.store_dirs) {
        auto named = store_dirs_of(db);
        if (!named) {
            spdlog::warn("Imprint: the baseline is off: the store's directory cannot be named: {}", named.error());
            note = imprint::BaselineNote::store_dir_unnamed;
            return imprint::TickOutcome::store_error;
        }
        run.store_dirs = std::move(*named);
    }
    // The boundary is the step's own: every bounded call in it takes the step's flag.
    const imprint::Boundary boundary = imprint::make_boundary(
        *run.store_dirs, db.configured_dir(), [env](std::chrono::milliseconds time) { (void)env.nap(time); },
        [path = db.path(), cancel] { return free_disk_bytes(path, cancel); }, cancel);
    const auto stepped = imprint::baseline_step(db, boundary, run.step, stop, now);
    note = run.step.note;
    return stepped;
}

/// Ends the lookups posted before a tick began unless the tick goes on: a lookup waiting on a worker that stopped,
/// is idle or failed would otherwise wait out its deadline. One posted after the tick began is left for the next.
struct TicketRelease {
    imprint::LookupQueue& queue;
    std::uint64_t mark;
    imprint::TickOutcome outcome{imprint::TickOutcome::store_error}; // what a tick that threw ends as
    ~TicketRelease() {
        if (outcome != imprint::TickOutcome::more)
            queue.release_through(mark);
    }
};

/// One tick, and the end of the lookups it leaves behind.
imprint::TickOutcome run_baseline_tick(imprint::ImprintDb& db, BaselineRun& run, imprint::StepFlags& flags,
                                       std::atomic<imprint::BaselineNote>& note, imprint::LookupQueue& lookups,
                                       const imprint::TickEnv& env) {
    TicketRelease release{lookups, lookups.posted()};
    run.step.lookups = &lookups;
    release.outcome = run_baseline_step(db, run, flags, note, env);
    return release.outcome;
}

} // namespace

class ImprintPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "imprint"; }
    std::string_view version() const noexcept override { return "1.0.0"; }
    std::string_view description() const noexcept override {
        return "Retained file identity index kept on each device: owner-only store, byte budget "
               "with eviction, a local switch, and the baseline that walks the device's local "
               "volumes and hashes their files under the governor";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"configure", "find", "status", nullptr};
        return acts;
    }

    const YuzuActionDescriptor* action_descriptors() const noexcept override {
        return kActionDescriptors;
    }
    size_t action_descriptor_count() const noexcept override {
        return sizeof(kActionDescriptors) / sizeof(kActionDescriptors[0]);
    }

    yuzu::Result<void> init(yuzu::PluginContext& ctx) override {
        // The whole body is one containment: a failed thread start, an allocation failure or a throwing
        // filesystem call must not unwind through the C ABI, which carries only a return code. A throw
        // releases whatever was built and fails the load (the agent records init_failed).
        const int rc = imprint::contained(
            [&] {
                start(ctx);
                return 0;
            },
            [&] {
                stop_load(); // first: it holds no allocation, so nothing can stop it before the join
                spdlog::error("Imprint: init failed; the plugin is not loaded");
            });
        if (rc != 0)
            return std::unexpected(yuzu::PluginError{rc, {}});
        return {};
    }

    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override { stop_load(); }

    int execute(yuzu::CommandContext& ctx, std::string_view action,
                yuzu::Params params) override {
        return imprint::execute_contained(ctx, kLegExceptionToken, [&]() -> int {
            if (action == "configure")
                return do_configure(ctx, params);
            if (action == "find")
                return do_find(ctx, params);
            if (action == "status")
                return do_status(ctx);
            ctx.write_output(std::string{"unknown action: "} +
                             yuzu::util::safe_output_field(
                                 yuzu::util::sanitize_utf8(std::string{action})));
            return 1;
        });
    }

private:
    /// Opens the store and starts the worker. May throw: init contains it.
    void start(yuzu::PluginContext& ctx) {
        std::filesystem::path dir = yuzu::shared::path_from_utf8(ctx.get_config("agent.data_dir"));
        if (dir.empty()) {
#ifdef _WIN32
            dir = "C:\\ProgramData\\yuzu\\agent";
#else
            dir = "/var/lib/yuzu/agent";
#endif
        }
        auto opened = imprint::ImprintDb::open(dir / "imprint.db");
        std::lock_guard lock(mu_);
        steps_->latch();
        steps_ = make_steps(); // the steps of this load are not the latched ones
        lookups_ = imprint::LookupQueueOwner::open(); // the old load's queue closes with its owner
        note_ = std::make_shared<NoteCell>();
        key_cell_ = std::make_shared<imprint::TagKeyCell>();
        loss_cell_ = std::make_shared<imprint::LossCell>();
        if (db_)
            db_->request_stop();
        worker_.reset();
        db_.reset();
        open_error_.clear();
        if (!opened) {
            // The plugin stays loaded so `configure` can say why: the ABI carries only the code.
            open_error_ = opened.error();
            spdlog::error("Imprint: failed to open the store: {}", open_error_);
            return;
        }
        db_ = std::shared_ptr<imprint::ImprintDb>{std::move(*opened)};
        worker_ = std::make_unique<imprint::MaintenanceWorker>(
            [db = db_, steps = steps_, note = note_, lookups = lookups_->queue(), cell = key_cell_, losses = loss_cell_,
             run = make_run(key_cell_, loss_cell_)](
                const imprint::TickEnv& env) {
                return run_baseline_tick(*db, *run, *steps, note->value, *lookups, env);
            },
            imprint::kTickInterval);
    }

    /// Ends the load: shutdown calls it, and so does the handler of a failed init. It allocates nothing, so nothing
    /// in it can throw and none of it can be skipped: the mutex, moves, the step latch, the store's stop request and
    /// destructors only.
    void stop_load() noexcept {
        std::unique_ptr<imprint::MaintenanceWorker> worker;
        std::shared_ptr<imprint::ImprintDb> db;
        {
            std::lock_guard lock(mu_);
            worker = std::move(worker_);
            db = std::move(db_);
            steps_->latch(); // a hash in flight ends at its next read, before the stop request; no later step starts
            // a lookup waiting for the worker is ended: dropping its owner closes the queue, and it is empty until the
            // next start
            lookups_.reset();
        }
        if (db)
            db->request_stop(); // the store's statements and lock waits end before the join
        // The worker's destructor signals its thread and joins it. A nap ends on the stop request and a step
        // between its batches. A listing, stamp, hash or mount table read is a bounded agent-core call that the
        // cancel flag ends within the give-up grace, stalled in the kernel or not; the Windows volume list, the
        // load reading and the change journal and file names reads are bounded calls that end at their own
        // deadlines, and the free-space probe is a bounded call too. A store statement or lock wait ends on
        // request_stop; a system call that itself blocks inside SQLite or the file system holds the worker and this
        // join until it returns, or until the agent's shutdown deadline ends the process (ADR-3019 D6). The store
        // closes after.
        worker.reset();
        db.reset();
    }

    int do_configure(yuzu::CommandContext& ctx, yuzu::Params params) {
        std::shared_ptr<imprint::ImprintDb> db;
        std::shared_ptr<imprint::StepFlags> steps;
        std::string open_error;
        {
            std::lock_guard lock(mu_);
            db = db_;
            steps = steps_;
            open_error = open_error_;
        }
        if (!db) {
            ctx.write_output("error|store_unavailable: " +
                             yuzu::util::safe_output_field(open_error.empty() ? "not initialised"
                                                                              : open_error));
            ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_UNKNOWN,
                                  "imprint:store_unavailable");
            return 1;
        }
        // Phase 1: validate every parameter given; nothing is stored until all of them pass.
        imprint::SettingsChange change;
        for (const auto& [key, slot] : {std::pair<std::string_view, std::optional<bool>*>{
                                            "enabled", &change.enabled},
                                        std::pair<std::string_view, std::optional<bool>*>{
                                            "tags_enabled", &change.tags_enabled}}) {
            if (!params.has(key))
                continue;
            const auto value = parse_bool(params.get(key));
            if (!value) {
                ctx.write_output(std::format("error|{} must be true or false", key));
                return 1;
            }
            *slot = *value;
        }
        for (const auto& [key, slot] : {std::pair<std::string_view, std::optional<int64_t>*>{
                                            "budget_bytes", &change.budget_bytes},
                                        std::pair<std::string_view, std::optional<int64_t>*>{
                                            "free_disk_floor_bytes", &change.free_disk_floor_bytes}}) {
            if (!params.has(key))
                continue;
            const auto value = parse_bytes(params.get(key));
            if (!value) {
                ctx.write_output(std::format("error|{} must be a whole number of bytes", key));
                return 1;
            }
            *slot = *value;
        }
        if (params.has("excluded_dirs")) {
            auto dirs = imprint::parse_excluded_dirs(params.get("excluded_dirs"));
            if (!dirs) {
                ctx.write_output("error|" + yuzu::util::safe_output_field(dirs.error()));
                return 1;
            }
            change.excluded_dirs = std::move(*dirs);
        }

        // Phase 2: one store call writes only the keys the request named and answers the settings
        // read in that same transaction, so a concurrent call cannot be overwritten with a stale
        // value and the reply is what was stored. Then tell the worker.
        const bool changed = change.any();
        auto settings = changed ? db->update_settings(change) : db->settings();
        if (!settings) {
            const char* token = changed ? "settings_not_saved" : "settings_unreadable";
            ctx.write_output(std::format("error|{}: {}", token,
                                         yuzu::util::safe_output_field(settings.error())));
            ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_UNKNOWN,
                                  std::format("imprint:{}", token));
            return 1;
        }
        if (changed) {
            steps->interrupt(); // after the commit: the step in flight read its settings before it, or reads them now
            std::lock_guard lock(mu_);
            if (worker_)
                worker_->wake();
        }
        report(ctx, *db, *settings, steps->shutdown_flag());
        ctx.set_result_status(YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL, "");
        return 0;
    }

    /// Writes an answer's rows and states its status. A failed answer is the trailer alone.
    static int finish_answer(yuzu::CommandContext& ctx, const imprint::Answer& answer, std::string_view reason) {
        for (const auto& row : answer.rows)
            ctx.write_output(row);
        if (answer.failed) {
            ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_UNKNOWN,
                                  std::format("imprint:{}", reason));
            return 1;
        }
        ctx.set_result_status(YUZU_RESULT_STATUS_OK,
                              answer.complete ? YUZU_RESULT_COMPLETENESS_FULL : YUZU_RESULT_COMPLETENESS_PARTIAL, "");
        return 0;
    }

    /// `find`: the stored answer to the digests asked for. It reads the store in one call and never starts a walk.
    int do_find(yuzu::CommandContext& ctx, yuzu::Params params) {
        const auto request =
            imprint::parse_find_request(params.get("digests"), params.has("after") ? params.get("after") : std::string_view{},
                                        params.has("sizes") ? params.get("sizes") : std::string_view{},
                                        params.has("rehash") ? params.get("rehash") : std::string_view{});
        if (!request) {
            const auto answer = imprint::find_invalid(request.error());
            return finish_answer(ctx, answer, imprint::to_string(request.error()));
        }
        std::shared_ptr<imprint::ImprintDb> db;
        std::shared_ptr<imprint::LookupQueue> lookups;
        std::shared_ptr<imprint::LossCell> losses;
        {
            std::lock_guard lock(mu_);
            db = db_;
            losses = loss_cell_;
            if (lookups_)
                lookups = lookups_->queue();
        }
        if (!db || !lookups)
            return finish_answer(ctx, imprint::find_failed("store_unavailable"), "store_unavailable");
        const auto store_dirs = store_dirs_of(*db);
        if (!store_dirs)
            return finish_answer(ctx, imprint::find_failed("store_dir_unnamed"), "store_dir_unnamed");
        imprint::LookupOps ops;
        ops.now = [] { return std::chrono::steady_clock::now(); };
        ops.read = [&](const imprint::AnswerRead& read) {
            const auto lost = losses->get(); // read before the store, so a row stored meanwhile only keeps the mark
            auto read_back = db->answer_snapshot(request->digests, read);
            if (read_back)
                imprint::show_unrecorded_loss(*read_back, lost);
            return read_back;
        };
        ops.post = [&](std::vector<int64_t> sizes, std::vector<imprint::RehashRow> rows,
                       std::vector<imprint::Sha256Digest> digests)
            -> std::expected<std::uint64_t, imprint::PostRefusal> {
            const auto ticket = lookups->post(std::move(sizes), std::move(rows), std::move(digests));
            if (!ticket)
                return std::unexpected(ticket.error());
            imprint::PostedTicket held{*lookups, *ticket}; // anything thrown before the wait takes the ticket away
            {
                std::lock_guard lock(mu_);
                if (worker_)
                    worker_->wake();
            }
            return held.hand_on();
        };
        ops.wait = [&](std::uint64_t ticket, std::chrono::steady_clock::time_point deadline) {
            return lookups->wait(ticket, deadline);
        };
        const auto looked = imprint::run_lookup(*request, ops);
        const auto& snapshot = looked.snapshot;
        std::optional<imprint::ExclusionPolicy> policy;
        if (snapshot)
            policy.emplace(snapshot->settings.excluded_dirs, *store_dirs, imprint::fold_for(imprint::kHostOs));
        const auto answer = imprint::answer_find(
            *request, snapshot, [&policy](const std::string& path) { return policy && policy->reason_for(path); },
            request->rehash ? &looked.rehash : nullptr);
        return finish_answer(ctx, answer, "store_unavailable");
    }

    /// `status`: what the store holds about the index itself, answered in place. It starts no walk.
    int do_status(yuzu::CommandContext& ctx) {
        std::shared_ptr<imprint::ImprintDb> db;
        std::shared_ptr<imprint::StepFlags> steps;
        std::shared_ptr<NoteCell> note;
        std::shared_ptr<imprint::TagKeyCell> key_cell;
        std::shared_ptr<imprint::LossCell> losses;
        {
            std::lock_guard lock(mu_);
            db = db_;
            steps = steps_;
            note = note_;
            key_cell = key_cell_;
            losses = loss_cell_;
        }
        if (!db)
            return finish_answer(ctx, imprint::status_failed("store_unavailable"), "store_unavailable");
        const auto lost = losses->get(); // before the store, as in find
        auto snapshot = db->answer_snapshot({}, imprint::AnswerRead{.seen_exclusions = true});
        if (snapshot)
            imprint::show_unrecorded_loss(*snapshot, lost);
        imprint::StatusFacts facts;
        facts.note = note->value.load();
        facts.tag_key_state = key_cell->get();
        if (snapshot) {
            facts.state = db->indexing_state_now(snapshot->settings, free_disk_bytes(db->path(), steps->shutdown_flag()));
            const auto bytes = db->storage_bytes();
            if (bytes.ok) {
                facts.data_bytes = bytes.data_bytes();
                facts.physical_bytes = bytes.physical_bytes();
            }
            if (const auto entries = db->entry_count())
                facts.entries = *entries;
        }
        return finish_answer(ctx, imprint::answer_status(snapshot, facts, imprint::fold_for(imprint::kHostOs)),
                             "store_unavailable");
    }

    /// The cancel flags are agent core's to make: a hash worker can outlive this plugin.
    static std::shared_ptr<imprint::StepFlags> make_steps() {
        return std::make_shared<imprint::StepFlags>(yuzu::agent::win::make_hash_cancel_flag());
    }

    static void report(yuzu::CommandContext& ctx, imprint::ImprintDb& db, const imprint::Settings& s,
                       const imprint::CancelFlag& shutdown) {
        ctx.write_output(std::format("setting|enabled|{}", s.enabled ? "true" : "false"));
        ctx.write_output(std::format("setting|tags_enabled|{}", s.tags_enabled ? "true" : "false"));
        ctx.write_output(std::format("setting|budget_bytes|{}", s.budget_bytes));
        ctx.write_output(std::format("setting|free_disk_floor_bytes|{}", s.free_disk_floor_bytes));
        ctx.write_output(
            std::format("setting|excluded_dirs|{}", imprint::wire_text(s.excluded_dirs)));
        ctx.write_output(std::format(
            "indexing|state|{}",
            imprint::to_string(db.indexing_state_now(s, free_disk_bytes(db.path(), shutdown)))));
        const auto bytes = db.storage_bytes();
        if (bytes.ok) {
            ctx.write_output(std::format("store|data_bytes|{}", bytes.data_bytes()));
            ctx.write_output(std::format("store|physical_bytes|{}", bytes.physical_bytes()));
        } else {
            ctx.write_output("store|data_bytes|unknown");
            ctx.write_output("store|physical_bytes|unknown");
        }
        // The entry count (ADR-3019 D8 item 2): names, the unit coverage rows count. A count that
        // could not be read is `unknown`, never 0.
        const auto entries = db.entry_count();
        ctx.write_output(entries ? std::format("store|entries|{}", *entries)
                                 : std::string{"store|entries|unknown"});
    }

    std::mutex mu_; // guards db_, worker_, steps_ and open_error_ against shutdown racing an action
    std::shared_ptr<imprint::ImprintDb> db_;
    std::shared_ptr<imprint::StepFlags> steps_{make_steps()}; // the steps' cancel flags
    /// Why the latest baseline step could not go on, copied here after each tick (diagnostic only: `status` reads it).
    std::shared_ptr<NoteCell> note_{std::make_shared<NoteCell>()};
    std::shared_ptr<imprint::TagKeyCell> key_cell_{std::make_shared<imprint::TagKeyCell>()}; // the tag key's state, for status
    std::shared_ptr<imprint::LossCell> loss_cell_{std::make_shared<imprint::LossCell>()}; // unstored losses, for answers
    /// The lookups waiting for the worker; one queue to a load, closed when the load ends (its owner goes) and empty
    /// between a stop and the next start.
    std::unique_ptr<imprint::LookupQueueOwner> lookups_{imprint::LookupQueueOwner::open()};
    std::unique_ptr<imprint::MaintenanceWorker> worker_;
    std::string open_error_;
};

YUZU_PLUGIN_EXPORT(ImprintPlugin)
