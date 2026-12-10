#pragma once

/**
 * echo_proc_perf.hpp — top-N per-process resource sampling for the Echo edge
 * warehouse (BRD A2, docs/dex-brd-coverage.md rows 22/27).
 *
 * Rides the same 30 s collect_perf tick as the A1 device sampler (no new
 * thread, no new trigger): one system-wide process snapshot in, the top-N
 * APPLICATIONS by CPU and by working set out, aggregated by image name
 * (12 chrome.exe processes = one "chrome.exe" row with instances=12 — the
 * BRD asks for app-specific consumption, not per-PID noise; per-PID detail
 * is not stored: the process tiers keep per-name counts). Raw rows stay ON-DEVICE
 * (ADR-0004); the hourly tier carries per-app avg/max for trend queries.
 *
 * Windows source — deliberately NOT PDH, NOT WMI: ONE
 * NtQuerySystemInformation(SystemProcessInformation) call returns every
 * process's image name, PID, create time, kernel+user CPU time, and working
 * set, with no per-process handles. CPU% needs two snapshots; the previous
 * one is held in plugin memory keyed by (pid, create_time) so PID reuse never
 * miscounts. Linux source — one /proc/[pid]/stat read per process per tick
 * (comm, utime+stime, rss, starttime, flags; no ptrace, no per-process
 * handles). macOS (proc_pid_rusage) is kPlanned.
 *
 * Kernel-thread marker (`is_kthread`): Linux processes are flagged via the
 * kernel `flags` word (/proc/[pid]/stat field 9, bit 0x00200000 = PF_KTHREAD,
 * <linux/sched.h>) rather than a name pattern — `comm` is attacker/process-
 * settable (prctl(PR_SET_NAME)) and TASK_COMM_LEN-truncated, so a name match
 * is trivially spoofable in either direction. Windows marks pid 4 ("System",
 * the kernel-process analog) the same way. This tier's own top-N sampling and
 * storage NEVER filter on it (kernel threads are deliberately included here —
 * parity with Windows pid 4, see read_proc_counters()); it exists so the
 * separate DAILY app-perf-over-time rollup (agents/core/src/
 * sync_source_app_perf.cpp) can exclude kernel/system noise from the
 * historical "application" view without touching this live tier.
 *
 * Version (DEX app-perf-over-time): the per-app `version` is the BOUNDED,
 * deliberate exception to the handle-free posture. SystemProcessInformation
 * carries the image NAME but not its full path, and a file version lives in
 * the on-disk image — so after top-N selection ONLY (<= 2N apps/tick) we
 * OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) the representative instance,
 * resolve its path, and read the version resource. Per-process failure
 * (ACCESS_DENIED on a protected process, no version resource, PID reuse)
 * isolates to version="" and never aborts the tick; a (pid, create_time)
 * cache resolves each process once at first sighting (the version nearest
 * launch — least disk-staleness, ~zero steady-state handle cost). Off-Windows
 * the resolver is a no-op (version stays "").
 *
 * Privacy: only image NAMES + the on-disk file VERSION are recorded — never
 * command lines (the stronger default; cmdlines can carry secrets) and never
 * the image PATH (it can carry a user profile dir). The operator's Echo
 * redaction patterns are additionally applied to the name, so a process an
 * operator redacted from the event trail never appears here either. The
 * whole source sits behind its own `procperf_enabled` toggle
 * (per-app visibility can be disabled while device-level sampling stays on).
 *
 * The derivation + top-N selection is PURE (derive_proc_samples), as is the
 * shared version normalization (yuzu::util::format_file_version /
 * normalize_ffi_version in <yuzu/version_string.hpp>) — both unit-tested on
 * every host; read_proc_counters() and resolve_proc_versions() are the impure
 * Windows shells.
 */

#include <proc_perf.hpp> // the shared types, parser, sanitiser and derivation

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace yuzu::shared {
struct SysProcRow; // process_detail_win.hpp; this header stays windows.h-free
}

namespace yuzu::echo {

using yuzu::shared::proc_perf::kLinuxCommWidth;
using yuzu::shared::proc_perf::kProcTopN;
using yuzu::shared::proc_perf::parse_linux_pid_stat;
using yuzu::shared::proc_perf::proc_identity;
using yuzu::shared::proc_perf::ProcCounter;
using yuzu::shared::proc_perf::ProcPerfSample;
using yuzu::shared::proc_perf::ProcSnapshot;

/// PURE: the shared per-app top-N derivation (proc_perf.hpp) with Echo's
/// redaction rule, should_redact.
std::vector<ProcPerfSample> derive_proc_samples(const ProcSnapshot& prev,
                                                const ProcSnapshot& cur,
                                                const std::vector<std::string>& redaction);

/// PURE: one Windows snapshot entry as a counter; `utf8_name` is the entry's image name. pid 4 is
/// the kernel ("System" when it carries no name) and is marked is_kthread.
ProcCounter counter_from_sysproc(const yuzu::shared::SysProcRow& row, std::string utf8_name);

/// Impure shell: snapshot the current per-process counters. Windows
/// (NtQuerySystemInformation) and Linux (/proc/[pid]/stat walk) are wired;
/// valid=false on macOS until its collector lands (registry: kPlanned).
ProcSnapshot read_proc_counters();

// Version formatting/normalization is shared with the crash-side extractor and
// the server projection — see <yuzu/version_string.hpp> (format_file_version /
// normalize_ffi_version / canon_version), so all three producers of the
// (name, version) identity emit byte-identical canonical strings.

/// Impure shell: annotate each sample's `version` from its representative
/// process (Windows OpenProcess + file-version resource read). `cache` maps a
/// (pid, create_time) identity → version so a process resolves once while it
/// stays in the top-N; the cache is rewritten to this tick's live set on each
/// call (bounded to <= 2N entries). Per-process failure isolates to
/// version="". No-op off Windows (versions stay "").
void resolve_proc_versions(std::vector<ProcPerfSample>& samples,
                           std::unordered_map<std::uint64_t, std::string>& cache);

} // namespace yuzu::echo
