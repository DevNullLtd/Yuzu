#pragma once

/**
 * proc_perf.hpp -- the pure part of the per-process resource sampling: the counter and sample types,
 * the Linux /proc/<pid>/stat parser, the comm sanitiser and the per-application top-N derivation.
 * Echo's procperf source is described in echo_proc_perf.hpp; this header holds no I/O and includes
 * no plugin header.
 */

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace yuzu::shared::proc_perf {

/// One process's raw counters at an instant. `cpu_100ns` is CUMULATIVE
/// kernel+user time since process start; `ws_bytes` is instantaneous.
/// (pid, create_time_100ns) is the identity key — PID alone is reused.
/// `create_time_100ns` is IDENTITY-ONLY and platform-relative: FILETIME
/// (epoch 1601) on Windows, boot-relative on Linux — nothing interprets the
/// unit; a reused PID gets a different value, which is all it must guarantee.
struct ProcCounter {
    std::uint32_t pid{0};
    std::int64_t create_time_100ns{0};
    std::uint64_t cpu_100ns{0};
    std::uint64_t ws_bytes{0};
    std::string name; ///< image name, UTF-8 (no path, no cmdline)
    /// True for a Linux kernel thread (PF_KTHREAD, stat field 9) or the
    /// Windows "System" process (pid 4). Metadata only — see
    /// echo_proc_perf.hpp's "Kernel-thread marker" note for why this is
    /// flag-derived, not name-matched, and what consumes it.
    bool is_kthread{false};
};

/// One system-wide snapshot.
struct ProcSnapshot {
    bool valid{false};
    std::int64_t ts_epoch{0};
    int ncores{0}; ///< logical processors — the CPU%% denominator
    std::vector<ProcCounter> procs;
};

/// One derived per-APPLICATION sample (aggregated across same-name
/// processes). `cpu_pct` is the app's share of TOTAL machine capacity
/// (all cores — one saturated core on an 8-core box reads 12.5, matching
/// the device sampler's denominator and Task Manager).
struct ProcPerfSample {
    std::string name;
    std::string version; ///< on-disk file version "a.b.c.d"; "" until resolved / off-Windows
    int instances{0};
    double cpu_pct{0.0};
    std::int64_t ws_bytes{0}; ///< summed working set across instances
    /// The largest-working-set instance, used as the representative for version
    /// resolution. create_time guards against PID reuse between snapshot and
    /// resolution. Set by derive_proc_samples; read by resolve_proc_versions.
    std::uint32_t rep_pid{0};
    std::int64_t rep_create_time_100ns{0};
    /// True iff ANY aggregated instance is a kernel thread / Windows System
    /// process (ProcCounter::is_kthread, OR'd across instances — a name
    /// group sharing an exact kernel-thread comm is, in practice, only ever
    /// kernel threads). Recorded into procperf_live/_hourly unfiltered (this
    /// tier keeps kernel threads, see echo_proc_perf.hpp's banner); the daily
    /// app-perf rollup filters on it.
    bool is_kthread{false};
};

/// Top-N size per dimension. The recorded set is the UNION of the top N by
/// CPU and the top N by working set (<= 2N rows per tick) — a memory hog
/// that's CPU-idle stays visible and vice versa.
inline constexpr int kProcTopN = 10;

/// Kernel comm width on Linux (TASK_COMM_LEN − 1): names from the Linux
/// collector are at most this many bytes. derive_proc_samples keys its
/// comm-width redaction fallback to this — a pattern core longer than a comm
/// could otherwise never substring-match, silently defeating an operator's
/// redaction of a long-named app on Linux fleets.
inline constexpr std::size_t kLinuxCommWidth = 15;

namespace detail {

// Saturating delta for cumulative counters (the echo_perf idiom).
inline std::uint64_t delta(std::uint64_t prev, std::uint64_t cur) {
    return cur >= prev ? cur - prev : 0;
}

// PF_KTHREAD ("I am a kernel thread"), <linux/sched.h> — hardcoded rather
// than including the kernel header (userspace has no business pulling that
// in; the bit is stable ABI). Checked against the raw kernel `flags` word
// (proc(5) field 9), never the attacker/process-settable `comm` name — see
// echo_proc_perf.hpp's "Kernel-thread marker" banner note.
inline constexpr std::uint64_t kPfKthreadFlag = 0x00200000;

// Saturating add/multiply — a hostile /proc mount can put 2^64-scale integers
// in a stat field; the products below would wrap (defined, but garbage). We
// saturate to UINT64_MAX so a forged value yields a pinned reading rather than
// a wrapped one (the module's "tolerate untrusted /proc" contract). Physically
// real kernels never approach these bounds.
inline std::uint64_t sat_add(std::uint64_t a, std::uint64_t b) {
    return a > std::numeric_limits<std::uint64_t>::max() - b
               ? std::numeric_limits<std::uint64_t>::max()
               : a + b;
}
inline std::uint64_t sat_mul(std::uint64_t a, std::uint64_t b) {
    return (b != 0 && a > std::numeric_limits<std::uint64_t>::max() / b)
               ? std::numeric_limits<std::uint64_t>::max()
               : a * b;
}

} // namespace detail

/// PURE: the (pid, create_time) identity key — PID alone is reused by the OS.
/// Shared by the CPU-baseline lookup and the version cache so both agree.
inline std::uint64_t proc_identity(std::uint32_t pid, std::int64_t create_time_100ns) {
    // PID in the high 32 bits XOR'd with the FULL 64-bit create_time; a
    // collision needs two procs whose create_time high-dword aligns with a
    // reused PID — astronomically rare, and at worst costs one interval of CPU
    // mis-attribution for one app row.
    return (static_cast<std::uint64_t>(pid) << 32) ^
           static_cast<std::uint64_t>(create_time_100ns);
}

namespace detail {

// (pid, create_time) identity key — PID alone is reused by the OS.
inline std::uint64_t proc_key(const ProcCounter& p) {
    return proc_identity(p.pid, p.create_time_100ns);
}

} // namespace detail

// Canonicalize a raw kernel `comm` for storage AND for redaction-pattern
// matching. Both MUST use the IDENTICAL transform: procperf stores the
// sanitized name, so an operator pattern has to be matched in the same space
// or a name the sanitizer rewrote (`evil|app` → `evil_app`) would silently
// escape a pattern that targets its raw form (`*evil|app*`). Transform:
//   - `\` and `\n` are escaped exactly as the kernel escapes /proc status
//     Name: (preserving the procperf↔process_live name join);
//   - `|`, other control bytes (< 0x20), and DEL (0x7f) become `_` (comm is
//     attacker-settable and would otherwise inject separators into the
//     pipe-delimited sql/export/app_perf wire formats);
//   - a well-formed multi-byte UTF-8 sequence passes through (legitimate
//     non-ASCII app names survive), but an ILL-FORMED byte (a stray/overlong
//     lead byte, a broken continuation, or a sequence truncated by the 15-byte
//     comm cap mid-character) becomes `_`, so the stored name is always valid
//     UTF-8 and can never fail the server's app_perf Postgres text insert.
inline std::string sanitize_comm(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    std::size_t i = 0;
    while (i < raw.size()) {
        const auto c0 = static_cast<unsigned char>(raw[i]);
        if (raw[i] == '\\') {
            out += "\\\\";
            ++i;
        } else if (raw[i] == '\n') {
            out += "\\n";
            ++i;
        } else if (c0 == '|' || c0 < 0x20 || c0 == 0x7f) {
            out += '_';
            ++i;
        } else if (c0 < 0x80) {
            out += static_cast<char>(c0);
            ++i;
        } else {
            // Multi-byte UTF-8. Validate the whole sequence (length from the
            // lead byte, well-formed continuations, no overlong/surrogate/
            // out-of-range codepoint); emit it intact iff valid, else one `_`
            // and resync one byte.
            int len = c0 >= 0xF0 ? 4 : c0 >= 0xE0 ? 3 : c0 >= 0xC0 ? 2 : 0;
            bool ok = len >= 2 && i + static_cast<std::size_t>(len) <= raw.size();
            std::uint32_t cp = ok ? (c0 & (0x7fu >> len)) : 0;
            for (int k = 1; ok && k < len; ++k) {
                const auto cc = static_cast<unsigned char>(raw[i + static_cast<std::size_t>(k)]);
                if ((cc & 0xC0) != 0x80) {
                    ok = false;
                } else {
                    cp = (cp << 6) | (cc & 0x3fu);
                }
            }
            const std::uint32_t min_cp = len == 2 ? 0x80 : len == 3 ? 0x800 : 0x10000;
            if (ok && (cp < min_cp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)))
                ok = false; // overlong, surrogate, or out of range
            if (ok) {
                out.append(raw.substr(i, static_cast<std::size_t>(len)));
                i += static_cast<std::size_t>(len);
            } else {
                out += '_';
                ++i;
            }
        }
    }
    return out;
}

/// PURE: derive the per-app top-N from two snapshots. Empty when either
/// snapshot is invalid, elapsed <= 0, or ncores <= 0. A process absent from
/// `prev` (new, or PID reused — different create_time) contributes 0 CPU
/// this interval (it baselines; its working set still counts). A CPU
/// counter regression saturates to 0, never wraps. Names matching a
/// redaction pattern are skipped entirely: `redact(name, patterns)` is the
/// caller's match rule.
template <typename Redact>
std::vector<ProcPerfSample> derive_proc_samples(const ProcSnapshot& prev, const ProcSnapshot& cur,
                                                const std::vector<std::string>& redaction,
                                                Redact redact) {
    std::vector<ProcPerfSample> out;
    if (!prev.valid || !cur.valid || cur.ncores <= 0)
        return out;
    const std::int64_t elapsed = cur.ts_epoch - prev.ts_epoch;
    if (elapsed <= 0)
        return out;

    // prev lookup by identity key. create_time must MATCH — a reused PID with
    // a different create_time finds no baseline and contributes 0 CPU this
    // interval rather than a garbage delta.
    std::unordered_map<std::uint64_t, std::uint64_t> prev_cpu;
    prev_cpu.reserve(prev.procs.size());
    for (const auto& p : prev.procs)
        prev_cpu[detail::proc_key(p)] = p.cpu_100ns;

    // Build the redaction match set in the SANITIZED comm space. procperf
    // stores each name via sanitize_comm, so a pattern must be matched against
    // that same transform or a name the sanitizer rewrote (`evil|app` →
    // `evil_app`) would escape a pattern that targets its raw form. `*` passes
    // through sanitize_comm unchanged, so should_redact's star-stripping still
    // works on the sanitized pattern.
    //
    // BEST-EFFORT on the 15-byte comm (TASK_COMM_LEN). The kernel truncates the
    // name to 15 raw bytes, so a pattern whose sensitive substring is not a
    // ≤15-byte prefix-aligned slice of comm cannot match — the bytes are gone.
    // As a partial mitigation, any core LONGER than the comm width also matches
    // by its comm-width prefix (only ever ADDS redaction — the privacy-safe
    // direction; it can also over-suppress an unrelated same-prefix app). This
    // does NOT make redaction complete on Linux; see docs/user-manual/echo.md.
    std::vector<std::string> match_patterns;   // sanitized, full cores
    std::vector<std::string> comm_fallback;    // sanitized, comm-width prefixes
    match_patterns.reserve(redaction.size());
    for (const auto& pat : redaction) {
        std::string s = sanitize_comm(pat);
        std::string_view core = s;
        while (!core.empty() && core.front() == '*')
            core.remove_prefix(1);
        while (!core.empty() && core.back() == '*')
            core.remove_suffix(1);
        if (core.empty())
            continue;
        if (core.size() > kLinuxCommWidth)
            comm_fallback.emplace_back(core.substr(0, kLinuxCommWidth));
        match_patterns.push_back(std::move(s));
    }

    // Aggregate by image name (app-level, the BRD row-22 unit). `rep_*` track
    // the largest-working-set instance — the representative whose on-disk image
    // version stands in for the app this tick (resolved later, off the lock).
    struct Agg {
        int instances{0};
        std::uint64_t cpu_delta{0};
        std::uint64_t ws{0};
        std::uint32_t rep_pid{0};
        std::int64_t rep_create_time{0};
        std::uint64_t rep_ws{0};
        bool is_kthread{false}; // OR'd across instances — see ProcPerfSample::is_kthread
    };
    std::unordered_map<std::string, Agg> by_name;
    for (const auto& p : cur.procs) {
        if (p.name.empty())
            continue; // Idle / unnameable kernel entries — never a row
        // p.name is already sanitized; match_patterns/comm_fallback are in the
        // same space, so a name the sanitizer rewrote cannot dodge a
        // pattern that targets its raw form.
        if (!match_patterns.empty() &&
            (redact(p.name, match_patterns) ||
             (!comm_fallback.empty() && redact(p.name, comm_fallback))))
            continue; // operator-redacted apps never appear in the warehouse
        auto& a = by_name[p.name];
        ++a.instances;
        a.ws += p.ws_bytes;
        a.is_kthread = a.is_kthread || p.is_kthread;
        if (auto it = prev_cpu.find(detail::proc_key(p)); it != prev_cpu.end())
            a.cpu_delta += detail::delta(it->second, p.cpu_100ns);
        if (a.rep_pid == 0 || p.ws_bytes > a.rep_ws) {
            a.rep_ws = p.ws_bytes;
            a.rep_pid = p.pid;
            a.rep_create_time = p.create_time_100ns;
        }
    }
    if (by_name.empty())
        return out;

    // Total machine capacity over the interval, in 100 ns units.
    const double capacity = static_cast<double>(elapsed) * 1.0e7 * cur.ncores;
    std::vector<ProcPerfSample> all;
    all.reserve(by_name.size());
    for (auto& [name, a] : by_name) {
        ProcPerfSample s;
        s.name = name;
        s.instances = a.instances;
        s.cpu_pct = std::clamp(static_cast<double>(a.cpu_delta) * 100.0 / capacity, 0.0, 100.0);
        s.ws_bytes = static_cast<std::int64_t>(a.ws);
        s.rep_pid = a.rep_pid;
        s.rep_create_time_100ns = a.rep_create_time;
        s.is_kthread = a.is_kthread;
        all.push_back(std::move(s));
    }

    // Union of top-N by CPU and top-N by working set.
    const auto n = static_cast<std::size_t>(kProcTopN);
    std::vector<std::size_t> idx(all.size());
    for (std::size_t i = 0; i < idx.size(); ++i)
        idx[i] = i;
    std::unordered_set<std::size_t> chosen;
    auto take_top = [&](auto cmp) {
        std::sort(idx.begin(), idx.end(), cmp);
        for (std::size_t i = 0; i < (std::min)(n, idx.size()); ++i)
            chosen.insert(idx[i]);
    };
    take_top([&](std::size_t a, std::size_t b) { return all[a].cpu_pct > all[b].cpu_pct; });
    take_top([&](std::size_t a, std::size_t b) { return all[a].ws_bytes > all[b].ws_bytes; });

    out.reserve(chosen.size());
    for (std::size_t i : chosen)
        out.push_back(std::move(all[i]));
    // Stable presentation order: CPU-heaviest first.
    std::sort(out.begin(), out.end(),
              [](const ProcPerfSample& a, const ProcPerfSample& b) {
                  return a.cpu_pct != b.cpu_pct ? a.cpu_pct > b.cpu_pct
                                                : a.ws_bytes > b.ws_bytes;
              });
    return out;
}

/// Every field of one /proc/[pid]/stat payload that a process row needs. A token that does not
/// parse leaves its member empty; the other members are still read.
struct LinuxPidStat {
    std::string name; ///< comm, through sanitize_comm
    std::optional<char> state;
    std::optional<std::uint32_t> ppid, session, tty_nr, num_threads;
    std::optional<std::uint64_t> flags, utime, stime, starttime;
    std::optional<std::int64_t> rss_pages;
};

namespace detail {

// Exception-free full-consumption parse (the dex_linux_proc rule — malformed content must never
// unwind out of a caller's tick, and a corrupt token is never half-accepted).
template <typename T> std::optional<T> parse_number(std::string_view t) {
    T v = 0;
    const auto [p, ec] = std::from_chars(t.data(), t.data() + t.size(), v);
    return (ec == std::errc{} && p == t.data() + t.size()) ? std::optional{v} : std::nullopt;
}

} // namespace detail

/// PURE: split one /proc/[pid]/stat payload into the fields above. comm is taken between the first
/// '(' and the LAST ')' of the whole content (comm may contain spaces, parens and newlines).
/// nullopt only when a paren is missing or fewer than 22 tokens follow the last ')'.
inline std::optional<LinuxPidStat> parse_linux_pid_stat_fields(std::string_view stat_content) {
    // comm sits between the first '(' and the LAST ')' — it may itself contain
    // spaces and parens (prctl(PR_SET_NAME)), so the last-')' rule is the only
    // correct parse and the content must never be line-split first.
    const auto open = stat_content.find('(');
    const auto close = stat_content.rfind(')');
    if (open == std::string_view::npos || close == std::string_view::npos || close <= open)
        return std::nullopt;

    // Tokens after the ')' are stat fields 3+, so 0-indexed: field N → N−3.
    //   state=0  ppid=1  session=3  tty_nr=4  flags=6  utime=11  stime=12
    //   num_threads=17  starttime=19  rss=21
    //   (proc(5), fields 3/4/6/7/9/14/15/20/22/24)
    constexpr std::size_t kState = 0, kPpid = 1, kSession = 3, kTty = 4, kFlags = 6, kUtime = 11,
                          kStime = 12, kThreads = 17, kStartTime = 19, kRss = 21;
    constexpr std::size_t kNeed = kRss + 1;
    const auto is_field_ws = [](char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    };
    std::string_view rest = stat_content.substr(close + 1);
    std::string_view tok[kNeed];
    std::size_t count = 0, i = 0;
    while (i < rest.size() && count < kNeed) {
        while (i < rest.size() && is_field_ws(rest[i]))
            ++i;
        const std::size_t start = i;
        while (i < rest.size() && !is_field_ws(rest[i]))
            ++i;
        if (i > start)
            tok[count++] = rest.substr(start, i - start);
    }
    if (count < kNeed)
        return std::nullopt;

    LinuxPidStat s;
    // comm is attacker-settable RAW bytes (prctl(PR_SET_NAME)); sanitize_comm
    // neutralizes wire-format separators, escapes '\'/'\n' for the
    // process_live name join, and scrubs ill-formed UTF-8. derive_proc_samples
    // matches operator redaction patterns in this SAME sanitized space.
    s.name = sanitize_comm(stat_content.substr(open + 1, close - open - 1));
    if (tok[kState].size() == 1)
        s.state = tok[kState].front();
    s.ppid = detail::parse_number<std::uint32_t>(tok[kPpid]);
    s.session = detail::parse_number<std::uint32_t>(tok[kSession]);
    s.tty_nr = detail::parse_number<std::uint32_t>(tok[kTty]);
    s.flags = detail::parse_number<std::uint64_t>(tok[kFlags]);
    s.utime = detail::parse_number<std::uint64_t>(tok[kUtime]);
    s.stime = detail::parse_number<std::uint64_t>(tok[kStime]);
    s.num_threads = detail::parse_number<std::uint32_t>(tok[kThreads]);
    s.starttime = detail::parse_number<std::uint64_t>(tok[kStartTime]);
    // rss is signed in the kernel's format string.
    s.rss_pages = detail::parse_number<std::int64_t>(tok[kRss]);
    return s;
}

/// PURE: parse one /proc/[pid]/stat payload into a ProcCounter. clk_tck
/// (sysconf(_SC_CLK_TCK)) and page_size (sysconf(_SC_PAGESIZE)) are injected
/// so the field handling is deterministic and unit-tested on every host.
/// comm is taken between the first '(' and the LAST ')' of the whole content
/// (comm may contain spaces and parens; never line-split first) — the
/// kernel's 15-char comm. The stored name is SANITIZED: '\' and '\n' are
/// escaped exactly as the kernel escapes /proc/[pid]/status Name: (which the
/// Linux process source records), so procperf rows join process tier rows by
/// name; every other control byte and '|' becomes '_' (comm is
/// attacker-settable raw bytes via prctl(PR_SET_NAME) — a '|' would inject
/// separators into the pipe-delimited sql/export/app_perf wire formats).
/// cpu_100ns = (utime+stime)·1e7/clk_tck; ws_bytes = rss·page_size;
/// create_time_100ns = starttime·1e7/clk_tck (boot-relative, identity-only).
/// is_kthread = (flags & PF_KTHREAD) != 0, from the field-9 kernel flags word
/// (proc(5)) — see echo_proc_perf.hpp's "Kernel-thread marker" note.
/// nullopt on malformed content or non-positive clk_tck/page_size.
inline std::optional<ProcCounter> parse_linux_pid_stat(std::uint32_t pid,
                                                       std::string_view stat_content,
                                                       long clk_tck, long page_size) {
    if (clk_tck <= 0 || page_size <= 0)
        return std::nullopt;

    // A corrupt token among the five this counter reads rejects the row rather than being
    // half-accepted.
    const auto s = parse_linux_pid_stat_fields(stat_content);
    if (!s || !s->flags || !s->utime || !s->stime || !s->starttime || !s->rss_pages)
        return std::nullopt;

    ProcCounter p;
    p.pid = pid;
    p.name = s->name;
    // Flag-derived, not name-derived — see echo_proc_perf.hpp's "Kernel-thread
    // marker" note on why a name pattern is trivially spoofable in either
    // direction (prctl(PR_SET_NAME)) and this bit is not.
    p.is_kthread = (*s->flags & detail::kPfKthreadFlag) != 0;
    // Ticks → 100 ns: ×1e7/clk_tck, multiply first (a real kernel needs ~570
    // CPU-years of jiffies to overflow; a forged /proc value is caught by the
    // saturating multiply). Keeps derive_proc_samples' capacity denominator
    // (elapsed·1e7·ncores) working unchanged.
    const auto clk = static_cast<std::uint64_t>(clk_tck);
    p.cpu_100ns = detail::sat_mul(detail::sat_add(*s->utime, *s->stime), 10'000'000u) / clk;
    p.create_time_100ns =
        static_cast<std::int64_t>(detail::sat_mul(*s->starttime, 10'000'000u) / clk);
    p.ws_bytes = *s->rss_pages > 0
                     ? detail::sat_mul(static_cast<std::uint64_t>(*s->rss_pages),
                                       static_cast<std::uint64_t>(page_size))
                     : 0;
    return p;
}

} // namespace yuzu::shared::proc_perf
