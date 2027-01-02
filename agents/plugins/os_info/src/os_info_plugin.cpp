/**
 * os_info_plugin.cpp — OS information plugin for Yuzu
 *
 * Actions:
 *   "os_name"            — Returns the full OS product name.
 *   "os_version"         — Returns the OS version string.
 *   "os_build"           — Returns the OS build identifier.
 *   "os_arch"            — Returns the CPU architecture.
 *   "uptime"             — Returns system uptime in seconds and human-readable form.
 *   "os_display_version" — Returns the release name the vendor shows (24.04, 14.5, 23H2).
 *   "timezone"           — Returns the operating system's own time zone name.
 *   "last_boot"          — Returns the last boot as unix seconds.
 *   "install_date"       — Returns the install date as unix seconds.
 *   "support_end"        — Returns the support-end date the OS itself declares (Linux only).
 *
 * Output is pipe-delimited, one field per line via write_output():
 *   key|value
 * The four fact actions before support_end answer exactly one row and a typed result status. On Windows os_name and
 * os_build keep their fallback row for a registry value that failed and set a constrained status.
 */

#include "os_info_parsers.hpp"

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/plugin.hpp>

#include <inventory_status_row.hpp> // format_status_row: the typed unsupported row

#include <cstdint>
#include <cstring>
#include <ctime>
#include <format>
#include <optional>
#include <string>
#include <string_view>

#if defined(__linux__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#endif

#if defined(__linux__) || defined(__APPLE__)
#include <cerrno>
#include <climits>
#include <fstream>
#include <posix_secure_read.hpp> // yuzu::shared::read_file: byte-capped, non-blocking open
#endif

#if defined(__APPLE__)
#include "os_info_macos.hpp"
#include <sstream>
#include <sys/sysctl.h>
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace {

// ── helpers ─────────────────────────────────────────────────────────────────

#if defined(__APPLE__)
// Read a string sysctl (kern.osproductversion / kern.osversion). Empty on
// failure or absence -- both verified byte-identical to their `sw_vers`
// counterparts on this host (kern.osproductversion == `sw_vers
// -productVersion`; kern.osversion == `sw_vers -buildVersion`), but there is
// no equivalent sysctl for the product NAME, so that field never calls this.
std::string mac_sysctl_string(const char* name) {
    char buf[256]{};
    size_t len = sizeof(buf);
    if (sysctlbyname(name, buf, &len, nullptr, 0) != 0)
        return {};
    return std::string(buf);
}

// SystemVersion.plist is the one source that carries the product name; read
// it once per action call (empty on failure -- missing file, permissions).
std::string mac_read_system_version_plist() {
    std::ifstream f("/System/Library/CoreServices/SystemVersion.plist", std::ios::binary);
    if (!f)
        return {};
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// Fallback chain per field: plist -> sysctlbyname (when a sysctl exists for
// this field; nullptr skips straight to the literal) -> literal fallback.
// Never empty -- always resolves to something reportable.
std::string mac_version_field(std::string_view plist, std::string_view plist_key,
                              const char* sysctl_name, std::string_view literal_fallback) {
    if (!plist.empty()) {
        if (auto v = yuzu::os_info::parse_system_version_plist(plist, plist_key);
            v && !v->empty())
            return *v;
    }
    if (sysctl_name != nullptr) {
        auto sysctl_v = mac_sysctl_string(sysctl_name);
        if (!sysctl_v.empty())
            return sysctl_v;
    }
    return std::string(literal_fallback);
}

// Unix seconds of the last boot (sysctl KERN_BOOTTIME), shared by uptime and last_boot.
std::optional<long long> mac_boot_time() {
    struct timeval boottime{};
    size_t len = sizeof(boottime);
    int mib[2] = {CTL_KERN, KERN_BOOTTIME};
    if (sysctl(mib, 2, &boottime, &len, nullptr, 0) != 0)
        return std::nullopt;
    return static_cast<long long>(boottime.tv_sec);
}
#endif

#ifdef _WIN32
// RtlGetVersion signature — avoids manifest-dependent version lies from
// GetVersionEx. Loaded dynamically from ntdll.
using RtlGetVersionFn = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);

bool get_rtl_version(RTL_OSVERSIONINFOW& vi) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll)
        return false;
    auto fn = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion"));
    if (!fn)
        return false;
    vi.dwOSVersionInfoSize = sizeof(vi);
    return fn(&vi) == 0; // STATUS_SUCCESS
}

constexpr const char* kWinNtCurrentVersion = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";

// One bounded registry read (agent-core). False, with the bounded failure forwarded as the
// result status, when the call did not complete.
bool read_registry(yuzu::CommandContext& ctx, const yuzu::agent::win::RegRequest& request,
                   yuzu::agent::win::RegRead& out) {
    out = yuzu::agent::win::read_hklm_values(request, yuzu::agent::win::kRegistryReadDeadline);
    return !yuzu::agent::forward_bounded_failure(ctx, out.status, "os_info:registry");
}

bool read_current_version(yuzu::CommandContext& ctx, yuzu::os_info::WinCurrentVersion& out) {
    yuzu::agent::win::RegRequest request;
    request.hklm_subkey = kWinNtCurrentVersion;
    request.value_names = {"ProductName", "CurrentBuildNumber", "UBR",
                           "DisplayVersion", "ReleaseId", "InstallDate"};
    yuzu::agent::win::RegRead read;
    if (!read_registry(ctx, request, read))
        return false;
    out = yuzu::os_info::parse_current_version(read);
    return true;
}
#endif

std::string format_uptime(long long total_seconds) {
    long long days = total_seconds / 86400;
    long long hours = (total_seconds % 86400) / 3600;
    long long minutes = (total_seconds % 3600) / 60;
    return std::format("{}d {}h {}m", days, hours, minutes);
}

#ifdef __linux__
// The token a failed byte-capped read carries: `errno_<n>`. A read over its cap is EFBIG and a
// target that is not a regular file is EINVAL, so no value is ever guessed from a partial read.
std::string read_failure_cause(const yuzu::shared::FileRead& r) {
    int code = r.err;
    if (r.error == yuzu::shared::ReadError::oversized)
        code = EFBIG;
    else if (r.error != yuzu::shared::ReadError::io)
        code = EINVAL;
    return "errno_" + std::to_string(code);
}
#endif

#if defined(__linux__) || defined(__APPLE__)
// The target of the /etc/localtime link, or the errno that stopped the read. The link text is
// the whole answer, so a target that fills the buffer is a failure, never a cut name.
struct LocaltimeLink {
    std::string target;
    int err = 0;
};

LocaltimeLink read_localtime_link() {
    char buf[PATH_MAX];
    const ssize_t n = ::readlink("/etc/localtime", buf, sizeof(buf));
    if (n < 0)
        return {{}, errno};
    if (static_cast<std::size_t>(n) == sizeof(buf))
        return {{}, ENAMETOOLONG};
    return {std::string(buf, static_cast<std::size_t>(n)), 0};
}
#endif

#ifdef __linux__
constexpr std::size_t kOsReleaseCap = 64 * 1024;

yuzu::shared::FileRead read_os_release() {
    return yuzu::os_info::read_os_release_file(
        [](const char* path) {
            return yuzu::shared::read_file(path, kOsReleaseCap, yuzu::shared::Leaf::follow);
        },
        [](const yuzu::shared::FileRead& r) {
            return r.error == yuzu::shared::ReadError::io && r.err == ENOENT;
        });
}

std::string read_os_release_field(const char* field) {
    const auto r = read_os_release();
    return r.ok() ? yuzu::os_info::os_release_field(r.data, field) : std::string{};
}
#endif

// The OS leg named in a constrained status token (`<leg>:os_info:<fact>:<cause>`).
#if defined(_WIN32)
constexpr std::string_view kOsLeg = "windows";
#elif defined(__APPLE__)
constexpr std::string_view kOsLeg = "macos";
#else
constexpr std::string_view kOsLeg = "linux";
#endif

void set_constrained(yuzu::CommandContext& ctx, std::string_view fact, std::string_view cause) {
    ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                          yuzu::os_info::fact_token(kOsLeg, fact, cause));
}

void set_fact_status(yuzu::CommandContext& ctx, std::string_view fact,
                     const yuzu::os_info::Fact& f) {
    if (f.cause.empty())
        ctx.set_result_status(YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL);
    else
        set_constrained(ctx, fact, f.cause);
}

// A fact action's answer: exactly one key|value row (`-` for no value), then the typed status.
void emit_fact(yuzu::CommandContext& ctx, std::string_view fact, const yuzu::os_info::Fact& f) {
    ctx.write_output(yuzu::os_info::fact_row(fact, f.value));
    set_fact_status(ctx, fact, f);
}

// ── os_name action ──────────────────────────────────────────────────────────

int do_os_name(yuzu::CommandContext& ctx) {
#ifdef __linux__
    auto name = read_os_release_field("PRETTY_NAME");
    if (name.empty())
        name = "Linux";
    ctx.write_output(std::format("os_name|{}", name));

#elif defined(__APPLE__)
    auto plist = mac_read_system_version_plist();
    auto product = mac_version_field(plist, "ProductName", nullptr, "macOS");
    auto version = mac_version_field(plist, "ProductVersion", "kern.osproductversion", "unknown");
    ctx.write_output(std::format("os_name|{} {}", product, version));

#elif defined(_WIN32)
    yuzu::os_info::WinCurrentVersion v;
    if (!read_current_version(ctx, v))
        return 1;
    ctx.write_output(std::format("os_name|{}", yuzu::os_info::windows_os_name(v)));
    // A failed value still writes its fallback row; the status says the row is a fallback.
    if (const auto cause = yuzu::os_info::windows_os_name_cause(v); !cause.empty())
        set_constrained(ctx, "os_name", cause);

#else
    ctx.write_output("os_name|unknown");
#endif
    return 0;
}

// ── os_version action ───────────────────────────────────────────────────────

int do_os_version(yuzu::CommandContext& ctx) {
#if defined(__linux__) || defined(__APPLE__)
    struct utsname uts{};
    if (uname(&uts) == 0) {
        ctx.write_output(std::format("os_version|{}", uts.release));
    } else {
        ctx.write_output("os_version|unknown");
    }

#elif defined(_WIN32)
    RTL_OSVERSIONINFOW vi{};
    if (get_rtl_version(vi)) {
        ctx.write_output(std::format("os_version|{}.{}.{}", vi.dwMajorVersion, vi.dwMinorVersion,
                                     vi.dwBuildNumber));
    } else {
        ctx.write_output("os_version|unknown");
    }

#else
    ctx.write_output("os_version|unknown");
#endif

#ifdef __APPLE__
    // Also provide the user-facing product version
    auto plist = mac_read_system_version_plist();
    auto product_ver = mac_version_field(plist, "ProductVersion", "kern.osproductversion", "unknown");
    ctx.write_output(std::format("os_product_version|{}", product_ver));
#endif
    return 0;
}

// ── os_build action ─────────────────────────────────────────────────────────

int do_os_build(yuzu::CommandContext& ctx) {
#ifdef __linux__
    std::ifstream proc_ver("/proc/version");
    if (proc_ver) {
        std::string line;
        std::getline(proc_ver, line);
        // First token is typically "Linux"
        // We want the full build string, but extract the version token
        // (third whitespace-delimited field, e.g. "6.5.0-44-generic")
        std::string token;
        int field = 0;
        for (auto ch : line) {
            if (ch == ' ') {
                ++field;
                if (field == 3)
                    break;
                token.clear();
            } else {
                token += ch;
            }
        }
        ctx.write_output(std::format("os_build|{}", token.empty() ? line : token));
    } else {
        ctx.write_output("os_build|unknown");
    }

#elif defined(__APPLE__)
    auto plist = mac_read_system_version_plist();
    auto build = mac_version_field(plist, "ProductBuildVersion", "kern.osversion", "unknown");
    ctx.write_output(std::format("os_build|{}", build));

#elif defined(_WIN32)
    yuzu::os_info::WinCurrentVersion v;
    if (!read_current_version(ctx, v))
        return 1;
    ctx.write_output(std::format("os_build|{}", yuzu::os_info::windows_os_build(v)));
    if (const auto cause = yuzu::os_info::windows_os_build_cause(v); !cause.empty())
        set_constrained(ctx, "os_build", cause);

#else
    ctx.write_output("os_build|unknown");
#endif
    return 0;
}

// ── os_arch action ──────────────────────────────────────────────────────────

int do_os_arch(yuzu::CommandContext& ctx) {
#if defined(__linux__) || defined(__APPLE__)
    struct utsname uts{};
    if (uname(&uts) == 0) {
        ctx.write_output(std::format("os_arch|{}", uts.machine));
    } else {
        ctx.write_output("os_arch|unknown");
    }

#elif defined(_WIN32)
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    const char* arch = "unknown";
    switch (si.wProcessorArchitecture) {
    case PROCESSOR_ARCHITECTURE_AMD64:
        arch = "x86_64";
        break;
    case PROCESSOR_ARCHITECTURE_ARM64:
        arch = "aarch64";
        break;
    case PROCESSOR_ARCHITECTURE_INTEL:
        arch = "x86";
        break;
    case PROCESSOR_ARCHITECTURE_ARM:
        arch = "arm";
        break;
    }
    ctx.write_output(std::format("os_arch|{}", arch));

#else
    ctx.write_output("os_arch|unknown");
#endif
    return 0;
}

// ── uptime action ───────────────────────────────────────────────────────────

int do_uptime(yuzu::CommandContext& ctx) {
    long long seconds = -1;

#ifdef __linux__
    std::ifstream proc_uptime("/proc/uptime");
    if (proc_uptime) {
        double up = 0.0;
        proc_uptime >> up;
        seconds = static_cast<long long>(up);
    }

#elif defined(__APPLE__)
    if (const auto boot = mac_boot_time())
        seconds = static_cast<long long>(std::time(nullptr)) - *boot;

#elif defined(_WIN32)
    seconds = static_cast<long long>(GetTickCount64() / 1000);
#endif

    if (seconds >= 0) {
        ctx.write_output(std::format("uptime_seconds|{}", seconds));
        ctx.write_output(std::format("uptime_display|{}", format_uptime(seconds)));
    } else {
        ctx.write_output("uptime_seconds|unknown");
        ctx.write_output("uptime_display|unknown");
    }
    return 0;
}

// ── os_display_version action ───────────────────────────────────────────────
// The release name the vendor shows (24.04, 14.5, 23H2). An OS that defines none answers `-`.

int do_os_display_version(yuzu::CommandContext& ctx) {
    yuzu::os_info::Fact f;
#ifdef __linux__
    const auto r = read_os_release();
    if (r.ok())
        f.value = yuzu::os_info::os_release_field(r.data, "VERSION_ID");
    else if (!(r.error == yuzu::shared::ReadError::io && r.err == ENOENT))
        f.cause = read_failure_cause(r);

#elif defined(__APPLE__)
    f.value = mac_version_field(mac_read_system_version_plist(), "ProductVersion",
                                "kern.osproductversion", "");
    if (f.value.empty())
        f.cause = "bad_value";

#elif defined(_WIN32)
    yuzu::os_info::WinCurrentVersion v;
    if (!read_current_version(ctx, v)) {
        ctx.write_output(yuzu::os_info::fact_row("os_display_version", ""));
        return 0;
    }
    f = yuzu::os_info::windows_display_version(v);
#endif
    emit_fact(ctx, "os_display_version", f);
    return 0;
}

// ── support_end action ──────────────────────────────────────────────────────
// The end-of-support date the OS itself declares (os-release SUPPORT_END), with the ID and
// VERSION_ID it applies to. Windows and macOS declare no such date.

int do_support_end(yuzu::CommandContext& ctx) {
#ifdef __linux__
    yuzu::os_info::SupportEndFacts f;
    const auto r = read_os_release();
    if (r.ok())
        f = yuzu::os_info::support_end_facts(r.data);
    else if (!(r.error == yuzu::shared::ReadError::io && r.err == ENOENT))
        f.support_end.cause = read_failure_cause(r);
    for (const auto& row : yuzu::os_info::support_end_rows(f))
        ctx.write_output(row);
    set_fact_status(ctx, "support_end", f.support_end);
#else
    const auto token = yuzu::os_info::fact_token(kOsLeg, "support_end", "unsupported");
    ctx.write_output(yuzu::shared::format_status_row(
        "support_end", yuzu::shared::StatusLevel::unsupported, token));
    ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_PARTIAL, token);
#endif
    return 0;
}

// ── timezone action ─────────────────────────────────────────────────────────
// The operating system's own zone name (Europe/London on Linux and macOS, GMT Standard Time on
// Windows), never an offset or an abbreviation: those change at a clock change on an unchanged host.

#ifdef __linux__
constexpr std::size_t kEtcTimezoneCap = 4 * 1024;

// /etc/localtime is a link into the zoneinfo tree. Absent, it is UTC (localtime(5)); a regular
// file is not a name, so /etc/timezone is the other source.
yuzu::os_info::Fact linux_time_zone() {
    const auto link = read_localtime_link();
    if (link.err == 0) {
        return yuzu::os_info::zone_fact(yuzu::os_info::zone_from_localtime_target(link.target));
    }
    if (link.err == ENOENT)
        return {"UTC", {}};
    if (link.err != EINVAL)
        return {{}, "errno_" + std::to_string(link.err)};
    const auto r = yuzu::shared::read_file("/etc/timezone", kEtcTimezoneCap, yuzu::shared::Leaf::follow);
    if (!r.ok())
        return {{}, r.error == yuzu::shared::ReadError::io && r.err == ENOENT ? "no_zone_name"
                                                                               : read_failure_cause(r)};
    return yuzu::os_info::zone_fact(yuzu::os_info::zone_from_etc_timezone(r.data));
}
#endif

#ifdef __APPLE__
yuzu::os_info::Fact mac_time_zone() {
    const auto link = read_localtime_link();
    if (link.err == ENOENT)
        return {{}, "no_zone_name"};
    if (link.err != 0)
        return {{}, "errno_" + std::to_string(link.err)};
    return yuzu::os_info::zone_fact(yuzu::os_info::zone_from_localtime_target(link.target));
}
#endif

int do_timezone(yuzu::CommandContext& ctx) {
    yuzu::os_info::Fact f;
#ifdef __linux__
    f = linux_time_zone();

#elif defined(__APPLE__)
    f = mac_time_zone();

#elif defined(_WIN32)
    yuzu::agent::win::RegRequest request;
    request.hklm_subkey = "SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation";
    request.value_names = {"TimeZoneKeyName"};
    yuzu::agent::win::RegRead read;
    if (!read_registry(ctx, request, read)) {
        ctx.write_output(yuzu::os_info::fact_row("timezone", ""));
        return 0;
    }
    f = yuzu::os_info::string_field_fact(yuzu::os_info::parse_time_zone_key_name(read),
                                         "no_zone_name");
#endif
    emit_fact(ctx, "timezone", f);
    return 0;
}

// ── last_boot action ────────────────────────────────────────────────────────
// Unix seconds of the last boot. Stable between reads: it moves only on a restart or when the
// system clock is stepped, unlike an uptime subtracted from "now".

#ifdef __linux__
constexpr std::size_t kProcStatCap = 1024 * 1024; // the `intr` line grows with the CPU count

yuzu::os_info::Fact linux_last_boot() {
    const auto r = yuzu::shared::read_file_no_follow("/proc/stat", kProcStatCap);
    if (!r.ok())
        return {{}, read_failure_cause(r)};
    const auto btime = yuzu::os_info::parse_proc_stat_btime(r.data);
    if (!btime)
        return {{}, "bad_value"};
    return {std::to_string(*btime), {}};
}
#endif

#ifdef _WIN32
// NtQuerySystemInformation(SystemTimeOfDayInformation), loaded from ntdll like RtlGetVersion: an
// in-memory kernel query that takes no bounded wrapper. Layout of the 48 bytes: BootTime at
// offset 0 and SleepTimeBias at offset 40 (see boot_time_from_timeofday).
using NtQuerySystemInformationFn = LONG(WINAPI*)(ULONG, PVOID, ULONG, PULONG);
constexpr ULONG kSystemTimeOfDayInformation = 3;

yuzu::os_info::Fact windows_last_boot() {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto fn = ntdll ? reinterpret_cast<NtQuerySystemInformationFn>(
                                GetProcAddress(ntdll, "NtQuerySystemInformation"))
                          : nullptr;
    if (!fn)
        return {{}, "win32_" + std::to_string(ERROR_PROC_NOT_FOUND)};
    alignas(8) unsigned char info[48]{};
    ULONG returned = 0;
    if (fn(kSystemTimeOfDayInformation, info, sizeof(info), &returned) != 0 ||
        returned < sizeof(info))
        return {{}, "bad_value"};
    const auto unix_seconds = yuzu::os_info::boot_time_from_timeofday(info, sizeof(info));
    if (!unix_seconds)
        return {{}, "bad_value"};
    return {std::to_string(*unix_seconds), {}};
}
#endif

int do_last_boot(yuzu::CommandContext& ctx) {
    yuzu::os_info::Fact f;
#ifdef __linux__
    f = linux_last_boot();

#elif defined(__APPLE__)
    if (const auto boot = mac_boot_time())
        f.value = std::to_string(*boot);
    else
        f.cause = "bad_value";

#elif defined(_WIN32)
    f = windows_last_boot();
#endif
    emit_fact(ctx, "last_boot", f);
    return 0;
}

// ── install_date action ─────────────────────────────────────────────────────
// Unix seconds. The source differs by OS and each descriptor states what it measures.

#ifdef __linux__
// The birth time of `/`: the root filesystem's creation time. DONT_SYNC lets a network
// filesystem answer from its cache without a server round trip.
yuzu::os_info::Fact linux_install_date() {
    struct statx sx{};
    if (::statx(AT_FDCWD, "/", AT_STATX_DONT_SYNC, STATX_BTIME, &sx) != 0)
        return {{}, "errno_" + std::to_string(errno)};
    if ((sx.stx_mask & STATX_BTIME) == 0)
        return {{}, "no_birth_time"};
    return {std::to_string(static_cast<long long>(sx.stx_btime.tv_sec)), {}};
}
#endif

#ifdef __APPLE__
// When Setup Assistant last completed (first setup or the last erase).
yuzu::os_info::Fact mac_install_date() {
    struct stat st{};
    if (::stat("/var/db/.AppleSetupDone", &st) != 0)
        return {{}, errno == ENOENT ? std::string("setup_marker_absent")
                                    : "errno_" + std::to_string(errno)};
    return {std::to_string(static_cast<long long>(st.st_birthtimespec.tv_sec)), {}};
}
#endif

int do_install_date(yuzu::CommandContext& ctx) {
    yuzu::os_info::Fact f;
#ifdef __linux__
    f = linux_install_date();

#elif defined(__APPLE__)
    f = mac_install_date();

#elif defined(_WIN32)
    yuzu::os_info::WinCurrentVersion v;
    if (!read_current_version(ctx, v)) {
        ctx.write_output(yuzu::os_info::fact_row("install_date", ""));
        return 0;
    }
    f = yuzu::os_info::windows_install_date(v);
#endif
    emit_fact(ctx, "install_date", f);
    return 0;
}

// ABI4 capability declarations (#2204). Every leg is now native in-process:
// Linux and Windows read native kernel/OS surfaces throughout (sysfs/proc
// reads, uname(2), bounded registry reads, RtlGetVersion, GetNativeSystemInfo,
// sysctl(2), GetTickCount64); macOS os_name/os_version/os_build read
// SystemVersion.plist (mac_read_system_version_plist +
// os_info_macos.hpp's parse_system_version_plist) with a sysctlbyname
// fallback (kern.osproductversion / kern.osversion — no equivalent exists
// for the product NAME) — zero subprocesses anywhere. Rung 1 throughout.
const YuzuActionDescriptor kActionDescriptors[] = {
    {
        /* .action      = */ "os_name",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/etc/os-release, else /usr/lib/os-release", nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "SystemVersion.plist + sysctlbyname", nullptr},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "bounded registry read: CurrentVersion ProductName + build-number correction",
         nullptr},
    },
    {
        /* .action      = */ "os_version",
        /* .linux_leg   = */ {YUZU_SUPPORT_SUPPORTED, 1, "uname(2)", nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "uname(2) + SystemVersion.plist + sysctlbyname", nullptr},
        /* .windows_leg = */ {YUZU_SUPPORT_SUPPORTED, 1, "RtlGetVersion (ntdll)", nullptr},
    },
    {
        /* .action      = */ "os_build",
        /* .linux_leg   = */ {YUZU_SUPPORT_SUPPORTED, 1, "/proc/version", nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "SystemVersion.plist + sysctlbyname", nullptr},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "bounded registry read: CurrentVersion CurrentBuildNumber + UBR", nullptr},
    },
    {
        /* .action      = */ "os_arch",
        /* .linux_leg   = */ {YUZU_SUPPORT_SUPPORTED, 1, "uname(2)", nullptr},
        /* .macos_leg   = */ {YUZU_SUPPORT_SUPPORTED, 1, "uname(2)", nullptr},
        /* .windows_leg = */ {YUZU_SUPPORT_SUPPORTED, 1, "GetNativeSystemInfo", nullptr},
    },
    {
        /* .action      = */ "uptime",
        /* .linux_leg   = */ {YUZU_SUPPORT_SUPPORTED, 1, "/proc/uptime", nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sysctl(2) KERN_BOOTTIME", nullptr},
        /* .windows_leg = */ {YUZU_SUPPORT_SUPPORTED, 1, "GetTickCount64", nullptr},
    },
    {
        /* .action      = */ "os_display_version",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/etc/os-release VERSION_ID, else /usr/lib/os-release",
         nullptr},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "SystemVersion.plist + sysctlbyname", nullptr},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "bounded registry read: CurrentVersion DisplayVersion, else ReleaseId", nullptr},
    },
    {
        /* .action      = */ "timezone",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "readlink /etc/localtime, else /etc/timezone",
         "the name is the operating system's own"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "readlink /etc/localtime",
         "the name is the operating system's own"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "bounded registry read: TimeZoneInformation TimeZoneKeyName",
         "the name is the operating system's own; Windows names are not IANA names"},
    },
    {
        /* .action      = */ "last_boot",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/proc/stat btime",
         "moves only on a restart or when the system clock is stepped"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "sysctl(2) KERN_BOOTTIME",
         "moves only on a restart or when the system clock is stepped"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "NtQuerySystemInformation SystemTimeOfDayInformation",
         "moves only on a restart or when the system clock is stepped"},
    },
    {
        /* .action      = */ "install_date",
        /* .linux_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1, "statx(2) birth time of /",
         "root filesystem creation time, not an installer record: an image-deployed host reports "
         "when the image filesystem was made and a container when its root layer was made; no "
         "value where the filesystem keeps no birth time"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_CONSTRAINED, 1, "stat(2) birth time of /var/db/.AppleSetupDone",
         "when Setup Assistant last completed (first setup or the last erase); an OS update does "
         "not move it"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1, "bounded registry read: CurrentVersion InstallDate",
         "Windows rewrites the value at each feature update"},
    },
    {
        /* .action      = */ "support_end",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1, "/etc/os-release SUPPORT_END, else /usr/lib/os-release",
         "a date only where the distribution declares one"},
        /* .macos_leg   = */ {YUZU_SUPPORT_UNSUPPORTED, 0, nullptr, nullptr},
        /* .windows_leg = */ {YUZU_SUPPORT_UNSUPPORTED, 0, nullptr, nullptr},
    },
};

} // namespace

class OsInfoPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "os_info"; }
    std::string_view version() const noexcept override { return "1.0.0"; }
    std::string_view description() const noexcept override {
        return "Reports OS name, version, build, architecture, system uptime, display version, time zone, "
               "last boot and install date";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"os_name", "os_version", "os_build",
                                     "os_arch", "uptime",     "os_display_version", "timezone",
                                     "last_boot", "install_date", "support_end", nullptr};
        return acts;
    }

    const YuzuActionDescriptor* action_descriptors() const noexcept override {
        return kActionDescriptors;
    }

    size_t action_descriptor_count() const noexcept override {
        return sizeof(kActionDescriptors) / sizeof(kActionDescriptors[0]);
    }

    yuzu::Result<void> init(yuzu::PluginContext& /*ctx*/) override { return {}; }

    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override {}

    int execute(yuzu::CommandContext& ctx, std::string_view action,
                yuzu::Params /*params*/) override {
        if (action == "os_name")
            return do_os_name(ctx);
        if (action == "os_version")
            return do_os_version(ctx);
        if (action == "os_build")
            return do_os_build(ctx);
        if (action == "os_arch")
            return do_os_arch(ctx);
        if (action == "uptime")
            return do_uptime(ctx);
        if (action == "os_display_version")
            return do_os_display_version(ctx);
        if (action == "timezone")
            return do_timezone(ctx);
        if (action == "last_boot")
            return do_last_boot(ctx);
        if (action == "install_date")
            return do_install_date(ctx);
        if (action == "support_end")
            return do_support_end(ctx);

        ctx.write_output(std::format("unknown action: {}", action));
        return 1;
    }
};

YUZU_PLUGIN_EXPORT(OsInfoPlugin)
