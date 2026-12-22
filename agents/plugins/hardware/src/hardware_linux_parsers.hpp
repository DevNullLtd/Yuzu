#pragma once

// hardware_linux_parsers.hpp — pure parsers for the Linux legs of the
// "processors", "memory" and "disks" actions in hardware_plugin.cpp.
//
//   * parse_cpuinfo() / nominal_clock_mhz() / build_cpu_rows() — the `processors` rows from
//     /proc/cpuinfo text plus two cpufreq attributes. The clock column is the NOMINAL clock
//     (the model-name "@ 2.60GHz" token, else cpufreq base_frequency, else cpuinfo_max_freq,
//     else 0): the live "cpu MHz" line is never read, because it moves with every sample and
//     would make the device record's hash change on an unchanged host (#6863).
//
//   * parse_dmidecode_memory() — extracts per-DIMM rows from `dmidecode -t
//     memory` text output (do_memory()'s dmidecode branch, unchanged logic,
//     only lifted out of the plugin into a pure/testable function as part of
//     Wave 3's run_bounded_subprocess migration). The unprivileged
//     EPERM -> empty -> /proc/meminfo aggregate-total fallback stays
//     entirely in the plugin -- this header only answers "did dmidecode's
//     text look usable" via a non-empty return.
//   * build_linux_disk_rows() — replaces `lsblk -dno NAME,SIZE,TYPE,MODEL,
//     TRAN` with a native /sys/block walk (do_disks()'s Linux branch). Every
//     filesystem access is INJECTED (read_file / read_link) so this is
//     unit-testable without a real /sys tree.
//
// Platform-agnostic and header-only so it compiles and its unit tests run on
// every host, matching the hardware_disks_macos.hpp precedent, even though
// both functions are only ever invoked from the __linux__ branch of the
// plugin. Named "linuxutil" rather than "linux" for the namespace: `linux`
// is a predefined macro under non-strict-ISO GNU extension modes on some
// toolchains, and this header must compile cleanly wherever it's included.

#include "hardware_estate_parsers.hpp" // format_cpu_row, stepping_field

#include <yuzu/string_utils.hpp> // yuzu::util::safe_output_field

#include <charconv>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::hardware::linuxutil {

// The text after the first ':' of a "Label: value" line, leading blanks dropped; empty when
// nothing follows the colon (a bare "Locator:" line must read as no value, never throw: #7958).
inline std::string value_after_colon(const std::string& line) {
    const auto colon = line.find(':');
    if (colon == std::string::npos)
        return {};
    const auto start = line.find_first_not_of(" \t", colon + 1);
    return start == std::string::npos ? std::string{} : line.substr(start);
}

// Parses `dmidecode -t memory` text into 8-field
// "dimm|slot|size_mb|type|speed_mhz|manufacturer|part_number|serial" rows (the last three are
// always "-" until a leg reads them). Returns {} when the text is empty or has no "Size:" field,
// and when no installed module parses; the memory ladder (memory_rows_linux) then falls to the
// /proc/meminfo total.
inline std::vector<std::string> parse_dmidecode_memory(const std::string& dmi) {
    std::vector<std::string> rows;
    if (dmi.empty() || dmi.find("Size:") == std::string::npos)
        return rows;

    std::istringstream ss(dmi);
    std::string line;
    std::string slot, size, type, speed;
    bool in_device = false;

    auto emit_if_installed = [&]() {
        if (!in_device || size.empty() || size == "No Module Installed")
            return;
        // dmidecode's Size field is "<N> MB" / "<N> GB" / "<N> TB" -- the
        // pre-Wave-3 code took the numeric prefix as-is and mislabeled GB/TB
        // modules as MB (under-reporting by 1024x/1024^2x). Convert every
        // unit to MB explicitly; an unrecognized/missing unit is skipped
        // rather than silently mislabeled.
        auto sp = size.find(' ');
        if (sp == std::string::npos)
            return;
        std::string size_mb;
        try {
            unsigned long long value = std::stoull(size.substr(0, sp));
            auto unit_start = size.find_first_not_of(' ', sp);
            auto unit = unit_start == std::string::npos ? std::string{} : size.substr(unit_start);
            if (unit == "GB")
                value *= 1024ULL;
            else if (unit == "TB")
                value *= 1024ULL * 1024ULL;
            else if (unit != "MB")
                return;
            size_mb = std::to_string(value);
        } catch (...) {
            return;
        }
        std::string speed_mhz = speed;
        sp = speed.find(' ');
        if (sp != std::string::npos)
            speed_mhz = speed.substr(0, sp);
        // slot, type and speed are firmware text: escape a pipe so the device-CI parse (which splits
        // on an unescaped pipe) cannot read a shifted column (#7040). size_mb is digits only.
        rows.push_back("dimm|" + yuzu::util::safe_output_field(slot) + "|" + size_mb + "|" +
                       yuzu::util::safe_output_field(type) + "|" +
                       yuzu::util::safe_output_field(speed_mhz) + "|-|-|-");
    };

    while (std::getline(ss, line)) {
        auto start = line.find_first_not_of(" \t");
        if (start == std::string::npos)
            continue;
        line = line.substr(start);

        if (line == "Memory Device") {
            emit_if_installed();
            slot.clear();
            size.clear();
            type.clear();
            speed.clear();
            in_device = true;
        } else if (in_device) {
            if (line.starts_with("Locator:")) {
                slot = value_after_colon(line);
            } else if (line.starts_with("Size:")) {
                size = value_after_colon(line);
            } else if (line.starts_with("Type:") && !line.starts_with("Type Detail")) {
                type = value_after_colon(line);
            } else if (line.starts_with("Speed:")) {
                speed = value_after_colon(line);
            }
        }
    }
    emit_if_installed(); // last device in the stream

    return rows;
}

// Injected filesystem accessors so the /sys/block walk below is unit-
// testable without a real sysfs tree: return "" for a missing/unreadable
// path, never throw.
using ReadFileFn = std::function<std::string(const std::string& path)>;
using ReadLinkFn = std::function<std::string(const std::string& path)>;

namespace detail {

// Best-effort "is this a whole disk, not a partition/loop/ram/zram/dm/md/
// optical/floppy device" classification from its /sys/block name alone.
// `lsblk`'s kernel-sourced TYPE column gave this natively (the previous
// implementation filtered on `type == "disk"`); the native walk has no
// direct equivalent, so this is a documented, testable name-prefix
// heuristic covering the common Linux block-device naming conventions
// instead. Genuine disks (sd*, hd*, nvme*n*, vd*, xvd*, mmcblk*) all pass.
inline bool looks_like_real_disk(const std::string& name) {
    static constexpr std::string_view kExcludedPrefixes[] = {
        "loop", "ram", "zram", "dm-", "md", "sr", "fd",
    };
    if (name.empty())
        return false;
    for (auto prefix : kExcludedPrefixes) {
        if (name.starts_with(prefix))
            return false;
    }
    return true;
}

// Infers a transport label from a device's /sys/block/<name> symlink target
// (e.g. ".../devices/pci0000:00/.../ata1/host0/target0:0:0/0:0:0:0/block/sda"
// or ".../devices/pci0000:00/.../nvme/nvme0/nvme0n1"), the native
// replacement for lsblk's TRAN column.
inline std::string transport_from_symlink(const std::string& link_target) {
    if (link_target.find("nvme") != std::string::npos)
        return "nvme";
    if (link_target.find("usb") != std::string::npos)
        return "usb";
    if (link_target.find("virtio") != std::string::npos)
        return "virtio";
    if (link_target.find("mmc") != std::string::npos)
        return "mmc";
    if (link_target.find("ata") != std::string::npos)
        return "sata";
    if (link_target.find("scsi") != std::string::npos)
        return "scsi";
    return "unknown";
}

inline std::string rtrim(std::string s) {
    while (!s.empty() &&
           (s.back() == ' ' || s.back() == '\t' || s.back() == '\n' || s.back() == '\r'))
        s.pop_back();
    return s;
}

} // namespace detail

// Builds "disk|idx|model|size_gb|media_type|tran" rows from a caller-supplied
// list of /sys/block entry names, using the injected accessors for every
// file read. Size is a sector-derived GiB integer (/sys/block/<n>/size is
// always in 512-byte sectors regardless of the device's real block size,
// per Documentation/ABI/stable/sysfs-block), normalizing to the same unit
// the macOS (hardware_disks_macos.hpp) and Windows (Win32_DiskDrive) legs
// already report -- lsblk's default SIZE column was a human-readable string
// ("465.8G") with no equivalent from a raw sysfs read. Divides sectors
// directly by sectors-per-GiB (rather than sectors*512 then /2^30) so a
// device reporting nonsense-large sectors cannot wrap the intermediate
// multiplication into a fabricated small capacity. A device with zero
// sectors (no usable size read) is skipped; a genuinely sub-GiB device is
// KEPT at size_gb=0 -- it is distinguishable from the do_disks() failure
// sentinel ("disk|0|unknown|0|unknown|unknown") by a real model/name.
inline std::vector<std::string> build_linux_disk_rows(
    const std::vector<std::string>& block_device_names, const ReadFileFn& read_file,
    const ReadLinkFn& read_link) {
    constexpr unsigned long long kSectorsPerGiB = (1024ULL * 1024ULL * 1024ULL) / 512ULL;
    std::vector<std::string> rows;
    int idx = 0;
    for (const auto& name : block_device_names) {
        if (!detail::looks_like_real_disk(name))
            continue;

        auto size_raw = detail::rtrim(read_file("/sys/block/" + name + "/size"));
        unsigned long long sectors = 0;
        try {
            sectors = size_raw.empty() ? 0ULL : std::stoull(size_raw);
        } catch (...) {
            sectors = 0;
        }
        if (sectors == 0)
            continue;
        const unsigned long long gb = sectors / kSectorsPerGiB;

        auto model = detail::rtrim(read_file("/sys/block/" + name + "/device/model"));
        auto tran = detail::transport_from_symlink(read_link("/sys/block/" + name));

        // Media type from the two dedicated sysfs attributes lsblk itself
        // reads for TYPE/hotplug classification: `removable` (1 = hotpluggable
        // media, e.g. USB) takes precedence over `rotational` (0 = SSD/flash,
        // 1 = spinning HDD). Either file missing/unreadable (returns "") ->
        // "unknown", never a guessed value.
        auto removable = detail::rtrim(read_file("/sys/block/" + name + "/removable"));
        auto rotational = detail::rtrim(read_file("/sys/block/" + name + "/queue/rotational"));
        std::string media = removable == "1"   ? "Removable"
                            : rotational == "0" ? "SSD"
                            : rotational == "1" ? "HDD"
                                                : "unknown";

        rows.push_back("disk|" + std::to_string(idx++) + "|" + (model.empty() ? name : model) +
                        "|" + std::to_string(gb) + "|" + media + "|" + tran);
    }
    return rows;
}

// ── processors: /proc/cpuinfo ────────────────────────────────────────────────

/// One physical package as /proc/cpuinfo describes it.
struct CpuPackage {
    int physical_id = 0;
    std::string model;
    unsigned cores = 0;
    unsigned threads = 0;
    std::string stepping;  ///< the x86 "stepping" line text; "" when absent
    int first_cpu = 0;     ///< logical cpu of the package's first block (names its cpufreq directory)
};

namespace detail {

[[nodiscard]] inline std::string_view trim_blanks(std::string_view v) {
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t' || v.front() == '\r' || v.front() == '\n'))
        v.remove_prefix(1);
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t' || v.back() == '\r' || v.back() == '\n'))
        v.remove_suffix(1);
    return v;
}

/// A plain unsigned decimal, nothing else; nullopt for empty, signed, trailing text or overflow.
[[nodiscard]] inline std::optional<std::uint64_t> parse_uint(std::string_view v) {
    v = trim_blanks(v);
    if (v.empty())
        return std::nullopt;
    std::uint64_t out = 0;
    const auto [ptr, ec] = std::from_chars(v.data(), v.data() + v.size(), out);
    if (ec != std::errc{} || ptr != v.data() + v.size())
        return std::nullopt;
    return out;
}

} // namespace detail

/// The largest value a cpuinfo id or count may carry before it is narrowed to int / unsigned. Real
/// machines are orders of magnitude below it; a block past it is corrupt and is skipped.
inline constexpr std::uint64_t kMaxCpuInfoField = 65'536;

/// Groups /proc/cpuinfo blocks (blank-line separated) by "physical id" and returns one package per id,
/// ascending. Never throws: a numeric field that does not parse reads as absent (0). A block with no
/// "physical id" belongs to package 0 (non-x86 kernels print none). A block that
/// carries none of model name, cpu cores, siblings or stepping makes no package, so a kernel whose
/// cpuinfo has none of them yields {} and the caller writes the sentinel row. The live "cpu MHz" line
/// is deliberately not read (#6863). A block whose physical id, processor, cpu cores or siblings
/// is past kMaxCpuInfoField is skipped whole.
[[nodiscard]] inline std::vector<CpuPackage> parse_cpuinfo(std::string_view text) {
    struct Block {
        std::optional<std::uint64_t> physical_id, cores, threads, processor;
        std::string model, stepping;
        bool has_data = false;
    };
    std::map<int, CpuPackage> packages;
    const auto in_range = [](const std::optional<std::uint64_t>& v) {
        return !v || *v <= kMaxCpuInfoField;
    };
    auto flush = [&](Block& b) {
        if (b.has_data && in_range(b.physical_id) && in_range(b.processor) && in_range(b.cores) &&
            in_range(b.threads)) {
            const int id = b.physical_id ? static_cast<int>(*b.physical_id) : 0;
            auto [it, fresh] = packages.try_emplace(id);
            CpuPackage& p = it->second;
            if (fresh) {
                p.physical_id = id;
                p.first_cpu = b.processor ? static_cast<int>(*b.processor) : 0;
            }
            if (p.model.empty())
                p.model = b.model;
            if (p.cores == 0 && b.cores)
                p.cores = static_cast<unsigned>(*b.cores);
            if (p.threads == 0 && b.threads)
                p.threads = static_cast<unsigned>(*b.threads);
            if (p.stepping.empty())
                p.stepping = b.stepping;
        }
        b = Block{};
    };
    Block block;
    std::size_t pos = 0;
    while (pos <= text.size()) {
        auto eol = text.find('\n', pos);
        if (eol == std::string_view::npos)
            eol = text.size();
        const std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (detail::trim_blanks(line).empty()) {
            flush(block);
            continue;
        }
        const auto colon = line.find(':');
        if (colon == std::string_view::npos)
            continue;
        const std::string_view key = detail::trim_blanks(line.substr(0, colon));
        const std::string_view val = detail::trim_blanks(line.substr(colon + 1));
        if (key == "processor") {
            block.processor = detail::parse_uint(val);
        } else if (key == "physical id") {
            block.physical_id = detail::parse_uint(val);
        } else if (key == "model name") {
            block.model = std::string{val};
            block.has_data = true;
        } else if (key == "cpu cores") {
            block.cores = detail::parse_uint(val);
            block.has_data = true;
        } else if (key == "siblings") {
            block.threads = detail::parse_uint(val);
            block.has_data = true;
        } else if (key == "stepping") {
            block.stepping = std::string{val};
            block.has_data = true;
        }
    }
    flush(block);
    std::vector<CpuPackage> out;
    out.reserve(packages.size());
    for (auto& [id, p] : packages)
        out.push_back(std::move(p));
    return out;
}

/// The package's nominal clock in MHz, by this order: (1) the "@ 2.60GHz" / "@ 2600MHz" token in the
/// model name, (2) cpufreq `base_frequency` (kHz), (3) cpufreq `cpuinfo_max_freq` (kHz), (4) 0. The
/// token is static and the same on metal and in a VM; the two sysfs values are hardware limits, not
/// samples, so none of the four moves between cycles. kHz rounds to the nearest MHz. The two sysfs
/// arguments are the files' text ("" when unreadable); anything that is not a plain number is skipped.
[[nodiscard]] inline std::uint32_t nominal_clock_mhz(std::string_view model_name,
                                                     std::string_view base_frequency_khz,
                                                     std::string_view cpuinfo_max_freq_khz) {
    constexpr std::uint64_t kSaneMaxMhz = 100'000; // refuses a corrupt value; no CPU is near this
    if (const auto at = model_name.rfind('@'); at != std::string_view::npos) {
        std::string_view v = detail::trim_blanks(model_name.substr(at + 1));
        std::uint64_t whole = 0;
        const auto [wp, wec] = std::from_chars(v.data(), v.data() + v.size(), whole);
        if (wec == std::errc{}) {
            v.remove_prefix(static_cast<std::size_t>(wp - v.data()));
            std::uint64_t frac_mhz = 0;
            bool dotted = false;
            if (!v.empty() && v.front() == '.') {
                dotted = true;
                v.remove_prefix(1);
                std::uint64_t scale = 100; // first fractional digit = 100 MHz
                while (!v.empty() && v.front() >= '0' && v.front() <= '9') {
                    frac_mhz += static_cast<std::uint64_t>(v.front() - '0') * scale;
                    scale /= 10;
                    v.remove_prefix(1);
                }
            }
            v = detail::trim_blanks(v);
            auto ieq = [](std::string_view a, std::string_view lower) {
                if (a.size() < lower.size())
                    return false;
                for (std::size_t i = 0; i < lower.size(); ++i)
                    if ((a[i] | 0x20) != lower[i])
                        return false;
                return true;
            };
            std::uint64_t mhz = 0;
            if (ieq(v, "ghz")) {
                // The multiply is guarded: an operand past the bound would wrap and read as a real clock.
                if (whole <= kSaneMaxMhz / 1000)
                    mhz = whole * 1000 + frac_mhz;
            }
            else if (ieq(v, "mhz") && !dotted)
                mhz = whole;
            if (mhz > 0 && mhz <= kSaneMaxMhz)
                return static_cast<std::uint32_t>(mhz);
        }
    }
    for (const auto khz_text : {base_frequency_khz, cpuinfo_max_freq_khz}) {
        const auto khz = detail::parse_uint(khz_text);
        // The bound is checked before the +500, so a value near UINT64_MAX cannot wrap.
        if (khz && *khz > 0 && *khz <= kSaneMaxMhz * 1000 && (*khz + 500) / 1000 <= kSaneMaxMhz)
            return static_cast<std::uint32_t>((*khz + 500) / 1000);
    }
    return 0;
}

/// The `cpu|idx|name|cores|threads|clock_mhz|socket|stepping` rows for the packages in `cpuinfo`.
/// `sockets` is one designation per package in package order, or empty (every socket column "-"): the
/// type-4 join that fills it is in hardware_linux_estate.hpp. `read_file` is the injected cpufreq
/// reader ("" when absent). Empty when the text has no usable block; the caller writes the sentinel.
[[nodiscard]] inline std::vector<std::string> build_cpu_rows(std::string_view cpuinfo,
                                                             const ReadFileFn& read_file,
                                                             const std::vector<std::string>& sockets) {
    namespace est = yuzu::hardware::estate;
    const auto packages = parse_cpuinfo(cpuinfo);
    std::vector<std::string> rows;
    for (std::size_t i = 0; i < packages.size(); ++i) {
        const auto& p = packages[i];
        const std::string dir = "/sys/devices/system/cpu/cpu" + std::to_string(p.first_cpu) + "/cpufreq/";
        // Two statements, not two arguments of one call: argument evaluation order is unspecified, and the
        // reads must happen base_frequency first on every compiler.
        const std::string base_khz = read_file(dir + "base_frequency");
        const std::string max_khz = read_file(dir + "cpuinfo_max_freq");
        const auto clock = nominal_clock_mhz(p.model, base_khz, max_khz);
        const std::string socket = sockets.size() == packages.size()
                                       ? est::socket_designation_field(sockets[i])
                                       : std::string{"-"};
        rows.push_back(est::format_cpu_row(p.physical_id, p.model, p.cores, p.threads, clock, socket,
                                           est::stepping_field({}, std::nullopt, p.stepping)));
    }
    return rows;
}

} // namespace yuzu::hardware::linuxutil
