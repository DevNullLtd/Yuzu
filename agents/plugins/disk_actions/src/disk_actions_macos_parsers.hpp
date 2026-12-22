/**
 * disk_actions_macos_parsers.hpp -- the pure layer of the macOS `partitions` and `topology`
 * answers.
 *
 * No OS call, no I/O, no OS header: neutral structs in, a partitions::Report out, and the step
 * from a finished run (the runner's result struct only) to a parsed value or a token.
 * disk_actions_macos_plist.hpp turns `diskutil -plist` bytes into the structs and
 * disk_actions_macos.cpp runs the tool.
 *
 *   partition|disk<N>|disk<N>s<M>|<size_bytes>|<type>|<mount_point>|diskutil
 *   topology|apfs_container|<ContainerReference>|<APFSContainerUUID>|<stores>|diskutil
 *
 * SCOPE. Internal physical disks only (the caller asks diskutil for `internal physical`), and
 * APFS containers only. The VolumeName and volume UUID keys are not read. A mount point can still
 * carry a volume label (`/Volumes/<label>`); the daily collector redacts that column
 * (redact_mount_points).
 *
 * TOPOLOGY COVERAGE. A container is reported only when every one of its stores is a partition of
 * a listed disk (this drops disk-image, simulator and external containers). Every listed
 * partition whose type starts with `Apple_APFS` must then be a store of a reported container, and
 * no unreported container may have a whole listed disk as a store, or the section is constrained
 * (`macos:topology:apfs_store_uncovered`): one visible container cannot hide a missing one. A disk
 * list with no partition at all gives nothing to judge coverage against and is constrained too
 * (`macos:topology:no_partitions`).
 */
#pragma once

#include "disk_actions_legs.hpp"       // detail::format_optional_bytes
#include "disk_actions_partitions.hpp" // Report, Level, finalize, parse_u64

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/agent/run_failure_cause.hpp>     // run_failure_cause
#include <yuzu/agent/subprocess_runner.hpp> // SubprocessResult; nothing here runs a process
#include <yuzu/string_utils.hpp>            // safe_output_field

#include <constraint_accumulator.hpp>

#include <algorithm>
#include <cstdint>
#include <expected>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace yuzu::disk_actions::macos {

struct Partition {
    std::string id;                    ///< BSD name, e.g. "disk0s2"
    std::optional<std::uint64_t> size; ///< nullopt: diskutil gave none
    std::string content;               ///< e.g. "Apple_APFS"
    std::string mount_point;
};

struct PhysicalDisk {
    std::string id;
    std::vector<Partition> partitions;
};

struct ApfsContainer {
    std::string reference; ///< the synthesized disk, e.g. "disk3"
    std::string uuid;
    std::vector<std::string> stores; ///< partition BSD names
};

namespace impl {

/// "disk<N>" -> N; anything else nullopt.
[[nodiscard]] inline std::optional<std::uint64_t> parse_disk_id(std::string_view id) noexcept {
    if (!id.starts_with("disk"))
        return std::nullopt;
    return partitions::impl::parse_u64(id.substr(4));
}

struct SliceId {
    std::uint64_t disk = 0;
    std::uint64_t slice = 0;
};

/// "disk<N>s<M>" -> {N, M}; anything else (a whole disk, a snapshot's "disk3s1s1") nullopt.
[[nodiscard]] inline std::optional<SliceId> parse_slice_id(std::string_view id) noexcept {
    const auto s = id.find('s', 4);
    if (s == std::string_view::npos)
        return std::nullopt;
    const auto disk = parse_disk_id(id.substr(0, s));
    const auto slice = partitions::impl::parse_u64(id.substr(s + 1));
    if (!disk || !slice)
        return std::nullopt;
    return SliceId{*disk, *slice};
}

[[nodiscard]] inline std::string field_or_dash(std::string_view v) {
    return v.empty() ? std::string{"-"} : yuzu::util::safe_output_field(v);
}

} // namespace impl

/// One `diskutil` read, from the finished run to the parsed value or the whole provenance token
/// (`prefix` and the cause). A deadline or cancel carries the shared bounded cause, which makes
/// the daily collector skip the cycle (ADR-3008 D4). `parse` is called for a usable run only.
template <class Parse>
[[nodiscard]] auto diskutil_run_result(const yuzu::agent::SubprocessResult& r,
                                       std::string_view prefix, Parse parse)
    -> std::expected<typename std::invoke_result_t<Parse, std::string_view>::value_type,
                     std::string> {
    auto cause = yuzu::agent::run_failure_cause(
        r, yuzu::agent::bounded_cause(yuzu::agent::BoundedStatus::TimedOut));
    if (cause.empty()) {
        auto parsed = parse(r.output);
        if (parsed)
            return std::move(*parsed);
        cause = parsed.error();
    }
    return std::unexpected(std::string{prefix} + cause);
}

/// `failure_token` non-empty: the source could not be read, no rows.
[[nodiscard]] inline partitions::Report
build_partitions_report(const std::vector<PhysicalDisk>& disks, std::string_view failure_token) {
    partitions::Report rep;
    yuzu::shared::ConstraintAccumulator acc;
    if (!failure_token.empty()) {
        acc.add_failure(failure_token);
        partitions::impl::finalize(rep, acc, partitions::Level::Constrained, "partitions");
        return rep;
    }

    std::vector<std::tuple<std::uint64_t, std::uint64_t, std::string>> rows;
    for (const auto& disk : disks) {
        for (const auto& p : disk.partitions) {
            const auto id = impl::parse_slice_id(p.id);
            if (!id) {
                acc.add_failure("macos:partitions:row_unparsed");
                continue;
            }
            std::string row = "partition|disk" + std::to_string(id->disk) + "|disk" +
                              std::to_string(id->disk) + "s" + std::to_string(id->slice) + "|" +
                              yuzu::disk_actions::detail::format_optional_bytes(p.size) + "|" +
                              impl::field_or_dash(p.content) + "|" +
                              impl::field_or_dash(p.mount_point) + "|diskutil";
            rows.emplace_back(id->disk, id->slice, std::move(row));
        }
    }
    std::ranges::sort(rows);
    for (auto& r : rows)
        rep.data_rows.push_back(std::move(std::get<2>(r)));
    // A booted Mac has partitions: an empty answer is a fault, not "no partitions".
    if (rep.data_rows.empty())
        acc.add_failure("macos:partitions:no_rows");

    partitions::impl::finalize(
        rep, acc, acc.any_failure() ? partitions::Level::Constrained : partitions::Level::Ok,
        "partitions");
    return rep;
}

/// `failure_token` non-empty: one of the two sources could not be read, no rows (a source that
/// failed is never read as "no stores").
[[nodiscard]] inline partitions::Report
build_topology_report(const std::vector<ApfsContainer>& containers,
                      const std::vector<PhysicalDisk>& disks, std::string_view failure_token) {
    partitions::Report rep;
    yuzu::shared::ConstraintAccumulator acc;
    if (!failure_token.empty()) {
        acc.add_failure(failure_token);
        partitions::impl::finalize(rep, acc, partitions::Level::Constrained, "topology");
        return rep;
    }

    std::set<std::string_view> listed;
    std::set<std::string_view> whole_disks;
    for (const auto& disk : disks) {
        whole_disks.insert(disk.id);
        for (const auto& p : disk.partitions)
            listed.insert(p.id);
    }
    if (listed.empty())
        acc.add_failure("macos:topology:no_partitions");

    std::set<std::string_view> covered;
    std::vector<std::pair<std::uint64_t, std::string>> rows;
    for (const auto& c : containers) {
        const auto ref = impl::parse_disk_id(c.reference);
        const bool internal = !c.stores.empty() && std::ranges::all_of(c.stores, [&](const auto& s) {
            return listed.contains(s) && impl::parse_slice_id(s).has_value();
        });
        if (!ref || !internal) {
            // An internal APFS partition it held is reported as uncovered below. A whole listed
            // disk as a store has no partition to be found by and no row shape, so say it here.
            if (std::ranges::any_of(c.stores,
                                    [&](const auto& s) { return whole_disks.contains(s); }))
                acc.add_failure("macos:topology:apfs_store_uncovered");
            continue;
        }

        std::vector<std::string> stores = c.stores;
        std::ranges::sort(stores, {}, [](const std::string& s) {
            const auto id = *impl::parse_slice_id(s);
            return std::pair{id.disk, id.slice};
        });
        std::string members;
        for (const auto& s : stores) {
            if (!members.empty())
                members += ',';
            members += s;
        }
        covered.insert(c.stores.begin(), c.stores.end());
        rows.emplace_back(*ref, "topology|apfs_container|disk" + std::to_string(*ref) + "|" +
                                    impl::field_or_dash(c.uuid) + "|" +
                                    yuzu::util::safe_output_field(members) + "|diskutil");
    }

    for (const auto& disk : disks) {
        for (const auto& p : disk.partitions) {
            if (p.content.starts_with("Apple_APFS") && !covered.contains(p.id))
                acc.add_failure("macos:topology:apfs_store_uncovered");
            if (p.content.starts_with("Apple_RAID") || p.content.starts_with("Apple_CoreStorage"))
                acc.add_failure("macos:topology:non_apfs_set_unread");
        }
    }

    std::ranges::sort(rows);
    for (auto& r : rows)
        rep.data_rows.push_back(std::move(r.second));
    partitions::impl::finalize(
        rep, acc, acc.any_failure() ? partitions::Level::Constrained : partitions::Level::Ok,
        "topology");
    return rep;
}

/// The `partitions` answer over a reader: `read_disks()` is a std::expected<std::vector<PhysicalDisk>,
/// std::string> whose error is the whole provenance token. The shell passes the real `diskutil`
/// read; a test passes a fixture.
template <class ReadDisks>
[[nodiscard]] partitions::Report partitions_report(ReadDisks&& read_disks) {
    const auto disks = read_disks();
    return disks ? build_partitions_report(*disks, {}) : build_partitions_report({}, disks.error());
}

/// The `topology` answer over two readers. The containers are read first; a failed read ends the
/// answer there, so the disks reader is not called (`diskutil` runs once, not twice, on a fault).
template <class ReadContainers, class ReadDisks>
[[nodiscard]] partitions::Report topology_report(ReadContainers&& read_containers,
                                                 ReadDisks&& read_disks) {
    const auto containers = read_containers();
    if (!containers)
        return build_topology_report({}, {}, containers.error());
    const auto disks = read_disks();
    if (!disks)
        return build_topology_report({}, {}, disks.error());
    return build_topology_report(*containers, *disks, {});
}

} // namespace yuzu::disk_actions::macos
