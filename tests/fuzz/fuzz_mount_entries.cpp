// libFuzzer harness for the reading of a mount table: agents/shared/network_fstype.hpp's mount_entries (the parser of the
// host's /proc/<pid>/mountinfo that every mount-table read hands its batches to), the lenient network_mount_points
// reading and the strict rule (StrictNetworkMounts), and agents/shared/mount_table_read.hpp's strict stream reader. The
// text is a host file, so each must be total on any bytes, and the properties the stream reader relies on must hold:
// reading a table in two batches cut at a line end answers what reading it whole answers, entry for entry, and counts the
// same malformed lines; and the strict stream reader, served the table in two reads cut at any byte, answers what it
// answers served whole, which is the strict rule over the parsed entries (nothing for a table with a row that does not
// parse). The cut is taken from the input's first two and last two bytes, so a table of any size is cut anywhere in it
// (the seed over 64 KiB is one whose own cut is past 65,535). The listed reader (read_mount_entries_stream) and the
// keep-and-bound rule under it (keep_mounts) are held against a plain, independent working-out of the kept table.
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh - keep the two in sync when adding sources.

#include "../../agents/shared/mount_table_read.hpp"
#include "../../agents/shared/network_fstype.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sh = yuzu::shared;

namespace {

void require(bool ok) {
    if (!ok)
        std::abort();
}

/// The table served to the stream reader in two reads, the first ending at byte `cut`. A `cut` of 0 or of the table's size
/// serves it in one: an empty read ends a table, so no empty first piece is ever served.
sh::fs_walk::ReadChunk served_cut_at(std::string_view text, std::size_t cut) {
    return [text, cut, pos = std::size_t{0}](char* buf, std::size_t len) mutable -> ssize_t {
        const std::size_t limit = pos < cut ? cut : text.size();
        const std::size_t n = std::min(len, limit - pos);
        std::memcpy(buf, text.data() + pos, n);
        pos += n;
        return static_cast<ssize_t>(n);
    };
}

/// The byte the strict stream reader's second read starts at, taken from the input so mutations move it: the first two and
/// the last two bytes make a 32-bit selector (a byte the input does not have reads as 0), so a table past 65,535 bytes
/// is cut anywhere in it, not only in its first 64 KiB.
constexpr std::size_t byte_cut_of(const std::uint8_t* data, std::size_t size) {
    if (size == 0)
        return 0;
    const std::uint32_t selector = (std::uint32_t{data[0]} << 24) | (size > 1 ? std::uint32_t{data[1]} << 16 : 0u) |
                                   (size > 1 ? std::uint32_t{data[size - 2]} << 8 : 0u) | std::uint32_t{data[size - 1]};
    return selector % (size + 1);
}

// The width is pinned here: a cut that is the table cut or uncut answers alike, so no run can tell a 16-bit selector
// from a 32-bit one. 70,000 zero bytes but a one in the second select the cut 65,536, which 16 bits cannot name.
constexpr std::size_t byte_cut_of_70k() {
    std::array<std::uint8_t, 70'000> bytes{};
    bytes[1] = 1;
    return byte_cut_of(bytes.data(), bytes.size());
}
static_assert(byte_cut_of_70k() == 65'536);

bool same_entry(const sh::MountEntry& a, const sh::MountEntry& b) {
    return a.mount_point == b.mount_point && a.root == b.root && a.fstype == b.fstype && a.source == b.source &&
           a.super_options == b.super_options && a.dev_major == b.dev_major && a.dev_minor == b.dev_minor;
}

bool same_table(const sh::MountTable& a, const sh::MountTable& b) {
    if (a.malformed != b.malformed || a.entries.size() != b.entries.size())
        return false;
    for (std::size_t i = 0; i < a.entries.size(); ++i)
        if (!same_entry(a.entries[i], b.entries[i]))
            return false;
    return true;
}

/// The kept table of a mount-table read, worked out the plain way and independently of keep_mounts (no index map): the
/// entries in order, each `keep` accepts replacing an earlier one at its mount point in place or joining at the end, one
/// `keep` refuses removing the earlier one it covers, and options kept for an overlay only. nullopt when a mount point
/// would make more than `max_kept` kept.
std::optional<std::vector<sh::MountEntry>> expected_kept(const std::vector<sh::MountEntry>& entries,
                                                         const sh::fs_walk::MountKeep& keep, std::size_t max_kept) {
    std::vector<sh::MountEntry> out;
    const auto find = [&out](const std::string& point) {
        return std::find_if(out.begin(), out.end(), [&](const sh::MountEntry& e) { return e.mount_point == point; });
    };
    for (const auto& e : entries) {
        const auto at = find(e.mount_point);
        if (keep && !keep(e)) {
            if (at != out.end())
                out.erase(at);
            continue;
        }
        sh::MountEntry kept = e;
        if (kept.fstype != "overlay")
            kept.super_options.clear();
        if (at != out.end())
            *at = std::move(kept);
        else if (out.size() >= max_kept)
            return std::nullopt;
        else
            out.push_back(std::move(kept));
    }
    return out;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view text(reinterpret_cast<const char*>(data), size);

    const sh::MountTable whole = sh::mount_entries(text);
    std::size_t lines = 0; // the non-blank lines: each is an entry, or malformed, never both and never neither
    for (std::size_t pos = 0; pos < text.size();) {
        const auto nl = text.find('\n', pos);
        const auto end = nl == std::string_view::npos ? text.size() : nl;
        lines += end > pos ? 1 : 0;
        pos = end + 1;
    }
    require(whole.entries.size() + whole.malformed == lines);
    for (const auto& e : whole.entries) {
        require(!e.fstype.empty());
        require(sh::detail::starts_with_ro_or_rw(e.super_options));
    }

    // every network mount the parser names is one the lenient reading names too: it is the wider of the two
    const auto lenient = sh::network_mount_points(text);
    for (const auto& e : whole.entries)
        if (sh::is_network_fstype(e.fstype))
            require(std::find(lenient.begin(), lenient.end(), e.mount_point) != lenient.end());

    // cut at a line end (chosen from the text itself, so mutations move it): two batches are one table
    std::vector<std::size_t> ends;
    for (std::size_t i = 0; i < text.size(); ++i)
        if (text[i] == '\n')
            ends.push_back(i + 1);
    const std::size_t cut = ends.empty() ? 0 : ends[size % ends.size()];
    const auto first = text.substr(0, cut);
    const auto rest = text.substr(cut);

    const sh::MountTable a = sh::mount_entries(first);
    const sh::MountTable b = sh::mount_entries(rest);
    require(a.malformed + b.malformed == whole.malformed);
    require(a.entries.size() + b.entries.size() == whole.entries.size());
    std::size_t i = 0;
    for (const auto* part : {&a, &b})
        for (const auto& e : part->entries) {
            const auto& w = whole.entries[i++];
            require(e.mount_point == w.mount_point && e.root == w.root && e.fstype == w.fstype && e.source == w.source &&
                    e.super_options == w.super_options && e.dev_major == w.dev_major && e.dev_minor == w.dev_minor);
        }

    // the strict stream reader: a table cut at any byte (the cut is taken from the input, so mutations move it, and it may
    // fall inside a line, which the reader carries to the next read) is the table served whole, and below the reader's line
    // bound both are the strict rule over the parsed entries, decided after the whole table, or nothing for a table with a
    // row the parser cannot take or with no entry at all
    sh::StrictNetworkMounts rule;
    for (const auto& e : whole.entries)
        rule.add(e);
    const auto strict = rule.finish();
    const std::size_t byte_cut = byte_cut_of(data, size);
    const auto uncut = sh::fs_walk::read_strict_network_mounts_stream(served_cut_at(text, 0));
    require(sh::fs_walk::read_strict_network_mounts_stream(served_cut_at(text, byte_cut)) == uncut);
    if (size <= sh::fs_walk::posix_detail::kMaxMountLine)
        require(uncut == (whole.malformed != 0 || whole.entries.empty() ? std::nullopt
                                                                        : std::optional<std::vector<std::string>>(strict)));

    // the kept table of a read (read_mount_entries_stream, and keep_mounts under it) against expected_kept, for the
    // network keep rule and for none, at a bound of one to seven mounts and at the production bound. Each entry's options
    // are a separate piece of the input, so on an input no larger than kMaxOverlayOptionBytes the running total of the
    // options kept cannot pass it and every overlay keeps its options, as the oracle has it; past the budget keep_mounts
    // empties a non-root overlay's options and the oracle does not follow.
    static_assert(sh::fs_walk::posix_detail::kMaxMountLine <= sh::fs_walk::kMaxOverlayOptionBytes);
    const std::size_t small_bound = size == 0 ? 1 : 1 + data[size / 2] % 7;
    const sh::fs_walk::MountKeep keeps[] = {sh::fs_walk::keeps_network_mount, sh::fs_walk::MountKeep{}};
    for (const auto& keep : keeps)
        for (const std::size_t bound : {small_bound, sh::fs_walk::kMaxKeptMounts}) {
            const auto want = expected_kept(whole.entries, keep, bound);
            const auto listed_uncut = sh::fs_walk::read_mount_entries_stream(served_cut_at(text, 0), keep,
                                                                             sh::fs_walk::kMaxMountTable, bound);
            const auto listed_cut = sh::fs_walk::read_mount_entries_stream(served_cut_at(text, byte_cut), keep,
                                                                           sh::fs_walk::kMaxMountTable, bound);
            require(listed_uncut.has_value() == listed_cut.has_value());
            require(!listed_uncut || same_table(*listed_uncut, *listed_cut));
            if (size <= sh::fs_walk::posix_detail::kMaxMountLine) {
                require(listed_uncut.has_value() == (want.has_value() && !whole.entries.empty()));
                if (listed_uncut) {
                    require(listed_uncut->malformed == whole.malformed);
                    require(listed_uncut->entries.size() == want->size());
                    for (std::size_t k = 0; k < want->size(); ++k)
                        require(same_entry(listed_uncut->entries[k], (*want)[k]));
                }
            }
            if (size <= sh::fs_walk::kMaxOverlayOptionBytes) {
                sh::fs_walk::KeptMounts kept;
                const bool ok =
                    sh::fs_walk::keep_mounts(kept, a, keep, bound) && sh::fs_walk::keep_mounts(kept, b, keep, bound);
                require(ok == want.has_value());
                if (ok) {
                    require(kept.table.malformed == whole.malformed && kept.table.entries.size() == want->size());
                    require(kept.at.size() == want->size());
                    for (std::size_t k = 0; k < want->size(); ++k) {
                        require(same_entry(kept.table.entries[k], (*want)[k]));
                        const auto it = kept.at.find((*want)[k].mount_point);
                        require(it != kept.at.end() && it->second == k);
                    }
                }
            }
        }
    return 0;
}
