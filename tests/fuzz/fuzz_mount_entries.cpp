// libFuzzer harness for agents/shared/network_fstype.hpp's reading of a mount table: mount_entries (the parser of the
// host's /proc/<pid>/mountinfo that every mount-table read hands its batches to), the lenient network_mount_points
// reading and the strict rule (StrictNetworkMounts). The text is a host file, so each must be total on any bytes,
// and the properties the stream reader (mount_table_read.hpp) relies on must hold: reading a table in two batches cut
// at a line end answers what reading it whole answers, entry for entry, and counts the same malformed lines.
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh - keep the two in sync when adding sources.

#include "../../agents/shared/network_fstype.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>
#include <vector>

namespace sh = yuzu::shared;

namespace {

void require(bool ok) {
    if (!ok)
        std::abort();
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

    // the strict rule decides an overlay after the whole table, whichever batch each line came in
    sh::StrictNetworkMounts batches;
    for (const auto* part : {&a, &b})
        for (const auto& e : part->entries)
            batches.add(e);
    sh::StrictNetworkMounts one;
    for (const auto& e : whole.entries)
        one.add(e);
    require(batches.finish() == one.finish());
    return 0;
}
