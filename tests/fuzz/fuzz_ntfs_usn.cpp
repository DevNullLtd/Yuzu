// libFuzzer harness for agents/shared/ntfs_usn_parsers.hpp -- the decoders for the buffers an NTFS
// volume hands the agent (the FSCTL_ENUM_USN_DATA and FSCTL_READ_USN_JOURNAL outputs and
// FILE_LINKS_INFORMATION) and the grammar of the volume name an NTFS read may open. Every length, offset and file name in those buffers is
// chosen by the volume and by whoever created a file, so each decoder must be total (never read out
// of range, never throw) and all-or-nothing, and what it accepts must stay inside its limits (the
// harness aborts otherwise).
//
// The first input byte modulo 4 picks the decoder, the rest is its input: 0 the enumeration page,
// 1 the hard-link buffer, 2 the volume-name grammar, 3 the change-journal page.
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh - keep the two in sync when
// adding sources. A source outside agents/shared/ntfs_usn_* also needs the path filter of both
// cflite workflows (cflite-pr.yml, cflite-batch.yml); the .clusterfuzzlite/README.md targets table
// carries this target's row.

#include "../../agents/shared/ntfs_usn_parsers.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string_view>

namespace ntfs = yuzu::shared::ntfs;

namespace {

void require(bool ok) {
    if (!ok)
        std::abort();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0)
        return 0;
    const std::span<const std::byte> body{reinterpret_cast<const std::byte*>(data) + 1, size - 1};
    const ntfs::Limits limits;
    switch (data[0] % 4) {
    case 0: {
        const auto page = ntfs::parse_usn_enum_output(body, limits);
        if (page) {
            require(page->records.size() <= limits.max_records);
            for (const ntfs::UsnRecord& rec : page->records) {
                require(rec.major == 2 || rec.major == 3);
                require(rec.name.size() <= limits.max_name_units);
                require(rec.major == 3 || (rec.frn_hi == 0 && rec.parent_hi == 0));
            }
        }
        break;
    }
    case 1: {
        const auto links = ntfs::parse_file_links_information(body, limits);
        if (links) {
            require(links->links.size() <= limits.max_links);
            require(!links->truncated || links->links.size() == limits.max_links);
            for (const ntfs::FileLink& link : links->links)
                require(link.name.size() <= limits.max_name_units);
        }
        break;
    }
    case 3: {
        const auto page = ntfs::parse_usn_journal_output(body, limits);
        if (page) {
            require(page->records.size() <= limits.max_records);
            for (const ntfs::UsnJournalRecord& rec : page->records) {
                require(rec.major == 2 || rec.major == 3);
                require(rec.name.size() <= limits.max_name_units);
                require(rec.major == 3 || (rec.frn_hi == 0 && rec.parent_hi == 0));
            }
        }
        break;
    }
    default: {
        const std::string_view name{reinterpret_cast<const char*>(data) + 1, size - 1};
        if (ntfs::valid_volume_name(name))
            require(name.size() == 2 || name.size() == 44);
        break;
    }
    }
    return 0;
}
