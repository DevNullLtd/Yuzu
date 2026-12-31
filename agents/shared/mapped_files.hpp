#pragma once

/**
 * mapped_files.hpp -- the files one process has mapped as code: the caps of one listing and the
 * account of the distinct files of one process. The per-OS assemblers (mapped_files_linux.hpp,
 * mapped_files_macos.hpp, mapped_files_win.hpp) feed it; the rows are the row model of the open
 * descriptor list (open_descriptors_model.hpp) with kind `mapped`, one per distinct file per
 * process and never an address. Portable and pure.
 */

#include <open_descriptors_model.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace yuzu::shared {

inline constexpr std::size_t kMaxMappedFilesPerProcess = 4096;
inline constexpr std::size_t kMapsReadCap = std::size_t{16} << 20; ///< one /proc/<pid>/maps
/// How many regions one address-space walk (macOS, Windows) asks about.
inline constexpr std::size_t kMaxRegionSteps = 1048576;

/// One mapped file as an OS named it.
struct MappedFile {
    Field<std::string> path;
    std::uint64_t dev{0}; ///< the device (Linux, macOS) or volume serial (Windows); 0 = not read
    std::uint64_t ino{0}; ///< the inode or file index; 0 = not read
    LinkState link{LinkState::unknown};
};

/// The distinct files of ONE process, on the budget of the whole list. A file is one (device, id,
/// name). A candidate that is a duplicate or is refused retains nothing.
class MappedAccount {
public:
    explicit MappedAccount(DescriptorBudget& budget) : account_{budget} {}

    /// The cut this candidate makes: `complete` when it got a row or is a duplicate.
    ProcessOutcome add(MappedFile file, std::vector<OpenDescriptor>& rows) {
        const auto key =
            std::make_tuple(file.dev, file.ino, file.path ? *file.path : std::string{});
        if (seen_.contains(key))
            return ProcessOutcome::complete;
        if (seen_.size() >= std::min(account_.budget.per_process, kMaxMappedFilesPerProcess))
            return ProcessOutcome::partial_descriptor_cap;
        OpenDescriptor row;
        row.kind = DescriptorKind::mapped;
        row.name = std::move(file.path);
        row.object_dev = file.dev;
        row.object_id = file.ino;
        row.link_state = file.link;
        if (!account_.take(row))
            return ProcessOutcome::partial_list_cap;
        if (!row.name && row.name.error() == FieldCause::oversized)
            account_.name_cap = true;
        seen_.insert(key);
        rows.push_back(std::move(row));
        return ProcessOutcome::complete;
    }

    /// A process that returns no rows leaves the budget as it found it.
    void give_back() {
        account_.give_back();
        seen_.clear();
    }

    [[nodiscard]] std::size_t size() const noexcept { return seen_.size(); }
    [[nodiscard]] bool name_cap() const noexcept { return account_.name_cap; }

private:
    detail::RowAccount account_;
    std::set<std::tuple<std::uint64_t, std::uint64_t, std::string>> seen_;
};

} // namespace yuzu::shared
