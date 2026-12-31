#pragma once

/**
 * mapped_files_win.hpp -- the files one Windows process has mapped as images, over injected
 * queries. No Windows call or type: the agent-core reader binds them, and this text is tested with
 * fixtures on every host.
 *
 * A mapping has no file handle and no file id: the OS gives its name. An identity is therefore
 * recorded only between two equal reads of the mapping's kernel name around an attribute-only open
 * of that name. A row without one keeps its name with identity 0 and is never hashed. No identity is
 * carried between mappings or processes.
 */

#include <mapped_files.hpp>
#include <open_descriptors_hash.hpp> // detail::ascii_lower
#include <open_descriptors_win.hpp>  // WinLife, WinErrorLog, win_cause
#include <wtf8.hpp>                  // has_unpaired_surrogate

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::shared {

/// Whether `name` is `\Device\HarddiskVolume<digits>\...` (ASCII case ignored): a file on a local
/// disk volume. A network, pipe or any other device name is not, and is never opened.
[[nodiscard]] constexpr bool nt_name_on_local_disk(std::string_view name) noexcept {
    constexpr std::string_view kPrefix = "\\device\\harddiskvolume";
    if (name.size() <= kPrefix.size())
        return false;
    for (std::size_t i = 0; i < kPrefix.size(); ++i)
        if (detail::ascii_lower(name[i]) != kPrefix[i])
            return false;
    std::size_t i = kPrefix.size();
    while (i < name.size() && name[i] >= '0' && name[i] <= '9')
        ++i;
    return i > kPrefix.size() && i < name.size() && name[i] == '\\';
}

/// What the attribute-only open of a mapped file's name says when it did not open: STATUS_ACCESS_DENIED
/// is a refusal, any other status a name that does not lead to the file.
[[nodiscard]] constexpr DescriptorHashOutcome
win_refused_open_outcome(std::uint32_t nt_status) noexcept {
    return nt_status == 0xC0000022u ? DescriptorHashOutcome::permission_denied
                                    : DescriptorHashOutcome::path_unavailable;
}

/// The name one GetMappedFileNameW call gave: `returned` units of `buffer`. Nothing for a failed
/// call (0), an answer that filled the buffer (the name may be cut) or does not fit it, an embedded
/// NUL or an unpaired surrogate. Never an empty name.
[[nodiscard]] inline std::optional<std::string> decode_mapped_name(std::u16string_view buffer,
                                                                   std::size_t returned) {
    if (returned == 0 || returned >= buffer.size())
        return std::nullopt;
    const std::u16string_view units = buffer.substr(0, returned);
    if (units.find(u'\0') != std::u16string_view::npos || wtf8::has_unpaired_surrogate(units))
        return std::nullopt;
    return binary_header::utf16_to_utf8(units);
}

/// One VirtualQueryEx answer.
struct WinRegion {
    enum class Status : std::uint8_t { ok, end_of_space, failed };
    Status status{Status::failed};
    std::uint64_t base{0};
    std::uint64_t size{0};
    bool image{false}; ///< MEM_IMAGE
    std::uint64_t allocation_base{0};
    std::uint32_t error{0}; ///< the Win32 code of a failed query
};

struct WinFileIdentity {
    std::uint64_t file_index{0};
    std::uint64_t volume_serial{0};
};

struct WinMappedSource {
    std::function<std::uint32_t(std::uint32_t pid)> open; ///< 0, or the Win32 code
    std::function<WinLife()> life;
    std::function<WinRegion(std::uint64_t address)> region;
    /// The kernel's name of the mapping at `allocation_base`, nothing when it was not read in full.
    std::function<std::optional<std::string>(std::uint64_t allocation_base)> name;
    /// The identity of the file at an NT name on a local disk, nothing when it was not read.
    std::function<std::optional<WinFileIdentity>(const std::string& nt_name)> identity;
};

/// One process: the walk of its address space between two creation-time reads. `listed_created` is
/// the process snapshot's creation time, nothing when the snapshot does not hold the pid.
inline ProcessDescriptors
assemble_windows_mapped(std::uint32_t pid, std::optional<std::uint64_t> listed_created,
                        const WinMappedSource& source, DescriptorBudget& budget) {
    using enum ProcessOutcome;
    ProcessDescriptors out;
    out.pid = pid;
    WinErrorLog errors;
    MappedAccount account{budget};
    const auto finish = [&](ProcessOutcome outcome) {
        out.outcome = outcome;
        out.error = static_cast<int>(errors.first);
        out.refused = outcome_has_rows(outcome) || outcome == refused ? errors.refused : 0;
        if (!outcome_has_rows(outcome)) {
            account.give_back();
            out.rows.clear();
        }
        return std::move(out); // `out` is a by-reference capture: a plain return would copy the rows
    };
    const auto after_failure = [&](std::uint32_t err) {
        errors.note(err);
        // OpenProcess answers "invalid parameter" for a pid that no process has.
        return finish(err == kWinInvalidParameter ? exited
                                                  : detail::outcome_after_open(win_cause(err)));
    };

    if (!listed_created)
        return finish(exited);
    out.start_token = *listed_created;
    if (const std::uint32_t err = source.open(pid); err != 0)
        return after_failure(err);
    const WinLife first = source.life();
    if (first.err != 0)
        return after_failure(first.err);
    if (first.created != *listed_created || first.exited != 0)
        return finish(exited);

    ProcessOutcome cut = complete;
    const auto note_cut = [&cut, &budget](ProcessOutcome outcome) {
        if (cut == complete)
            cut = outcome;
        detail::note_list_stop(budget, outcome);
    };
    const auto note_unlisted = [&](std::uint32_t err) {
        errors.note(err);
        note_cut(partial_enumeration_error);
        ++out.unlisted;
    };
    std::uint64_t address = 0;
    std::optional<std::uint64_t> last_base; // consecutive regions of one mapping ask its name once
    for (std::size_t step = 0;; ++step) {
        if (step % 64 == 0 && time_spent(budget)) {
            note_cut(partial_time_budget);
            break;
        }
        if (step == kMaxRegionSteps) {
            note_cut(partial_descriptor_cap);
            break;
        }
        const WinRegion region = source.region(address);
        if (region.status == WinRegion::Status::end_of_space)
            break;
        // A failed query ends the walk; the closing creation-time read below says whether the
        // process was still the same one.
        if (region.status == WinRegion::Status::failed) {
            note_unlisted(region.error);
            break;
        }
        const std::uint64_t next = region.base + region.size;
        // A zero size, a wrapped sum, or a region that ends at or before the address asked for.
        if (next <= region.base || next <= address) {
            note_unlisted(kWinGenFailure);
            break;
        }
        address = next;
        if (!region.image || last_base == region.allocation_base)
            continue;
        last_base = region.allocation_base;

        std::optional<std::string> name = source.name(region.allocation_base);
        if (!name) {
            note_unlisted(kWinGenFailure);
            continue;
        }
        // ponytail: one attribute open per image mapping. A per-listing cache keyed by name is unsound
        // across processes; add one only with a re-bind per hit and a measured need.
        std::optional<WinFileIdentity> identity;
        if (nt_name_on_local_disk(*name)) {
            if (time_spent(budget)) {
                note_cut(partial_time_budget);
                break;
            }
            identity = source.identity(*name);
            if (identity && source.name(region.allocation_base) != name)
                identity.reset(); // the name moved under the open: it names no file for certain
        }
        MappedFile file{.path = std::move(*name)};
        if (identity) {
            file.dev = identity->volume_serial;
            file.ino = identity->file_index;
        }
        if (file.path->size() >= kDescriptorNameCap)
            file.path = std::unexpected(FieldCause::oversized);
        if (const auto full = account.add(std::move(file), out.rows); full != complete) {
            note_cut(full);
            break;
        }
    }

    const WinLife last = source.life();
    if (last.err != 0)
        return after_failure(last.err);
    if (last.created != first.created || last.exited != 0)
        return finish(changed_during_read);
    return finish(cut != complete ? cut : account.name_cap() ? partial_name_cap : complete);
}

} // namespace yuzu::shared
