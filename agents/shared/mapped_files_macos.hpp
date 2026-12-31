#pragma once

/**
 * mapped_files_macos.hpp -- the files one macOS process has mapped as code, from a walk of its
 * address space over plain mirrors of the libproc answers. Portable and pure: the source is fed by
 * fixtures on every host. No task port: the walk asks libproc for one region at a time.
 */

#include <mapped_files.hpp>
#include <open_descriptors_macos.hpp>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>

namespace yuzu::shared {

inline constexpr std::uint32_t kMacProtExecute = 4; ///< VM_PROT_EXECUTE

/// One PROC_PIDREGIONPATHINFO answer: the region at or after the address asked for. `err` is that
/// call's errno, 0 when it answered; EINVAL is the answer past the last region.
struct MacRegion {
    int err{0};
    std::uint64_t address{0};
    std::uint64_t size{0};
    std::uint32_t protection{0};
    std::uint32_t dev{0}; ///< vst_dev as the record holds it
    std::uint64_t ino{0};
    std::uint32_t nlink{0};
    std::string path;
    bool path_full{false}; ///< the path buffer filled
};

struct MacRegionSource {
    std::function<MacLife(std::uint32_t pid)> rusage;
    std::function<MacRegion(std::uint32_t pid, std::uint64_t address)> region;
};

/// One process through libproc, the walk between two rusage calls. Rows are returned only when the
/// closing call shows the same process running the same image.
inline ProcessDescriptors assemble_macos_mapped(std::uint32_t pid, const MacRegionSource& source,
                                                DescriptorBudget& budget) {
    using enum ProcessOutcome;
    ProcessDescriptors out;
    out.pid = pid;
    detail::ErrorLog errors;
    MappedAccount account{budget};
    const auto finish = [&](ProcessOutcome outcome) {
        out.outcome = outcome;
        out.error = errors.first;
        out.refused = errors.tally.refused;
        if (!outcome_has_rows(outcome)) {
            account.give_back();
            out.rows.clear();
        }
        return std::move(out); // `out` is a by-reference capture: a plain return would copy the rows
    };
    // ESRCH is the only "gone" (ENOENT is a failed read, not a gone process).
    const auto after_failure = [&](int err, ProcessOutcome gone) {
        errors.note(err);
        const FieldCause cause = classify_macos_errno(err);
        return finish(cause == FieldCause::exited              ? gone
                      : cause == FieldCause::permission_denied ? refused
                                                               : unreadable);
    };
    if (!mac_pid_in_range(pid)) {
        errors.note(ESRCH);
        return finish(exited);
    }

    const MacLife first = source.rusage(pid);
    if (first.err != 0)
        return after_failure(first.err, exited);
    out.start_token = first.start_abstime;
    if (first.exit_abstime != 0)
        return finish(exited);

    ProcessOutcome cut = complete;
    const auto note_cut = [&cut, &budget](ProcessOutcome outcome) {
        if (cut == complete)
            cut = outcome;
        detail::note_list_stop(budget, outcome);
    };
    std::uint64_t address = 0;
    for (std::size_t step = 0;; ++step) {
        if (step % 64 == 0 && time_spent(budget)) {
            note_cut(partial_time_budget);
            break;
        }
        if (step == kMaxRegionSteps) {
            note_cut(partial_descriptor_cap);
            break;
        }
        MacRegion region = source.region(pid, address);
        if (region.err == EINVAL) // past the last region
            break;
        if (region.err != 0) {
            const FieldCause cause = classify_macos_errno(region.err);
            if (cause == FieldCause::exited)
                return after_failure(region.err, changed_during_read);
            errors.note(region.err);
            if (cause == FieldCause::permission_denied)
                return finish(refused);
            note_cut(partial_enumeration_error);
            ++out.unlisted;
            break;
        }
        const std::uint64_t next = region.address + region.size;
        // A zero size, a wrapped sum, or a region that ends at or before the address asked for.
        if (next <= region.address || next <= address) {
            errors.note(EIO);
            note_cut(partial_enumeration_error);
            ++out.unlisted;
            break;
        }
        address = next;
        if ((region.protection & kMacProtExecute) == 0 || region.ino == 0)
            continue;
        if (region.path.empty()) { // the kernel could not build the name: a name that did not answer
            errors.note(EIO);
            note_cut(partial_enumeration_error);
            ++out.unlisted;
            continue;
        }
        MappedFile file{.path = std::move(region.path),
                        .dev = mac_device_identity(region.dev),
                        .ino = region.ino,
                        .link = region.nlink == 0 ? LinkState::unlinked : LinkState::linked};
        if (region.path_full)
            file.path = std::unexpected(FieldCause::oversized);
        if (const auto full = account.add(std::move(file), out.rows); full != complete) {
            note_cut(full);
            break;
        }
    }

    const MacLife last = source.rusage(pid);
    if (last.err != 0)
        return after_failure(last.err, changed_during_read);
    // The start stamp does not move across an exec; the image's UUID does.
    if (last.start_abstime != first.start_abstime || last.exit_abstime != 0 ||
        last.image_uuid != first.image_uuid)
        return finish(changed_during_read);
    return finish(cut != complete ? cut : account.name_cap() ? partial_name_cap : complete);
}

} // namespace yuzu::shared
