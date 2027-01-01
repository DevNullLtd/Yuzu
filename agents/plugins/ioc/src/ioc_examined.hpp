// ioc_examined.hpp -- what examining one file_paths entry produced, and how a bounded call's outcome
// maps onto it (pure, so the timeout / refused-helper / threw mapping is testable without a stall).
#pragma once

#include <bounded_wait.hpp>
#include <fs_read.hpp>
#include <local_path_policy.hpp>

#include <cerrno>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

namespace yuzu::ioc {

/// What examining one path produced. Plain value type (it crosses the helper-thread boundary).
struct Examined {
    std::string path;
    std::string cause;      ///< non-empty: the path was NOT examined (or not hashed), and why
    bool absent{false};     ///< a definitive "no such file" (never a coverage gap)
    bool exists{false};
    std::uint64_t size{0};
    bool hashed{false};
    std::string hex;        ///< sha256, only when hashed
};

/// The closed `cause` of a path the guard or the descriptor judgement refused.
[[nodiscard]] inline std::string refusal_cause(yuzu::shared::local_path::Refusal r) {
    using R = yuzu::shared::local_path::Refusal;
    switch (r) {
    case R::network_or_device: return "network_or_device";
    case R::non_fixed_drive: return "non_fixed_drive";
    case R::mount_table_unreadable: return "mount_table_unreadable";
    case R::unresolvable: return "unresolvable";
    case R::pseudo_filesystem: return "pseudo_filesystem";
    case R::none: break;
    }
    return "unreadable";
}

/// What an open that produced no descriptor says about the path: a definitive absence, or the closed `cause` it was
/// not examined for. `err` is the errno behind `status`.
struct OpenAnswer {
    bool absent{false};
    std::string cause; ///< empty exactly when `absent`
};

/// Absent only for ENOENT: the name is not there. A hop that is not a directory (ENOTDIR, `/etc/passwd/x`) is a path
/// that cannot be resolved, never an absence. Otherwise the descriptor or spelling refusal when there is one, a path the
/// checked open refused as under a network mount (`mount_refused`) as `network_or_device`, a link
/// swapped in below the judged path or a path that is not an absolute, dot-free spelling as `unresolvable`, a leaf
/// that is not a regular file as `not_regular`, and anything else as `unreadable`.
[[nodiscard]] inline OpenAnswer answer_of_open_failure(yuzu::shared::fs_read::ReadStatus status,
                                                       yuzu::shared::local_path::Refusal refusal, int err) {
    using yuzu::shared::fs_read::ReadStatus;
    if (status == ReadStatus::not_found)
        return err == ENOENT ? OpenAnswer{true, {}} : OpenAnswer{false, "unresolvable"};
    if (refusal != yuzu::shared::local_path::Refusal::none)
        return {false, refusal_cause(refusal)};
    if (status == ReadStatus::mount_refused) // the checked open's own judgement of a run-start network mount
        return {false, "network_or_device"};
    if (status == ReadStatus::link || status == ReadStatus::invalid)
        return {false, "unresolvable"};
    if (status == ReadStatus::not_regular)
        return {false, "not_regular"};
    return {false, "unreadable"};
}

/// Map the outcome of the bounded examine call: only a Completed call that produced a value is
/// trusted; a timeout, a call refused at the helper ceiling and a call that threw are all "not
/// examined, cause timeout" (never absent, never clean).
[[nodiscard]] inline Examined examined_from_call(const std::string& path,
                                                 yuzu::shared::BoundedCallStatus status,
                                                 std::optional<Examined> value) {
    if (status != yuzu::shared::BoundedCallStatus::Completed || !value) {
        Examined e;
        e.path = path;
        e.cause = "timeout";
        return e;
    }
    return std::move(*value);
}

} // namespace yuzu::ioc
