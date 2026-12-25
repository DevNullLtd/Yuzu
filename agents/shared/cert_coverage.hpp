/**
 * cert_coverage.hpp -- the one typed coverage model of the certificate actions (discover, scan, walk and protocols):
 * the state of a source, the closed table of reasons, the one `is_gap`, and the per-source tally that turns the
 * statuses a source met into the coverage row's state and reasons list. Pure and portable: no I/O.
 *
 * STATES. `complete`, `partial`, `inaccessible`, `unsupported` (a source this OS does not have: not a gap),
 * `not_attempted` (a source the action chose not to read: a gap) and `continuing` (a source the slice cut with
 * nothing unread: not a gap). `is_gap` is a total function of the state alone; there is no reason exception.
 *
 * REASONS. One closed table. `Reason` is a token of it. Its literal constructor is constexpr: an unknown literal in a
 * constant evaluation (a constexpr table, a static_assert) does not compile, and an unknown literal anywhere else
 * compiles and stops the process at its first use, before any row carries it, never an empty or invented reason. The
 * build-time net for those is lexical and best effort: check 4 of tests/test_certificates_one_pipeline_lexical.py
 * holds every quoted token at a known Reason construction shape to this table. A run-time token goes through
 * `reason_from`, which answers nothing for a token the table does not hold, so the caller states its fallback.
 *
 * TALLY. A source reports every distinct reason it met, in first-met order, each with its count when it met it more
 * than once, up to kMaxTallyReasons distinct ones, a further one standing for itself as `more_reasons`.
 */
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::shared::cert {

enum class CoverageState : std::uint8_t { complete, partial, inaccessible, unsupported, not_attempted, continuing };

inline constexpr std::array<std::string_view, 6> kCoverageStateTokens = {"complete",    "partial",       "inaccessible",
                                                                         "unsupported", "not_attempted", "continuing"};

[[nodiscard]] constexpr std::string_view token(CoverageState s) noexcept {
    const auto i = static_cast<std::size_t>(s);
    return i < kCoverageStateTokens.size() ? kCoverageStateTokens[i] : kCoverageStateTokens[4];
}

[[nodiscard]] constexpr std::optional<CoverageState> state_from(std::string_view t) noexcept {
    for (std::size_t i = 0; i < kCoverageStateTokens.size(); ++i)
        if (kCoverageStateTokens[i] == t)
            return static_cast<CoverageState>(i);
    return std::nullopt;
}

/// Whether a source that ended in `s` makes the whole answer partial. The one table, a total switch.
[[nodiscard]] constexpr bool is_gap(CoverageState s) noexcept {
    switch (s) {
    case CoverageState::partial:
    case CoverageState::inaccessible:
    case CoverageState::not_attempted:
        return true;
    case CoverageState::complete:
    case CoverageState::unsupported:
    case CoverageState::continuing:
        return false;
    }
    return true;
}

/// The reserved token that stands for the reasons past the cap of a coverage row's list.
inline constexpr std::string_view kMoreReasons = "more_reasons";

/// EVERY reason token a coverage row (or an `ok` trailer) can carry; the definition, the README and the tests are
/// pinned to this table. A reason added to a source is added here in the same change.
/// `over_object_bound` names an object past its ceiling (4 MiB, and 16 MiB for a certificate or a revocation list, which are
/// delivered in pieces between them); `prop_over_bound` a property past the ceiling its place's long properties share (4 MiB).
inline constexpr std::array<std::string_view, 75> kReasons = {
    "absent", "permission_denied", "root_is_link", "network_mount", "profile_hive_not_loaded", "hku_list_incomplete",
    "user_stores_absent", "needs_user_session", "store_changed_during_read", "duplicate_run_over_page", "over_object_bound", "prop_over_bound",
    "deadline_exceeded", "resource_exhausted", "call_in_progress", "abandoned_call_pending", "open_failed", "not_readable",
    "read_failed", "unreadable_directory", "unreadable_file", "file_busy", "walk_budget", "name_too_long", "not_supported_here",
    "no_progress", "keystore_locked", "format_unsupported", "kdf_over_bound",
    "user_dir_unmeasured", "legacy_cipher_unavailable", "owner_or_link_refused", "reparse_point_not_read",
    "private_namespace", "fstype_not_allowed", "duplicate_mount", "behind_network_mount", "firmlinks_only", "snapshot",
    "volume_unidentified",
    "unreadable", "refused_mount", "mount_table_unreadable", "link_not_followed", "not_regular", "config_over_parse_bound",
    "value_over_bound", "include_depth", "include_files", "include_entries", "include_unsupported",
    "include_path_refused", "unsupported_layout", "named_file_absent", "unsupported_encoding", "registry_child_cap",
    "malformed_config", "malformed_xml", "block_ref_cap", "path_unresolved", "binary_plist_unsupported",
    "no_fixed_location", "implicit_certificate_selection", "no_system_policy_file", "ipsec_policy_format",
    "profiles_not_readable", "winrm_listener_format", "changed", "source_row_cap", "binding_unresolved",
    "source_changed", "source_work_budget", "source_failed", "no_source_here", "plan_changed"};
// kMoreReasons marks a cut list: it is never a source's own reason, so it is not in the table.

[[nodiscard]] constexpr bool is_reason(std::string_view t) noexcept {
    return std::ranges::find(kReasons, t) != kReasons.end();
}

/// Reached only by a literal that is not in kReasons: add it to the table.
[[noreturn]] inline void unknown_reason_token() noexcept { std::abort(); }

/// A token of the closed table, or empty (no reason). A literal not in the table fails the compile only when the
/// constructor is constant-evaluated; any other call compiles and stops the process when it runs (the lexical gate's
/// check 4 is the build-time net for those). The constructor is constexpr, not consteval, because MSVC refuses a
/// consteval converting constructor in a braced initializer of a non-constexpr function (C7595).
class Reason {
public:
    constexpr Reason() noexcept = default;
    constexpr Reason(const char* literal) noexcept : v_(literal) { // NOLINT(google-explicit-constructor): a literal is the call site
        if (!v_.empty() && !is_reason(v_))
            unknown_reason_token(); // not constexpr: a constant evaluation reaching it does not compile
    }
    [[nodiscard]] constexpr std::string_view view() const noexcept { return v_; }
    [[nodiscard]] constexpr bool empty() const noexcept { return v_.empty(); }
    [[nodiscard]] std::string str() const { return std::string(v_); } // a token of the closed table, never secret
    friend constexpr bool operator==(const Reason&, const Reason&) noexcept = default;

private:
    friend constexpr std::optional<Reason> reason_from(std::string_view) noexcept;
    struct Checked {};
    constexpr Reason(std::string_view v, Checked) noexcept : v_(v) {}
    std::string_view v_;
};

/// The reason a run-time token names, or nothing when the table does not hold it (empty is the empty reason).
[[nodiscard]] constexpr std::optional<Reason> reason_from(std::string_view t) noexcept {
    if (t.empty())
        return Reason{};
    const auto it = std::ranges::find(kReasons, t);
    if (it == kReasons.end())
        return std::nullopt;
    return Reason{*it, Reason::Checked{}}; // the table's own storage, never the caller's
}

/// How one source ended, or one gap it met: the state, the reason, and the place it concerns (the path of an unread
/// file, directory or link; empty when the status names none).
struct SourceStatus {
    CoverageState state = CoverageState::complete;
    Reason reason;
    std::string at;
};

/// The distinct reasons one source met and the state they give, in the order they were met.
class CoverageTally {
public:
    static constexpr std::size_t kMaxTallyReasons = 8;

    struct Entry {
        Reason reason;
        std::uint32_t count = 0;
    };

    /// Records one status. The reason joins the list (or counts again); the state feeds the verdict.
    void add(CoverageState state, Reason reason, std::uint32_t times = 1) {
        if (is_gap(state)) {
            if (!gap_state_)
                gap_state_ = state;
        } else if (state != CoverageState::complete && !other_state_) {
            other_state_ = state;
        }
        if (reason.empty())
            return;
        if (const auto it = std::ranges::find(entries_, reason, &Entry::reason); it != entries_.end())
            it->count += times;
        else if (entries_.size() < kMaxTallyReasons)
            entries_.push_back({reason, times});
        else
            more_ = true;
    }

    /// Folds another source's tally in: its reasons after this one's, its counts added.
    void merge(const CoverageTally& other) {
        for (const Entry& e : other.entries_)
            add(CoverageState::complete, e.reason, e.count);
        if (!gap_state_)
            gap_state_ = other.gap_state_;
        if (!other_state_)
            other_state_ = other.other_state_;
        more_ = more_ || other.more_;
    }

    /// The first gap's state, else the first other non-complete state, else complete.
    [[nodiscard]] CoverageState state() const noexcept {
        return gap_state_ ? *gap_state_ : other_state_ ? *other_state_ : CoverageState::complete;
    }
    [[nodiscard]] bool gap() const noexcept { return gap_state_.has_value(); }
    [[nodiscard]] const std::vector<Entry>& entries() const noexcept { return entries_; }
    [[nodiscard]] bool more() const noexcept { return more_; }
    /// The first reason met, empty when none.
    [[nodiscard]] Reason first_reason() const noexcept { return entries_.empty() ? Reason{} : entries_.front().reason; }

    /// The coverage row's reasons column: `-`, or the tokens comma-joined, each `*<count>` when met more than once.
    [[nodiscard]] std::string reasons() const {
        if (entries_.empty() && !more_)
            return "-";
        std::string out;
        for (const Entry& e : entries_) {
            if (!out.empty())
                out += ',';
            out += e.reason.view();
            if (e.count > 1)
                out += '*' + std::to_string(e.count);
        }
        if (more_)
            out += (out.empty() ? "" : ",") + std::string(kMoreReasons);
        return out;
    }

private:
    std::vector<Entry> entries_;
    std::optional<CoverageState> gap_state_, other_state_;
    bool more_ = false;
};

/// The longest a coverage row's reasons column can be: the cap of distinct reasons, each the longest table token with
/// its `*<count>` (a u32), the commas and the reserved `more_reasons`. A row clamps to it and sizes its room from it.
inline constexpr std::size_t kMaxReasonsListBytes = [] {
    std::size_t longest = 0;
    for (const auto r : kReasons)
        longest = (std::max)(longest, r.size());
    constexpr std::size_t kCountBytes = 1 + 10; // `*` and the digits of a u32
    return CoverageTally::kMaxTallyReasons * (longest + kCountBytes + 1) + kMoreReasons.size();
}();

} // namespace yuzu::shared::cert
