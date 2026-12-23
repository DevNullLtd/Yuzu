#pragma once

/**
 * app_usage_foreground.hpp -- the pure half of the Windows foreground collector: which application
 * was in front, and for how long, over one slice of at most five minutes.
 *
 * The collector is a standing collector of the user-session bridge (ADR-3003, ADR-3020): the daemon
 * runs it in every active session one slice at a time, and each slice emits rows of the form
 * `<key>|<subject>|<milliseconds>` (see agents/core/src/session_standing_state.hpp, whose bounds the
 * constants here are asserted against by test_app_usage_foreground.cpp). This header owns the
 * timeline arithmetic, the closed set of reasons a moment cannot be named and the row grammar. It
 * does no OS call, reads no clock and starts no thread: the Windows shell
 * (app_usage_foreground_win.cpp) gathers the facts and feeds them in.
 *
 * PRIVACY (routed row: app_usage, clause 1): the only thing a row carries about a moment is an
 * application's executable name, or the name of a reason it could not be named. No window title,
 * class name, process id, command line, path or account name ever enters this header, and the
 * Windows shell calls no window-text API (tests/test_app_usage_no_window_text_lexical.py).
 */

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::app_usage::foreground {

// ── The reasons a moment is not an application ───────────────────────────────

/// Why a stretch of time has no application to credit. Closed: every row's subject is either an
/// executable name or one of these names, so a reader can tell "nothing was in front" from "something
/// was, and the collector could not name it".
enum class Unobserved : std::uint8_t {
    no_foreground_window,      ///< the desktop had no foreground window
    secure_desktop,            ///< the input desktop was not the session's (lock screen, UAC prompt)
    access_denied,             ///< the foreground process could not be opened or its image read
    process_gone,              ///< the foreground process had ended before it could be read
    immersive_host_unresolved, ///< a Store-app frame host whose real application could not be found
    subject_cap,               ///< an application the slice has no row for: past its limit, or a
                               ///< name the row grammar cannot carry
};

inline constexpr auto kUnobservedNames = std::to_array<std::string_view>({
    "no_foreground_window",
    "secure_desktop",
    "access_denied",
    "process_gone",
    "immersive_host_unresolved",
    "subject_cap",
});
/// How many reasons there are: the table's length, tied to the last enumerator by the assert below.
inline constexpr std::size_t kUnobservedCount = kUnobservedNames.size();
static_assert(kUnobservedCount == static_cast<std::size_t>(Unobserved::subject_cap) + 1,
              "a new Unobserved reason needs a name in kUnobservedNames, in the same order");

/// The reason's name as it appears in a row's subject. `reason` must be an enumerator.
[[nodiscard]] constexpr std::string_view name_of(Unobserved reason) noexcept {
    return kUnobservedNames[static_cast<std::size_t>(reason)];
}

// ── Slice bounds ─────────────────────────────────────────────────────────────

/// The longest a slice runs, in milliseconds (the daemon's kSliceSeconds).
inline constexpr std::uint64_t kSliceMaxMs = 300'000;
/// Rows in one slice: the daemon's per-slice limit (its kMaxSliceRows).
inline constexpr std::size_t kSliceRowsMax = 62;
/// Applications in one slice. Every unobserved reason may need a row of its own, so the rest of the
/// slice's rows are held for them; a new application past this accumulates as `subject_cap`.
inline constexpr std::size_t kSliceSubjects = kSliceRowsMax - kUnobservedCount;
static_assert(kSliceSubjects == 56);
static_assert(kSliceSubjects + kUnobservedCount == kSliceRowsMax);

// ── What a stretch of time is credited to ────────────────────────────────────

/// One application (`observed`, `name` its normalised executable name) or one unobserved reason
/// (`name` the reason's name). Two subjects are the same only when both fields match, so an
/// application that happens to be called `secure_desktop` is never the reason of that name.
struct Subject {
    bool observed{false};
    std::string name;

    bool operator==(const Subject&) const = default;
};

[[nodiscard]] inline Subject application(std::string exe_key) {
    return Subject{true, std::move(exe_key)};
}
[[nodiscard]] inline Subject unobserved(Unobserved reason) {
    return Subject{false, std::string{name_of(reason)}};
}

/// Milliseconds credited to one subject.
struct Total {
    Subject subject;
    std::uint64_t ms{0};
};

// ── The timeline of one slice ────────────────────────────────────────────────

/// Credits the time between foreground changes to the subject that held the foreground. The first
/// change() starts the slice; close() ends it and hands back one total per subject that held any
/// time, in the order each first held the foreground.
///
/// Bounds, so the daemon never refuses a slice this class built: a slice never credits more than
/// kSliceMaxMs; it never holds more than kSliceSubjects applications and kUnobservedCount reasons,
/// which is kSliceRowsMax rows; the credited times add up to the time between the first change() and
/// the (clamped) close(), never more. A time that goes backwards credits nothing and moves nothing.
class Timeline {
public:
    /// At `t_ms` (a monotonic millisecond count) the foreground became `next`. The time since the
    /// previous change goes to the previous subject. An application the slice has no room for is
    /// credited as `subject_cap` from here on, wherever it comes back.
    void change(std::uint64_t t_ms, Subject next) {
        if (!started_) {
            started_ = true;
            start_ = since_ = t_ms;
        } else {
            credit_until(t_ms);
        }
        current_ = admit(std::move(next));
    }

    /// The slice ended at `t_ms`. Returns the totals and leaves the timeline empty for the next slice.
    [[nodiscard]] std::vector<Total> close(std::uint64_t t_ms) {
        std::vector<Total> out;
        if (started_) {
            credit_until(t_ms);
            std::ranges::copy_if(totals_, std::back_inserter(out),
                                 [](const Total& t) { return t.ms != 0; });
        }
        *this = Timeline{};
        return out;
    }

private:
    void credit_until(std::uint64_t t_ms) {
        t_ms = (std::min)(t_ms, start_ + kSliceMaxMs);
        if (t_ms <= since_)
            return;
        find(current_)->ms += t_ms - since_;
        since_ = t_ms;
    }

    Total* find(const Subject& subject) {
        const auto it = std::ranges::find(totals_, subject, &Total::subject);
        return it == totals_.end() ? nullptr : &*it;
    }

    /// The subject a change is credited to: `next`, or `subject_cap` for an application the slice
    /// has no room for. Makes sure the subject has a total to add to.
    Subject admit(Subject next) {
        if (next.observed && find(next) == nullptr &&
            std::ranges::count(totals_, true, [](const Total& t) { return t.subject.observed; }) >=
                static_cast<std::ptrdiff_t>(kSliceSubjects))
            next = unobserved(Unobserved::subject_cap);
        if (find(next) == nullptr)
            totals_.push_back(Total{next, 0});
        return next;
    }

    bool started_{false};
    std::uint64_t start_{0};
    std::uint64_t since_{0};
    Subject current_;
    std::vector<Total> totals_;
};

} // namespace yuzu::app_usage::foreground
