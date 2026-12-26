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
#include <format>
#include <iterator>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <yuzu/string_utils.hpp>

#include "app_usage_parsers.hpp" // normalise_exe_key: the one executable-name rule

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
/// change() starts the slice; finish() ends it and hands back one total per subject that held any
/// time, in the order each first held the foreground.
///
/// Bounds, so the daemon never refuses a slice this class built: a slice never credits more than
/// kSliceMaxMs; it never holds more than kSliceSubjects applications and kUnobservedCount reasons,
/// which is kSliceRowsMax rows; the credited times add up to the time between the first change() and
/// the (clamped) finish(), never more. A time that goes backwards credits nothing and moves nothing.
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
    [[nodiscard]] std::vector<Total> finish(std::uint64_t t_ms) {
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

// ── One observation of the foreground ────────────────────────────────────────

/// Why the foreground process could not be opened: the shell maps the OS error to one of these.
enum class OpenError : std::uint8_t {
    none,          ///< opened
    access_denied, ///< any refusal (the process is protected, or the agent may not open it)
    process_gone,  ///< the process id named no process any longer
};

/// What the shell saw at one foreground change. Paths are read once, reduced to an executable name
/// by classify() and dropped; nothing else about the process is ever gathered.
struct ForegroundFacts {
    bool input_desktop_ours{true}; ///< the input desktop could be opened and is this session's
    bool has_window{false};        ///< the desktop had a foreground window
    OpenError open_error{OpenError::none};
    std::string image_path;       ///< the foreground window's process image; empty when unreadable
    std::string child_image_path; ///< for a Store-app frame host: the real application's image
};

/// The Store-app frame host: it owns the foreground window of a packaged app, whose own process is
/// one of the window's children.
inline constexpr std::string_view kImmersiveHost = "applicationframehost.exe";

/// What normalise_exe_key answers for an image path that names no file (empty, or ending in a
/// separator). It is a placeholder, never an application's name.
inline constexpr std::string_view kUnknownKey = "(unknown)";

/// True when a normalised name goes into a row as it stands: the escaped form (a pipe takes one more
/// byte, a backslash and a line break keep their length) is at most the daemon's subject limit and
/// holds no control byte. A slice with one row the daemon cannot read is refused WHOLE.
[[nodiscard]] inline bool fits_row(std::string_view exe_key) noexcept {
    constexpr std::size_t kSubjectBytesMax = 128; // the daemon's kMaxSubjectBytes
    std::size_t escaped = exe_key.size();
    for (const char c : exe_key) {
        const auto u = static_cast<unsigned char>(c);
        if (c == '|')
            ++escaped;
        else if ((u < 0x20 && c != '\r' && c != '\n') || u == 0x7F)
            return false;
    }
    return escaped <= kSubjectBytesMax;
}

/// The subject a foreground observation is credited to. The order is the order of the facts: no
/// input desktop of ours, no window, a process that could not be opened, a Store-app frame host, an
/// image path that names no file, and last a name the row cannot carry.
[[nodiscard]] inline Subject classify(const ForegroundFacts& facts) {
    if (!facts.input_desktop_ours)
        return unobserved(Unobserved::secure_desktop);
    if (!facts.has_window)
        return unobserved(Unobserved::no_foreground_window);
    if (facts.open_error == OpenError::process_gone)
        return unobserved(Unobserved::process_gone);
    if (facts.open_error != OpenError::none || facts.image_path.empty())
        return unobserved(Unobserved::access_denied);
    std::string exe_key = normalise_exe_key(facts.image_path);
    if (exe_key == kImmersiveHost) {
        if (!facts.child_image_path.empty())
            exe_key = normalise_exe_key(facts.child_image_path);
        if (exe_key == kImmersiveHost)
            return unobserved(Unobserved::immersive_host_unresolved);
    }
    if (exe_key == kUnknownKey) // no file named: no row under a made-up name (ADR-3020 D2)
        return unobserved(Unobserved::access_denied);
    if (!fits_row(exe_key))
        return unobserved(Unobserved::subject_cap);
    return application(std::move(exe_key));
}

// ── Rows and the slice clock ─────────────────────────────────────────────────

/// One row of a slice: `foreground|<exe_key>|<ms>` for an application, `unobserved|<reason>|<ms>` for
/// a reason. The ONLY writer of a row: the name goes through safe_output_field, so it can add no
/// field and no line to the pipe grammar.
[[nodiscard]] inline std::string slice_row(const Subject& subject, std::uint64_t ms) {
    return std::format("{}|{}|{}", subject.observed ? "foreground" : "unobserved",
                       yuzu::util::safe_output_field(subject.name), ms);
}

/// Milliseconds from `now_ms` to the slice's end (`expires_at_s`, whole seconds, both on the wall
/// clock): unrounded, 0 when the end has passed and never more than a whole slice.
[[nodiscard]] constexpr std::uint64_t time_left_ms(std::int64_t expires_at_s,
                                                   std::int64_t now_ms) noexcept {
    constexpr std::int64_t kMaxSeconds = INT64_MAX / 1000;
    if (expires_at_s <= 0)
        return 0;
    if (expires_at_s >= kMaxSeconds)
        return kSliceMaxMs;
    const std::int64_t end_ms = expires_at_s * 1000;
    if (now_ms < 0)
        now_ms = 0;
    if (end_ms <= now_ms)
        return 0;
    return (std::min)(static_cast<std::uint64_t>(end_ms - now_ms), kSliceMaxMs);
}

} // namespace yuzu::app_usage::foreground
