#pragma once

/**
 * proc_visibility.hpp -- does this host's /proc show every account's processes? The judge of
 * /proc/self/mountinfo text: a /proc mounted with hidepid=2 or above hides the processes of other
 * accounts, so an open of /proc/<pid> that answers "no such file" for a hidden process reads the
 * same as for one that does not exist. Pure: text in, verdict out, no I/O, every OS.
 */

#include <cstddef>
#include <optional>
#include <string_view>

namespace yuzu::shared {

namespace mount_text {

[[nodiscard]] inline bool is_space(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/// Next whitespace-delimited token; advances `s` past it. Empty when none is left.
[[nodiscard]] inline std::string_view next_token(std::string_view& s) noexcept {
    while (!s.empty() && is_space(s.front()))
        s.remove_prefix(1);
    std::size_t n = 0;
    while (n < s.size() && !is_space(s[n]))
        ++n;
    const std::string_view t = s.substr(0, n);
    s.remove_prefix(n);
    return t;
}

/// Calls `fn(line)` for each '\n'-separated line.
template <typename Fn> inline void for_each_line(std::string_view text, Fn&& fn) {
    while (!text.empty()) {
        const std::size_t nl = text.find('\n');
        fn(text.substr(0, nl));
        if (nl == std::string_view::npos)
            break;
        text.remove_prefix(nl + 1);
    }
}

} // namespace mount_text

enum class ProcVisibility { visible, hidden, unknown };

/// The verdict of one /proc mount's comma-separated super-options: `hidepid=<v>` absent, 0, off, 1 or noaccess ->
/// visible (under hidepid=1 the open is refused with EPERM, not ENOENT; measured as permission_denied for uid 65534 on a
/// WSL2 6.18 kernel, README Privileges); any other value (2, invisible, 4, ptraceable, or one this code does not know)
/// -> hidden. Kernels before 5.8 print the number, later ones the name, so both are accepted. A caller that reads the
/// files inside /proc/<pid> (pgrep does) passes `needs_contents`: 1 and noaccess hide those too.
[[nodiscard]] inline ProcVisibility hidepid_visibility(std::string_view super_options,
                                                       bool needs_contents = false) {
    ProcVisibility v = ProcVisibility::visible;
    while (!super_options.empty()) {
        const std::size_t c = super_options.find(',');
        const std::string_view o = super_options.substr(0, c);
        if (o.starts_with("hidepid=")) {
            const std::string_view val = o.substr(8);
            const bool open_only = !needs_contents && (val == "1" || val == "noaccess");
            if (!(val == "0" || val == "off" || open_only))
                v = ProcVisibility::hidden;
        }
        if (c == std::string_view::npos)
            break;
        super_options.remove_prefix(c + 1);
    }
    return v;
}

/// A line counts when its mount point (field 5) is exactly `/proc` and the filesystem type after the ` - ` separator is
/// `proc`. The LAST counting line decides (a later mount covers an earlier one) through hidepid_visibility over its
/// super-options. No counting line -> unknown.
[[nodiscard]] inline ProcVisibility proc_visibility(std::string_view mountinfo,
                                                    bool needs_contents = false) {
    std::optional<ProcVisibility> verdict;
    mount_text::for_each_line(mountinfo, [&](std::string_view line) {
        const std::size_t sep = line.find(" - ");
        if (sep == std::string_view::npos)
            return;
        std::string_view pre = line.substr(0, sep);
        std::string_view post = line.substr(sep + 3);
        // field 5 of the pre-separator part is the mount point.
        std::string_view point;
        for (int i = 0; i < 5; ++i) {
            point = mount_text::next_token(pre);
            if (point.empty())
                return;
        }
        if (point != "/proc")
            return;
        const std::size_t t1 = post.find(' ');
        if (post.substr(0, t1) != "proc" || t1 == std::string_view::npos)
            return;
        post.remove_prefix(t1 + 1);
        const std::size_t t2 = post.find(' '); // skip the mount source
        if (t2 == std::string_view::npos)
            return;
        std::string_view opts = post.substr(t2 + 1);
        opts = opts.substr(0, opts.find(' '));
        verdict = hidepid_visibility(opts, needs_contents);
    });
    return verdict.value_or(ProcVisibility::unknown);
}

} // namespace yuzu::shared
