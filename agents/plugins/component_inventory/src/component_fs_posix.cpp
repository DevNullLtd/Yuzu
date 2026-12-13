/**
 * component_fs_posix.cpp -- the choice of what the component inventory walks on Linux and macOS
 * (component_legs.hpp): the candidate roots of each kind, the mount-table planning that drops a root on or
 * under a network mount, the link refusal on a root, and the scan and sweep targets built from them.
 *
 * The filesystem those roots are walked through, with its no-link, no-network-mount and residual rules,
 * is the shared POSIX leg (agents/shared/fs_walk_posix.hpp); this file only binds it to a Targets.
 */
#include "component_legs.hpp"

#if !defined(_WIN32)

#include <macos_network_mounts.hpp> // self-gated to __APPLE__

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <optional>
#include <string_view>
#include <unordered_set>
#include <utility>

#include <unistd.h>

namespace yuzu::component_inventory {

namespace {

[[nodiscard]] bool within(const std::string& path, const std::string& base) {
    if (base == "/")
        return true;
    return path == base ||
           (path.size() > base.size() && path.compare(0, base.size(), base) == 0 && path[base.size()] == '/');
}

[[nodiscard]] std::string strip_trailing_slash(std::string p) {
    while (p.size() > 1 && p.back() == '/')
        p.pop_back();
    return p;
}

#if defined(__APPLE__)

[[nodiscard]] std::optional<std::vector<std::string>> read_network_mounts() {
    return shared::read_macos_network_mounts();
}

#else

// /proc/<pid>/mountinfo through the shared bounded reader, keeping the network mounts. A line the parser cannot read is
// a mount this plan did not see, so it makes the table unreadable, as does a table of more mount points than the reader
// keeps.
[[nodiscard]] std::optional<std::vector<std::string>> read_network_mounts() {
    auto table = shared::fs_walk::read_mount_table(
        [](const shared::MountEntry& e) { return shared::is_network_fstype(e.fstype); });
    if (!table || table->malformed > 0)
        return std::nullopt;
    std::vector<std::string> mounts;
    mounts.reserve(table->entries.size());
    for (auto& e : table->entries)
        mounts.push_back(std::move(e.mount_point));
    return mounts;
}

#endif

} // namespace

std::vector<std::string> candidate_roots() {
#if defined(__APPLE__)
    // Cheap roots first: the walk has one entry budget, and /Applications (app bundles) can spend it all.
    return {"/Library/Java", "/usr/local", "/opt/homebrew", "/Applications"};
#else
    // Cheap roots first, for the same reason: a large /opt must not starve /usr/lib/jvm.
    return {"/usr/lib/jvm", "/usr/share/java", "/usr/share/maven", "/usr/local/lib", "/usr/local/share", "/opt"};
#endif
}

std::vector<std::string> native_candidate_roots() {
#if defined(__APPLE__)
    return {"/Applications", "/usr/local", "/opt/homebrew"};
#else
    return {"/opt", "/usr/local/lib"};
#endif
}

std::vector<std::string> native_excluded_dirs() {
#if defined(__APPLE__)
    return {"/usr/local/Cellar", "/opt/homebrew/Cellar"};
#else
    return {};
#endif
}

namespace {

/// `python3` (when `bare`) or `python3.<digits>`: the name of an interpreter's library directory.
[[nodiscard]] bool is_python_dir_name(std::string_view n, bool bare) {
    constexpr std::string_view kPrefix = "python3";
    if (!n.starts_with(kPrefix))
        return false;
    n.remove_prefix(kPrefix.size());
    if (n.empty())
        return bare;
    if (n.size() < 2 || n.front() != '.')
        return false;
    return std::ranges::all_of(n.substr(1), [](char c) { return c >= '0' && c <= '9'; });
}

/// The `python3[.N]` children of `parent`, sorted so the walk order does not depend on the lister. A parent
/// that could not be listed is offered itself, so the root checks count a network mount or a link and the
/// walk reports an unreadable one, instead of the parent vanishing without a count.
void append_python_dirs(std::vector<std::string>& out, const ChildLister& children, const std::string& parent,
                        bool bare) {
    auto listed = children(parent);
    if (!listed) {
        out.push_back(parent);
        return;
    }
    std::vector<std::string> names;
    for (auto& n : *listed)
        if (is_python_dir_name(n, bare))
            names.push_back(std::move(n));
    std::ranges::sort(names);
    for (const auto& n : names)
        out.push_back(parent + '/' + n);
}

} // namespace

std::vector<std::string> python_candidate_roots(const ChildLister& children) {
    std::vector<std::string> roots;
#if defined(__APPLE__)
    roots.push_back("/Library/Frameworks/Python.framework/Versions");
    append_python_dirs(roots, children, "/opt/homebrew/lib", false);
    append_python_dirs(roots, children, "/usr/local/lib", false);
#else
    // /usr/lib is deliberately absent: the package manager owns the interpreter trees under it.
    append_python_dirs(roots, children, "/usr/local/lib", true);
    roots.push_back("/opt");
#endif
    return roots;
}

std::vector<std::string> node_candidate_roots() {
#if defined(__APPLE__)
    return {"/opt/homebrew/lib/node_modules", "/usr/local/lib/node_modules", "/Applications"};
#else
    return {"/usr/lib/node_modules", "/usr/local/lib/node_modules", "/opt"};
#endif
}

Targets plan_targets(const std::vector<std::string>& candidates, const std::vector<std::string>& network_mount_points,
                     bool table_ok) {
    Targets t;
    if (!table_ok) {
        t.mount_table_unreadable = true;
        return t;
    }
    std::vector<std::string> mounts;
    for (const auto& m : network_mount_points)
        if (!m.empty())
            mounts.push_back(strip_trailing_slash(m));

    for (const auto& root : candidates) {
        if (std::ranges::any_of(mounts, [&](const std::string& m) { return within(root, m); })) {
            ++t.roots_network_skipped;
            continue;
        }
        t.roots.push_back(root);
        for (const auto& m : mounts)
            if (within(m, root) && std::ranges::find(t.network_mounts, m) == t.network_mounts.end())
                t.network_mounts.push_back(m);
    }
    return t;
}

void drop_unreachable_roots(Targets& t, AccessLog on_access) {
    const PosixFs fs{t.network_mounts, std::move(on_access)};
    std::erase_if(t.roots, [&](const std::string& root) {
        const Acquired a = fs.acquire(root);
        if (a.opened())
            return false;
        if (a.link) {
            ++t.roots_link_skipped;
            return true;
        }
        return a.err == ENOENT || a.err == ENOTDIR; // nothing to walk; any other failure stays to be reported
    });
}

Targets scan_targets(const std::vector<std::string>& candidates, const MountTableReader& read_mounts,
                     AccessLog on_access) {
    const auto mounts = read_mounts();
    Targets t = plan_targets(candidates, mounts.value_or(std::vector<std::string>{}), mounts.has_value());
    drop_unreachable_roots(t, std::move(on_access));
    return t;
}

Targets scan_targets() {
    return scan_targets(candidate_roots(), read_network_mounts);
}

Targets scan_native_targets() {
    return scan_targets(native_candidate_roots(), read_network_mounts);
}

ChildLister make_child_lister(const decltype(FsOps::list)& list) {
    return [list](const std::string& dir) -> std::optional<std::vector<std::string>> {
        const ListResult lr = list(dir, WalkLimits{}.max_dir_entries);
        // A listing cut at the walk's per-directory cap holds only some of the python3.N names, and the
        // walk reports the same cut as dir_truncated. Offering the parent as a root in their place makes
        // the answer say so; a partial root set must never read as the whole one.
        if (lr.error || lr.truncated)
            return std::nullopt;
        std::vector<std::string> names;
        for (const auto& e : lr.entries)
            // A network mount is kept too: it is never opened here, and as a root it is counted into
            // roots_network_skipped by plan_targets instead of vanishing uncounted.
            if (e.type == DirEntry::Type::dir || e.type == DirEntry::Type::link ||
                e.type == DirEntry::Type::network_mount)
                names.push_back(e.name);
        return names;
    };
}

Targets scan_python_targets() {
    const auto mounts = read_network_mounts();
    if (!mounts)
        return scan_targets({}, [] { return std::nullopt; }); // no table, no listing: reported as unreadable
    const PosixFs fs{*mounts};
    const ChildLister children = make_child_lister(
        [&fs](const std::string& dir, std::size_t cap) { return fs.list(dir, cap); });
    return scan_targets(python_candidate_roots(children), [&mounts] { return mounts; });
}

Targets scan_node_targets() {
    return scan_targets(node_candidate_roots(), read_network_mounts);
}

SweepTargets sweep_targets(const std::array<std::optional<std::vector<std::string>>, 4>& candidates,
                           const MountTableReader& read_mounts, AccessLog on_access) {
    const auto mounts = read_mounts();
    SweepTargets out;
    out.all.mount_table_unreadable = !mounts;
    // The union keeps first-seen order. The sets keep each append one lookup: a python parent
    // can name tens of thousands of roots.
    std::unordered_set<std::string> seen_roots;
    std::unordered_set<std::string> seen_mounts;
    const auto add_once = [](std::vector<std::string>& to, std::unordered_set<std::string>& seen,
                             const std::vector<std::string>& from) {
        for (const auto& s : from)
            if (seen.insert(s).second)
                to.push_back(s);
    };
    for (std::size_t k = 0; k < candidates.size(); ++k) {
        if (!candidates[k])
            continue;
        Targets t = scan_targets(*candidates[k], [&mounts] { return mounts; }, on_access);
        add_once(out.all.roots, seen_roots, t.roots);
        add_once(out.all.network_mounts, seen_mounts, t.network_mounts);
        out.kinds[k] = std::move(t);
    }
    return out;
}

SweepTargets sweep_targets(const std::array<bool, 4>& requested) {
    const auto mounts = read_network_mounts();
    std::array<std::optional<std::vector<std::string>>, 4> candidates;
    if (requested[0])
        candidates[0] = candidate_roots();
    if (requested[1]) {
        candidates[1].emplace(); // no table, no listing: reported as unreadable
        if (mounts) {
            const PosixFs fs{*mounts};
            candidates[1] = python_candidate_roots(make_child_lister(
                [&fs](const std::string& dir, std::size_t cap) { return fs.list(dir, cap); }));
        }
    }
    if (requested[2])
        candidates[2] = node_candidate_roots();
    if (requested[3])
        candidates[3] = native_candidate_roots();
    return sweep_targets(candidates, [&mounts] { return mounts; });
}

std::vector<std::string> sweep_root_order() {
#if defined(__APPLE__)
    return {"/Library/Java", "/Library/Frameworks/Python.framework/Versions", "/usr/local", "/opt/homebrew",
            "/Applications"};
#else
    return {"/usr/lib/jvm",   "/usr/share/java",  "/usr/share/maven", "/usr/lib/node_modules",
            "/usr/local/lib", "/usr/local/share", "/opt"};
#endif
}

FsOps make_fs_ops(const Targets& targets, AccessLog on_access) {
    return yuzu::shared::fs_walk::make_fs_ops(targets.network_mounts, std::move(on_access));
}

} // namespace yuzu::component_inventory

#endif // !_WIN32
