#pragma once

/**
 * fs_walk_fixture_tree.hpp -- the in-memory filesystem fixture for the walker seam (fs_walk.hpp).
 *
 *   MemTree     an in-memory FsOps with a fake clock that records every listing, open and read, and
 *               can be told to fail an open, fail a read, or report a file as changed.
 *
 * Header-only and portable: it uses no OS header, so every test that includes it builds on all three
 * hosts.
 */

#include <fs_walk.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace yuzu::shared::fs_walk::fixture {

// ---- in-memory filesystem and fake clock ----

struct MemTree {
    using Type = DirEntry::Type;
    using Clock = std::chrono::steady_clock;

    struct Read {
        std::string path;
        std::uint64_t offset;
        std::size_t len;
    };

    std::map<std::string, std::vector<DirEntry>> dirs;
    std::map<std::string, std::string> files;
    std::map<std::string, std::int64_t> mtimes;

    // What the scan did.
    std::vector<std::string> listed; // every directory list() was called with, in order
    struct PageCall {
        std::string dir;
        ListFloor floor;
    };
    std::vector<PageCall> page_calls; // every list_page() call, in order
    std::map<std::string, int> opens;
    int total_opens{0};
    std::vector<Read> reads;

    // Faults.
    std::set<std::string> unopenable;
    std::set<std::string> changed;
    std::function<bool(const std::string& path, std::uint64_t off, std::size_t len)> fail_read;

    // Fake clock: advances only by these steps.
    Clock::time_point clock{Clock::time_point{} + std::chrono::seconds(1000)};
    std::chrono::milliseconds list_step{0};
    std::chrono::milliseconds open_step{0};

    static constexpr std::int64_t kDefaultMtime = 1700000000;

    /// Lists `path` as an entry of its parent without giving it a listing of its own: a directory
    /// that cannot be listed.
    void dangling_dir(const std::string& path) { link_into_parent(path, Type::dir); }

    void add_dir(const std::string& path) {
        link_into_parent(path, Type::dir);
        dirs.try_emplace(path);
    }

    /// Lists `path` as a link in its parent: the walk counts it and never enters it.
    void add_link(const std::string& path) { link_into_parent(path, Type::link); }

    void add_file(const std::string& path, std::string content) {
        link_into_parent(path, Type::file);
        files[path] = std::move(content);
    }

    [[nodiscard]] FsOps ops() {
        FsOps o;
        o.list = [this](const std::string& d, std::size_t cap) {
            listed.push_back(d);
            clock += list_step;
            ListResult r;
            const auto it = dirs.find(d);
            if (it == dirs.end()) {
                r.error = true;
                return r;
            }
            r.entries = it->second;
            if (r.entries.size() > cap) {
                r.entries.resize(cap);
                r.truncated = true;
            }
            return r;
        };
        // The paged listing: the page PageSelector selects from the directory's entries, with no identity (a
        // test that needs one decorates the call, as it does list()).
        o.list_page = [this](const std::string& d, const ListFloor& floor, std::size_t cap,
                             const std::function<bool()>&) {
            page_calls.push_back({d, floor});
            if (floor.name.empty())
                listed.push_back(d); // the first page of a directory is a listing of it
            clock += list_step;
            ListResult r;
            const auto it = dirs.find(d);
            if (it == dirs.end()) {
                r.error = true;
                return r;
            }
            PageSelector page(floor, cap);
            for (const DirEntry& e : it->second)
                page.add(e);
            return page.finish();
        };
        o.open_file = [this](const std::string& path) -> std::optional<FileView> {
            ++opens[path];
            ++total_opens;
            clock += open_step;
            const auto it = files.find(path);
            if (it == files.end() || unopenable.count(path))
                return std::nullopt;
            FileView fv;
            fv.size = it->second.size();
            const auto m = mtimes.find(path);
            fv.mtime = m == mtimes.end() ? kDefaultMtime : m->second;
            fv.read_at = [this, path](std::uint64_t off, std::size_t len) -> std::optional<std::string> {
                reads.push_back({path, off, len});
                if (fail_read && fail_read(path, off, len))
                    return std::nullopt;
                const std::string& data = files[path];
                if (off >= data.size())
                    return std::string{};
                return data.substr(static_cast<std::size_t>(off), len);
            };
            fv.unchanged = [this, path] { return changed.count(path) == 0; };
            return fv;
        };
        o.now = [this] { return clock; };
        return o;
    }

private:
    void link_into_parent(const std::string& path, Type type) {
        const auto slash = path.rfind('/');
        if (slash == std::string::npos || slash == 0)
            return;
        const std::string parent = path.substr(0, slash);
        const std::string name = path.substr(slash + 1);
        auto& list = dirs[parent];
        const bool present = std::any_of(list.begin(), list.end(),
                                         [&](const DirEntry& e) { return e.name == name; });
        if (!present)
            list.push_back({name, type});
        link_into_parent(parent, Type::dir);
    }
};


} // namespace yuzu::shared::fs_walk::fixture
