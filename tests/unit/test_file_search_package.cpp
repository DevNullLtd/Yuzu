/**
 * test_file_search_package.cpp -- the package_files action of the files plugin
 * (agents/plugins/files/src/file_search_package.hpp), proven over fakes only: a mount table parsed
 * from text, a fake database read, a fake probe over a path map, a fake clock and a fake bounded runner.
 * No real filesystem, database, process, clock, thread or sleep is used.
 *
 * MUTATION NOTES (each case FAILS if the named production rule is removed):
 *  - paths: probing a path split_package_path refuses, or a path on a mount the plan does not search (a
 *    refused one, or one dropped by the volume cap), fails the hostile-path and mount cases.
 *  - alias: accepting any other target text, reading a link text twice or for another name, probing the
 *    rewritten path without mapping its mount again, or following a second link fails the alias cases.
 *  - paging: probing under a changed list, or a resume that repeats or skips a path, fails the paging cases.
 *  - shape: a failed answer with no coverage row, or an invalid or busy answer with one, fails checked().
 */
#include <catch2/catch_test_macros.hpp>

#include "file_search_package.hpp"
#include "file_search_test_support.hpp"
#include "local_dispatcher.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::file_search;
using namespace yuzu::file_search_test;
namespace fsr = yuzu::shared::file_search;
using yuzu::agent::BoundedStatus;
using yuzu::agent::PackageFilesInstance;
using yuzu::agent::PackageFilesRead;
using Strs = std::vector<std::string>;

namespace {

struct Rig {
    Mounts mounts;
    SearchState state;
    std::atomic<bool> slot{false};
    Boundaries b{.state = state, .slot = slot};
    PackageBoundaries p{.search = b};

    // the world
    PackageFilesRead db;
    std::map<std::string, ProbeKind> tree;                    // what a probed path is; any other is missing
    std::map<std::string, std::optional<std::string>> top;    // name -> a top-level link and its text
    fsr::Clock::time_point clock{};
    std::chrono::milliseconds look_costs{0};
    std::function<void()> on_look;

    // what the slice did
    int mount_reads{0};
    int runner_calls{0};
    int reads{0};
    int probes_made{0};
    std::chrono::milliseconds read_deadline{0};
    Strs looked;
    Strs link_reads;
    enum class Mode { run, timeout, reject } mode{Mode::run};
    std::function<WorkResult()> held;

    Rig() {
        mounts.add("/", "ext4", "8:1");
        db.status = BoundedStatus::Completed;
        db.database_found = true;
        b.read_mounts = [this](const std::string& root) {
            ++mount_reads;
            CHECK(root == "/");
            return std::optional<yuzu::shared::MountTable>(mounts.table());
        };
        b.run_bounded = [this](std::chrono::milliseconds, std::function<WorkResult()> work) -> RunOutcome<WorkResult> {
            ++runner_calls;
            if (mode == Mode::reject)
                return {RunStatus::rejected, std::nullopt};
            if (mode == Mode::timeout) {
                held = std::move(work);
                return {RunStatus::timed_out, std::nullopt};
            }
            return {RunStatus::completed, work()};
        };
        b.now = [this] { return clock; };
        b.sleep = [this](std::chrono::milliseconds d) { clock += d; };
        p.read_package = [this](const std::string& name, std::chrono::milliseconds deadline) {
            ++reads;
            CHECK(name == "demo");
            read_deadline = deadline;
            return db;
        };
        p.make_probe = [this] {
            ++probes_made;
            PackageProbe probe;
            probe.look = [this](const Strs& components) {
                std::string path;
                for (const auto& c : components)
                    path += "/" + c;
                looked.push_back(path);
                clock += look_costs;
                if (on_look)
                    on_look();
                ProbeResult r;
                if (components.size() > 1 && top.contains(components.front())) {
                    r.kind = ProbeKind::link;
                    r.first_hop_link = true;
                    return r;
                }
                const auto it = tree.find(path);
                r.kind = it == tree.end() ? ProbeKind::missing : it->second;
                if (r.kind == ProbeKind::file) {
                    r.id = {1, 2};
                    r.file.facts.opened = true;
                    r.file.facts.size = 42;
                    r.file.facts.mtime = 1000;
                    r.file.extents.state = ExtentsState::ok;
                    r.file.extents.add({0, 4096, 4096, 0});
                }
                return r;
            };
            probe.link_text = [this](const std::string& name) {
                link_reads.push_back(name);
                return top.at(name);
            };
            return probe;
        };
    }
    Rig(const Rig&) = delete;
    Rig& operator=(const Rig&) = delete;

    void package(Strs files) {
        db.instances = {PackageFilesInstance{"dpkg", "1.0-1", "amd64", "installed", std::move(files)}};
    }
    void files(const Strs& paths) {
        package(paths);
        for (const auto& path : paths)
            tree[path] = ProbeKind::file;
    }
};

Strs rows_of(const SliceResult& r, const std::string& prefix) {
    Strs out;
    for (const auto& row : r.rows)
        if (starts(row, prefix))
            out.push_back(row);
    return out;
}

std::string row_of(const SliceResult& r, const std::string& prefix) {
    const Strs all = rows_of(r, prefix);
    return all.empty() ? std::string{} : all.front();
}

/// Every answer has one shape: ONE `search` row, last. An invalid or busy answer, and an internal_error, is
/// that row alone; every other answer carries ONE coverage row, just before the trailer.
SliceResult checked(Rig& rig, const PackageRequest& req) {
    SliceResult r = run_package_slice(req, rig.p);
    REQUIRE_FALSE(r.rows.empty());
    CHECK(starts(r.rows.back(), "search|"));
    CHECK(rows_of(r, "search|").size() == 1);
    if (r.status == Status::invalid || r.status == Status::busy || r.reason == "internal_error") {
        CHECK(r.rows.size() == 1);
    } else {
        CHECK(rows_of(r, "coverage|").size() == 1);
        REQUIRE(r.rows.size() >= 2);
        CHECK(starts(r.rows[r.rows.size() - 2], "coverage|"));
    }
    CHECK(r.cursor.empty());
    CHECK_FALSE(rig.slot.load());
    return r;
}

SliceResult checked(Rig& rig) { return checked(rig, {.package = "demo"}); }

bool complete(const SliceResult& r) { return starts(row_of(r, "coverage|"), "coverage|complete|"); }
bool partial(const SliceResult& r) { return starts(row_of(r, "coverage|"), "coverage|partial|"); }

/// The value of `key=` in the files row.
std::string column(const SliceResult& r, const std::string& key) {
    for (const auto& c : split(row_of(r, "files|")))
        if (starts(c, key + "="))
            return c.substr(key.size() + 1);
    return {};
}

Strs matched(const SliceResult& r) {
    Strs out;
    for (const auto& row : rows_of(r, "match|"))
        out.push_back(split(row)[1]);
    return out;
}

bool has_gap(const SliceResult& r, const std::string& path, const std::string& cause) {
    const Strs gaps = rows_of(r, "gap|");
    return std::ranges::find(gaps, "gap|" + path + "|" + cause) != gaps.end();
}

// The fake plugin behind the execute_package_files cases; execute runs on the test's thread.
struct ExecuteCall {
    std::string_view offset;
    std::string_view list;
    PackageSliceFn run;
};
const ExecuteCall* g_execute = nullptr;

int package_execute(YuzuCommandContext* raw, const char*, const YuzuParam*, std::size_t) {
    yuzu::CommandContext ctx{raw};
    return execute_package_files(ctx, "demo", g_execute->offset, g_execute->list, g_execute->run,
                                 {}, "linux:files:exception");
}

yuzu::agent::LocalDispatcher::Result dispatch_package(const ExecuteCall& call) {
    YuzuPluginDescriptor descriptor{};
    descriptor.execute = &package_execute;
    g_execute = &call;
    yuzu::agent::LocalDispatcher dispatcher;
    return dispatcher.run(&descriptor, "package_files");
}

} // namespace

// ---- the answers ----

TEST_CASE("package_files: a found file yields its match and extents rows and a complete verdict",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.files({"/usr/bin/demo"});
    const SliceResult r = checked(rig);
    CHECK(r.status == Status::ok);
    REQUIRE(r.rows.size() == 7);
    CHECK(r.rows[0] == "package|demo|dpkg|1.0-1|amd64|installed|listed=1");
    CHECK(r.rows[1] == "match|/usr/bin/demo|file|0000000000000001:0000000000000002|42|1000|system");
    CHECK(starts(r.rows[2], "extents|0000000000000001:0000000000000002|ok|1|"));
    CHECK(starts(r.rows[3], "volume|/|ext4|complete|none|extents=collected|entries=1"));
    CHECK(starts(r.rows[4], "files|checked=1|found=1|dirs=0|links=0|missing=0|listed=1|list="));
    CHECK(r.rows[4].ends_with("|next_offset=-"));
    CHECK(starts(r.rows[5], "coverage|complete|slices=1|prior_gaps=0|consistency=single_pass"));
    CHECK(r.rows[6] == "search|ok|none|-|seq=0|q=-|links_skipped=0");
    CHECK(rig.read_deadline == rig.b.limits.slice - kPackageReadMargin);
}

TEST_CASE("package_files: an absent package is a complete answer with no package row",
          "[file_search][file_search_package]") {
    Rig rig;
    const SliceResult r = checked(rig);
    CHECK(r.status == Status::ok);
    CHECK(r.reason == "none");
    CHECK(rows_of(r, "package|").empty());
    CHECK(column(r, "listed") == "0");
    CHECK(complete(r));
}

TEST_CASE("package_files: no database answers no_package_database with a partial verdict",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.db.database_found = false;
    const SliceResult r = checked(rig);
    CHECK(r.status == Status::ok);
    CHECK(r.reason == "no_package_database");
    CHECK(partial(r));
    CHECK(rows_of(r, "volume|").empty());
    CHECK(rig.probes_made == 0);
}

TEST_CASE("package_files: the reader's failure token is the trailer's reason, with a coverage row",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.db.failure = "dpkg_status:changed_during_read";
    rig.db.database_found = false;
    const SliceResult r = checked(rig);
    CHECK(r.status == Status::failed);
    CHECK(r.reason == "dpkg_status:changed_during_read");
    REQUIRE(r.rows.size() == 2);
    CHECK(partial(r));
    CHECK(starts(r.rows.back(), "search|failed|dpkg_status:changed_during_read|"));
    CHECK(rig.probes_made == 0);
    CHECK(r.counters.failed == 1);
}

TEST_CASE("package_files: a missing file is a definitive answer, never partial",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.package({"/usr/share/gone"});
    const SliceResult r = checked(rig);
    CHECK(column(r, "missing") == "1");
    CHECK(complete(r));
}

TEST_CASE("package_files: a link, as the leaf or as a hop, is counted and never opened",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.package({"/opt/leaf", "/opt/hop/file", "/srv/dir"});
    rig.tree = {{"/opt/leaf", ProbeKind::link}, {"/opt/hop/file", ProbeKind::link}, {"/srv/dir", ProbeKind::directory}};
    const SliceResult r = checked(rig);
    CHECK(column(r, "links") == "2");
    CHECK(column(r, "dirs") == "1");
    CHECK(matched(r).empty());
    CHECK(rig.link_reads.empty());
    CHECK(rig.looked == Strs{"/opt/hop/file", "/opt/leaf", "/srv/dir"});
    CHECK(r.rows.back().ends_with("|links_skipped=2"));
    CHECK(complete(r));
}

// ---- the merged-usr alias ----

TEST_CASE("package_files: only usr/<same> and /usr/<same> are the merged-usr alias",
          "[file_search][file_search_package]") {
    for (const auto name : kAliasNames) {
        CHECK(alias_target_accepted(name, "usr/" + std::string(name)));
        CHECK(alias_target_accepted(name, "/usr/" + std::string(name)));
    }
    for (const auto* target : {"", "usr", "usr/", "usr/sbin", "/opt/x", "usr/bin/", "usr/bin/x", "//usr/bin",
                               "./usr/bin", "../usr/bin", "/usr//bin", "usr/binx", "bin"})
        CHECK_FALSE(alias_target_accepted("bin", target));
    CHECK_FALSE(alias_target_accepted("opt", "usr/opt")); // not one of the six names
}

TEST_CASE("package_files: an accepted alias is rewritten under /usr and found",
          "[file_search][file_search_package]") {
    for (const std::string target : {"usr/bin", "/usr/bin"}) {
        Rig rig;
        rig.package({"/bin/demo"});
        rig.top["bin"] = target;
        rig.tree["/usr/bin/demo"] = ProbeKind::file;
        const SliceResult r = checked(rig);
        CHECK(matched(r) == Strs{"/usr/bin/demo"});
        CHECK(rig.looked == Strs{"/bin/demo", "/usr/bin/demo"});
        CHECK(column(r, "links") == "0");
        CHECK(complete(r));
    }
}

TEST_CASE("package_files: any other alias target is counted as a link and nothing is opened",
          "[file_search][file_search_package]") {
    for (const std::optional<std::string>& target :
         {std::optional<std::string>("/opt/x"), std::optional<std::string>("usr/sbin"),
          std::optional<std::string>("usr/bin/more"), std::optional<std::string>()}) {
        Rig rig;
        rig.package({"/bin/demo"});
        rig.top["bin"] = target;
        rig.tree["/usr/bin/demo"] = ProbeKind::file;
        const SliceResult r = checked(rig);
        CHECK(column(r, "links") == "1");
        CHECK(matched(r).empty());
        CHECK(rig.looked == Strs{"/bin/demo"});
    }
}

TEST_CASE("package_files: a second link after the alias is counted, not followed",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.package({"/bin/sub/demo"});
    rig.top["bin"] = "usr/bin";
    rig.tree["/usr/bin/sub/demo"] = ProbeKind::link;
    const SliceResult r = checked(rig);
    CHECK(column(r, "links") == "1");
    CHECK(rig.looked == Strs{"/bin/sub/demo", "/usr/bin/sub/demo"});
}

TEST_CASE("package_files: a link text is read once per name and only for the six alias names",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.package({"/bin/a", "/bin/b", "/opt/d", "/sbin", "/sbin/c"});
    rig.top = {{"bin", "usr/bin"}, {"sbin", "/opt/x"}, {"opt", "usr/opt"}};
    rig.tree["/sbin"] = ProbeKind::link; // the alias itself as a leaf: a link like any other
    const SliceResult r = checked(rig);
    CHECK(rig.link_reads == Strs{"bin", "sbin"});
    CHECK(column(r, "links") == "3"); // /opt/d, /sbin and /sbin/c
    CHECK(column(r, "missing") == "2");
}

TEST_CASE("package_files: a rewritten path on a refused mount is a gap and is never probed",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.mounts.add("/usr", "nfs4", "0:40");
    rig.package({"/bin/demo"});
    rig.top["bin"] = "usr/bin";
    const SliceResult r = checked(rig);
    CHECK(has_gap(r, "/usr/bin/demo", "network_mount"));
    CHECK(rig.looked == Strs{"/bin/demo"});
    CHECK(partial(r));
}

// ---- refusals ----

TEST_CASE("package_files: a refused or unreadable probe is a gap and makes the verdict partial",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.package({"/a", "/b"});
    rig.tree = {{"/a", ProbeKind::denied}, {"/b", ProbeKind::unreadable}};
    const SliceResult r = checked(rig);
    CHECK(r.status == Status::ok);
    CHECK(has_gap(r, "/a", "permission_denied"));
    CHECK(has_gap(r, "/b", "dir_unreadable"));
    CHECK(column(r, "checked") == "2");
    CHECK(r.counters.gaps == 2);
    CHECK(partial(r));
}

TEST_CASE("package_files: a hostile database path is a gap and is never probed",
          "[file_search][file_search_package]") {
    const std::string nul("/etc/x\0y", 8);
    const std::string long_name = "/" + std::string(fsr::kMaxNameBytes + 1, 'n');
    std::string deep;
    for (std::size_t i = 0; i <= fsr::kMaxPositionDepth + 1; ++i)
        deep += "/d";
    std::string long_path;
    while (long_path.size() <= kMaxRootBytes)
        long_path += "/" + std::string(200, 'p');
    const Strs hostile{"", "relative/x", "/a/../etc/shadow", "/a/./b", "/a//b", "/a/", "/..",
                       nul,  long_name,  deep,               long_path};
    for (const auto& path : hostile)
        CHECK_FALSE(split_package_path(path));
    CHECK(split_package_path("/")->empty());
    CHECK(*split_package_path("/usr/bin/x") == Strs{"usr", "bin", "x"});
    CHECK(split_package_path(deep.substr(2))->size() == fsr::kMaxPositionDepth + 1);

    Rig rig;
    rig.package(hostile);
    rig.db.instances[0].files.push_back("/"); // the root itself: a directory, counted without a probe
    const SliceResult r = checked(rig);
    CHECK(rig.looked.empty());
    CHECK(column(r, "dirs") == "1");
    CHECK(has_gap(r, "/a/../etc/shadow", "name_too_long"));
    CHECK(has_gap(r, "/etc/x%00y", "name_too_long"));
    CHECK(r.counters.gaps == hostile.size()); // the over-long paths are counted in gaps_dropped
    CHECK(partial(r));
}

TEST_CASE("package_files: a path on a mount the plan does not search is never probed",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.mounts.add("/mnt/share", "nfs4", "0:40").add("/proc", "proc", "0:5").add("/data", "ext4", "8:2");
    rig.package({"/data/x", "/mnt/share/x", "/mnt/shared", "/proc/version"});
    const SliceResult r = checked(rig);
    CHECK(has_gap(r, "/mnt/share/x", "network_mount"));
    CHECK(has_gap(r, "/proc/version", "other_device"));
    CHECK(rig.looked == Strs{"/data/x", "/mnt/shared"}); // a component boundary: /mnt/shared is on /
    CHECK(rows_of(r, "volume|").size() == 2);            // the mount of / and the one other checked
    CHECK(partial(r));
}

TEST_CASE("package_files: a mount the plan dropped at its volume cap is still never probed",
          "[file_search][file_search_package]") {
    Mounts mounts;
    mounts.add("/", "ext4", "8:1");
    for (std::size_t i = 100; i < 100 + kMaxVolumes; ++i)
        mounts.add("/snap/" + std::to_string(i), "squashfs", "7:" + std::to_string(i));
    mounts.add("/zz", "nfs4", "0:40"); // sorts last: dropped, in neither the units nor the refused rows
    const VolumePlan plan = build_plan(mounts.table(), "/", Os::linux_os);
    REQUIRE(plan.volumes_dropped > 0);
    REQUIRE(std::ranges::none_of(plan.refused, [](const Refused& x) { return x.mount_point == "/zz"; }));
    CHECK_FALSE(mount_of(plan, "/zz/file").unit);
    CHECK(mount_of(plan, "/usr/bin/x").unit);
}

TEST_CASE("package_files: a refused mount of / is named and nothing on it is probed",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.mounts = Mounts{};
    rig.mounts.add("/", "overlay", "0:50");
    rig.package({"/usr/bin/demo"});
    const SliceResult r = checked(rig);
    CHECK(rig.looked.empty());
    CHECK(has_gap(r, "/usr/bin/demo", "other_device"));
    CHECK(starts(row_of(r, "volume|"), "volume|/|overlay|not_searched|fstype_not_allowed|"));
    CHECK(partial(r));
}

TEST_CASE("package_files: an unreadable mount table fails before any read",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.b.read_mounts = [](const std::string&) { return std::optional<yuzu::shared::MountTable>{}; };
    const SliceResult r = checked(rig);
    CHECK(r.status == Status::failed);
    CHECK(r.reason == "mount_table_unreadable");
    CHECK(rig.reads == 0);
}

TEST_CASE("package_files: a mount read that ended on the stop flag answers cancelled",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.b.read_mounts = [](const std::string&) { return std::optional<yuzu::shared::MountTable>{}; };
    rig.b.stop_requested = [] { return true; };
    const SliceResult r = checked(rig);
    CHECK(r.status == Status::failed);
    CHECK(r.reason == "cancelled");
    CHECK(rig.reads == 0);

    // a stop set during a read that still answers a table: no package is read
    bool stopping = false;
    rig.b.stop_requested = [&stopping] { return stopping; };
    rig.b.read_mounts = [&](const std::string&) {
        stopping = true;
        return std::optional<yuzu::shared::MountTable>(rig.mounts.table());
    };
    const SliceResult read = checked(rig);
    CHECK(read.status == Status::failed);
    CHECK(read.reason == "cancelled");
    CHECK(rig.reads == 0);
    CHECK(rig.runner_calls == 0);

    // a stop first seen while the plan is built (the second poll after the read) ends the call the same way
    int polls = -1; // counts from the read on
    rig.b.read_mounts = [&](const std::string&) {
        polls = 0;
        return std::optional<yuzu::shared::MountTable>(rig.mounts.table());
    };
    rig.b.stop_requested = [&polls] { return polls >= 0 && ++polls > 1; };
    const SliceResult planning = checked(rig);
    CHECK(planning.status == Status::failed);
    CHECK(planning.reason == "cancelled");
    CHECK(rig.reads == 0);
    CHECK(rig.runner_calls == 0);
}

// ---- budgets and paging ----

TEST_CASE("package_files: the row budget cuts with next_offset, and offset + list resumes with no duplicate",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.files({"/f5", "/f1", "/f4", "/f2", "/f3"});
    rig.db.instances.push_back({"rpm", "2.0-1", "x86_64", "installed", {"/f3", "/f1"}}); // shared paths once
    rig.b.limits.max_rows = 2;
    Strs all;
    PackageRequest req{.package = "demo"};
    std::string list;
    for (int page = 0; page < 3; ++page) {
        const SliceResult r = checked(rig, req);
        CHECK(r.status == Status::ok);
        CHECK(column(r, "listed") == "5");
        CHECK(rows_of(r, "package|").size() == 2);
        for (auto& path : matched(r))
            all.push_back(std::move(path));
        if (page < 2) {
            CHECK(r.reason == "budget_rows");
            CHECK(partial(r));
            CHECK(r.counters.budget_stops == 1);
            CHECK(column(r, "next_offset") == std::to_string(2 * (page + 1)));
            if (page == 0)
                list = column(r, "list");
            CHECK(column(r, "list") == list);
            req = {.package = "demo", .offset = static_cast<std::size_t>(2 * (page + 1)), .list = list};
        } else {
            CHECK(r.reason == "none");
            CHECK(column(r, "next_offset") == "-");
            CHECK(complete(r));
        }
    }
    CHECK(all == Strs{"/f1", "/f2", "/f3", "/f4", "/f5"});
}

TEST_CASE("package_files: the time budget cuts after at least one path", "[file_search][file_search_package]") {
    Rig rig;
    rig.files({"/f1", "/f2", "/f3"});
    rig.look_costs = rig.b.limits.slice; // every probe takes the whole slice
    const SliceResult r = checked(rig);
    CHECK(r.reason == "budget_time");
    CHECK(column(r, "checked") == "1");
    CHECK(column(r, "next_offset") == "1");
    CHECK(partial(r));
}

TEST_CASE("package_files: a stop request ends the call failed cancelled, with no next_offset",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.files({"/f1", "/f2"});
    bool stop = false;
    rig.b.stop_requested = [&stop] { return stop; };
    rig.on_look = [&stop] { stop = true; };
    const SliceResult r = checked(rig);
    CHECK(r.status == Status::failed);
    CHECK(r.reason == "cancelled");
    CHECK(column(r, "checked") == "1");
    CHECK(column(r, "next_offset") == "-");
    CHECK(partial(r));
}

TEST_CASE("package_files: a resume under a changed list answers list_changed alone and probes nothing",
          "[file_search][file_search_package]") {
    for (const bool added : {true, false}) {
        Rig rig;
        rig.files({"/f1", "/f2", "/f3"});
        const std::string list = column(checked(rig), "list");
        if (added)
            rig.db.instances[0].files.push_back("/f4");
        else
            rig.db.instances[0].files.pop_back();
        rig.looked.clear();
        rig.probes_made = 0;
        const SliceResult r = checked(rig, {.package = "demo", .offset = 1, .list = list});
        CHECK(r.status == Status::invalid);
        CHECK(r.reason == "list_changed");
        CHECK(starts(r.rows.front(), "search|invalid|list_changed|"));
        CHECK(rig.looked.empty());
        CHECK(rig.probes_made == 0);
    }
}

TEST_CASE("package_files: an offset past the list is refused, never a complete empty answer",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.files({"/f1"});
    const std::string list = column(checked(rig), "list");
    const SliceResult r = checked(rig, {.package = "demo", .offset = 1, .list = list});
    CHECK(r.status == Status::invalid);
    CHECK(r.reason == "bad_offset");
}

TEST_CASE("package_files: the list digest follows the instances and the paths and nothing else",
          "[file_search][file_search_package]") {
    const std::vector<PackageFilesInstance> one{{"dpkg", "1.0", "amd64", "installed", {}}};
    const Strs paths{"/a", "/b"};
    const std::string base = package_list_hash(one, paths);
    CHECK(yuzu::file_search::detail::is_hash16(base));
    CHECK(package_list_hash(one, paths) == base);
    CHECK(package_list_hash(one, {"/a", "/c"}) != base);
    CHECK(package_list_hash(one, {"/a/b"}) != base);
    auto version = one;
    version[0].version = "1.1";
    CHECK(package_list_hash(version, paths) != base);
    auto arch = one;
    arch[0].arch = "arm64";
    CHECK(package_list_hash(arch, paths) != base);
    auto two = one;
    two.push_back(one[0]);
    CHECK(package_list_hash(two, paths) != base);
}

// ---- the request ----

TEST_CASE("package_files request: the parameters and their closed refusal tokens",
          "[file_search][file_search_package]") {
    const std::string list = "0123456789abcdef";
    const auto token = [](std::string_view name, std::string_view offset, std::string_view l) -> std::string {
        const auto r = parse_package_request(name, offset, l);
        return r ? "ok" : r.error();
    };
    CHECK(token("demo", "", "") == "ok");
    CHECK(token("demo", "0", "") == "ok");
    CHECK(token(std::string(kMaxPackageNameBytes, 'a'), "", "") == "ok");
    CHECK(token("demo", "7", list) == "ok");
    CHECK(parse_package_request("demo:arm64", "7", list)->offset == 7);
    // A package name is only ever matched as text against the database's stanzas: it never becomes a path here, so a
    // traversal-shaped name is an ordinary (absent) name. The one path formed from the package NAME is
    // dpkg_list_leaf, which refuses '/' and NUL (test_dpkg_list_parsers.cpp); test_pkgdb_file_list.cpp (the
    // traversal-name and hostile-stanza cases) pins that no path is formed and nothing is opened.
    for (const char* shaped : {"../x", "a/b", "/etc/passwd", ".", ".."})
        CHECK(token(shaped, "", "") == "ok");
    CHECK(token("", "", "") == "missing_package");
    CHECK(token(std::string(kMaxPackageNameBytes + 1, 'a'), "", "") == "bad_package");
    CHECK(token(std::string_view("de\0mo", 5), "", "") == "bad_package");
    for (const auto* offset : {"-1", "+1", " 1", "1 ", "1x", "0x1", "99999999999999999999999999"})
        CHECK(token("demo", offset, list) == "bad_offset");
    CHECK(token("demo", "1", "") == "missing_list");
    for (const auto* bad : {"0123456789abcde", "0123456789abcdef0", "0123456789ABCDEF", "g123456789abcdef"}) {
        CHECK(token("demo", "1", bad) == "bad_list");
        CHECK(token("demo", "", bad) == "bad_list");
    }
}

TEST_CASE("package_files: hostile package fields are encoded and bounded in the package row",
          "[file_search][file_search_package]") {
    const PackageFilesInstance i{"rpm", std::string(kMaxPackageFieldBytes + 1, 'v'), "a|b\n", "", {"/x"}};
    CHECK(format_package_row("de|mo", i) == "package|de%7Cmo|rpm|-|a%7Cb%0A|-|listed=1");
}

// ---- the shared slice rules ----

TEST_CASE("package_files: a taken slot answers busy with the trailer alone", "[file_search][file_search_package]") {
    Rig rig;
    rig.slot.store(true);
    const SliceResult r = run_package_slice({.package = "demo"}, rig.p);
    CHECK(r.status == Status::busy);
    REQUIRE(r.rows.size() == 1);
    CHECK(starts(r.rows[0], "search|busy|busy|"));
    CHECK(rig.mount_reads == 0);
    CHECK(rig.reads == 0);
    CHECK(rig.slot.load()); // not this call's to release
}

TEST_CASE("package_files: a busy device answers device_busy before any read", "[file_search][file_search_package]") {
    Rig rig;
    rig.b.make_load_reader = [] {
        return fsr::LoadReader{[] {
            return yuzu::shared::DeviceLoadReading{100.0, 0.0, 0.0, {yuzu::shared::PowerSource::no_battery, -1}};
        }};
    };
    const SliceResult r = checked(rig);
    CHECK(r.status == Status::busy);
    CHECK(r.reason == "device_busy");
    CHECK(rig.reads == 0);
    CHECK(r.counters.slices == 0);
}

TEST_CASE("package_files: a worker that does not return is timed_out and recorded abandoned",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.mode = Rig::Mode::timeout;
    const SliceResult r = checked(rig);
    CHECK(r.status == Status::failed);
    CHECK(r.reason == "timed_out");
    CHECK(partial(r));
    CHECK(r.counters.timed_out == 1);
    CHECK(rig.state.abandoned_count() == 1);
    CHECK_FALSE(rig.state.is_stalled("package_files_is_no_volume"));
    (void)rig.held(); // the worker comes back: given up on, it reads nothing and marks itself done
    CHECK(rig.reads == 0);
    rig.state.drop_finished();
    CHECK(rig.state.abandoned_count() == 0);
}

TEST_CASE("package_files: two blocked workers answer busy, and a refused worker answers rejected",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.mode = Rig::Mode::reject;
    const SliceResult rejected = checked(rig);
    CHECK(rejected.reason == "rejected");
    CHECK(rejected.counters.rejected == 1);
    rig.mode = Rig::Mode::timeout;
    (void)checked(rig);
    (void)checked(rig);
    const SliceResult third = checked(rig);
    CHECK(third.status == Status::busy);
    CHECK(third.reason == "busy");
}

TEST_CASE("package_files: a throwing slice yields exactly one search|failed|internal_error row",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.p.read_package = [](const std::string&, std::chrono::milliseconds) -> PackageFilesRead {
        throw std::runtime_error("boom");
    };
    const SliceResult r = checked(rig);
    CHECK(r.status == Status::failed);
    CHECK(r.rows == Strs{"search|failed|internal_error|-|seq=0|q=-|links_skipped=0"});
    CHECK(r.counters.failed == 1);
}

TEST_CASE("package_files: with no probe for this OS the answer is unsupported and nothing is called",
          "[file_search][file_search_package]") {
    Rig rig;
    rig.p.make_probe = {};
    const SliceResult r = checked(rig);
    CHECK(r.status == Status::failed);
    REQUIRE(r.rows.size() == 2);
    CHECK(starts(r.rows[0], "coverage|partial|"));
    CHECK(r.rows[1] == "search|failed|unsupported|-|seq=0|q=-|links_skipped=0");
    CHECK(rig.mount_reads == 0);
    CHECK(rig.runner_calls == 0);
    CHECK(rig.reads == 0);
    CHECK(r.counters.slices == 0);
    CHECK(r.counters.failed == 0);
}

// ---- the execute body ----

TEST_CASE("package_files execute: a refused request is one invalid row and no slice",
          "[file_search][file_search_package]") {
    int calls = 0;
    const PackageSliceFn run = [&calls](const PackageRequest&) {
        ++calls;
        return SliceResult{};
    };
    const auto refused = [&run](std::string_view offset, std::string_view list, const std::string& token) {
        const auto r = dispatch_package({offset, list, run});
        CHECK(r.rc == 1);
        CHECK(r.captured == "search|invalid|" + token + "|-|seq=0|q=-|links_skipped=0");
        CHECK(r.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
        CHECK(r.result_completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
        CHECK(r.result_provenance == "files:" + token);
    };
    refused("1", "", "missing_list");
    refused("", "not-a-list", "bad_list");
    CHECK(calls == 0);
}

TEST_CASE("package_files execute: a throwing slice function is contained as one internal_error row",
          "[file_search][file_search_package]") {
    int calls = 0;
    const auto r = dispatch_package({"", "", [&calls](const PackageRequest&) -> SliceResult {
                                         ++calls;
                                         throw std::runtime_error("boom");
                                     }});
    CHECK(calls == 1);
    CHECK(r.rc == 0);
    CHECK(r.captured == "search|failed|internal_error|-|seq=0|q=-|links_skipped=0");
    CHECK(r.result_status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(r.result_completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN);
    CHECK(r.result_provenance == "linux:files:exception");
}
