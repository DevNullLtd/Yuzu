/**
 * test_file_search_driver.cpp -- the request parser, the in-memory state and the one-slice driver of the
 * on-demand file search plugin (agents/plugins/files/src/file_search_{request,state,driver}.hpp),
 * proven over fakes only: an in-memory tree with a fake clock (MemTree), a mount table parsed from text, a
 * fake bounded runner and fake legs. No real filesystem, process, clock or sleep is used; a "worker that never
 * returns" is a work function the fake runner keeps and never calls or, where it must be inside a call when it
 * is given up on, a thread gated on promises (Hang).
 *
 * MUTATION NOTES (each case FAILS if the named production rule is removed):
 *  - controls: a depth bound, a missing scope tag or a walk that skips the user directory fails the
 *    positive-control cases; matching a directory under files-only (or the reverse) fails the kinds case.
 *  - resume: a cursor that moves past an unsearched entry, or a volume advance that skips a unit, fails
 *    the cut-equals-uncut cases and the randomised sweep.
 *  - pruning: listing a pruned or refused mount point, opening a file beneath one, or opening anything on
 *    the far side of a network mount fails the access assertions (the fake leg erases pruned entries
 *    exactly as the real search leg does and records what was listed and opened).
 *  - refused rows: emitting one twice, with another reason, or not counting it into the verdict fails the
 *    refused cases; treating a refused mount's appearance as the end of the search fails the churn case;
 *    the macOS data volume under '/' stated as not_searched instead of partial fails the macOS case.
 *  - resumed root: a resumed slice whose unit root cannot be listed that ends with a cursor, no gap, or a
 *    complete verdict fails the resumed-root case.
 *  - single flight: the busy answer calling the runner or touching the state, or a release by anything but
 *    the slice that took the slot, fails the busy, late-completion and two-abandoned cases.
 *  - stall: a timeout not recorded as abandoned, a volume read as stalled after its worker returned, or a
 *    stall count shared between cursors fails the timeout, late-completion and lineage cases; a thrown worker read
 *    as a timeout fails the thrown case; a terminal verdict kept in the state (a later search of the same query
 *    inheriting `stalled`) fails the state case and the fresh-search case.
 *  - cancel: a stop request whose slice carries state, issues a cursor, or reads as anything but a
 *    partial, cancelled volume fails the cancelled case.
 *  - limits and caps: a governor built from invalid limits, a sequence past kMaxSlices, a per-directory
 *    match cap or a byte budget that drops a row instead of ending the slice fails its own case.
 *  - load: a busy slice that reaches a leg, records a stall, issues a cursor with no progress, counts a budget
 *    stop, loses the latches or forgets the load columns fails the device load cases.
 *  - given up: a worker given up on before its leg that is not charged to its volume, or that builds a leg or
 *    lists, fails the given-up case; readings that stop answering and cost a slice, record a stall or an
 *    abandoned worker, or are not named unchecked, fail the stopped-readings case; a given-up worker that lists
 *    past the directory it was blocked in fails the blocked listing case.
 *  - cursor: issuing a cursor the validator refuses, or one with no spelling, fails the unencodable case;
 *    emitting the walk position's names readable in a cursor row fails the no-name case.
 */
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include "fs_walk_fixture_tree.hpp"
#include "file_search_driver.hpp"
#include "file_search_test_support.hpp"
#include "file_search_win_rules.hpp"

#include <base64.hpp>
#include <binary_version.hpp>
#include <bounded_wait.hpp>
#include <file_search_names.hpp>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <format>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::file_search;
using namespace yuzu::shared::fs_walk::fixture;
using namespace yuzu::file_search_test;
namespace fsr = yuzu::shared::file_search;
namespace bv = yuzu::shared::binary_version;
namespace fr = yuzu::shared::fs_read;
using Type = yuzu::shared::fs_walk::DirEntry::Type;
using yuzu::shared::fs_walk::DirEntry;
using yuzu::shared::fs_walk::ListResult;

namespace {

/// A fixed cursor key for the rig; `other` makes a key the agent under test does not hold.
CursorKey test_key(unsigned char fill = 0x42) {
    CursorKey k{};
    k.fill(fill);
    return k;
}

// ---- the world ----

struct Rig {
    MemTree fs;
    Mounts mounts;
    /// The verified firmlinks the mount reader hands back with the table; absent is what the macOS shell returns
    /// when the bounded read did not complete.
    std::optional<std::vector<yuzu::shared::Firmlink>> firmlinks;
    SearchState state;
    std::atomic<bool> slot{false};
    Boundaries b;

    // what the world did
    int mount_reads{0};
    int runner_calls{0};
    std::vector<std::string> legs;          // walk root of every leg built
    std::vector<std::string> facts_calls;   // every path facts() was asked about
    std::set<std::string> pruned_erased;    // pruned entries a leg removed from a listing
    std::set<std::string> link_paths;
    std::chrono::milliseconds last_timeout{};
    std::map<std::string, std::uint64_t> devs;
    std::uint64_t bump{0};

    // faults and hooks
    enum class Mode { run, timeout, reject, replace } mode{Mode::run};
    std::function<WorkResult()> held;               // the work of a worker the runner left behind
    std::function<void()> during_run;               // runs inside the runner, before the work
    std::function<WorkResult()> replacement;        // Mode::replace: what the runner hands back
    std::function<void(const std::string&)> facts_hook;
    std::function<void(const std::string&)> list_hook;
    // Replaces the leg's facts for an entry (extents state, notes); sees the listed entry like the real leg.
    std::function<FileFacts(const std::string& dir, const DirEntry& entry)> facts_override;
    std::map<std::string, std::uint64_t> hints_seen; // path -> the leg_hint facts() was handed
    // The header read of a name match: what the leg answers for a path (default: a file that is no binary),
    // every path it was asked about and the identity it was handed.
    std::function<VersionFacts(const std::string& path)> version_override;
    std::vector<std::string> version_calls;
    std::map<std::string, fsr::FileIdentity> version_ids;
    // The digest of a name match: what the leg answers for a path the slice's reserved check let through (default:
    // a file whose SHA-256 is all zeros), every path it read, the paths that check refuses and how many were made.
    std::function<fr::DigestResult(const std::string& path)> digest_override;
    std::vector<std::string> digest_calls;
    std::set<std::string> reserved_paths;
    int reserved_made{0};
    std::function<std::vector<std::string>(const Unit&)> user_roots_fn;
    int user_root_reads{0};
    bool bump_root_identity{false};

    Rig() : b{.state = state, .slot = slot} {
        b.read_mounts = [this](const std::string&) {
            ++mount_reads;
            return std::optional<yuzu::shared::MountTable>(table());
        };
        b.make_leg = [this](const Unit& u) { return leg_for(u); };
        b.read_user_roots = [this](const Unit& u) {
            ++user_root_reads;
            return user_roots_fn ? user_roots_fn(u) : std::vector<std::string>{};
        };
        b.run_bounded = [this](std::chrono::milliseconds t, std::function<WorkResult()> work) {
            return run(t, std::move(work));
        };
        b.now = [this] { return fs.clock; };
        b.sleep = [this](std::chrono::milliseconds d) { fs.clock += d; };
        b.cursor_key = test_key();
        b.make_reserved_check = [this] {
            ++reserved_made;
            return ReservedCheck{[this](const std::string& p) { return reserved_paths.contains(p); }};
        };
        fs.add_dir("/r");
        mounts.add("/", "ext4", "8:1");
    }
    Rig(const Rig&) = delete;
    Rig& operator=(const Rig&) = delete;

    static std::uint64_t id_of(const std::string& path) {
        return (std::hash<std::string>{}(path) & 0x7fffffffffffULL) | 1;
    }

    RunOutcome<WorkResult> run(std::chrono::milliseconds t, std::function<WorkResult()> work) {
        ++runner_calls;
        last_timeout = t;
        if (during_run)
            during_run();
        switch (mode) {
        case Mode::reject:
            return {RunStatus::rejected, std::nullopt};
        case Mode::timeout:
            held = std::move(work);
            return {RunStatus::timed_out, std::nullopt};
        case Mode::replace:
            return {RunStatus::completed, replacement()};
        case Mode::run:
            break;
        }
        return {RunStatus::completed, work()};
    }

    UnitLeg leg_for(const Unit& u) {
        legs.push_back(u.walk_root);
        const auto [it, fresh] = devs.try_emplace(u.mount_point, 100 + devs.size());
        const std::uint64_t dev = it->second;
        const std::set<std::string> prune(u.prune.begin(), u.prune.end());
        UnitLeg l;
        l.ops = fs.ops();
        l.ops.list = [this, inner = l.ops.list, prune, dev](const std::string& d, std::size_t cap) {
            if (list_hook)
                list_hook(d);
            ListResult r = inner(d, cap);
            if (r.error)
                return r;
            r.dev = dev;
            r.file_id = bump_root_identity && d == "/r" ? ++bump : id_of(d);
            std::erase_if(r.entries, [&](const DirEntry& e) {
                const std::string p = yuzu::shared::fs_walk::walk_detail::join(d, e.name);
                if (!prune.contains(p))
                    return false;
                pruned_erased.insert(p);
                return true;
            });
            for (auto& e : r.entries)
                e.file_id = id_of(yuzu::shared::fs_walk::walk_detail::join(d, e.name));
            return r;
        };
        l.facts = [this](const std::string& dir, const DirEntry& entry) {
            const std::string p = yuzu::shared::fs_walk::walk_detail::join(dir, entry.name);
            facts_calls.push_back(p);
            hints_seen[p] = entry.leg_hint;
            if (facts_hook)
                facts_hook(p);
            if (facts_override)
                return facts_override(dir, entry);
            FileFacts f;
            f.extents.state = ExtentsState::failed; // the leg owns its extents state: failed unless it read them
            const auto it = fs.files.find(p);
            if (it == fs.files.end())
                return f;
            f.facts.opened = true;
            f.facts.size = it->second.size();
            f.facts.mtime = MemTree::kDefaultMtime;
            f.extents = {};
            f.extents.state = ExtentsState::ok;
            f.extents.add({0, 4096, 4096, 0});
            return f;
        };
        l.version = [this](const std::string& dir, const DirEntry& entry, fsr::FileIdentity id) {
            const std::string p = yuzu::shared::fs_walk::walk_detail::join(dir, entry.name);
            version_calls.push_back(p);
            version_ids[p] = id;
            if (version_override)
                return version_override(p);
            return VersionFacts{true, {.outcome = bv::Outcome::not_binary}};
        };
        l.digest = [this](const std::string& dir, const DirEntry& entry, fsr::FileIdentity,
                          const ReservedCheck& reserved, const std::function<bool()>&) {
            const std::string p = yuzu::shared::fs_walk::walk_detail::join(dir, entry.name);
            if (!reserved || reserved(p))
                return DigestFacts{.reserved = true, .digest = {}};
            digest_calls.push_back(p);
            fr::DigestResult zeros;
            zeros.read.end = fr::StreamEnd::ok;
            zeros.sha256.assign(64, '0');
            return DigestFacts{.reserved = false, .digest = digest_override ? digest_override(p) : zeros};
        };
        l.root_state = [this](const std::string& path) {
            if (link_paths.contains(path))
                return yuzu::shared::fs_walk::RootState::is_link;
            if (fs.dirs.contains(path))
                return yuzu::shared::fs_walk::RootState::ok;
            if (fs.files.contains(path))
                return yuzu::shared::fs_walk::RootState::not_a_directory;
            return yuzu::shared::fs_walk::RootState::not_found;
        };
        return l;
    }

    void link(const std::string& path) {
        fs.add_link(path);
        link_paths.insert(path);
    }
    // A bulk add that does not scan the parent for a duplicate.
    void bulk_file(const std::string& dir, const std::string& name) {
        fs.dirs[dir].push_back({name, Type::file});
        fs.files[dir + "/" + name] = "";
    }
    void remove_file(const std::string& path) {
        const auto slash = path.rfind('/');
        auto& list = fs.dirs[path.substr(0, slash)];
        std::erase_if(list, [&](const DirEntry& e) { return e.name == path.substr(slash + 1); });
        fs.files.erase(path);
    }
    [[nodiscard]] yuzu::shared::MountTable table() const {
        auto t = mounts.table();
        t.firmlinks = firmlinks;
        return t;
    }
    [[nodiscard]] VolumePlan plan(const std::string& root = "/r", Os os = Os::linux_os) const {
        return build_plan(table(), root, os);
    }
};

Request make_request(const std::string& pattern, const std::string& root = "/r", const std::string& kinds = "files",
                     const std::string& cursor = "", const fsr::NameSemantics& sem = fsr::byte_exact()) {
    auto r = parse_request(root, pattern, kinds, cursor, sem);
    REQUIRE(r.has_value());
    return std::move(*r);
}

/// A request with a version and/or product filter (kinds files; a product is answerable on this OS).
Request make_filtered(const std::string& pattern, const std::string& version, const std::string& product = "",
                      const std::string& root = "/r", const std::string& cursor = "") {
    auto r = parse_request(root, pattern, "files", cursor, fsr::byte_exact(), &normalise_root, version, product, true);
    REQUIRE(r.has_value());
    return std::move(*r);
}

/// The control request that asks for the files with this digest (64 lower-case hex digits).
Request make_digest(const std::string& hex = std::string(64, 'a'), const std::string& cursor = "") {
    Request r = make_request("yuzu-fs-control-*.bin", "/r", "files", cursor);
    r.query.sha256 = hex;
    return r;
}

/// A digest answer that ended as `end`, every byte of its SHA-256 `fill`.
fr::DigestResult hashed(fr::StreamEnd end, unsigned char fill) {
    fr::DigestResult d;
    d.read.end = end;
    for (int i = 0; i < 32; ++i)
        d.sha256 += std::format("{:02x}", fill);
    return d;
}

/// What a leg answers for a file whose header declares `version` and `product`.
VersionFacts declares(std::vector<std::uint32_t> version, std::string product = "") {
    VersionFacts v{true, {.outcome = bv::Outcome::ok}};
    v.facts.source = !version.empty() ? bv::VersionSource::pe_fixed
                                      : (!product.empty() ? bv::VersionSource::pe_strings : bv::VersionSource::none);
    v.facts.version = std::move(version);
    v.facts.product_name = std::move(product);
    return v;
}

/// The same, for a file whose declared ProductName was over the bound and so was not kept.
VersionFacts declares_over(std::vector<std::uint32_t> version) {
    VersionFacts v = declares(std::move(version));
    v.facts.product_name_over = true;
    return v;
}

VersionFacts answers(bv::Outcome o) {
    return {true, {.outcome = o}};
}

/// Every driver answer has one shape, whatever happened: matches and the coverage block first, one
/// `cursor` row when (and only when) a cursor is issued, and ONE `search` trailer, last. An invalid or busy
/// answer is the trailer alone. Every slice in this file runs through here, so a rule that moves a row,
/// doubles one or drops the coverage block fails whichever case ran it.
SliceResult checked_slice(const Request& req, Boundaries& b) {
    SliceResult r = run_slice(req, b);
    const auto count = [&r](const std::string& prefix) {
        return static_cast<std::size_t>(std::ranges::count_if(r.rows, [&](const std::string& row) { return starts(row, prefix); }));
    };
    REQUIRE_FALSE(r.rows.empty());
    CHECK(starts(r.rows.back(), "search|"));
    CHECK(count("search|") == 1);
    CHECK(count("coverage|") == (r.rows.size() == 1 ? 0u : 1u)); // the trailer alone, or one coverage row
    if (r.status == Status::invalid || r.status == Status::busy)
        CHECK(r.rows.size() == 1);
    CHECK(count("cursor|") == (r.cursor.empty() ? 0u : 1u));
    if (!r.cursor.empty() && r.rows.size() >= 2)
        CHECK(r.rows[r.rows.size() - 2] == "cursor|" + r.cursor); // the row before the trailer, with the token
    return r;
}

struct Run {
    std::vector<SliceResult> slices;
    [[nodiscard]] const SliceResult& last() const { return slices.back(); }
};

/// Runs slices, following each cursor, until one ends the search (no cursor) or `before` is exhausted.
Run search(Rig& rig, const std::string& pattern, const std::string& root = "/r", const std::string& kinds = "files",
           const std::function<void(std::size_t slice)>& before = {}, std::size_t max_slices = 400) {
    Run run;
    std::string cursor;
    while (run.slices.size() < max_slices) {
        if (before)
            before(run.slices.size());
        SliceResult r = checked_slice(make_request(pattern, root, kinds, cursor), rig.b);
        cursor = r.cursor;
        run.slices.push_back(std::move(r));
        if (run.last().status != Status::ok || cursor.empty())
            break;
    }
    return run;
}

/// `search` for a request with filters: the same loop over cursors.
Run search_filtered(Rig& rig, const std::string& pattern, const std::string& version, const std::string& product = "",
                    const std::string& root = "/r", std::size_t max_slices = 400) {
    Run run;
    std::string cursor;
    while (run.slices.size() < max_slices) {
        SliceResult r = checked_slice(make_filtered(pattern, version, product, root, cursor), rig.b);
        cursor = r.cursor;
        run.slices.push_back(std::move(r));
        if (run.last().status != Status::ok || cursor.empty())
            break;
    }
    return run;
}

std::vector<std::string> found(const Run& run) {
    std::vector<std::string> out;
    for (const auto& s : run.slices)
        for (const auto& row : s.rows)
            if (starts(row, "match|")) {
                const auto d = fsr::decode_name(split(row)[1]);
                REQUIRE(d.has_value());
                out.push_back(*d);
            }
    return out;
}

std::vector<std::string> rows_of_kind(const Run& run, const std::string& prefix) {
    std::vector<std::string> out;
    for (const auto& s : run.slices)
        for (const auto& row : s.rows)
            if (starts(row, prefix))
                out.push_back(row);
    return out;
}

std::size_t count_rows(const Run& run, const std::string& prefix) {
    std::size_t n = 0;
    for (const auto& s : run.slices)
        for (const auto& row : s.rows)
            n += starts(row, prefix) ? 1 : 0;
    return n;
}

std::string row_of(const SliceResult& s, const std::string& prefix) {
    for (const auto& r : s.rows)
        if (starts(r, prefix))
            return r;
    return {};
}

bool complete(const Run& run) { return starts(row_of(run.last(), "coverage|"), "coverage|complete|"); }

std::vector<std::string> sorted(std::vector<std::string> v) {
    std::ranges::sort(v);
    return v;
}
using Strs = std::vector<std::string>;

const std::string kCtl = "yuzu-fs-control-*.bin";

/// A cursor of the control search over `rig`'s plan: unit `index`, sequence `seq`, generation `gen`.
VolumeCursor cursor_at(const Rig& rig, std::size_t index, std::uint64_t seq, std::uint32_t gen = 0) {
    const VolumePlan plan = rig.plan();
    VolumeCursor c;
    c.index = index;
    c.units_hash = plan.units_hash;
    c.refused_hash = plan.refused_hash;
    c.inner.query_hash = fsr::query_hash(make_request(kCtl).query);
    c.inner.sequence = seq;
    c.inner.generation = gen;
    return c;
}

} // namespace

// ---- the request parser ----

TEST_CASE("file_search request: every refusal is a closed token and costs no syscall",
          "[file_search][file_search_driver][request]") {
    const auto err = [](std::string root, std::string pattern, std::string kinds = "", std::string cursor = "") {
        const auto r = parse_request(root, pattern, kinds, cursor, fsr::byte_exact());
        REQUIRE_FALSE(r.has_value());
        return std::string(to_token(r.error()));
    };
    CHECK(err("", "abc*") == "missing_root");
    CHECK(err("rel/x", "abc*") == "root_not_absolute");
    CHECK(err("/" + std::string(kMaxRootBytes, 'a'), "abc*") == "root_too_long");
    CHECK(err("/a//b", "abc*") == "root_bad_component");
    CHECK(err("//", "abc*") == "root_bad_component");
    CHECK(err("/a/./b", "abc*") == "root_bad_component");
    CHECK(err("/a/../b", "abc*") == "root_bad_component");
    CHECK(err("/a/..", "abc*") == "root_bad_component");
    CHECK(err(std::string("/a\0b", 4), "abc*") == "root_bad_component");
    CHECK(err("/a", "") == "missing_pattern");
    CHECK(err("/a", std::string(129, 'a')) == "pattern_too_long");
    CHECK(err("/a", "a*b*c*d*e*fgh") == "pattern_too_many_stars");
    CHECK(err("/a", "ab") == "pattern_too_few_literals");
    CHECK(err("/a", "a?b*") == "pattern_too_few_literals");
    CHECK(err("/a", "abc/d") == "pattern_forbidden_byte");
    CHECK(err("/a", std::string("ab\0c", 4)) == "pattern_forbidden_byte");
    CHECK(err("/a", "abc*", "dirs") == "bad_kinds");
    CHECK(err("/a", "abc*", "", std::string(kMaxRequestCursorBytes + 1, 'x')) == "bad_cursor");

    // the three tokens the driver emits from the leg are spelled too
    CHECK(std::string(to_token(RequestError::root_is_link)) == "root_is_link");
    CHECK(std::string(to_token(RequestError::root_not_found)) == "root_not_found");
    CHECK(std::string(to_token(RequestError::root_not_a_directory)) == "root_not_a_directory");
}

TEST_CASE("file_search request: a digest request needs 64 hex digits and takes no pattern",
          "[file_search][file_search_driver][request]") {
    const auto parse = [](std::string_view pattern, std::string_view kinds, std::string_view sha) {
        return parse_request("/r", pattern, kinds, "", fsr::byte_exact(), &normalise_root, {}, {}, false, sha);
    };
    const std::string digest(64, 'a');
    const auto upper = parse("", "", std::string(64, 'A'));
    const auto lower = parse("", "", digest);
    REQUIRE(upper.has_value());
    REQUIRE(lower.has_value());
    CHECK(upper->query.sha256 == digest); // held in lower case
    CHECK(fsr::query_hash(upper->query) == fsr::query_hash(lower->query));
    CHECK(fsr::query_hash(upper->query) != fsr::query_hash(parse("", "", std::string(64, 'b'))->query));
    CHECK(fsr::evaluate(upper->query.pattern, "x") == fsr::Match::yes); // no pattern: every name
    CHECK(parse("abc*", "", digest).has_value());
    for (const std::string& bad : {std::string{}, std::string(63, 'a'), std::string(65, 'a'), std::string(63, 'a') + "g"}) {
        const auto r = parse("abc*", "", bad);
        REQUIRE_FALSE(r.has_value());
        CHECK(std::string_view{to_token(r.error())} == "bad_sha256");
    }
    CHECK(parse("", "directories", digest).error() == RequestError::filter_kinds);
    // A request with no digest still needs its pattern.
    CHECK(parse_request("/r", "", "", "", fsr::byte_exact()).error() == RequestError::missing_pattern);
}

TEST_CASE("file_search request: a good request is normalised", "[file_search][file_search_driver][request]") {
    const auto ok = [](std::string root, std::string kinds = "") {
        const auto r = parse_request(root, "abc*", kinds, "", fsr::byte_exact());
        REQUIRE(r.has_value());
        return *r;
    };
    CHECK(ok("/").query.root == "/");
    CHECK(ok("/a/b").query.root == "/a/b");
    CHECK(ok("/a/b/").query.root == "/a/b"); // one trailing slash is stripped
    CHECK(ok("/a/b").query.kinds == fsr::Kinds::files);
    CHECK(ok("/a", "files").query.kinds == fsr::Kinds::files);
    CHECK(ok("/a", "directories").query.kinds == fsr::Kinds::directories);
    CHECK(ok("/a", "both").query.kinds == fsr::Kinds::both);
    CHECK(fsr::semantics_id(ok("/a").query.pattern) == "bytes");
    CHECK(ok("/a").cursor.empty());
}

TEST_CASE("file_search request: the path front door holds a direct action to its base_dir",
          "[file_search][file_search_driver][request]") {
    static std::vector<std::string> seen; // every text the front door hands its normaliser
    const RootNormaliser recording = [](std::string_view raw) {
        seen.emplace_back(raw);
        return normalise_root(raw);
    };
    const auto judge = [&](std::string_view path, std::string_view base) {
        seen.clear();
        const auto r = judge_action_path(path, base, recording);
        return r ? r->path : std::string("!") + std::string(r.error());
    };

    CHECK(judge("/var/log/a", "/var/log") == "/var/log/a");
    CHECK(seen == std::vector<std::string>{"/var/log/a", "/var/log"}); // the two spellings, nothing else
    CHECK(judge("/var/log", "/var/log") == "/var/log");
    CHECK(judge("/var/log/", "/var/log") == "/var/log");
    CHECK(judge("/var/log/a", "/var/log/") == "/var/log/a");
    CHECK(judge("/var/log/a", "/") == "/var/log/a");
    CHECK(judge("/var/log/a", "") == "/var/log/a");
    CHECK(seen == std::vector<std::string>{"/var/log/a"});

    CHECK(judge("/etc/passwd", "/var/log") == "!base_dir_outside");
    CHECK(judge("/var", "/var/log") == "!base_dir_outside");
    CHECK(judge("/var/logbackup/a", "/var/log") == "!base_dir_outside"); // a prefix sibling
    CHECK(judge("/var/LOG/a", "/var/log") == "!base_dir_outside");       // a case variant
    CHECK(judge("/caf\xC3\xA9/a", "/cafe\xCC\x81") == "!base_dir_outside"); // NFC against NFD

    for (const std::string_view bad : {std::string_view{}, std::string_view{"var/log"}, std::string_view{"/var/../etc"},
                                       std::string_view{"/var/./log"}, std::string_view{"/var//log"},
                                       std::string_view{"/var/log\0x", 10}}) {
        INFO(bad);
        CHECK(judge(bad, "") == "!bad_path");
        CHECK(judge(bad, "/var") == "!bad_path");
    }
    CHECK(judge("/var/log", "var") == "!bad_base_dir");
    CHECK(judge("/var/log", "/var/..") == "!bad_base_dir");

    // Windows: the labels of the two spellings are compared, the long-path prefix before a drive letter dropped.
    const RootNormaliser windows = &win_rules::normalise_windows_root;
    CHECK(judge_action_path(R"(C:\Logs\a.txt)", "C:/Logs", windows)->path == "/C:/Logs/a.txt");
    CHECK(judge_action_path(R"(\\?\C:\Logs\a.txt)", R"(c:\Logs\)", windows)->path == "/C:/Logs/a.txt");
    CHECK(judge_action_path(R"(C:\Logs\a.txt)", R"(\\?\C:\Logs)", windows)->base_dir == "/C:/Logs");
    CHECK(judge_action_path(R"(C:\Logs\a.txt)", "C:\\", windows)->path == "/C:/Logs/a.txt");
    CHECK(judge_action_path(R"(C:\Logs2\a.txt)", "C:/Logs", windows).error() == "base_dir_outside");
    CHECK(judge_action_path(R"(C:\logs\a.txt)", "C:/Logs", windows).error() == "base_dir_outside");
    CHECK(judge_action_path(R"(D:\Logs\a.txt)", "C:/Logs", windows).error() == "base_dir_outside");
    for (const char* bad : {R"(C:\Logs\..\a)", R"(C:\Logs\.\a)", R"(C:a)", R"(\a)", R"(\\server\share\a)",
                            R"(\\.\C:\a)", R"(C:\a.txt:stream)", R"(C:\a. )"}) {
        INFO(bad);
        CHECK(judge_action_path(bad, "", windows).error() == "bad_path");
    }
}

TEST_CASE("file_search request: regex, max_depth and base_dir are parsed and bounded",
          "[file_search][file_search_driver][request]") {
    const auto parse = [](std::string_view root, std::string_view pattern, WalkOptions options) {
        return parse_request(root, pattern, "", "", fsr::byte_exact(), &normalise_root, {}, {}, false, std::nullopt,
                             options);
    };
    const auto token = [&](std::string_view root, std::string_view pattern, WalkOptions options) {
        const auto r = parse(root, pattern, options);
        return r ? std::string("ok") : std::string(to_token(r.error()));
    };

    const auto full = parse("/var/log/app/", "a.*z", {.regex = "true", .max_depth = "61", .base_dir = "/var/log/"});
    REQUIRE(full.has_value());
    CHECK(std::holds_alternative<fsr::Regex>(full->query.pattern));
    CHECK(full->query.max_depth == 61);
    CHECK(full->query.base_dir == "/var/log");
    CHECK(full->query.root == "/var/log/app");
    const auto plain = parse("/var/log", "abc*", {.regex = "false"});
    REQUIRE(plain.has_value());
    CHECK(std::holds_alternative<fsr::Pattern>(plain->query.pattern));
    CHECK(plain->query.max_depth == 0); // no bound of its own

    CHECK(token("/a", "(", {.regex = "true"}) == "bad_regex");
    CHECK(token("/a", "abc", {.regex = "yes"}) == "bad_regex");
    CHECK(token("/a", "", {.regex = "true"}) == "missing_pattern");
    CHECK(token("/a", std::string(129, 'a'), {.regex = "true"}) == "regex_too_large");
    CHECK(token("/a", "(a{255}){255}", {.regex = "true"}) == "regex_too_large");
    for (const char* bad : {"0", "62", "-1", "+1", " 1", "1 ", "1.5", "x", "99999999999999999999"}) {
        INFO(bad);
        CHECK(token("/a", "abc*", {.max_depth = bad}) == "bad_max_depth");
    }
    CHECK(token("/a", "abc*", {.max_depth = "1"}) == "ok");

    CHECK(token("/var/log", "abc*", {.base_dir = "/var/log"}) == "ok");
    CHECK(token("/var/log/app", "abc*", {.base_dir = "/"}) == "ok");
    for (const char* base : {"/var/log", "/var/LOG", "/var/logbackup", "/System/Volumes/Data/var"}) {
        INFO(base);
        CHECK(token("/var", "abc*", {.base_dir = base}) == "base_dir_outside");
    }
    CHECK(token("/var/logbackup", "abc*", {.base_dir = "/var/log"}) == "base_dir_outside");
    CHECK(token("/System/Volumes/Data/Users/a", "abc*", {.base_dir = "/Users"}) == "base_dir_outside");
    CHECK(token("/caf\xC3\xA9", "abc*", {.base_dir = "/cafe\xCC\x81"}) == "base_dir_outside");
    CHECK(token("*", "abc*", {.base_dir = "/"}) == "base_dir_outside");
    for (const char* bad : {"var", "/var/..", "/var/./log", "/var//log"}) {
        INFO(bad);
        CHECK(token("/var/log", "abc*", {.base_dir = bad}) == "bad_base_dir");
    }
    // the root keeps its own tokens, whatever base_dir says
    CHECK(token("/var/../etc", "abc*", {.base_dir = "/var"}) == "root_bad_component");
}

TEST_CASE("file_search request: the all-volumes root is accepted alike by both normalisers, near misses are refused",
          "[file_search][file_search_driver][request]") {
    for (const RootNormaliser normalise : {&normalise_root, &win_rules::normalise_windows_root}) {
        const auto all = parse_request("*", "abc*", "", "", fsr::byte_exact(), normalise);
        REQUIRE(all.has_value());
        CHECK(all->query.root == fsr::kAllVolumesRoot);
        for (const char* miss : {"**", "* ", " *", "*/x", "*x", "a*"}) {
            INFO(miss);
            const auto r = parse_request(miss, "abc*", "", "", fsr::byte_exact(), normalise);
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error() == RequestError::root_not_absolute);
        }
    }
    // a search of every volume is not a search of `/`: a cursor of one is refused by the other
    const auto all = parse_request("*", "abc*", "", "", fsr::byte_exact());
    const auto slash = parse_request("/", "abc*", "", "", fsr::byte_exact());
    REQUIRE((all.has_value() && slash.has_value()));
    CHECK(fsr::query_hash(all->query) != fsr::query_hash(slash->query));
}

TEST_CASE("file_search request: a canonicaliser that writes wildcards is refused, one that expands is a gap",
          "[file_search][file_search_driver][request]") {
    // five extra stars appended: over the star limit on the CANONICAL pattern
    const fsr::NameSemantics stars{"stars", [](std::string_view s) { return std::string(s) + "*****"; }};
    const auto r = parse_request("/a", "abc*", "", "", stars);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == RequestError::pattern_too_many_stars);

    // every literal byte five times: a long name's canonical form is past the matcher's bound
    const fsr::NameSemantics expand{"expand5", [](std::string_view s) {
                                        std::string out;
                                        for (const char c : s)
                                            out.append(c == '*' || c == '?' ? 1 : 5, c);
                                        return out;
                                    }};
    Rig rig;
    rig.fs.add_file("/r/abc.txt", "");
    rig.fs.add_file("/r/abc" + std::string(252, 'z'), ""); // 255 bytes: 1275 canonical
    const SliceResult res = checked_slice(make_request("abc*", "/r", "files", "", expand), rig.b);
    CHECK(res.status == Status::ok);
    CHECK(row_of(res, "match|").find("/r/abc.txt") != std::string::npos);
    CHECK(res.rows.size() > 0);
    std::size_t matches = 0;
    for (const auto& row : res.rows)
        matches += starts(row, "match|") ? 1 : 0;
    CHECK(matches == 1);
    CHECK(row_of(res, "gap|").find("name_too_long") != std::string::npos); // not evaluated: said, not dropped
    CHECK(row_of(res, "coverage|").find("partial") != std::string::npos);
}

// ---- the in-memory state ----

TEST_CASE("file_search state: a blocked volume query is recorded once per volume spelling and forgotten when it returns",
          "[file_search][file_search_driver][state]") {
    BlockedQueries q;
    CHECK_FALSE(q.blocked("C:"));

    const DoneFlag first = make_done_flag(), second = make_done_flag(), other = make_done_flag();
    q.add("C:", first);
    CHECK(q.blocked("C:"));
    CHECK_FALSE(q.blocked("D:")); // another volume is unaffected
    q.add("C:", second);          // one per spelling: the second is not recorded
    q.add("D:", other);
    CHECK(q.blocked("D:"));

    first->store(true); // the first query returns: with only one recorded for C:, the volume is free
    CHECK_FALSE(q.blocked("C:"));
    CHECK(q.blocked("D:"));
    q.add("C:", second); // a later query that blocks is recorded again
    CHECK(q.blocked("C:"));
    second->store(true);
    other->store(true);
    CHECK_FALSE(q.blocked("C:"));
    CHECK_FALSE(q.blocked("D:"));

    // nothing is recorded for a query that has already returned, or without a flag
    const DoneFlag finished = make_done_flag();
    finished->store(true);
    q.add("E:", finished);
    q.add("E:", nullptr);
    CHECK_FALSE(q.blocked("E:"));
}

TEST_CASE("file_search state: a volume query that timed out is not asked again until its work returns",
          "[file_search][file_search_driver][state]") {
    // The rule the Windows volume reader makes of every query, over a fake runner: no thread, no clock.
    enum class Run { hold, run_then_time_out, complete, reject };
    Run mode = Run::hold;
    bool throws = false; // the query throws instead of answering
    int runner_calls = 0;
    std::function<int()> held; // the work the runner kept when it timed out
    const BoundedRunner<int> runner = [&](std::chrono::milliseconds, std::function<int()> work) -> RunOutcome<int> {
        ++runner_calls;
        switch (mode) {
        case Run::hold:
            held = std::move(work);
            return {RunStatus::timed_out, std::nullopt};
        case Run::run_then_time_out: // like bounded_wait: the work ran, a throw is swallowed, the status is timed_out
            try {
                (void)work();
            } catch (...) {
            }
            return {RunStatus::timed_out, std::nullopt};
        case Run::complete:
            return {RunStatus::completed, work()};
        case Run::reject:
            return {RunStatus::rejected, std::nullopt};
        }
        return {RunStatus::rejected, std::nullopt};
    };
    BlockedQueries q;
    const auto ask = [&](const std::string& volume) {
        return driver_detail::bounded_blockable_query<int>(q, volume, std::chrono::seconds{5}, runner, [&] {
            if (throws)
                throw std::runtime_error("query");
            return 7;
        });
    };

    // timed out with the work held: no answer, and the next ask for that spelling never reaches the runner
    CHECK_FALSE(ask("C:").has_value());
    CHECK(runner_calls == 1);
    CHECK(q.blocked("C:"));
    mode = Run::complete;
    CHECK_FALSE(ask("C:").has_value());
    CHECK(runner_calls == 1);

    // another spelling is unaffected, and a completed run answers its value and records nothing
    CHECK(ask("Volume{x}") == 7);
    CHECK(runner_calls == 2);
    CHECK_FALSE(q.blocked("Volume{x}"));

    // the held work finally runs: its done flag sets, and the spelling is asked again
    REQUIRE(held);
    CHECK(held() == 7);
    CHECK_FALSE(q.blocked("C:"));
    CHECK(ask("C:") == 7);
    CHECK(runner_calls == 3);

    // a runner that ran the work and still says timed_out leaves nothing blocked; neither does a refusal
    mode = Run::run_then_time_out;
    // the outcome is still the volume's timeout (the Windows table gives it an unreadable row, not a dropped table)
    CHECK(ask("D:") == std::unexpected(driver_detail::QueryFailure::blocked));
    CHECK_FALSE(q.blocked("D:"));
    mode = Run::reject;
    CHECK(ask("E:") == std::unexpected(driver_detail::QueryFailure::not_asked));
    CHECK_FALSE(q.blocked("E:"));

    // a query that throws still sets its flag as it unwinds: the timed_out outcome has no value, and the volume
    // is not left blocked for good (the flag would never set)
    mode = Run::run_then_time_out;
    throws = true;
    CHECK_FALSE(ask("F:").has_value());
    CHECK_FALSE(q.blocked("F:"));
    throws = false;

    mode = Run::complete;
    CHECK(ask("D:") == 7);
    CHECK(ask("E:") == 7);
    CHECK(ask("F:") == 7);
    CHECK(runner_calls == 9);
}

TEST_CASE("file_search state: abandoned workers and stall counts are bounded and in memory only",
          "[file_search][file_search_driver][state]") {
    SearchState s;
    CHECK_FALSE(s.is_stalled("v"));
    CHECK(s.abandoned_count() == 0);
    CHECK(s.carried(Lineage{}).consecutive_stalls == 0);

    const DoneFlag a = make_done_flag(), b = make_done_flag(), c = make_done_flag();
    CHECK(s.add_abandoned("v1", a));
    CHECK(s.add_abandoned("v2", b));
    CHECK_FALSE(s.add_abandoned("v3", c)); // kMaxAbandoned
    CHECK_FALSE(s.add_abandoned("v4", nullptr));
    CHECK(s.abandoned_full());
    CHECK(s.is_stalled("v1"));
    CHECK_FALSE(s.is_stalled("v3"));

    a->store(true);
    CHECK_FALSE(s.is_stalled("v1")); // returned: not stalled, even before it is dropped
    CHECK(s.abandoned_count() == 2);
    s.drop_finished();
    CHECK(s.abandoned_count() == 1);
    CHECK(s.is_stalled("v2"));
    CHECK_FALSE(s.abandoned_full());

    // the same volume twice stays stalled until BOTH returned
    CHECK(s.add_abandoned("v2", c));
    b->store(true);
    CHECK(s.is_stalled("v2"));
    c->store(true);
    CHECK_FALSE(s.is_stalled("v2"));

    // lineages: newest kept, oldest evicted, nothing carried is forgotten
    SearchState t;
    fsr::GovernorState two;
    two.consecutive_stalls = 2;
    for (std::uint64_t i = 0; i < kMaxLineages + 5; ++i)
        t.store(Lineage{{}, i, 0}, two);
    CHECK(t.lineage_count() == kMaxLineages);
    CHECK(t.carried(Lineage{{}, 0, 0}).consecutive_stalls == 0); // evicted
    CHECK(t.carried(Lineage{{}, kMaxLineages + 4, 0}).consecutive_stalls == 2);
    CHECK(t.carried(Lineage{{}, kMaxLineages + 4, 1}).consecutive_stalls == 0); // generation is part of the key
    fsr::QueryHash other{};
    other[0] = 1;
    CHECK(t.carried(Lineage{other, kMaxLineages + 4, 0}).consecutive_stalls == 0); // so is the query
    t.store(Lineage{{}, kMaxLineages + 4, 0}, fsr::GovernorState{}); // a healthy state forgets
    CHECK(t.carried(Lineage{{}, kMaxLineages + 4, 0}).consecutive_stalls == 0);

    // a terminal verdict is delivered once and not kept: only a healthy count is
    for (const auto health : {fsr::Health::stalled, fsr::Health::unstable}) {
        fsr::GovernorState dead;
        dead.consecutive_stalls = 3;
        dead.health = health;
        const Lineage l{{}, kMaxLineages + 3, 0};
        t.store(l, two); // a count is there to be replaced
        t.store(l, dead);
        CHECK(t.carried(l).health == fsr::Health::ok);
        CHECK(t.carried(l).consecutive_stalls == 0);
    }
}

// ---- the mapping and the seeding ----

TEST_CASE("file_search driver: the governor limits map to the walk limits in one place",
          "[file_search][file_search_driver]") {
    const fsr::GovernorLimits defaults;
    const auto w = walk_limits_for(defaults);
    CHECK(w.max_depth == fsr::kMaxPositionDepth);
    CHECK(w.max_dir_entries == 50000); // the per-directory listing cap the plan fixes: the mapping leaves it alone
    CHECK_FALSE(w.paged_dirs);         // the paged directory mode is opt-in: file_search keeps the dir_truncated gap
    fsr::GovernorLimits small;
    small.max_entries = 7;
    small.max_rows = 3;
    CHECK(walk_limits_for(defaults, 2).max_depth == 2); // the request's own bound
    const auto v = walk_limits_for(small);
    CHECK(v.max_entries == 7);
    CHECK(v.max_rows == 3);

    VolumePlan plan;
    plan.volumes_dropped = 4;
    fsr::Cursor c;
    c.sequence = 9;
    c.prior_gaps = 6;
    const auto e = seed_envelope(c, plan);
    CHECK(e.slices == 10);
    CHECK(e.prior_gaps == 6);
    CHECK(e.volumes_dropped == 4);
    CHECK(e.volumes.empty());
    CHECK_FALSE(e.has_cursor);
}

// ---- finding things ----

TEST_CASE("file_search driver: controls at depth 1, depth 12 and under a user directory are found, the user one tagged",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_dir("/home");
    rig.fs.add_file("/home/yuzu-fs-control-1.bin", "x");  // personal-data-ok: synthetic test path
    std::string deep = "/home";
    for (const char* d : {"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"})
        deep += std::string("/") + d;
    rig.fs.add_file(deep + "/yuzu-fs-control-2.bin", "xx");
    rig.fs.add_file("/home/alice/docs/yuzu-fs-control-3.bin", "xxx");
    rig.fs.add_file("/home/alice/docs/other.txt", "");

    const Run run = search(rig, kCtl, "/home");
    CHECK(sorted(found(run)) == Strs{"/home/a/b/c/d/e/f/g/h/i/j/k/yuzu-fs-control-2.bin",  // personal-data-ok: synthetic test path
                                     "/home/alice/docs/yuzu-fs-control-3.bin", "/home/yuzu-fs-control-1.bin"});  // personal-data-ok: synthetic test path
    for (const auto& s : run.slices)
        for (const auto& row : s.rows)
            if (starts(row, "match|")) {
                const auto cols = split(row);
                REQUIRE(cols.size() == 7);
                CHECK(cols[2] == "file");
                CHECK(cols[6] == (cols[1].find("/home/") == 0 ? "user" : "system"));
                CHECK(cols[4] != "-"); // size from the opened leaf
                CHECK(cols[5] == std::to_string(MemTree::kDefaultMtime));
            }
    CHECK(complete(run));
    CHECK(run.last().status == Status::ok);
    CHECK(run.last().cursor.empty());
    // every file match is followed by its extents row, which joins on the identity column
    CHECK(count_rows(run, "extents|") == 3);

    // outside a profile directory the tag is system
    Rig sys;
    sys.fs.add_file("/r/yuzu-fs-control-4.bin", "");
    const Run sysrun = search(sys, kCtl);
    CHECK(split(row_of(sysrun.last(), "match|"))[6] == "system");
}

TEST_CASE("file_search driver: a search cut by a budget and resumed by cursor finds what an uncut one finds, across two volumes",
          "[file_search][file_search_driver]") {
    const auto build = [](Rig& r) {
        r.mounts.add("/r/data", "ext4", "8:2");
        for (int i = 0; i < 5; ++i) {
            r.fs.add_file("/r/yuzu-fs-control-a" + std::to_string(i) + ".bin", "");
            r.fs.add_file("/r/sub/yuzu-fs-control-b" + std::to_string(i) + ".bin", "");
            r.fs.add_file("/r/data/yuzu-fs-control-c" + std::to_string(i) + ".bin", "");
            r.fs.add_file("/r/data/d/yuzu-fs-control-d" + std::to_string(i) + ".bin", "");
            r.fs.add_file("/r/noise" + std::to_string(i), "");
        }
    };
    Rig uncut;
    build(uncut);
    const Run whole = search(uncut, kCtl);
    CHECK(found(whole).size() == 20);
    CHECK(whole.slices.size() == 2); // one volume per slice
    CHECK(complete(whole));

    for (const std::size_t entries : {std::size_t{2}, std::size_t{3}, std::size_t{5}, std::size_t{9}}) {
        Rig cut;
        build(cut);
        cut.b.limits.max_entries = entries;
        const Run run = search(cut, kCtl);
        INFO("max_entries " << entries);
        CHECK(run.slices.size() > 2);
        CHECK(found(run) == found(whole)); // same rows, same order
        CHECK(complete(run));
        for (std::size_t i = 0; i + 1 < run.slices.size(); ++i) {
            CHECK(run.slices[i].status == Status::ok);
            CHECK_FALSE(run.slices[i].cursor.empty());
            CHECK(row_of(run.slices[i], "coverage|").find("consistency=not_a_snapshot") != std::string::npos);
        }
    }
    Rig by_rows;
    build(by_rows);
    by_rows.b.limits.max_rows = 3;
    CHECK(found(search(by_rows, kCtl)) == found(whole));
}

TEST_CASE("file_search driver: a 765-byte name resumes across a slice and a 766-byte one is a name_too_long gap",
          "[file_search][file_search_driver]") {
    const std::string wide(fsr::kMaxNameBytes, 'w');        // the longest name a Position holds
    const std::string wider(fsr::kMaxNameBytes + 1, 'x');   // one byte more: never placed
    Rig rig;
    rig.fs.add_file("/r/" + wide + "/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/" + wide + "/yuzu-fs-control-2.bin", "");
    rig.fs.add_file("/r/" + wider + "/yuzu-fs-control-9.bin", "");
    rig.b.limits.max_entries = 2; // every slice ends inside the wide directory
    const Run run = search(rig, kCtl);
    CHECK(run.slices.size() > 1);
    CHECK(found(run) == Strs{"/r/" + wide + "/yuzu-fs-control-1.bin", "/r/" + wide + "/yuzu-fs-control-2.bin"});
    CHECK(count_rows(run, "gap|") >= 1);
    for (const auto& s : run.slices)
        if (const auto g = row_of(s, "gap|"); !g.empty())
            CHECK(g.find("name_too_long") != std::string::npos);
    CHECK_FALSE(complete(run)); // the 766-byte directory was not searched, and the verdict says so
}

TEST_CASE("file_search driver: a unit nested in another is searched, never listed by its parent, with no gap",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/data", "ext4", "8:2");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/data/yuzu-fs-control-2.bin", "");
    const Run run = search(rig, kCtl);
    CHECK(sorted(found(run)) == Strs{"/r/data/yuzu-fs-control-2.bin", "/r/yuzu-fs-control-1.bin"});
    CHECK(rig.legs == Strs{"/r", "/r/data"});
    CHECK(rig.pruned_erased == std::set<std::string>{"/r/data"}); // the parent's leg erased it, so no gap
    CHECK(count_rows(run, "gap|") == 0);
    CHECK(count_rows(run, "gaps_dropped|") == 0);
    CHECK(complete(run));
    CHECK(row_of(run.slices[0], "volume|").find("volume|/|ext4|complete|none|") == 0);
    CHECK(row_of(run.slices[1], "volume|").find("volume|/r/data|ext4|complete|none|") == 0);
}

TEST_CASE("file_search driver: an all-volumes search walks one volume per slice and names each mount",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.b.os = Os::windows;
    rig.mounts = Mounts{};
    rig.mounts.add("/D:", "NTFS", "0:6").add("/C:", "NTFS", "0:5");
    rig.fs.add_file("/C:/Windows/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/D:/data/yuzu-fs-control-2.bin", "");
    const Run run = search(rig, kCtl, std::string(fsr::kAllVolumesRoot));
    REQUIRE(run.slices.size() == 2); // slice 1 walks unit 0, slice 2 unit 1
    CHECK(found(run) == Strs{"/C:/Windows/yuzu-fs-control-1.bin", "/D:/data/yuzu-fs-control-2.bin"});
    CHECK(rig.legs == Strs{"/C:", "/D:"}); // each volume is walked from its own mount point
    CHECK(row_of(run.slices[0], "volume|").find("volume|/C:|NTFS|complete|none|") == 0);
    CHECK(row_of(run.slices[1], "volume|").find("volume|/D:|NTFS|complete|none|") == 0);
    CHECK(complete(run));
}

TEST_CASE("file_search driver: an all-volumes unit whose root cannot be listed ends partial with a gap, the others are searched",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.b.os = Os::windows;
    rig.mounts = Mounts{};
    rig.mounts.add("/C:", "NTFS", "0:5").add("/D:", "NTFS", "0:6").add("/E:", "NTFS", "0:7");
    rig.fs.add_file("/C:/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/E:/yuzu-fs-control-3.bin", ""); // /D: has no directory to list
    const Run run = search(rig, kCtl, std::string(fsr::kAllVolumesRoot));
    CHECK(found(run) == Strs{"/C:/yuzu-fs-control-1.bin", "/E:/yuzu-fs-control-3.bin"});
    CHECK(count_rows(run, "gap|/D:") >= 1);
    CHECK_FALSE(complete(run));
    CHECK(run.last().status == Status::ok);
}

TEST_CASE("file_search driver: a refused mount beneath a unit is never listed, reported once with its own reason, and partial",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/usb", "vfat", "8:9", "/", "/dev/sdb1").add("/r/more", "ext4", "8:3");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/usb/yuzu-fs-control-2.bin", "");
    rig.fs.add_file("/r/more/yuzu-fs-control-3.bin", "");
    const Run run = search(rig, kCtl);
    CHECK(sorted(found(run)) == Strs{"/r/more/yuzu-fs-control-3.bin", "/r/yuzu-fs-control-1.bin"});
    CHECK(std::ranges::find(rig.fs.listed, "/r/usb") == rig.fs.listed.end());
    CHECK(sorted(rig.facts_calls) == Strs{"/r/more/yuzu-fs-control-3.bin", "/r/yuzu-fs-control-1.bin"}); // nothing else opened
    CHECK(count_rows(run, "volume|/r/usb|vfat|not_searched|fstype_not_allowed|") == 1); // once, never network_mount
    CHECK(count_rows(run, "volume|/r/usb|") == 1);
    CHECK_FALSE(complete(run)); // the refused row is carried into the verdict through the cursor
    CHECK(row_of(run.last(), "coverage|").find("prior_gaps=1") != std::string::npos);
}

TEST_CASE("file_search driver: a disk beneath a tmpfs is found without listing the tmpfs, one beneath a network mount is never opened",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/t", "tmpfs", "0:7", "/", "tmpfs")
        .add("/r/t/disk", "ext4", "8:3")
        .add("/r/nfs", "nfs4", "0:40", "/", "srv:/x")
        .add("/r/nfs/disk", "ext4", "8:4");
    rig.fs.add_file("/r/t/yuzu-fs-control-0.bin", "");
    rig.fs.add_file("/r/t/disk/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/nfs/yuzu-fs-control-2.bin", "");
    rig.fs.add_file("/r/nfs/disk/yuzu-fs-control-3.bin", "");
    const Run run = search(rig, kCtl);
    CHECK(found(run) == Strs{"/r/t/disk/yuzu-fs-control-1.bin"});
    for (const char* never : {"/r/t", "/r/nfs", "/r/nfs/disk"})
        CHECK(std::ranges::find(rig.fs.listed, never) == rig.fs.listed.end());
    CHECK(rig.facts_calls == Strs{"/r/t/disk/yuzu-fs-control-1.bin"});
    CHECK(count_rows(run, "volume|/r/nfs|nfs4|not_searched|network_mount|") == 1);
    CHECK(count_rows(run, "volume|/r/nfs/disk|ext4|not_searched|behind_network_mount|") == 1);
    CHECK(count_rows(run, "volume|/r/t|tmpfs|not_searched|fstype_not_allowed|") == 1);
    CHECK_FALSE(complete(run));
}

TEST_CASE("file_search driver: every match row decodes to the original name bytes",
          "[file_search][file_search_driver]") {
    Rig rig;
    const Strs names = {std::string("yuzu-\xff-ctl.bin"), std::string("yuzu-\x01\x7f-ctl.bin"), "yuzu-%41|x-ctl.bin",
                        "yuzu-\xc3\xa9-ctl.bin", "yuzu-\\-ctl.bin"};
    Strs expected;
    for (const auto& n : names) {
        rig.fs.add_file("/r/" + n, "");
        expected.push_back("/r/" + n);
    }
    const Run run = search(rig, "yuzu-*-ctl.bin");
    CHECK(sorted(found(run)) == sorted(expected));
    for (const auto& s : run.slices)
        for (const auto& row : s.rows) {
            CHECK(row.find('\n') == std::string::npos);
            if (starts(row, "match|"))
                CHECK(split(row).size() == 7); // an encoded name never holds the delimiter
        }
}

TEST_CASE("file_search driver: kinds picks files, directories or both", "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/filexyz-ctl", "");
    rig.fs.add_dir("/r/dirxyz-ctl");
    rig.fs.add_file("/r/dirxyz-ctl/inside.txt", "");
    const auto kinds = [&](const std::string& k) { return found(search(rig, "*xyz-ctl", "/r", k)); };
    CHECK(kinds("files") == Strs{"/r/filexyz-ctl"});
    CHECK(kinds("directories") == Strs{"/r/dirxyz-ctl"});
    CHECK(sorted(kinds("both")) == Strs{"/r/dirxyz-ctl", "/r/filexyz-ctl"});
    // a directory row has no size and no time and no extents row; it is never opened
    const Run dirs = search(rig, "*xyz-ctl", "/r", "directories");
    const auto cols = split(row_of(dirs.last(), "match|"));
    CHECK(cols[2] == "directory");
    CHECK(cols[4] == "-");
    CHECK(cols[5] == "-");
    CHECK(count_rows(dirs, "extents|") == 0);
}

TEST_CASE("file_search driver: a true negative is complete with no gap and no cursor, beside a found control",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/other.txt", "");
    const Run none = search(rig, "nomatch-*.bin");
    CHECK(found(none).empty());
    CHECK(none.slices.size() == 1);
    CHECK(none.last().status == Status::ok);
    CHECK(none.last().reason == "none");
    CHECK(none.last().cursor.empty());
    CHECK(complete(none));
    CHECK(count_rows(none, "gap|") == 0);
    CHECK(row_of(none.last(), "search|").find("search|ok|none|bytes|seq=0|q=") == 0);
    CHECK(found(search(rig, kCtl)).size() == 1); // the same tree does hold a match
}

TEST_CASE("file_search driver: a FIFO, a link and a non-regular entry are never opened for facts",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.dirs["/r"].push_back({"yuzu-fs-control-fifo.bin", Type::other});
    rig.link("/r/yuzu-fs-control-loop.bin");
    rig.fs.add_dir("/r/yuzu-fs-control-dir.bin"); // a directory with a matching name, files-only search
    const Run run = search(rig, kCtl);
    CHECK(found(run) == Strs{"/r/yuzu-fs-control-1.bin"});
    CHECK(rig.facts_calls == Strs{"/r/yuzu-fs-control-1.bin"});
    CHECK(count_rows(run, "gap|") == 0);
    CHECK(row_of(run.last(), "search|").find("|links_skipped=1") != std::string::npos);
    CHECK(complete(run));
}

TEST_CASE("file_search driver: a root that is a link, missing or not a directory is invalid with its own token and no walk",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.link("/lnk");
    rig.fs.add_file("/r/plain.txt", "");
    const auto check = [&](const std::string& root, const std::string& token) {
        rig.fs.listed.clear();
        const SliceResult r = checked_slice(make_request(kCtl, root), rig.b);
        INFO(root);
        CHECK(r.status == Status::invalid);
        CHECK(r.reason == token);
        CHECK(r.rows.size() == 1);
        CHECK(starts(r.rows[0], "search|invalid|" + token + "|bytes|seq=0|q="));
        CHECK(r.cursor.empty());
        CHECK(rig.fs.listed.empty());
        CHECK_FALSE(rig.slot.load());
    };
    check("/lnk", "root_is_link");
    check("/nothere", "root_not_found");
    check("/r/plain.txt", "root_not_a_directory");
}

TEST_CASE("file_search driver: with no searchable mount in scope the answer is partial and says why",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r", "tmpfs", "0:7", "/", "tmpfs");
    const Run run = search(rig, kCtl);
    CHECK(run.slices.size() == 1);
    CHECK(run.last().status == Status::ok);
    CHECK(run.last().cursor.empty());
    CHECK(count_rows(run, "volume|/r|tmpfs|not_searched|fstype_not_allowed|") == 1);
    CHECK_FALSE(complete(run));
    CHECK(rig.runner_calls == 0);
}

TEST_CASE("file_search driver: on macOS a search from '/' reports the data volume as partial through the firmlinks, never not_searched",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.b.os = Os::macos;
    rig.mounts = Mounts{};
    rig.mounts.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1").add("/System/Volumes/Data", "apfs", "1:2", "/", "/dev/disk3s5");
    rig.fs.dirs["/"] = {{"Users", Type::dir}, {"System", Type::dir}};
    rig.fs.add_dir("/Users");
    rig.fs.add_dir("/Users/alex");
    rig.fs.add_file("/Users/alex/yuzu-fs-control-1.bin", "");
    // The control for "never listed": the data volume IS in the tree, at its own mount point, with a twin of
    // the control beneath it. Only the prune set keeps the walk out, so a leg that listed it would find the
    // twin and the match below would be found twice.
    rig.fs.add_dir("/System/Volumes/Data");
    rig.fs.add_dir("/System/Volumes/Data/Users");
    rig.fs.add_dir("/System/Volumes/Data/Users/alex");
    rig.fs.add_file("/System/Volumes/Data/Users/alex/yuzu-fs-control-1.bin", "");
    const Run run = search(rig, kCtl, "/");
    CHECK(run.slices.size() == 1);
    CHECK(run.last().status == Status::ok);
    CHECK(run.last().cursor.empty());
    CHECK(found(run) == Strs{"/Users/alex/yuzu-fs-control-1.bin"}); // reached through the system volume, exactly once
    CHECK(count_rows(run, "volume|/System/Volumes/Data|apfs|partial|firmlinks_only|") == 1);
    CHECK(count_rows(run, "volume|/System/Volumes/Data|") == 1);
    CHECK(row_of(run.last(), "volume|/|").find("volume|/|apfs|complete|none|") == 0); // the '/' unit itself
    CHECK_FALSE(complete(run)); // the refused row is still carried into the verdict
    CHECK(starts(row_of(run.last(), "coverage|"), "coverage|partial|"));
    CHECK(std::ranges::find(rig.fs.listed, "/System/Volumes/Data") == rig.fs.listed.end());
    CHECK(rig.pruned_erased.contains("/System/Volumes/Data")); // listed in its parent, removed by the leg
}

namespace {

/// A macOS host whose system volume (`/`) and Data volume share one container: `/Users` is a firmlink, so the same
/// directory is listed under both mount points, and `/System/Volumes/Data/opt` is a directory no firmlink exposes.
void macos_data_volume_fixture(Rig& rig) {
    rig.b.os = Os::macos;
    rig.mounts = Mounts{};
    rig.mounts.add("/", "apfs", "1:1", "/", "/dev/disk3s1s1").add("/System/Volumes/Data", "apfs", "1:2", "/", "/dev/disk3s5");
    rig.firmlinks = std::vector<yuzu::shared::Firmlink>{{"/Users", "Users"}};
    rig.fs.dirs["/"] = {{"Users", Type::dir}, {"System", Type::dir}};
    rig.fs.add_dir("/Users");
    rig.fs.add_dir("/Users/alex");
    rig.fs.add_file("/Users/alex/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/Users/alex/yuzu-fs-control-3.bin", "");
    rig.fs.add_dir("/System/Volumes/Data");
    rig.fs.add_dir("/System/Volumes/Data/Users");
    rig.fs.add_dir("/System/Volumes/Data/Users/alex");
    rig.fs.add_file("/System/Volumes/Data/Users/alex/yuzu-fs-control-1.bin", ""); // the firmlink's twin
    rig.fs.add_file("/System/Volumes/Data/Users/alex/yuzu-fs-control-3.bin", "");
    rig.fs.add_dir("/System/Volumes/Data/opt");
    rig.fs.add_dir("/System/Volumes/Data/opt/x");
    rig.fs.add_file("/System/Volumes/Data/opt/x/yuzu-fs-control-2.bin", "");
}

} // namespace

TEST_CASE("file_search driver: with verified firmlinks a search of '/' finds each file once, through the firmlink or the data tree",
          "[file_search][file_search_driver][firmlinks]") {
    Rig rig;
    macos_data_volume_fixture(rig);
    const Run run = search(rig, kCtl, "/");
    REQUIRE(run.slices.size() == 2); // the system volume, then the data volume as the next tree of its container
    CHECK(sorted(found(run)) == Strs{"/System/Volumes/Data/opt/x/yuzu-fs-control-2.bin", "/Users/alex/yuzu-fs-control-1.bin",
                                     "/Users/alex/yuzu-fs-control-3.bin"});
    CHECK(rig.legs == Strs{"/", "/System/Volumes/Data"});
    CHECK(count_rows(run, "volume|/|apfs|complete|none|") == 1);
    CHECK(count_rows(run, "volume|/System/Volumes/Data|apfs|complete|none|") == 1);
    CHECK(count_rows(run, "volume|/System/Volumes/Data|apfs|partial|firmlinks_only|") == 0);
    CHECK(complete(run));
    // the twin of the firmlink's directory is never listed through the data tree
    CHECK(std::ranges::find(rig.fs.listed, "/System/Volumes/Data/Users") == rig.fs.listed.end());
    CHECK(rig.pruned_erased.contains("/System/Volumes/Data/Users"));
    CHECK(rig.pruned_erased.contains("/System/Volumes/Data")); // and the system volume never lists the data volume

    // the token plans the same trees
    Rig token;
    macos_data_volume_fixture(token);
    const Run all = search(token, kCtl, std::string{fsr::kAllVolumesRoot});
    CHECK(sorted(found(all)) == sorted(found(run)));
}

TEST_CASE("file_search driver: a firmlink set that changes between slices ends the search as mount_table_changed",
          "[file_search][file_search_driver][firmlinks]") {
    using Links = std::vector<yuzu::shared::Firmlink>;
    const int which = GENERATE(0, 1, 2);
    const char* const what = which == 0 ? "a pair gained" : which == 1 ? "a pair lost" : "the list lost";
    CAPTURE(what);
    Rig rig;
    macos_data_volume_fixture(rig);
    rig.b.limits.max_rows = 1; // the first slice stops inside the system volume's tree and carries a cursor
    const SliceResult first = checked_slice(make_request(kCtl, "/"), rig.b);
    REQUIRE_FALSE(first.cursor.empty());

    if (which == 0)
        rig.firmlinks = Links{{"/Users", "Users"}, {"/opt", "opt"}};
    else if (which == 1)
        rig.firmlinks = Links{};
    else
        rig.firmlinks.reset();
    const SliceResult next = checked_slice(make_request(kCtl, "/", "files", first.cursor), rig.b);
    CHECK(next.status == Status::failed);
    CHECK(next.reason == "mount_table_changed");
    CHECK(next.cursor.empty());
}

TEST_CASE("file_search driver: a list gained between slices ends the search as mount_table_changed",
          "[file_search][file_search_driver][firmlinks]") {
    Rig rig;
    macos_data_volume_fixture(rig);
    rig.firmlinks.reset(); // the first slice runs on a table the shell could not verify
    rig.b.limits.max_rows = 1;
    const SliceResult first = checked_slice(make_request(kCtl, "/"), rig.b);
    REQUIRE_FALSE(first.cursor.empty());

    rig.firmlinks = std::vector<yuzu::shared::Firmlink>{{"/Users", "Users"}};
    const SliceResult next = checked_slice(make_request(kCtl, "/", "files", first.cursor), rig.b);
    CHECK(next.status == Status::failed);
    CHECK(next.reason == "mount_table_changed");
    CHECK(next.cursor.empty());
}

TEST_CASE("file_search driver: a table with no verified firmlinks searches '/', reads the data volume firmlinks_only and frees the slot",
          "[file_search][file_search_driver][firmlinks]") {
    Rig rig;
    macos_data_volume_fixture(rig);
    rig.firmlinks.reset();
    const Run run = search(rig, kCtl, "/");
    REQUIRE(run.slices.size() == 1);
    CHECK(sorted(found(run)) == Strs{"/Users/alex/yuzu-fs-control-1.bin", "/Users/alex/yuzu-fs-control-3.bin"});
    CHECK(count_rows(run, "volume|/System/Volumes/Data|apfs|partial|firmlinks_only|") == 1);
    CHECK_FALSE(complete(run));
    CHECK_FALSE(rig.slot.load()); // nothing is left held: the next call is admitted
    const Run again = search(rig, kCtl, "/");
    CHECK(sorted(found(again)) == sorted(found(run)));
}

TEST_CASE("file_search driver: a container's overlay root is searched from '/' and the answer is partial, never an empty complete one",
          "[file_search][file_search_driver][overlay]") {
    Rig rig;
    rig.mounts = Mounts{};
    rig.mounts.text += "1 0 0:50 / / rw - overlay overlay rw,lowerdir=/var/lib/c/l/A:/var/lib/c/l/B,upperdir=/var/lib/c/u,workdir=/var/lib/c/w\n";
    rig.mounts.id = 2;
    rig.mounts.add("/proc", "proc", "0:51", "/", "proc").add("/sys", "sysfs", "0:52", "/", "sysfs");
    rig.fs.dirs["/"] = {{"srv", Type::dir}, {"proc", Type::dir}};
    rig.fs.add_dir("/srv");
    rig.fs.add_file("/srv/yuzu-fs-control-1.bin", "");
    rig.fs.add_dir("/proc");
    rig.fs.add_file("/proc/yuzu-fs-control-2.bin", ""); // a pseudo filesystem is pruned: never listed
    const Run run = search(rig, kCtl, "/");
    REQUIRE(run.slices.size() == 1);
    CHECK(run.last().status == Status::ok);
    CHECK(found(run) == Strs{"/srv/yuzu-fs-control-1.bin"});
    CHECK(count_rows(run, "volume|/|overlay|complete|none|") == 1);
    CHECK(count_rows(run, "volume|/proc|proc|not_searched|fstype_not_allowed|") == 1);
    CHECK_FALSE(complete(run)); // the pseudo mounts are in the verdict
    CHECK(starts(row_of(run.last(), "coverage|"), "coverage|partial|"));
}

// ---- single flight, stall and abandonment ----

TEST_CASE("file_search driver: a second concurrent slice answers busy without calling the runner or touching state",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    std::optional<SliceResult> inner;
    int reads_during = -1;
    rig.during_run = [&] {
        reads_during = rig.mount_reads;
        inner = checked_slice(make_request(kCtl), rig.b);
    };
    const SliceResult outer = checked_slice(make_request(kCtl), rig.b);
    REQUIRE(inner.has_value());
    CHECK(inner->status == Status::busy);
    CHECK(inner->reason == "busy");
    CHECK(inner->rows.size() == 1);
    CHECK(starts(inner->rows[0], "search|busy|busy|"));
    CHECK(rig.runner_calls == 1);
    CHECK(rig.mount_reads == reads_during); // the busy call read nothing
    CHECK(rig.legs.size() == 1);            // and made no leg: only the outer slice's worker did
    CHECK(rig.user_root_reads == 1);
    CHECK(outer.status == Status::ok);
    CHECK_FALSE(rig.slot.load()); // released by the slice that took it
}

TEST_CASE("file_search driver: a timeout abandons its worker, the volume reads stalled, the rest are searched",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/data", "ext4", "8:2");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/data/yuzu-fs-control-2.bin", "");
    const VolumePlan plan = rig.plan();
    const std::string key0 = plan.units[0].key();

    rig.mode = Rig::Mode::timeout;
    rig.b.header_read_limit = std::chrono::milliseconds{2'000}; // set, and no part of an unfiltered slice's bound
    const SliceResult t = checked_slice(make_request(kCtl), rig.b);
    CHECK(t.status == Status::failed);
    CHECK(t.reason == "timed_out");
    CHECK(t.cursor.empty());
    CHECK(t.counters.timed_out == 1);
    CHECK(rig.last_timeout == rig.b.limits.slice + kSliceGrace);
    Rig filtered; // a filtered slice's bound adds that limit, and an unset limit adds nothing
    static_cast<void>(checked_slice(make_filtered(kCtl, ">=1"), filtered.b));
    CHECK(filtered.last_timeout == filtered.b.limits.slice + kSliceGrace);
    filtered.b.header_read_limit = rig.b.header_read_limit;
    static_cast<void>(checked_slice(make_filtered(kCtl, ">=1"), filtered.b));
    CHECK(filtered.last_timeout == filtered.b.limits.slice + filtered.b.header_read_limit + kSliceGrace);
    static_cast<void>(checked_slice(make_filtered(kCtl, "", "YUZU fixture"), filtered.b)); // a product alone too
    CHECK(filtered.last_timeout == filtered.b.limits.slice + filtered.b.header_read_limit + kSliceGrace);
    Rig digests; // and a digest slice's adds one file's digest limit, which no other slice's does
    digests.b.digest_limit = std::chrono::milliseconds{125'000};
    static_cast<void>(checked_slice(make_request(kCtl), digests.b));
    CHECK(digests.last_timeout == digests.b.limits.slice + kSliceGrace);
    static_cast<void>(checked_slice(make_digest(), digests.b));
    CHECK(digests.last_timeout == digests.b.limits.slice + digests.b.digest_limit + kSliceGrace);
    CHECK(rig.state.abandoned_count() == 1);
    CHECK(rig.state.is_stalled(key0));
    CHECK_FALSE(rig.slot.load());
    const auto qh = fsr::query_hash(make_request(kCtl).query);
    CHECK(rig.state.carried(Lineage{qh, 0, 0}).consecutive_stalls == 1); // record_failed_slice

    // the retry finds the volume stalled: emitted as such, one gap, on to the next volume, no runner call
    rig.mode = Rig::Mode::run;
    const int calls = rig.runner_calls;
    const SliceResult skip = checked_slice(make_request(kCtl), rig.b);
    CHECK(skip.status == Status::ok);
    CHECK(skip.reason == "stalled");
    CHECK(rig.runner_calls == calls);
    CHECK(row_of(skip, "volume|").find("volume|/|ext4|partial|stalled|") == 0);
    REQUIRE_FALSE(skip.cursor.empty());
    CHECK(skip.counters.stalled == 1);

    const SliceResult next = checked_slice(make_request(kCtl, "/r", "files", skip.cursor), rig.b);
    CHECK(next.status == Status::ok);
    CHECK(row_of(next, "match|").find("/r/data/yuzu-fs-control-2.bin") != std::string::npos);
    CHECK(next.cursor.empty());
    CHECK(starts(row_of(next, "coverage|"), "coverage|partial|")); // the stalled volume is in the verdict
    CHECK(row_of(next, "coverage|").find("prior_gaps=1") != std::string::npos);
}

TEST_CASE("file_search driver: the trees of one disk container are searched one per slice, in order, one volume row each",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.b.os = Os::macos;
    rig.mounts = Mounts{};
    rig.mounts.add("/", "apfs", "8:1", "/", "/dev/disk3s1s1").add("/r/data", "apfs", "8:2", "/", "/dev/disk3s7");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/data/yuzu-fs-control-2.bin", "");
    const VolumePlan plan = rig.plan("/r", Os::macos);
    REQUIRE(plan.units.size() == 1); // one container, one unit of two trees
    REQUIRE(plan.units[0].more.size() == 1);
    const Run run = search(rig, kCtl);
    REQUIRE(run.slices.size() == 2); // the cursor index counts trees
    CHECK(sorted(found(run)) == Strs{"/r/data/yuzu-fs-control-2.bin", "/r/yuzu-fs-control-1.bin"});
    CHECK(rig.legs == Strs{"/r", "/r/data"});
    CHECK(row_of(run.slices[0], "volume|").find("volume|/|apfs|complete|none|") == 0);
    CHECK(row_of(run.slices[1], "volume|").find("volume|/r/data|apfs|complete|none|") == 0);
    CHECK(complete(run));

    // the cursor after the first tree names the second: its index counts trees, not units
    Rig again;
    again.b.os = Os::macos;
    again.mounts = rig.mounts;
    again.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    again.fs.add_file("/r/data/yuzu-fs-control-2.bin", "");
    const SliceResult first = checked_slice(make_request(kCtl), again.b);
    REQUIRE_FALSE(first.cursor.empty());
    const auto outer = decode_volume_cursor(first.cursor, fsr::query_hash(make_request(kCtl).query), again.b.cursor_key);
    REQUIRE(outer.has_value());
    CHECK(outer->index == 1);
}

TEST_CASE("file_search driver: a worker abandoned in one tree of a container stalls its sibling trees too",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.b.os = Os::macos;
    rig.mounts = Mounts{};
    rig.mounts.add("/", "apfs", "8:1", "/", "/dev/disk3s1s1").add("/r/data", "apfs", "8:2", "/", "/dev/disk3s7");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/data/yuzu-fs-control-2.bin", "");

    rig.mode = Rig::Mode::timeout;
    const SliceResult t = checked_slice(make_request(kCtl), rig.b);
    CHECK(t.reason == "timed_out");
    REQUIRE(rig.state.abandoned_count() == 1);

    // the first tree reads stalled, and so does the second: one hung disk, one key, no second worker on it
    rig.mode = Rig::Mode::run;
    const int calls = rig.runner_calls;
    const SliceResult one = checked_slice(make_request(kCtl), rig.b);
    CHECK(one.reason == "stalled");
    CHECK(row_of(one, "volume|").find("volume|/|apfs|partial|stalled|") == 0);
    REQUIRE_FALSE(one.cursor.empty());
    const SliceResult two = checked_slice(make_request(kCtl, "/r", "files", one.cursor), rig.b);
    CHECK(two.status == Status::ok);
    CHECK(two.reason == "stalled");
    CHECK(row_of(two, "volume|").find("volume|/r/data|apfs|partial|stalled|") == 0);
    CHECK(two.cursor.empty());
    CHECK(rig.runner_calls == calls);
    CHECK(starts(row_of(two, "coverage|"), "coverage|partial|"));
    CHECK(rig.state.abandoned_count() == 1);
}

TEST_CASE("file_search driver: a volume is stalled by its identity, not by the spelling of its mount point",
          "[file_search][file_search_driver]") {
    // one Windows volume is reached as `/C:` or as `/Volume{guid}`: same label, root and type, two spellings
    Unit a;
    a.mount_point = "/C:";
    a.fstype = "NTFS";
    a.label = "0:5";
    a.root_field = "\\\\?\\Volume{0f1e2d3c-1111-2222-3333-444455556666}\\";
    Unit b = a;
    b.mount_point = "/Volume{0f1e2d3c-1111-2222-3333-444455556666}";
    CHECK(a.key() == b.key());
    CHECK(units_hash({a}) != units_hash({b})); // a cursor's hash still covers the spelling
    Unit other_fs = a;
    other_fs.label = "0:6";
    CHECK(a.key() != other_fs.key());

    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.mode = Rig::Mode::timeout;
    const SliceResult t = checked_slice(make_request(kCtl), rig.b);
    CHECK(t.reason == "timed_out");
    REQUIRE(rig.state.abandoned_count() == 1);

    // the same filesystem again, reached through another mount point: it reads stalled and takes no second slot
    rig.mounts = Mounts{};
    rig.mounts.add("/r", "ext4", "8:1");
    const VolumePlan again = rig.plan();
    REQUIRE(again.units.size() == 1);
    CHECK(again.units[0].mount_point == "/r");
    rig.mode = Rig::Mode::run;
    const int calls = rig.runner_calls;
    const SliceResult skip = checked_slice(make_request(kCtl), rig.b);
    CHECK(skip.reason == "stalled");
    CHECK(rig.runner_calls == calls);
    CHECK(rig.state.abandoned_count() == 1);
}

TEST_CASE("file_search driver: with two workers still abandoned every slice answers busy and frees the slot",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/data", "ext4", "8:2");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/data/yuzu-fs-control-2.bin", "");
    rig.mode = Rig::Mode::timeout;
    CHECK(checked_slice(make_request(kCtl), rig.b).reason == "timed_out");                 // volume 0
    const SliceResult skip = checked_slice(make_request(kCtl), rig.b);                       // skips to volume 1
    REQUIRE_FALSE(skip.cursor.empty());
    CHECK(checked_slice(make_request(kCtl, "/r", "files", skip.cursor), rig.b).reason == "timed_out"); // volume 1
    REQUIRE(rig.state.abandoned_count() == 2);

    const int calls = rig.runner_calls;
    const int mount_reads = rig.mount_reads;
    for (int i = 0; i < 3; ++i) {
        const SliceResult busy = checked_slice(make_request(kCtl), rig.b);
        CHECK(busy.status == Status::busy);
        CHECK_FALSE(rig.slot.load());
        CHECK(checked_slice(make_request("other-*.bin"), rig.b).status == Status::busy); // any search
    }
    CHECK(rig.runner_calls == calls);
    CHECK(rig.mount_reads == mount_reads); // the busy slices read no mount table
    CHECK(rig.legs.empty()); // a held worker never ran its work: no leg was ever made, and the busy slices made none
    CHECK(rig.user_root_reads == 0);

    rig.state.abandoned()[0].done->store(true); // one comes back: there is room again
    rig.mode = Rig::Mode::run;
    CHECK(checked_slice(make_request(kCtl, "/r", "files", skip.cursor), rig.b).status == Status::ok);
}

TEST_CASE("file_search driver: an abandoned worker that completes late changes only its own flag",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/data", "ext4", "8:2");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/data/yuzu-fs-control-2.bin", "");
    rig.mode = Rig::Mode::timeout;
    CHECK(checked_slice(make_request(kCtl), rig.b).reason == "timed_out");
    REQUIRE(rig.held != nullptr);
    const SliceResult skip = checked_slice(make_request(kCtl), rig.b);
    REQUIRE_FALSE(skip.cursor.empty());

    // The next slice holds the slot; while it runs, the old worker finally returns.
    rig.mode = Rig::Mode::run;
    bool slot_during = false;
    std::size_t abandoned_during = 0;
    bool flag_during = false;
    rig.during_run = [&] {
        (void)rig.held(); // the late worker runs to the end, on its own copy of everything
        slot_during = rig.slot.load();
        abandoned_during = rig.state.abandoned_count();
        flag_during = rig.state.abandoned()[0].done->load();
    };
    const SliceResult r = checked_slice(make_request(kCtl, "/r", "files", skip.cursor), rig.b);
    CHECK(slot_during);              // the newer slice still holds the slot
    CHECK(abandoned_during == 1);    // the late worker removed nothing from the state
    CHECK(flag_during);              // it set its own flag, and only that
    CHECK(r.status == Status::ok);
    CHECK(found(Run{{r}}) == Strs{"/r/data/yuzu-fs-control-2.bin"});
    CHECK_FALSE(rig.slot.load());
    rig.during_run = nullptr;
    const SliceResult again = checked_slice(make_request(kCtl), rig.b); // the next slice drops it, volume 0 is searched
    CHECK(again.status == Status::ok);
    CHECK(found(Run{{again}}) == Strs{"/r/yuzu-fs-control-1.bin"});
    CHECK(rig.state.abandoned_count() == 0);
}

TEST_CASE("file_search driver: a refused worker abandons nothing and the third refusal on one cursor ends stalled",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/data", "ext4", "8:2");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.mode = Rig::Mode::reject;
    const SliceResult one = checked_slice(make_request(kCtl), rig.b);
    CHECK(one.status == Status::failed);
    CHECK(one.reason == "rejected");
    CHECK(one.counters.rejected == 1);
    CHECK(rig.state.abandoned_count() == 0);
    CHECK(row_of(one, "volume|/r/data|").empty()); // a retryable end: the previous cursor stands, nothing is named
    // A slice with no result reads partial/stalled (see no_result): the attempt did not advance.
    CHECK(starts(row_of(one, "volume|"), "volume|/|ext4|partial|stalled|"));
    const auto qh = fsr::query_hash(make_request(kCtl).query);
    CHECK(rig.state.carried(Lineage{qh, 0, 0}).consecutive_stalls == 1); // the failed-slice count rises
    CHECK(checked_slice(make_request(kCtl), rig.b).reason == "rejected");
    const SliceResult three = checked_slice(make_request(kCtl), rig.b);
    CHECK(three.status == Status::failed);
    CHECK(three.reason == "stalled"); // final
    CHECK(three.counters.stalled == 1);
    CHECK(starts(row_of(three, "volume|/r/data|"), "volume|/r/data|ext4|not_searched|stalled|")); // the unit never reached
    CHECK_FALSE(rig.slot.load());
}

TEST_CASE("file_search driver: a worker that throws is a failed slice, never a timeout",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.facts_hook = [](const std::string&) { throw std::runtime_error("boom"); };
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    CHECK(r.status == Status::failed);
    CHECK(r.reason == "internal_error");
    CHECK(r.counters.timed_out == 0);
    CHECK(r.counters.failed == 1);
    CHECK(rig.state.abandoned_count() == 0);
    CHECK(starts(row_of(r, "volume|"), "volume|/|ext4|partial|stalled|")); // as for a refused worker
    CHECK_FALSE(rig.slot.load());
    // and the worker still set its flag on the way out
    rig.facts_hook = nullptr;
    CHECK(checked_slice(make_request(kCtl), rig.b).status == Status::ok);
}

TEST_CASE("file_search driver: a search that ended stalled leaves no verdict for the next search of the same query",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/other.txt", ""); // a second entry, so a one-entry budget cuts the walk
    rig.mode = Rig::Mode::reject;
    CHECK(checked_slice(make_request(kCtl), rig.b).reason == "rejected");
    CHECK(checked_slice(make_request(kCtl), rig.b).reason == "rejected");
    CHECK(checked_slice(make_request(kCtl), rig.b).reason == "stalled"); // the third: final
    CHECK(rig.state.lineage_count() == 0);                          // delivered once, not kept

    // a fresh search of the same query starts at the same lineage: its first slice is cut by a budget, which
    // is not a stall, and the search runs to the end with every control found
    rig.mode = Rig::Mode::run;
    rig.b.limits.max_entries = 1;
    const Run run = search(rig, kCtl);
    CHECK(run.slices.size() > 1);
    CHECK(found(run) == Strs{"/r/yuzu-fs-control-1.bin"});
    CHECK(complete(run));
}

TEST_CASE("file_search driver: a stall count belongs to one cursor, and an evicted one starts again at zero",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.mode = Rig::Mode::reject;
    const auto attempt = [&](std::uint64_t seq, std::uint32_t gen = 0) {
        const std::string token = encode_volume_cursor(cursor_at(rig, 0, seq, gen), rig.b.cursor_key);
        return checked_slice(make_request(kCtl, "/r", "files", token), rig.b).reason;
    };

    CHECK(attempt(1) == "rejected");
    CHECK(attempt(1) == "rejected"); // two on cursor 1
    CHECK(attempt(2) == "rejected"); // another sequence: its own count, not a third
    CHECK(attempt(1, 1) == "rejected"); // another generation: its own count too
    CHECK(attempt(1) == "stalled");    // the third on cursor 1

    // evict: cursor 5 twice, then 32 other lineages, then cursor 5 again
    CHECK(attempt(5) == "rejected");
    CHECK(attempt(5) == "rejected");
    for (std::uint64_t s = 100; s < 100 + kMaxLineages; ++s)
        CHECK(attempt(s) == "rejected");
    CHECK(attempt(5) == "rejected"); // its count was evicted: this is the first again, not the third
}

TEST_CASE("file_search driver: a stop request ends the slice cancelled, carrying and retrying nothing",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    bool stopping = false; // set after the mount read, as the worker starts
    rig.during_run = [&stopping] { stopping = true; };
    rig.b.stop_requested = [&stopping] { return stopping; };
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    CHECK(r.status == Status::failed);
    CHECK(r.reason == "cancelled");
    CHECK(r.cursor.empty());
    CHECK(row_of(r, "cursor|").empty());
    CHECK(row_of(r, "volume|").find("volume|/|ext4|partial|cancelled|") == 0);
    CHECK(starts(row_of(r, "coverage|"), "coverage|partial|"));
    CHECK(starts(row_of(r, "search|"), "search|failed|cancelled|"));
    CHECK(rig.state.lineage_count() == 0);
    CHECK_FALSE(rig.slot.load());
}

TEST_CASE("file_search driver: an identity that changes on every call ends unstable within the restart bound",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/data", "ext4", "8:2");
    for (int i = 0; i < 6; ++i)
        rig.fs.add_file("/r/noise" + std::to_string(i), "");
    rig.fs.add_file("/r/zzz-yuzu-fs-control-1.bin", "");
    rig.bump_root_identity = true;
    rig.b.limits.max_entries = 2;
    const Run run = search(rig, "zzz-*.bin");
    CHECK(run.slices.size() == rig.b.limits.max_restarts + 1);
    CHECK(run.last().status == Status::failed);
    CHECK(run.last().reason == "unstable");
    CHECK(run.last().counters.unstable == 1);
    CHECK(run.last().cursor.empty());
    CHECK(count_rows(run, "volume|/r/data|") == 1); // the last slice only: no earlier slice reached it
    CHECK(starts(row_of(run.last(), "volume|/r/data|"), "volume|/r/data|ext4|not_searched|unstable|"));
    for (const auto& s : run.slices)
        CHECK_FALSE(starts(row_of(s, "coverage|"), "coverage|complete|"));
    CHECK(found(run).empty());
}

TEST_CASE("file_search driver: a position no cursor can spell is never progress and never finished",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.mode = Rig::Mode::replace;
    rig.replacement = [] {
        WorkResult w;
        w.walk.stop = yuzu::shared::fs_walk::Stop::budget_time;
        w.walk.advanced = true;
        w.walk.position.after = std::string(fsr::kMaxNameBytes + 1, 'a'); // longer than a name can be: not a valid position
        return w;
    };
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    CHECK(r.status == Status::failed);
    CHECK(r.reason == "internal_error");
    CHECK(r.cursor.empty());
    CHECK(row_of(r, "cursor|").empty());
    CHECK(starts(row_of(r, "coverage|"), "coverage|partial|"));
}

TEST_CASE("file_search driver: the slice maximum ends the search with its own reason and no cursor",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/data", "ext4", "8:2");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/data/yuzu-fs-control-2.bin", "");
    rig.fs.add_file("/r/data/other.txt", ""); // a second entry, so a one-entry budget cuts the walk
    const auto cursor_at_seq = [&](std::size_t index, std::uint64_t seq) {
        return encode_volume_cursor(cursor_at(rig, index, seq), rig.b.cursor_key);
    };
    // the next cursor would be number kMaxSlices: the first unit finishes, the second is never searched
    const SliceResult end = checked_slice(make_request(kCtl, "/r", "files", cursor_at_seq(0, kMaxSlices - 1)), rig.b);
    CHECK(end.status == Status::failed);
    CHECK(end.reason == "max_slices");
    CHECK(end.cursor.empty());
    CHECK(row_of(end, "volume|/r/data|ext4|not_searched|max_slices|").size() > 0);
    CHECK(starts(row_of(end, "coverage|"), "coverage|partial|"));

    // a slice that finishes the last unit on that sequence is simply the end of the search
    const SliceResult last = checked_slice(make_request(kCtl, "/r", "files", cursor_at_seq(1, kMaxSlices - 1)), rig.b);
    CHECK(last.status == Status::ok);
    CHECK(last.reason == "none");
    CHECK(starts(row_of(last, "coverage|"), "coverage|complete|"));

    // a budget stop on that sequence is max_slices on the volume
    rig.b.limits.max_entries = 1;
    const SliceResult cut = checked_slice(make_request(kCtl, "/r", "files", cursor_at_seq(1, kMaxSlices - 1)), rig.b);
    CHECK(cut.status == Status::failed);
    CHECK(cut.reason == "max_slices");
    CHECK(row_of(cut, "volume|/r/data|ext4|partial|max_slices|").size() > 0);

    // and a cursor at or past the maximum is not a cursor
    const SliceResult past = checked_slice(make_request(kCtl, "/r", "files", cursor_at_seq(0, kMaxSlices)), rig.b);
    CHECK(past.status == Status::invalid);
    CHECK(past.reason == "bad_cursor");
}

TEST_CASE("file_search driver: invalid governor limits are refused before a governor, a mount read or a worker",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.b.limits.max_stalls = 0;
    const SliceResult a = checked_slice(make_request(kCtl), rig.b);
    CHECK(a.status == Status::failed);
    CHECK(a.reason == "internal_error");
    rig.b.limits = {};
    rig.b.limits.max_restarts = 0;
    CHECK(checked_slice(make_request(kCtl), rig.b).status == Status::failed);
    rig.b.limits = {};
    rig.b.limits.slice = std::chrono::milliseconds{0};
    CHECK(checked_slice(make_request(kCtl), rig.b).status == Status::failed);
    rig.b.limits = {};
    rig.b.limits.slow_list_ratio = 1; // a back-off limit that could never act is refused like any other
    CHECK(checked_slice(make_request(kCtl), rig.b).status == Status::failed);
    CHECK(rig.mount_reads == 0);
    CHECK(rig.runner_calls == 0);
    CHECK(rig.legs.empty());
    CHECK(rig.user_root_reads == 0);
}

// ---- pacing ----

TEST_CASE("file_search driver: a slice paces its own listings and entries",
          "[file_search][file_search_driver][pacing]") {
    // MUTATION: deleting the gov.pace() call in the list wrapper AND the one in the visitor leaves no nap.
    Rig rig;
    rig.fs.add_dir("/r/slow");
    rig.fs.add_file("/r/slow/yuzu-fs-control-2.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.list_step = std::chrono::milliseconds{60}; // every listing is a whole work quantum (50 ms) of work
    std::vector<std::chrono::milliseconds> sleeps;
    rig.b.sleep = [&rig, &sleeps](std::chrono::milliseconds d) {
        sleeps.push_back(d);
        rig.fs.clock += d;
    };
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    CHECK(r.status == Status::ok);
    // Listing /r takes 60 ms; the next call (the entry `slow`) naps those 60 ms at 50 % duty. Listing
    // /r/slow takes 60 ms and is no slower than the 60 ms before it, so the nap at its first entry is the
    // plain duty nap again. Nothing after that has a whole quantum of work to pace.
    CHECK(sleeps == std::vector<std::chrono::milliseconds>{std::chrono::milliseconds{60}, std::chrono::milliseconds{60}});
}

TEST_CASE("file_search driver: a listing that turns slow lengthens the next nap",
          "[file_search][file_search_driver][pacing]") {
    // MUTATION: deleting the gov.note_listing call in the list wrapper leaves the plain duty nap (300 ms).
    Rig rig;
    rig.fs.add_dir("/r/slow");
    rig.fs.add_file("/r/slow/yuzu-fs-control-2.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.list_hook = [&rig](const std::string& dir) {
        if (dir == "/r/slow")
            rig.fs.clock += std::chrono::milliseconds{300}; // at or over the hard bound (250 ms)
    };
    std::vector<std::chrono::milliseconds> sleeps;
    rig.b.sleep = [&rig, &sleeps](std::chrono::milliseconds d) {
        sleeps.push_back(d);
        rig.fs.clock += d;
    };
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    CHECK(r.status == Status::ok);
    // 300 ms of listing at 50 % duty is a 300 ms nap; the slow listing adds one quantum (50 ms) of back-off.
    CHECK(sleeps == std::vector<std::chrono::milliseconds>{std::chrono::milliseconds{350}});
    // and the two found files are both reported: pacing changes when a search finishes, never what it finds
    CHECK(count_rows(Run{{r}}, "match|") == 2);
}

TEST_CASE("file_search driver: the first slice judges its root listing",
          "[file_search][file_search_driver][pacing]") {
    // MUTATION: starting `judge` false in the driver (judging only after the first visit) leaves the plain
    // duty nap (300 ms): the root listing precedes the first visit, so in a slice with no resume position
    // nothing judges it.
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.list_hook = [&rig](const std::string& dir) {
        if (dir == "/r")
            rig.fs.clock += std::chrono::milliseconds{300}; // at or over the hard bound (250 ms)
    };
    std::vector<std::chrono::milliseconds> sleeps;
    rig.b.sleep = [&rig, &sleeps](std::chrono::milliseconds d) {
        sleeps.push_back(d);
        rig.fs.clock += d;
    };
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    CHECK(r.status == Status::ok);
    // 300 ms of listing at 50 % duty is a 300 ms nap; the slow root listing adds one quantum (50 ms) of back-off.
    CHECK(sleeps == std::vector<std::chrono::milliseconds>{std::chrono::milliseconds{350}});
    CHECK(count_rows(Run{{r}}, "match|") == 1);
}

TEST_CASE("file_search driver: a slice resumed from the root re-lists it unjudged and judges the new work below",
          "[file_search][file_search_driver][pacing]") {
    // MUTATION: never setting `judge` in the visitor gives {300, 300} (the listing of `z` is new work and
    // is not judged); dropping the `after` term from the start test gives {350, 400} (the root re-listing
    // is judged too); starting `judge` true gives the same {350, 400}.
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/z/yuzu-fs-control-2.bin", "");
    rig.b.limits.max_entries = 1; // the first control: the first slice ends in the root itself
    const SliceResult first = checked_slice(make_request(kCtl), rig.b);
    REQUIRE(first.status == Status::ok);
    REQUIRE_FALSE(first.cursor.empty());
    CHECK(count_rows(Run{{first}}, "match|") == 1);

    rig.b.limits.max_entries = fsr::GovernorLimits{}.max_entries;
    rig.list_hook = [&rig](const std::string&) {
        rig.fs.clock += std::chrono::milliseconds{300}; // at or over the hard bound (250 ms): every listing is slow
    };
    rig.fs.listed.clear();
    std::vector<std::chrono::milliseconds> sleeps;
    rig.b.sleep = [&rig, &sleeps](std::chrono::milliseconds d) {
        sleeps.push_back(d);
        rig.fs.clock += d;
    };
    const SliceResult second = checked_slice(make_request(kCtl, "/r", "files", first.cursor), rig.b);
    CHECK(second.status == Status::ok);
    CHECK(count_rows(Run{{second}}, "match|") == 1);
    CHECK(rig.fs.listed == Strs{"/r", "/r/z"});
    // The nap at the entry `z` is the plain duty nap for the unjudged root re-listing (300 ms); the listing
    // of `z` is new work, judged slow, so the nap at its entry adds one quantum of back-off (300 + 50 ms).
    CHECK(sleeps == std::vector<std::chrono::milliseconds>{std::chrono::milliseconds{300}, std::chrono::milliseconds{350}});
}

TEST_CASE("file_search driver: the re-listings of a resumed slice are each paced by the duty cycle",
          "[file_search][file_search_driver][pacing]") {
    // MUTATION: deleting the gov.pace() call in the list wrapper leaves ONE nap (240 ms) for all four
    // listings: a resumed slice lists its ancestors with no visit between them, so the visitor's own
    // pace cannot take their naps.
    Rig rig;
    for (int i = 1; i <= 3; ++i)
        rig.fs.add_file("/r/a/b/c/yuzu-fs-control-" + std::to_string(i) + ".bin", "");
    rig.b.limits.max_entries = 4; // a, b, c and the first control: the first slice ends inside /r/a/b/c
    const SliceResult first = checked_slice(make_request(kCtl), rig.b);
    REQUIRE(first.status == Status::ok);
    REQUIRE_FALSE(first.cursor.empty());
    CHECK(count_rows(Run{{first}}, "match|") == 1);

    rig.b.limits.max_entries = fsr::GovernorLimits{}.max_entries;
    rig.fs.list_step = std::chrono::milliseconds{60}; // every listing is a whole work quantum (50 ms) of work
    rig.fs.listed.clear();
    std::vector<std::chrono::milliseconds> sleeps;
    rig.b.sleep = [&rig, &sleeps](std::chrono::milliseconds d) {
        sleeps.push_back(d);
        rig.fs.clock += d;
    };
    const SliceResult second = checked_slice(make_request(kCtl, "/r", "files", first.cursor), rig.b);
    CHECK(second.status == Status::ok);
    CHECK(count_rows(Run{{second}}, "match|") == 2);
    CHECK(rig.fs.listed == Strs{"/r", "/r/a", "/r/a/b", "/r/a/b/c"}); // the whole path back to the resume point
    // Three naps before the re-listings of /r/a, /r/a/b and /r/a/b/c, one at the first entry after them: the
    // plain duty nap of 60 ms each, with no back-off (the listings are evenly fast).
    CHECK(sleeps == std::vector<std::chrono::milliseconds>(4, std::chrono::milliseconds{60}));
}

TEST_CASE("file_search driver: slow re-listings of a resumed slice do not use up the slice before it reaches new work",
          "[file_search][file_search_driver][pacing]") {
    // MUTATION: handing every listing to the governor (starting `judge` true in the driver) lets eleven
    // 300 ms listings double the back-off to its cap and sleep the slice away before the first new entry:
    // the second slice finds nothing and the search can only stall. The first slice ends on entering d10
    // (budget 10: the cursor holds all ten `dirs` and no `after`) or inside it after one match (budget 11:
    // `after` is set too); dropping the `dirs` term from the driver's start test fails the first form.
    const std::size_t first_budget = static_cast<std::size_t>(GENERATE(10, 11));
    const std::size_t first_matches = first_budget - 10;
    Rig rig;
    const std::string deep = "/r/d1/d2/d3/d4/d5/d6/d7/d8/d9/d10";
    for (int i = 1; i <= 3; ++i)
        rig.fs.add_file(deep + "/yuzu-fs-control-" + std::to_string(i) + ".bin", "");
    rig.b.limits.max_entries = first_budget; // d1..d10, and with 11 the first control
    const SliceResult first = checked_slice(make_request(kCtl), rig.b);
    REQUIRE(first.status == Status::ok);
    REQUIRE_FALSE(first.cursor.empty());
    CHECK(count_rows(Run{{first}}, "match|") == first_matches);

    rig.b.limits.max_entries = fsr::GovernorLimits{}.max_entries;
    rig.list_hook = [&rig](const std::string&) {
        rig.fs.clock += std::chrono::milliseconds{300}; // over the hard bound (250 ms): every listing is slow
    };
    rig.fs.listed.clear();
    const SliceResult second = checked_slice(make_request(kCtl, "/r", "files", first.cursor), rig.b);
    CHECK(rig.fs.listed.size() == 11); // /r and the ten below it
    CHECK(second.status == Status::ok);
    CHECK(count_rows(Run{{second}}, "match|") == 3 - first_matches);
    CHECK(second.reason == "none");
}

TEST_CASE("file_search driver: no name the walk visited appears in an emitted cursor row",
          "[file_search][file_search_driver]") {
    const std::vector<std::string> names = {"home", "alice-smith", "tax-return-2025.pdf"};
    const auto qh = fsr::query_hash(make_request(kCtl).query);
    std::set<std::string> carried; // the names some issued cursor's own position held
    std::size_t cursors = 0;
    for (std::size_t entries = 1; entries <= 8; ++entries) {
        Rig rig;
        rig.fs.add_file("/r/home/alice-smith/tax-return-2025.pdf", "");
        rig.fs.add_file("/r/home/alice-smith/yuzu-fs-control-1.bin", "");
        rig.fs.add_file("/r/home/bob/yuzu-fs-control-2.bin", "");
        rig.b.limits.max_entries = entries;
        const Run run = search(rig, kCtl);
        for (const auto& slice : run.slices) {
            if (slice.cursor.empty())
                continue;
            ++cursors;
            const auto fields = split_volume_cursor(slice.cursor);
            REQUIRE(fields.has_value());
            const auto body = yuzu::shared::base64_decode(std::string_view(fields->inner).substr(4));
            REQUIRE(body.has_value());
            const std::string row = row_of(slice, "cursor|");
            CHECK(row == "cursor|" + slice.cursor);
            // what the cursor means to the agent that issued it
            const auto own = decode_volume_cursor(slice.cursor, qh, rig.b.cursor_key);
            REQUIRE(own.has_value());
            for (const auto& name : names) {
                if (own->inner.position.after == name)
                    carried.insert(name);
                for (const auto& dir : own->inner.position.dirs)
                    if (dir.name == name)
                        carried.insert(name);
                INFO("entries " << entries << " name " << name);
                CHECK(row.find(name) == std::string::npos);
                CHECK(slice.cursor.find(name) == std::string::npos);
                CHECK(body->find(name) == std::string::npos);
            }
        }
    }
    // the check above is not vacuous: across the sweep every canary name was in some cursor's position
    CHECK(cursors > 0);
    CHECK(carried == std::set<std::string>(names.begin(), names.end()));
}

TEST_CASE("file_search driver: a forged cursor is refused before any boundary is called",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    const VolumePlan plan = rig.plan();
    VolumeCursor good = cursor_at(rig, 0, 1);

    VolumeCursor foreign = good; // another query's cursor
    foreign.inner.query_hash[0] ^= 0xFF;
    const std::string good_token = encode_volume_cursor(good, rig.b.cursor_key);
    const std::size_t fs1_at = good_token.find("fs1:");
    const std::string inner = good_token.substr(fs1_at, good_token.rfind('.') - fs1_at); // without its mac
    const auto signed_with = [](const CursorKey& key, const std::string& text) {
        return text + "." + detail::cursor_mac(key, text);
    };
    const std::string body = good_token.substr(0, good_token.rfind('.'));
    std::string flipped_mac = good_token; // one digit of the mac changed
    flipped_mac.back() = flipped_mac.back() == '0' ? '1' : '0';
    const std::vector<std::string> forged = {
        "fs1:AAAA",
        "garbage",
        encode_volume_cursor(foreign, rig.b.cursor_key),
        // spelled as no token can be, even under the agent's own key
        signed_with(rig.b.cursor_key, "fsv1.64." + plan.units_hash + "." + plan.refused_hash + ".0." + inner), // kMaxVolumes
        signed_with(rig.b.cursor_key, "fsv1.0.ZZZZZZZZZZZZZZZZ." + plan.refused_hash + ".0." + inner),        // not hex
        // right spelling, but not signed by this agent process
        body,                                           // no mac at all
        signed_with(test_key(0x43), body),              // another process's key
        flipped_mac,
        good_token + "0",                               // a mac one digit too long
        good_token.substr(0, good_token.size() - 1),
    };
    for (const auto& c : forged) {
        const SliceResult r = checked_slice(make_request(kCtl, "/r", "files", c), rig.b);
        INFO(c);
        CHECK(r.status == Status::invalid);
        CHECK(r.reason == "bad_cursor");
        CHECK(r.rows.size() == 1);
    }
    CHECK(rig.mount_reads == 0);
    CHECK(rig.runner_calls == 0);
    CHECK(rig.legs.empty()); // no leg factory, no user-roots reader before the cursor is believed
    CHECK(rig.user_root_reads == 0);

    // The cursor is judged BEFORE the slot is taken: a forged one answers bad_cursor even while another
    // slice holds the slot, never busy, and it neither takes nor releases the slot.
    rig.slot = true;
    const SliceResult held = checked_slice(make_request(kCtl, "/r", "files", flipped_mac), rig.b);
    CHECK(held.status == Status::invalid);
    CHECK(held.reason == "bad_cursor");
    CHECK(rig.slot.load());
    CHECK(rig.mount_reads == 0);
    CHECK(rig.legs.empty());
    CHECK(rig.user_root_reads == 0);
    rig.slot = false;

    // a well-formed cursor of a changed unit set ends the search once the table has been read
    VolumeCursor moved = good;
    moved.units_hash = "ffffffffffffffff";
    const SliceResult changed =
        checked_slice(make_request(kCtl, "/r", "files", encode_volume_cursor(moved, rig.b.cursor_key)), rig.b);
    CHECK(changed.status == Status::failed);
    CHECK(changed.reason == "mount_table_changed");
    CHECK(changed.cursor.empty());
    CHECK(starts(row_of(changed, "coverage|"), "coverage|partial|"));
    CHECK(rig.runner_calls == 0);

    // the right hashes with a unit index past the plan are refused too
    VolumeCursor past = good;
    past.index = 5;
    CHECK(checked_slice(make_request(kCtl, "/r", "files", encode_volume_cursor(past, rig.b.cursor_key)), rig.b).status ==
          Status::invalid);
}

TEST_CASE("file_search driver: a cursor this agent did not issue cannot finish a search over volumes it never searched",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/usb", "vfat", "8:9").add("/r/more", "ext4", "8:2");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/more/yuzu-fs-control-2.bin", "");
    const VolumePlan plan = rig.plan();
    REQUIRE(plan.units.size() == 2);   // the root's mount, then /r/more
    REQUIRE(plan.refused.size() == 1); // the vfat mount at /r/usb

    // The honest search reads partial: the refused mount was never searched.
    const Run honest = search(rig, kCtl);
    REQUIRE(honest.slices.size() == 2);
    CHECK(starts(row_of(honest.last(), "coverage|"), "coverage|partial|"));
    CHECK(count_rows(honest, "volume|/r/usb|vfat|not_searched|fstype_not_allowed|") == 1);

    // A caller builds the token that would end the search at its last unit, with no gap carried and both
    // hashes read off the plan, and signs it with a key it holds. The agent refuses it: no mount table is
    // read, no worker is started, no coverage is stated.
    const VolumeCursor last_unit = cursor_at(rig, 1, 1);
    rig.mount_reads = 0;
    rig.runner_calls = 0;
    const SliceResult forged = checked_slice(
        make_request(kCtl, "/r", "files", encode_volume_cursor(last_unit, test_key(0x43))), rig.b);
    CHECK(forged.status == Status::invalid);
    CHECK(forged.reason == "bad_cursor");
    CHECK(forged.rows.size() == 1);
    CHECK(forged.cursor.empty());
    CHECK(rig.mount_reads == 0);
    CHECK(rig.runner_calls == 0);

    // Control: the same cursor signed with the agent's own key is believed. The key is the only barrier.
    const SliceResult trusted = checked_slice(
        make_request(kCtl, "/r", "files", encode_volume_cursor(last_unit, rig.b.cursor_key)), rig.b);
    CHECK(trusted.status == Status::ok);
    CHECK(rig.mount_reads == 1);
}

TEST_CASE("file_search driver: a cursor from before an agent restart is refused and the search starts again",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/more", "ext4", "8:2");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/more/yuzu-fs-control-2.bin", "");
    const SliceResult first = checked_slice(make_request(kCtl), rig.b);
    REQUIRE(first.status == Status::ok);
    REQUIRE_FALSE(first.cursor.empty());

    rig.b.cursor_key = test_key(0x77); // a new process draws a new key
    rig.mount_reads = 0;
    const SliceResult after = checked_slice(make_request(kCtl, "/r", "files", first.cursor), rig.b);
    CHECK(after.status == Status::invalid);
    CHECK(after.reason == "bad_cursor");
    CHECK(rig.mount_reads == 0);

    // Starting again needs no cursor and finishes the search under the new key.
    const Run again = search(rig, kCtl);
    CHECK(again.last().status == Status::ok);
    CHECK(again.last().cursor.empty());
    CHECK(starts(row_of(again.last(), "coverage|"), "coverage|complete|"));
}

TEST_CASE("file_search driver: a cursor key nobody set is refused before a cursor, a mount table or a worker",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.b.cursor_key = CursorKey{}; // the default: all zero
    const std::vector<std::string> cursors = {"", "fsv1.0.0123456789abcdef.fedcba9876543210.fs1:AAAA.00000000000000000000000000000000"};
    for (const std::string& cursor : cursors) {
        const SliceResult r = checked_slice(make_request(kCtl, "/r", "files", cursor), rig.b);
        CHECK(r.status == Status::failed);
        CHECK(r.reason == "internal_error");
        CHECK(r.cursor.empty());
    }
    CHECK(rig.mount_reads == 0);
    CHECK(rig.runner_calls == 0);
    CHECK(rig.legs.empty());
    CHECK(rig.user_root_reads == 0);
}

TEST_CASE("file_search driver: an unreadable or malformed mount table ends the slice with no walk",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.b.read_mounts = [&](const std::string&) { return std::optional<yuzu::shared::MountTable>{}; };
    const SliceResult none = checked_slice(make_request(kCtl), rig.b);
    CHECK(none.status == Status::failed);
    CHECK(none.reason == "mount_table_unreadable");
    CHECK(starts(row_of(none, "coverage|"), "coverage|partial|"));
    CHECK(rig.runner_calls == 0);

    rig.b.read_mounts = [&](const std::string&) {
        return std::optional<yuzu::shared::MountTable>(yuzu::shared::mount_entries("garbage line\n"));
    };
    CHECK(checked_slice(make_request(kCtl), rig.b).reason == "mount_table_unreadable");

    // a table with no mount that contains the root describes nothing
    rig.b.read_mounts = [&](const std::string&) {
        return std::optional<yuzu::shared::MountTable>(Mounts{}.add("/elsewhere", "ext4").table());
    };
    CHECK(checked_slice(make_request(kCtl), rig.b).reason == "mount_table_unreadable");
    CHECK(rig.runner_calls == 0);
}

TEST_CASE("file_search driver: no mount table while the agent stops answers cancelled, without it mount_table_unreadable",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    bool stopping = true;
    rig.b.read_mounts = [](const std::string&) { return std::optional<yuzu::shared::MountTable>{}; };
    rig.b.stop_requested = [&stopping] { return stopping; };
    const SliceResult stopped = checked_slice(make_request(kCtl), rig.b);
    CHECK(stopped.status == Status::failed);
    CHECK(stopped.reason == "cancelled");
    CHECK(stopped.cursor.empty());
    CHECK(starts(row_of(stopped, "search|"), "search|failed|cancelled|"));
    CHECK(rig.runner_calls == 0);
    CHECK_FALSE(rig.slot.load()); // the slot is free for the next call

    stopping = false;
    const SliceResult unread = checked_slice(make_request(kCtl), rig.b);
    CHECK(unread.reason == "mount_table_unreadable");
    CHECK_FALSE(rig.slot.load());

    // a stop set during a read that still answers a table ends the slice too: nothing is planned or walked
    rig.b.read_mounts = [&](const std::string&) {
        stopping = true;
        return std::optional<yuzu::shared::MountTable>(rig.mounts.table());
    };
    const SliceResult read = checked_slice(make_request(kCtl), rig.b);
    CHECK(read.status == Status::failed);
    CHECK(read.reason == "cancelled");
    CHECK(starts(row_of(read, "search|"), "search|failed|cancelled|"));
    CHECK(rig.runner_calls == 0);
    CHECK_FALSE(rig.slot.load());

    // a stop first seen while the plan is built ends the slice the same way: at the mount point (the second poll
    // after the read) and at the unit (the third)
    int polls = -1; // counts from the read on
    rig.b.read_mounts = [&](const std::string&) {
        polls = 0;
        return std::optional<yuzu::shared::MountTable>(rig.mounts.table());
    };
    for (const int running : {1, 2}) {
        CAPTURE(running);
        polls = -1;
        rig.b.stop_requested = [&polls, running] { return polls >= 0 && ++polls > running; };
        const SliceResult planning = checked_slice(make_request(kCtl), rig.b);
        CHECK(planning.status == Status::failed);
        CHECK(planning.reason == "cancelled");
        CHECK(rig.runner_calls == 0);
        CHECK_FALSE(rig.slot.load());
    }
}

// ---- caps ----

TEST_CASE("file_search driver: the per-directory match cap is one gap and a partial verdict",
          "[file_search][file_search_driver]") {
    Rig rig;
    for (int i = 0; i < 501; ++i) {
        std::string n = std::to_string(i);
        rig.bulk_file("/r", "yuzu-fs-control-" + std::string(3 - n.size(), '0') + n + ".bin");
    }
    rig.fs.add_file("/r/sub/yuzu-fs-control-x.bin", ""); // another directory is unaffected
    const Run run = search(rig, kCtl);
    CHECK(found(run).size() == kMaxMatchesPerDirectory + 1);
    CHECK(count_rows(run, "gap|/r|match_cap") == 1);
    CHECK(count_rows(run, "gap|") == 1);
    CHECK(run.last().status == Status::ok);
    CHECK_FALSE(complete(run));
}

TEST_CASE("file_search driver: a gap path over the bound is counted, never emitted",
          "[file_search][file_search_driver]") {
    Rig rig;
    std::string dir = "/r";
    for (int i = 0; i < 5; ++i)
        dir += "/" + std::string(200, static_cast<char>('a' + i));
    rig.fs.add_dir(dir);
    rig.fs.dangling_dir(dir + "/" + std::string(200, 'f')); // a listing error beneath a path of 1,200 bytes
    REQUIRE(dir.size() + 201 > kMaxGapPathBytes);
    const Run run = search(rig, kCtl);
    CHECK(count_rows(run, "gap|") == 0);
    CHECK(count_rows(run, "gaps_dropped|1") == 1);
    CHECK_FALSE(complete(run));
}

namespace {

/// `base` and `levels` nested directories of `name` beneath it, each added to the tree; the deepest path.
std::string nest(Rig& rig, std::string base, std::size_t levels, const std::string& name) {
    for (std::size_t i = 0; i < levels; ++i) {
        base += "/" + name;
        rig.fs.add_dir(base);
    }
    return base;
}

} // namespace

TEST_CASE("file_search driver: a request's regex and max_depth steer the walk; nothing past the depth is read",
          "[file_search][file_search_driver][depth]") {
    Rig rig;
    for (const char* dir : {"/r/a", "/r/a/b"})
        rig.fs.add_dir(dir);
    rig.fs.add_file("/r/a/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/a/b/yuzu-fs-control-2.bin", "");
    const WalkOptions options{.regex = "true", .max_depth = "1"};
    auto req = parse_request("/r", "yuzu-fs-control-[0-9].*", "files", "", fsr::byte_exact(), &normalise_root, {}, {},
                             false, std::nullopt, options);
    REQUIRE(req.has_value());
    const Run run{{checked_slice(*req, rig.b)}};
    CHECK(found(run) == Strs{"/r/a/yuzu-fs-control-1.bin"});
    CHECK(rows_of_kind(run, "gap|") == Strs{"gap|/r/a/b|depth"});
    CHECK(rig.facts_calls == Strs{"/r/a/yuzu-fs-control-1.bin"});
    CHECK_FALSE(complete(run));
    req->query.sha256 = std::string(64, 'a'); // the digest is taken at the same depth, and no further
    static_cast<void>(checked_slice(*req, rig.b));
    CHECK(rig.digest_calls == Strs{"/r/a/yuzu-fs-control-1.bin"});
}

TEST_CASE("file_search driver: a name past the regex's bound is a name_too_long gap",
          "[file_search][file_search_driver]") {
    // every letter five times: a long name's canonical form is past the matcher's bound
    const fsr::NameSemantics expand{"expand5", [](std::string_view s) {
                                        std::string out;
                                        for (const char c : s)
                                            out.append(c >= 'a' && c <= 'z' ? 5 : 1, c);
                                        return out;
                                    }};
    Rig rig;
    rig.fs.add_file("/r/" + std::string(255, 'z'), "");
    const WalkOptions options{.regex = "true"};
    const auto req = parse_request("/r", ".*", "files", "", expand, &normalise_root, {}, {}, false, std::nullopt,
                                   options);
    REQUIRE(req.has_value());
    const SliceResult res = checked_slice(*req, rig.b);
    CHECK(row_of(res, "match|").empty());
    CHECK(row_of(res, "gap|").find("name_too_long") != std::string::npos);
    CHECK(row_of(res, "coverage|").find("partial") != std::string::npos);
}

TEST_CASE("file_search driver: a folder whose name is not valid UTF-8 is matched and carried percent-encoded",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_dir("/r/yuzu-fs-control-\xff");
    const Run run = search(rig, "yuzu-fs-control-*", "/r", "directories");
    const Strs matches = rows_of_kind(run, "match|");
    REQUIRE(matches.size() == 1);
    CHECK(starts(matches[0], "match|/r/yuzu-fs-control-%FF|directory|"));
    CHECK(complete(run));
}

TEST_CASE("file_search driver: an entry at the depth limit is visited and one depth gap names it, a walk or a records read alike",
          "[file_search][file_search_driver][depth]") {
    Rig rig;
    const std::string deepest = nest(rig, "/r", fsr::kMaxPositionDepth, "d"); // the deepest folder the walk enters
    rig.fs.add_file(deepest + "/yuzu-fs-control-1.bin", "");
    rig.fs.add_dir(deepest + "/yuzu-fs-control-2.bin"); // a folder named like a control: one level past the limit
    rig.fs.add_file(deepest + "/yuzu-fs-control-2.bin/yuzu-fs-control-3.bin", "");
    const Run run = search(rig, kCtl, "/r", "both");
    CHECK(sorted(found(run)) == Strs{deepest + "/yuzu-fs-control-1.bin", deepest + "/yuzu-fs-control-2.bin"});
    CHECK(rows_of_kind(run, "gap|") == Strs{"gap|" + deepest + "/yuzu-fs-control-2.bin|depth"});
    CHECK_FALSE(complete(run));
    CHECK(starts(row_of(run.last(), "coverage|"), "coverage|partial|"));
}

TEST_CASE("file_search driver: more than a thousand depth gaps end partial with the overflow counted, never emitted",
          "[file_search][file_search_driver][depth]") {
    Rig rig;
    const std::string deepest = nest(rig, "/r", fsr::kMaxPositionDepth, "d");
    constexpr std::size_t kFolders = fsr::kMaxGaps + 50;
    for (std::size_t i = 0; i < kFolders; ++i)
        rig.fs.add_dir(deepest + "/e" + std::to_string(i));
    rig.fs.add_file(deepest + "/yuzu-fs-control-1.bin", "");
    const Run run = search(rig, kCtl, "/r");
    CHECK(found(run) == Strs{deepest + "/yuzu-fs-control-1.bin"});
    CHECK(count_rows(run, "gap|") == fsr::kMaxGaps);
    CHECK(count_rows(run, "gaps_dropped|50") == 1);
    CHECK_FALSE(complete(run));
    CHECK(starts(row_of(run.last(), "coverage|"), "coverage|partial|"));
}

TEST_CASE("file_search driver: a second cause is still named after the first fills the cap, and the dropped count is exact",
          "[file_search][file_search_driver][depth]") {
    Rig rig;
    const std::string deepest = nest(rig, "/r", fsr::kMaxPositionDepth, "d");
    for (std::size_t i = 0; i < fsr::kMaxGaps + 50; ++i)
        rig.fs.add_dir(deepest + "/e" + std::to_string(i));
    rig.fs.dangling_dir("/r/z"); // listed after the folder of the depth gaps: another cause
    const Run run = search(rig, kCtl, "/r");
    CHECK(count_rows(run, "gap|") == fsr::kMaxGaps + 1);
    CHECK(count_rows(run, "gap|/r/z|dir_unreadable") == 1);
    CHECK(count_rows(run, "gaps_dropped|50") == 1);
}

TEST_CASE("file_search driver: a depth gap path over the row bound is counted, never emitted",
          "[file_search][file_search_driver][depth]") {
    Rig rig;
    const std::string name(24, 'n');
    const std::string deepest = nest(rig, "/r", fsr::kMaxPositionDepth, name);
    rig.fs.add_dir(deepest + "/past");
    REQUIRE(deepest.size() + 5 > kMaxGapPathBytes);
    const Run run = search(rig, kCtl, "/r");
    CHECK(count_rows(run, "gap|") == 0);
    CHECK(count_rows(run, "gaps_dropped|1") == 1);
    CHECK_FALSE(complete(run));
}

TEST_CASE("file_search driver: a depth gap in the first unit of an all-volumes plan keeps the final verdict partial",
          "[file_search][file_search_driver][depth]") {
    Rig rig;
    rig.mounts = Mounts{};
    rig.mounts.add("/", "ext4", "8:1").add("/data", "ext4", "8:2");
    rig.fs.dirs["/"] = {{"d", Type::dir}, {"data", Type::dir}};
    rig.fs.add_dir("/data");
    const std::string deepest = nest(rig, "", fsr::kMaxPositionDepth, "d");
    rig.fs.add_dir(deepest + "/past");
    rig.fs.add_file("/data/yuzu-fs-control-1.bin", "");
    const Run run = search(rig, kCtl, std::string{fsr::kAllVolumesRoot});
    REQUIRE(run.slices.size() == 2); // one unit per slice
    CHECK(found(run) == Strs{"/data/yuzu-fs-control-1.bin"});
    CHECK(rows_of_kind(Run{{run.slices[0]}}, "gap|") == Strs{"gap|" + deepest + "/past|depth"});
    CHECK(rows_of_kind(Run{{run.slices[1]}}, "gap|").empty()); // the last unit has none of its own
    CHECK_FALSE(complete(run));
    const std::string coverage = row_of(run.last(), "coverage|");
    CHECK(starts(coverage, "coverage|partial|"));
    CHECK(coverage.find("prior_gaps=1") != std::string::npos);
}

TEST_CASE("file_search driver: the byte budget ends a slice before a row would overflow, trailer and cursor intact",
          "[file_search][file_search_driver]") {
    Rig rig;
    // Long paths make big rows, so a few thousand files fill the byte budget: eight directories of 450
    // files (under the per-directory cap) beneath a root path of about 1,600 bytes.
    std::string base = "/r";
    for (int i = 0; i < 8; ++i)
        base += "/" + std::string(200, static_cast<char>('a' + i));
    constexpr int kDirs = 8, kPerDir = 450, kFiles = kDirs * kPerDir;
    for (int d = 0; d < kDirs; ++d) {
        const std::string dir = base + "/e" + std::to_string(d);
        rig.fs.add_dir(dir);
        for (int i = 0; i < kPerDir; ++i)
            rig.bulk_file(dir, "yuzu-" + std::to_string(1000 + i) + std::string(90, 'x') + ".bin");
    }
    rig.b.limits.max_rows = 1'000'000; // the row count never ends the slice: the bytes do
    const Run run = search(rig, "yuzu-*.bin");
    REQUIRE(run.slices.size() >= 2);
    const SliceResult& first = run.slices[0];
    CHECK(first.status == Status::ok);
    CHECK(first.reason == "budget_rows");
    REQUIRE_FALSE(first.cursor.empty());
    CHECK(starts(first.rows.back(), "search|ok|budget_rows|"));
    CHECK_FALSE(row_of(first, "cursor|").empty());
    CHECK_FALSE(row_of(first, "coverage|").empty());
    std::size_t bytes = 0;
    for (const auto& r : first.rows)
        bytes += r.size() + 1;
    CHECK(bytes < kSliceRowBytes);
    CHECK(bytes > kMatchRowBudget - 2 * kMaxMatchRowBytes - 4096); // it used what it had
    // nothing is dropped: every file is found exactly once across the slices
    const auto all = found(run);
    CHECK(all.size() == static_cast<std::size_t>(kFiles));
    CHECK(std::set<std::string>(all.begin(), all.end()).size() == static_cast<std::size_t>(kFiles));
    CHECK(complete(run));
}

// ---- churn between slices ----

TEST_CASE("file_search driver: a changed unit set between slices ends the search with mount_table_changed",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/data", "ext4", "8:2");
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/data/yuzu-fs-control-2.bin", "");
    const SliceResult one = checked_slice(make_request(kCtl), rig.b);
    REQUIRE_FALSE(one.cursor.empty());
    rig.mounts.add("/r/more", "ext4", "8:3");
    const SliceResult two = checked_slice(make_request(kCtl, "/r", "files", one.cursor), rig.b);
    CHECK(two.status == Status::failed);
    CHECK(two.reason == "mount_table_changed");
    CHECK(two.cursor.empty());
    CHECK(starts(row_of(two, "coverage|"), "coverage|partial|"));
    CHECK(starts(row_of(two, "search|"), "search|failed|mount_table_changed|"));

    // a unit that turns into a share between the slices keeps its own row beside the changed table
    rig.mounts = Mounts{};
    rig.mounts.add("/", "ext4", "8:1").add("/r/data", "nfs4", "0:40");
    const SliceResult three = checked_slice(make_request(kCtl, "/r", "files", one.cursor), rig.b);
    CHECK(three.reason == "mount_table_changed");
    CHECK(count_rows(Run{{three}}, "volume|/r/data|nfs4|not_searched|network_mount|") == 1);
}

/// Two lettered NTFS volumes, a control file on each, searched as every volume: C: is unit 0, D: unit 1.
void two_volume_world(Rig& rig) {
    rig.b.os = Os::windows;
    rig.mounts = Mounts{};
    rig.mounts.add("/C:", "NTFS", "0:5").add("/D:", "NTFS", "0:6");
    rig.fs.add_file("/C:/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/D:/yuzu-fs-control-2.bin", "");
}

const std::string kAllVolumes{fsr::kAllVolumesRoot};

TEST_CASE("file_search driver: an all-volumes volume that appears, vanishes or is re-pointed ends the search mount_table_changed",
          "[file_search][file_search_driver]") {
    enum class Change { appears, vanishes, repointed, unreadable };
    for (const Change change : {Change::appears, Change::vanishes, Change::repointed, Change::unreadable}) {
        INFO(static_cast<int>(change));
        Rig rig;
        two_volume_world(rig);
        const SliceResult one = checked_slice(make_request(kCtl, kAllVolumes), rig.b);
        REQUIRE_FALSE(one.cursor.empty());
        rig.mounts = Mounts{};
        switch (change) {
        case Change::appears:
            rig.mounts.add("/C:", "NTFS", "0:5").add("/D:", "NTFS", "0:6").add("/E:", "NTFS", "0:7");
            break;
        case Change::vanishes:
            rig.mounts.add("/C:", "NTFS", "0:5");
            break;
        case Change::repointed: // D: is a different volume on the second read
            rig.mounts.add("/C:", "NTFS", "0:5").add("/D:", "NTFS", "0:60");
            break;
        case Change::unreadable: // D: identified on the first read, its facts do not answer on the second: never read as unchanged
            rig.mounts.add("/C:", "NTFS", "0:5").add("/D:", "unreadable", "0:6");
            break;
        }
        for (int attempt = 0; attempt < 2; ++attempt) { // the old cursor stays refused
            const SliceResult two = checked_slice(make_request(kCtl, kAllVolumes, "files", one.cursor), rig.b);
            CHECK(two.status == Status::failed);
            CHECK(two.reason == "mount_table_changed");
            CHECK(two.cursor.empty());
            CHECK(count_rows(Run{{two}}, "match|") == 0);
            // the volume that stopped answering is named beside the changed table, not only lost to it
            CHECK(count_rows(Run{{two}}, "volume|/D:|unreadable|not_searched|volume_unreadable|") ==
                  (change == Change::unreadable ? 1 : 0));
        }
    }
}

TEST_CASE("file_search driver: an unreadable Windows volume is reported volume_unreadable and the others are searched, partial",
          "[file_search][file_search_driver]") {
    Rig rig;
    two_volume_world(rig);
    rig.mounts = Mounts{};
    rig.mounts.add("/C:", "NTFS", "0:5").add("/D:", std::string(fsr::kUnreadableVolume), "0:0").add("/E:", "NTFS", "0:7");
    rig.fs.add_file("/E:/yuzu-fs-control-3.bin", "");
    const Run run = search(rig, kCtl, kAllVolumes);
    CHECK(found(run) == Strs{"/C:/yuzu-fs-control-1.bin", "/E:/yuzu-fs-control-3.bin"});
    CHECK(count_rows(run, "volume|/D:|unreadable|not_searched|volume_unreadable|") == 1);
    CHECK(rig.legs == Strs{"/C:", "/E:"}); // D: is never walked
    CHECK_FALSE(complete(run));
    CHECK(run.last().status == Status::ok);
}

TEST_CASE("file_search driver: a refused volume appearing mid all-volumes search is re-reported and the search continues",
          "[file_search][file_search_driver]") {
    Rig rig;
    two_volume_world(rig);
    const SliceResult one = checked_slice(make_request(kCtl, kAllVolumes), rig.b);
    REQUIRE_FALSE(one.cursor.empty());
    rig.mounts.add("/E:", "removable", "0:7");
    const SliceResult two = checked_slice(make_request(kCtl, kAllVolumes, "files", one.cursor), rig.b);
    CHECK(two.status == Status::ok);
    CHECK(count_rows(Run{{two}}, "volume|/E:|removable|not_searched|fstype_not_allowed|") == 1);
    CHECK(count_rows(Run{{two}}, "match|") == 1);
    CHECK_FALSE(starts(row_of(two, "coverage|"), "coverage|complete|")); // the refused volume reads partial
}

TEST_CASE("file_search driver: one of several all-volumes units flipping its source is mount_table_changed, never source_changed",
          "[file_search][file_search_driver]") {
    Rig rig;
    two_volume_world(rig);
    const SliceResult one = checked_slice(make_request(kCtl, kAllVolumes), rig.b);
    REQUIRE_FALSE(one.cursor.empty());
    rig.mounts = Mounts{};
    rig.mounts.add("/C:", "NTFS", "0:5").add("/D:", "NTFS", "0:6", "/", std::string(kNtfsEnumSource)); // only D: flips
    const SliceResult two = checked_slice(make_request(kCtl, kAllVolumes, "files", one.cursor), rig.b);
    CHECK(two.status == Status::failed);
    CHECK(two.reason == "mount_table_changed"); // the swapped-source hash is exact for a one-unit plan only
    CHECK(two.cursor.empty());
}

TEST_CASE("file_search driver: a cursor issued under another key is bad_cursor for an all-volumes search",
          "[file_search][file_search_driver]") {
    Rig rig;
    two_volume_world(rig);
    const SliceResult one = checked_slice(make_request(kCtl, kAllVolumes), rig.b);
    REQUIRE_FALSE(one.cursor.empty());
    rig.b.cursor_key = test_key(0x43); // another process: every earlier cursor is refused before the slot
    rig.mount_reads = 0;
    const SliceResult two = checked_slice(make_request(kCtl, kAllVolumes, "files", one.cursor), rig.b);
    CHECK(two.status == Status::invalid);
    CHECK(two.reason == "bad_cursor");
    CHECK(rig.mount_reads == 0);
}

TEST_CASE("file_search driver: a gap in the first all-volumes unit with a clean second one ends partial",
          "[file_search][file_search_driver]") {
    Rig rig;
    two_volume_world(rig);
    rig.fs.dangling_dir("/C:/bad"); // a folder of unit 0 that cannot be listed
    const Run run = search(rig, kCtl, kAllVolumes);
    REQUIRE(run.slices.size() == 2);
    CHECK(found(run) == Strs{"/C:/yuzu-fs-control-1.bin", "/D:/yuzu-fs-control-2.bin"});
    CHECK(row_of(run.slices[0], "gap|") == "gap|/C:/bad|dir_unreadable");
    CHECK(row_of(run.slices[1], "volume|").find("volume|/D:|NTFS|complete|none|") == 0); // the clean unit
    CHECK_FALSE(complete(run));                                                         // the gap is carried to the end
    CHECK(row_of(run.last(), "coverage|").find("prior_gaps=1") != std::string::npos);
}

TEST_CASE("file_search driver: an unreadable or malformed mount table is a failed all-volumes search, never an empty plan",
          "[file_search][file_search_driver]") {
    Rig absent;
    two_volume_world(absent);
    absent.b.read_mounts = [](const std::string&) { return std::optional<yuzu::shared::MountTable>{}; };
    Rig malformed;
    two_volume_world(malformed);
    malformed.b.read_mounts = [&malformed](const std::string&) {
        auto table = malformed.mounts.table();
        table.malformed = 1;
        return std::optional<yuzu::shared::MountTable>(std::move(table));
    };
    Rig empty;
    two_volume_world(empty);
    empty.mounts = Mounts{};
    for (Rig* rig : {&absent, &malformed, &empty}) {
        const SliceResult r = checked_slice(make_request(kCtl, kAllVolumes), rig->b);
        CHECK(r.status == Status::failed);
        CHECK(r.reason == "mount_table_unreadable");
        CHECK(r.cursor.empty());
        CHECK(count_rows(Run{{r}}, "match|") == 0);
        CHECK_FALSE(rig->slot.load());
    }
}

TEST_CASE("file_search driver: a refused mount appearing between slices is reported, counted and does not end the search",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.mounts.add("/r/a", "ext4", "8:2").add("/r/b", "ext4", "8:3");
    rig.fs.add_file("/r/a/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/b/yuzu-fs-control-2.bin", "");
    const SliceResult one = checked_slice(make_request(kCtl), rig.b);
    REQUIRE_FALSE(one.cursor.empty());
    CHECK(count_rows(Run{{one}}, "volume|") == 1); // nothing refused yet

    rig.mounts.add("/r/tmpx", "tmpfs", "0:7", "/", "tmpfs"); // appears mid-search
    const SliceResult two = checked_slice(make_request(kCtl, "/r", "files", one.cursor), rig.b);
    CHECK(two.status == Status::ok);
    REQUIRE_FALSE(two.cursor.empty());
    CHECK(count_rows(Run{{two}}, "volume|/r/tmpx|tmpfs|not_searched|fstype_not_allowed|") == 1);
    const auto qh = fsr::query_hash(make_request(kCtl).query);
    const auto next = decode_volume_cursor(two.cursor, qh, rig.b.cursor_key);
    REQUIRE(next.has_value());
    CHECK(next->inner.prior_gaps == 1); // the count rose
    CHECK(next->refused_hash == rig.plan().refused_hash);

    const SliceResult three = checked_slice(make_request(kCtl, "/r", "files", two.cursor), rig.b);
    CHECK(three.status == Status::ok);
    CHECK(three.cursor.empty());
    CHECK(count_rows(Run{{three}}, "volume|/r/tmpx|") == 0); // not re-emitted: the set did not change again
    CHECK_FALSE(starts(row_of(three, "coverage|"), "coverage|complete|"));
}

TEST_CASE("file_search driver: volumes dropped by the cap keep a later slice partial when the table shrinks",
          "[file_search][file_search_driver]") {
    Rig rig;
    // only searched volumes, so nothing but the drop itself can make the verdict partial: 71 units, 64 planned
    const auto add = [&rig](int i) {
        const std::string mp = "/r/u" + std::string(i < 10 ? "0" : "") + std::to_string(i);
        rig.mounts.add(mp, "ext4", "8:" + std::to_string(20 + i));
        rig.fs.add_file(mp + "/yuzu-fs-control.bin", "");
    };
    for (int i = 0; i < 63; ++i)
        add(i);
    const std::string within_cap = rig.mounts.text;
    for (int i = 63; i < 70; ++i)
        add(i);
    const Run run = search(rig, kCtl, "/r", "files", [&](std::size_t slice) {
        if (slice != 0)
            rig.mounts.text = within_cap; // the volumes past the cap go away: the same trees, nothing dropped now
    });
    REQUIRE(run.slices.size() == 64);
    CHECK(run.last().status == Status::ok);
    CHECK(run.last().cursor.empty());
    CHECK(count_rows(Run{{run.slices.front()}}, "volumes_dropped|") == 1);
    // the cursor carries the count, so the last slice still states it
    CHECK(count_rows(Run{{run.last()}}, "volumes_dropped|7") == 1);
    CHECK(starts(row_of(run.last(), "coverage|"), "coverage|partial|"));
}

TEST_CASE("file_search driver: a slice that ends before it has a plan still states the carried dropped count",
          "[file_search][file_search_driver]") {
    Rig rig;
    for (int i = 0; i < 70; ++i) { // 71 units, 64 planned
        const std::string mp = "/r/u" + std::to_string(i);
        rig.mounts.add(mp, "ext4", "8:" + std::to_string(20 + i));
        rig.fs.add_file(mp + "/yuzu-fs-control.bin", "");
    }
    const SliceResult one = checked_slice(make_request(kCtl), rig.b);
    REQUIRE_FALSE(one.cursor.empty());
    const auto resumed = [&](std::string_view reason) {
        const SliceResult r = checked_slice(make_request(kCtl, "/r", "files", one.cursor), rig.b);
        CHECK(r.reason == reason);
        CHECK(count_rows(Run{{r}}, "volumes_dropped|7") == 1);
        CHECK(starts(row_of(r, "coverage|"), "coverage|partial|"));
    };
    rig.b.stop_requested = [] { return true; };
    resumed("cancelled");
    rig.b.stop_requested = {};
    rig.b.read_mounts = [&rig](const std::string&) {
        auto table = rig.mounts.table();
        table.malformed = 1;
        return std::optional<yuzu::shared::MountTable>(std::move(table));
    };
    resumed("mount_table_unreadable");
    rig.b.read_mounts = [](const std::string&) { // a table with no mount that holds the root: no plan
        Mounts elsewhere;
        elsewhere.add("/other", "ext4", "8:9");
        return std::optional<yuzu::shared::MountTable>(elsewhere.table());
    };
    resumed("mount_table_unreadable");
}

TEST_CASE("file_search driver: a drop in a later slice is carried after an earlier gap, and never lowered",
          "[file_search][file_search_driver]") {
    Rig rig;
    const auto add = [&rig](int i) {
        const std::string mp = "/r/u" + std::string(i < 10 ? "0" : "") + std::to_string(i);
        rig.mounts.add(mp, "ext4", "8:" + std::to_string(20 + i));
        rig.fs.add_file(mp + "/yuzu-fs-control.bin", "");
    };
    for (int i = 0; i < 63; ++i)
        add(i);
    rig.fs.dirs.erase("/r/u00"); // a gap in the first slices
    const std::string within_cap = rig.mounts.text;
    for (int i = 63; i < 66; ++i)
        add(i);
    const std::string three_over = rig.mounts.text;
    add(66);
    const std::string four_over = rig.mounts.text;
    rig.mounts.text = within_cap;
    // nothing is dropped, then three volumes, then four, then none again: the count only grows
    const Run run = search(rig, kCtl, "/r", "files", [&](std::size_t slice) {
        rig.mounts.text = slice < 3 ? within_cap : slice < 5 ? three_over : slice == 5 ? four_over : within_cap;
    });
    REQUIRE(run.slices.size() == 64);
    CHECK(count_rows(Run{{run.slices[1]}}, "volumes_dropped|") == 0);
    CHECK(count_rows(Run{{run.slices[3]}}, "volumes_dropped|3") == 1);
    CHECK(count_rows(Run{{run.slices[5]}}, "volumes_dropped|4") == 1);
    CHECK(count_rows(Run{{run.last()}}, "volumes_dropped|4") == 1);
    CHECK(starts(row_of(run.last(), "coverage|"), "coverage|partial|"));
}

TEST_CASE("file_search driver: a resumed slice whose unit root can no longer be listed completes with one gap and a partial verdict",
          "[file_search][file_search_driver]") {
    Rig rig;
    for (int i = 0; i < 4; ++i) {
        rig.fs.add_file("/r/a/yuzu-fs-control-a" + std::to_string(i) + ".bin", "");
        rig.fs.add_file("/r/b/yuzu-fs-control-b" + std::to_string(i) + ".bin", "");
    }
    rig.b.limits.max_entries = 3; // the first slice stops inside the unit
    const SliceResult one = checked_slice(make_request(kCtl), rig.b);
    REQUIRE(one.status == Status::ok);
    REQUIRE_FALSE(one.cursor.empty());
    const auto cursor = decode_volume_cursor(one.cursor, fsr::query_hash(make_request(kCtl).query), rig.b.cursor_key);
    REQUIRE(cursor.has_value());
    REQUIRE_FALSE(cursor->inner.position == fsr::Position{}); // a position inside the unit, not a fresh start

    rig.fs.dirs.erase("/r"); // replaced by something unreadable between the slices
    const SliceResult two = checked_slice(make_request(kCtl, "/r", "files", one.cursor), rig.b);
    CHECK(two.status == Status::ok);
    CHECK(two.reason == "none");
    CHECK(two.cursor.empty()); // the slice completed, so the search is finished
    CHECK(count_rows(Run{{two}}, "match|") == 0);
    CHECK(count_rows(Run{{two}}, "gap|") == 1);
    CHECK(row_of(two, "gap|") == "gap|/r|dir_unreadable");
    CHECK(row_of(two, "volume|").find("volume|/|ext4|complete|none|") == 0);
    CHECK(starts(row_of(two, "coverage|"), "coverage|partial|"));
    CHECK(starts(row_of(two, "search|"), "search|ok|none|"));
}

TEST_CASE("file_search driver: lost-response replays and a throwing slice leave a verdict that depends only on the issued cursors",
          "[file_search][file_search_driver]") {
    const auto build = [](Rig& r) {
        r.mounts.add("/r/data", "ext4", "8:2");
        for (int i = 0; i < 4; ++i) {
            r.fs.add_file("/r/yuzu-fs-control-a" + std::to_string(i) + ".bin", "");
            r.fs.add_file("/r/s/yuzu-fs-control-b" + std::to_string(i) + ".bin", "");
            r.fs.add_file("/r/data/yuzu-fs-control-c" + std::to_string(i) + ".bin", "");
        }
    };
    Rig clean;
    build(clean);
    clean.b.limits.max_entries = 3;
    const Run reference = search(clean, kCtl);
    REQUIRE(complete(reference));

    Rig noisy;
    build(noisy);
    noisy.b.limits.max_entries = 3;
    bool armed = false;
    noisy.list_hook = [&](const std::string&) {
        if (armed) {
            armed = false;
            throw std::runtime_error("lost");
        }
    };
    Run kept;
    std::string cursor;
    for (std::size_t i = 0; i < 100; ++i) {
        const Request req = make_request(kCtl, "/r", "files", cursor);
        const SliceResult lost = checked_slice(req, noisy.b);        // the response never arrives
        armed = true;
        const SliceResult thrown = checked_slice(req, noisy.b);      // the retry's worker throws
        CHECK(thrown.status == Status::failed);
        CHECK(thrown.reason == "internal_error");
        const SliceResult again = checked_slice(req, noisy.b);       // and the next retry gets through
        CHECK(again.rows == lost.rows);                          // a replay is the same answer
        CHECK(again.cursor == lost.cursor);
        cursor = again.cursor;
        kept.slices.push_back(again);
        if (cursor.empty())
            break;
    }
    CHECK(found(kept) == found(reference));
    CHECK(complete(kept));
    CHECK(kept.slices.size() == reference.slices.size());
    for (std::size_t i = 0; i < kept.slices.size(); ++i)
        CHECK(kept.slices[i].cursor == reference.slices[i].cursor);
}

// ---- a seeded sweep ----

namespace {

struct Lcg {
    std::uint64_t s;
    std::size_t below(std::size_t n) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        return static_cast<std::size_t>((s >> 33) % n);
    }
};

struct World {
    Strs files;   // every file path
    Strs matches; // the ones the pattern matches, outside the refused mount
};

void grow(Rig& rig, Lcg& g, World& w, const std::string& dir, std::size_t depth, bool refused) {
    static const std::vector<std::pair<std::string, std::string>> stems = {
        {"ctl-a", ".bin"}, {"ctl-b", ".bin"}, {"ctl-c", ".bin"}, {"note", ".txt"}, {"ctlx", ".dat"}, {"z", ".bin"}};
    const std::size_t n = g.below(6);
    for (std::size_t i = 0; i < n; ++i) {
        const auto& [base, ext] = stems[g.below(stems.size())];
        const std::string name = base + (g.below(3) == 0 ? std::to_string(i) : "") + ext;
        const std::string path = dir + "/" + name;
        if (rig.fs.files.contains(path))
            continue;
        rig.fs.add_file(path, "");
        w.files.push_back(path);
        if (base.rfind("ctl-", 0) == 0 && ext == ".bin" && !refused)
            w.matches.push_back(path);
    }
    if (depth < 3)
        for (std::size_t i = 0, k = g.below(3); i < k; ++i)
            grow(rig, g, w, dir + "/d" + std::to_string(i), depth + 1, refused);
}

} // namespace

TEST_CASE("file_search driver: a seeded sweep over trees, budgets and mutations finds every surviving file once, never skips one",
          "[file_search][file_search_driver]") {
    for (std::uint64_t seed = 1; seed <= 40; ++seed) {
        INFO("seed " << seed);
        Lcg g{seed * 7919};
        Rig rig;
        World w;
        const bool m1 = g.below(2) == 0, tmp = g.below(2) == 0;
        const bool m2 = m1 && g.below(2) == 0;
        if (m1)
            rig.mounts.add("/r/m1", "ext4", "8:2");
        if (m2)
            rig.mounts.add("/r/m1/inner", "ext4", "8:3");
        if (tmp)
            rig.mounts.add("/r/tmp", "tmpfs", "0:7", "/", "tmpfs");
        grow(rig, g, w, "/r", 0, false);
        if (m1) {
            rig.fs.add_dir("/r/m1");
            grow(rig, g, w, "/r/m1", 1, false);
        }
        if (m2) {
            rig.fs.add_dir("/r/m1/inner");
            grow(rig, g, w, "/r/m1/inner", 2, false);
        }
        if (tmp) {
            rig.fs.add_dir("/r/tmp");
            grow(rig, g, w, "/r/tmp", 1, true);
        }

        const bool mutate = g.below(2) == 0;
        switch (g.below(3)) {
        case 0:
            rig.b.limits.max_entries = 2 + g.below(8);
            break;
        case 1:
            rig.b.limits.max_rows = 1 + g.below(4);
            break;
        default:
            break;
        }

        std::set<std::string> deleted;
        const Run run = search(rig, "ctl-*.bin", "/r", "files", [&](std::size_t slice) {
            if (!mutate || slice == 0 || w.matches.empty() || g.below(2) != 0)
                return;
            const std::string victim = w.matches[g.below(w.matches.size())];
            if (deleted.insert(victim).second)
                rig.remove_file(victim); // vanishes between slices
        });
        REQUIRE(run.last().status == Status::ok);
        REQUIRE(run.last().cursor.empty());

        const auto all = found(run);
        const std::multiset<std::string> seen(all.begin(), all.end());
        for (const auto& path : w.matches) {
            if (deleted.contains(path))
                continue;
            CHECK(seen.count(path) >= 1); // a surviving file is never silently skipped
            if (!mutate)
                CHECK(seen.count(path) == 1);
        }
        for (const auto& path : all)
            CHECK(std::ranges::find(w.matches, path) != w.matches.end()); // nothing else is reported
        if (!mutate)
            CHECK(complete(run) == !tmp);
    }
}

// ---- the entry gap, the leg's own extents state, the roots and the worker-made leg ----

namespace {

DirEntry gap_entry(std::string name, Type type, fsr::GapCause cause, std::uint64_t hint = 0) {
    DirEntry e{std::move(name), type};
    e.gap = cause;
    e.leg_hint = hint;
    return e;
}

/// A real bounded runner with a fixed 100 ms bound, so a test can drive a blocked worker.
RunOutcome<WorkResult> bounded_100ms(std::chrono::milliseconds, std::function<WorkResult()> work) {
    auto ran = yuzu::shared::bounded_call_ex(std::chrono::milliseconds{100}, std::move(work));
    RunOutcome<WorkResult> out;
    switch (ran.status) {
    case yuzu::shared::BoundedCallStatus::Completed:
        out.status = RunStatus::completed;
        out.value = std::move(ran.value);
        break;
    case yuzu::shared::BoundedCallStatus::TimedOut:
        out.status = RunStatus::timed_out;
        break;
    case yuzu::shared::BoundedCallStatus::Rejected:
        out.status = RunStatus::rejected;
        break;
    }
    return out;
}

/// path -> scope of every match row of the run.
std::map<std::string, std::string> scopes_of(const Run& run) {
    std::map<std::string, std::string> out;
    for (const auto& row : rows_of_kind(run, "match|")) {
        const auto cols = split(row);
        const auto path = fsr::decode_name(cols[1]);
        REQUIRE(path.has_value());
        out[*path] = cols[6];
    }
    return out;
}

} // namespace

TEST_CASE("file_search driver: an entry with a gap is one gap row, never visited, entered, charged or carried in a cursor",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-3.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-dir/inner.bin", ""); // must never be listed: its entry carries a gap
    auto& root = rig.fs.dirs["/r"];
    std::erase_if(root, [](const DirEntry& e) { return e.name == "yuzu-fs-control-dir"; });
    root.push_back(gap_entry("yuzu-fs-control-2.bin", Type::file, fsr::GapCause::reparse_unknown));
    root.push_back(gap_entry("yuzu-fs-control-dir", Type::dir, fsr::GapCause::dataless));
    rig.b.limits.max_entries = 1; // only a searchable entry is charged

    const Run run = search(rig, kCtl, "/r", "both");
    CHECK(sorted(found(run)) == Strs{"/r/yuzu-fs-control-1.bin", "/r/yuzu-fs-control-3.bin"});
    CHECK(sorted(rig.facts_calls) == Strs{"/r/yuzu-fs-control-1.bin", "/r/yuzu-fs-control-3.bin"}); // never opened
    CHECK(std::ranges::find(rig.fs.listed, "/r/yuzu-fs-control-dir") == rig.fs.listed.end());      // never entered
    const auto gaps = rows_of_kind(run, "gap|");
    CHECK(std::ranges::any_of(gaps, [](const std::string& g) { return g.find("reparse_unknown") != std::string::npos; }));
    CHECK(std::ranges::any_of(gaps, [](const std::string& g) { return g.find("dataless") != std::string::npos; }));
    CHECK_FALSE(complete(run)); // a gap makes the verdict partial
    // and no cursor of the search names an entry that carried a gap
    const auto qh = fsr::query_hash(make_request(kCtl, "/r", "both").query);
    for (const auto& s : run.slices) {
        if (s.cursor.empty())
            continue;
        const auto cursor = decode_volume_cursor(s.cursor, qh, rig.b.cursor_key);
        REQUIRE(cursor.has_value());
        const auto& pos = cursor->inner.position;
        CHECK(pos.after != "yuzu-fs-control-2.bin");
        CHECK(pos.after != "yuzu-fs-control-dir");
        for (const auto& f : pos.dirs)
            CHECK(f.name != "yuzu-fs-control-dir");
    }
}

TEST_CASE("file_search driver: facts receives the listed entry and its leg_hint",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    for (auto& e : rig.fs.dirs["/r"])
        if (e.name == "yuzu-fs-control-1.bin")
            e.leg_hint = 0x2000000000000420ULL;
    const Run run = search(rig, kCtl);
    CHECK(found(run) == Strs{"/r/yuzu-fs-control-1.bin"});
    CHECK(rig.hints_seen.at("/r/yuzu-fs-control-1.bin") == 0x2000000000000420ULL);
}

TEST_CASE("file_search driver: the leg's extents state and note are printed as the leg gave them",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-a.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-b.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-c.bin", "");
    rig.facts_override = [](const std::string&, const DirEntry& e) {
        FileFacts f;
        if (e.name == "yuzu-fs-control-a.bin") { // never opened: unsupported, and the note says why
            f.extents.state = ExtentsState::unsupported;
            f.extents.note = "placeholder";
        } else if (e.name == "yuzu-fs-control-b.bin") { // opened and fully local: real extents, flagged as cloud
            f.facts.opened = true;
            f.facts.size = 7;
            f.facts.mtime = MemTree::kDefaultMtime;
            f.extents.state = ExtentsState::ok;
            f.extents.note = "cloud";
            f.extents.add({0, 4096, 4096, 0});
        } else { // never opened, nothing said: failed, as on POSIX
            f.extents.state = ExtentsState::failed;
        }
        return f;
    };
    const Run run = search(rig, kCtl);
    const auto matches = rows_of_kind(run, "match|");
    const auto extents = rows_of_kind(run, "extents|");
    REQUIRE(matches.size() == 3);
    REQUIRE(extents.size() == 3);
    CHECK(extents[0].find("|unsupported:placeholder|0|-") != std::string::npos);
    CHECK(matches[0].ends_with("|-|-|system")); // size and time read '-'
    CHECK(extents[1].find("|ok:cloud|1|0:4096:4096:-") != std::string::npos);
    CHECK_FALSE(matches[1].ends_with("|-|-|system"));
    CHECK(extents[2].find("|failed|0|-") != std::string::npos);
    CHECK(extents[2].find("failed:") == std::string::npos); // no note: the state alone
}

TEST_CASE("file_search driver: an opened file whose facts carry no time prints `-` for the time and still prints its size",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-a.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-b.bin", "");
    rig.facts_override = [](const std::string&, const DirEntry& e) {
        FileFacts f;
        f.facts.opened = true;
        f.facts.size = 3;
        if (e.name == "yuzu-fs-control-b.bin")
            f.facts.mtime = 0; // a real 1970-01-01 time is a time, and prints as one
        f.extents.state = ExtentsState::failed;
        return f;
    };
    const Run run = search(rig, kCtl);
    const auto matches = rows_of_kind(run, "match|");
    REQUIRE(matches.size() == 2);
    CHECK(matches[0].ends_with("|3|-|system")); // no time: `-`, not `0`
    CHECK(matches[1].ends_with("|3|0|system"));
}

TEST_CASE("file_search driver: a Windows-labelled tree walks, reports label paths, and tags a relocated profile through the unit's roots",
          "[file_search][file_search_driver]") {
    for (const std::string label : {"/C:", "/Volume{0f1e2d3c-1111-2222-3333-444455556666}"}) {
        INFO(label);
        Rig rig;
        rig.b.os = Os::windows;
        rig.mounts = Mounts{};
        rig.mounts.add(label, "NTFS", "0:5");
        for (const char* dir : {"/Profiles/alice", "/Profilesx", "/Users/bob", "/Windows"})
            rig.fs.add_file(label + dir + "/yuzu-fs-control-1.bin", "");
        std::vector<std::string> units_seen;
        rig.user_roots_fn = [&](const Unit& u) {
            units_seen.push_back(u.mount_point);
            return std::vector<std::string>{u.mount_point + "/Profiles/alice"};
        };
        const Run run = search(rig, kCtl, label);
        REQUIRE(run.last().status == Status::ok);
        const auto scopes = scopes_of(run);
        REQUIRE(scopes.size() == 4);
        CHECK(scopes.at(label + "/Profiles/alice/yuzu-fs-control-1.bin") == "user");   // the relocated profile
        CHECK(scopes.at(label + "/Profilesx/yuzu-fs-control-1.bin") == "system");      // a sibling prefix is not it
        CHECK(scopes.at(label + "/Users/bob/yuzu-fs-control-1.bin") == "user");        // the built-in rule
        CHECK(scopes.at(label + "/Windows/yuzu-fs-control-1.bin") == "system");
        CHECK(units_seen == Strs{label}); // read once, for the unit that was searched
        CHECK(rig.user_root_reads == 1);

        // an unset reader tags by the built-in rule only
        Rig plain;
        plain.b.os = Os::windows;
        plain.b.read_user_roots = nullptr;
        plain.mounts = Mounts{};
        plain.mounts.add(label, "NTFS", "0:5");
        for (const char* dir : {"/Profiles/alice", "/Users/bob"})
            plain.fs.add_file(label + dir + "/yuzu-fs-control-1.bin", "");
        const auto plain_scopes = scopes_of(search(plain, kCtl, label));
        CHECK(plain_scopes.at(label + "/Profiles/alice/yuzu-fs-control-1.bin") == "system");
        CHECK(plain_scopes.at(label + "/Users/bob/yuzu-fs-control-1.bin") == "user");
    }
}

TEST_CASE("file_search driver: the leg and the user roots are made only inside the runner's work",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    const std::string key = rig.plan().units[0].key();

    rig.mode = Rig::Mode::reject; // refused: nothing ran
    CHECK(checked_slice(make_request(kCtl), rig.b).reason == "rejected");
    CHECK(rig.legs.empty());
    CHECK(rig.user_root_reads == 0);
    CHECK_FALSE(rig.slot.load());

    rig.mode = Rig::Mode::timeout; // held: the work was handed over and never started
    CHECK(checked_slice(make_request(kCtl), rig.b).reason == "timed_out");
    CHECK(rig.legs.empty());
    CHECK(rig.user_root_reads == 0);
    CHECK_FALSE(rig.slot.load());
    CHECK(rig.state.abandoned_count() == 1);
    CHECK(rig.state.is_stalled(key));

    // the held work, run after the bound passed, was given up on: it builds nothing
    REQUIRE(rig.held);
    const WorkResult late = rig.held();
    CHECK_FALSE(late.threw);
    CHECK(rig.legs.empty());
    CHECK(rig.user_root_reads == 0);

    // inside the bound it is the work that builds the leg and reads the roots, not the pool thread before it
    rig.mode = Rig::Mode::run;
    std::size_t made_before_work = 1;
    rig.during_run = [&] { made_before_work = rig.legs.size() + static_cast<std::size_t>(rig.user_root_reads); };
    CHECK(checked_slice(make_request(kCtl), rig.b).status == Status::ok);
    CHECK(made_before_work == 0);
    CHECK(rig.legs == Strs{"/r"});
    CHECK(rig.user_root_reads == 1);
}

TEST_CASE("file_search driver: a refused root reads no user roots", "[file_search][file_search_driver]") {
    Rig rig;
    rig.link("/r");
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    CHECK(r.status == Status::invalid);
    CHECK(r.reason == "root_is_link");
    CHECK(rig.legs == Strs{"/r"}); // the leg answered the root check
    CHECK(rig.user_root_reads == 0);
}

TEST_CASE("file_search driver: a leg factory that blocks is a timed-out slice, the slot is freed and the worker is abandoned",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    const std::string key = rig.plan().units[0].key();
    // The factory owns only what it shares: the gate, and a throw once released, so the abandoned worker ends
    // without touching the rig.
    auto release = std::make_shared<std::promise<void>>();
    std::shared_future<void> gate = release->get_future().share();
    rig.b.make_leg = [gate](const Unit&) -> UnitLeg {
        gate.wait();
        throw std::runtime_error("factory released");
    };
    rig.b.run_bounded = &bounded_100ms;
    // bounded_100ms takes a slot on bounded_wait's ceiling counter, which every bounded_call_ex in
    // this test image shares, and the abandoned worker holds that slot until it ends. Start from
    // zero (an earlier case's worker can still be retiring) so the drain at the end can ask for
    // exactly zero; the bound is liveness only (spin_until scales it on sanitizer legs).
    using yuzu::shared::detail::g_outstanding_bounded_calls;
    const auto no_call_outstanding = [] {
        return g_outstanding_bounded_calls.load() == 0;
    };
    REQUIRE(yuzu::test::spin_until(no_call_outstanding, std::chrono::seconds{10}));

    const SliceResult first = checked_slice(make_request(kCtl), rig.b);
    CHECK(first.status == Status::failed);
    CHECK(first.reason == "timed_out");
    CHECK_FALSE(rig.slot.load());
    CHECK(rig.state.abandoned_count() == 1);
    CHECK(rig.state.is_stalled(key));

    // the next slice finds that volume stalled and does not walk it
    const SliceResult next = checked_slice(make_request(kCtl), rig.b);
    CHECK(next.status == Status::ok);
    CHECK(next.reason == "stalled");
    CHECK(row_of(next, "volume|").find("volume|/|ext4|partial|stalled|") == 0);

    release->set_value(); // the test lets the factory go before it ends
    // ...and waits for the released worker to end and give its slot back. Without this the
    // worker retired after the case returned, so a later case that sampled the shared counter
    // counted this case's slot and then watched it disappear (the bounded_wait slot case in
    // test_local_path_policy.cpp read `1 == 2` in the nightly).
    CHECK(yuzu::test::spin_until(no_call_outstanding, std::chrono::seconds{10}));
}

// ---- the version and product filters ----

namespace {

std::vector<std::string> rows_with(const Run& run, const std::string& prefix) {
    std::vector<std::string> out;
    for (const auto& s : run.slices)
        for (const auto& row : s.rows)
            if (starts(row, prefix))
                out.push_back(row);
    return out;
}

/// The refusal token of a request with filters, or "" when it parses.
std::string filter_error(const std::string& kinds, const std::string& version, const std::string& product,
                         bool product_supported = true) {
    const auto r = parse_request("/r", "abc*", kinds, "", fsr::byte_exact(), &normalise_root, version, product,
                                 product_supported);
    return r ? std::string{} : std::string(to_token(r.error()));
}

} // namespace

TEST_CASE("file_search request: a filter the grammar refuses is a closed token before any slice",
          "[file_search][file_search_driver][request]") {
    CHECK(filter_error("files", "", "") == "");
    CHECK(filter_error("files", ">=10.0", "") == "");
    CHECK(filter_error("files", "", "Microsoft Windows") == "");
    CHECK(filter_error("files", "1.2.3.4.5.6", "") == "bad_version");
    CHECK(filter_error("files", "==1", "") == "bad_version");
    CHECK(filter_error("files", "1.x", "") == "bad_version");
    CHECK(filter_error("files", "", std::string(129, 'p')) == "bad_product");
    CHECK(filter_error("files", "", "a\tb") == "bad_product");
    CHECK(filter_error("files", "", "Windows", false) == "product_unsupported"); // Linux and macOS: never a silent no-match
    CHECK(filter_error("files", "10.0", "", false) == ""); // a version filter works everywhere
    CHECK(filter_error("directories", "10.0", "") == "filter_kinds");
    CHECK(filter_error("both", "", "Windows") == "filter_kinds");
    CHECK(filter_error("both", "", "") == "");                 // no filter, no restriction
    CHECK(filter_error("bogus", "10.0", "") == "bad_kinds");   // the older refusal stands first
    CHECK(filter_error("files", "bad", "a\tb") == "bad_version"); // version is judged before product
    // a valid filter lands in the query, the product folded
    const auto ok = parse_request("/r", "abc*", "files", "", fsr::byte_exact(), &normalise_root, "<=10.0", "MiXed", true);
    REQUIRE(ok.has_value());
    REQUIRE(ok->query.version.has_value());
    CHECK(ok->query.version->canonical() == "<=10.0");
    CHECK(ok->query.product == "mixed");
    CHECK(ok->query.has_filter());
}

TEST_CASE("file_search driver: no filter reads no header and emits no version row", "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/d/yuzu-fs-control-2.bin", "");
    const Run run = search(rig, kCtl);
    CHECK(found(run).size() == 2);
    CHECK(rig.version_calls.empty()); // the leg's version callable is never called
    CHECK(count_rows(run, "version|") == 0);
    CHECK(count_rows(run, "extents|") == 2);
    CHECK(complete(run));
    // the trailer's q= is the unfiltered query's, whatever the filter parameters say when they are empty
    const std::string q = "|q=" + query_prefix(fsr::query_hash(make_request(kCtl).query)) + "|";
    CHECK(row_of(run.last(), "search|").find(q) != std::string::npos);
}

TEST_CASE("file_search driver: a satisfying file emits its match, extents and version rows in that order",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/d/yuzu-fs-control-1.bin", "");
    rig.version_override = [](const std::string&) { return declares({1, 2, 3, 4}, "Yuzu Fixture"); };
    const Run run = search_filtered(rig, kCtl, ">=1.2");
    REQUIRE(run.last().status == Status::ok);
    const auto& rows = run.slices[0].rows;
    const auto at = std::ranges::find_if(rows, [](const std::string& r) { return starts(r, "match|"); });
    REQUIRE(at != rows.end());
    REQUIRE(std::distance(at, rows.end()) > 3);
    const std::string& match = *at;
    const std::string& extents = *(at + 1);
    const std::string& version = *(at + 2);
    CHECK(starts(extents, "extents|"));
    CHECK(starts(version, "version|"));
    const auto cols = split(version);
    REQUIRE(cols.size() == 7);
    CHECK(cols[1] == split(match)[3]); // the identity the match row carries
    CHECK(cols[2] == "pe_fixed");
    CHECK(cols[3] == "1.2.3.4");
    CHECK(cols[4] == "-");
    CHECK(cols[5] == "Yuzu Fixture");
    CHECK(cols[6] == "signature=not_checked");
    CHECK(rig.version_calls == Strs{"/r/d/yuzu-fs-control-1.bin"});
    CHECK(rig.version_ids.at("/r/d/yuzu-fs-control-1.bin").file_id != 0); // the listing's identity reached the leg
    CHECK(complete(run));
}

TEST_CASE("file_search driver: a product filter alone reports a file that declares the product and no version",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.version_override = [](const std::string&) { return declares({}, "Yuzu Fixture"); };
    const Run run = search_filtered(rig, kCtl, "", "YUZU fixture");
    CHECK(found(run).size() == 1);
    const auto cols = split(rows_with(run, "version|").at(0));
    CHECK(cols[2] == "pe_strings");
    CHECK(cols[3] == "-");
    CHECK(cols[5] == "Yuzu Fixture");
    // a version filter alone judges the SAME file by its own field: it declares none, so it is a clean non-match
    Rig other;
    other.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    other.version_override = [](const std::string&) { return declares({}, "Yuzu Fixture"); };
    const Run none = search_filtered(other, kCtl, ">=0.0.1");
    CHECK(found(none).empty());
    CHECK(count_rows(none, "version|") == 0);
    CHECK(count_rows(none, "gap|") == 0);
    CHECK(complete(none));
}

TEST_CASE("file_search driver: both filters must hold, each against its own field", "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-a.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-b.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-c.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-d.bin", "");
    rig.version_override = [](const std::string& p) {
        if (p.ends_with("-a.bin"))
            return declares({10, 0, 1}, "Windows");
        if (p.ends_with("-b.bin"))
            return declares({10, 0, 1}, "Other");
        if (p.ends_with("-c.bin"))
            return declares({9, 0, 1}, "Windows");
        return declares({10, 0, 1}); // no product
    };
    const Run run = search_filtered(rig, kCtl, "=10.0", "windows");
    CHECK(found(run) == Strs{"/r/yuzu-fs-control-a.bin"});
    CHECK(count_rows(run, "version|") == 1);
    CHECK(count_rows(run, "gap|") == 0);
    CHECK(complete(run));
}

TEST_CASE("file_search driver: a non-satisfying file, a file that declares nothing and a file that is no binary "
          "emit nothing and coverage stays complete",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-other.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-none.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-text.bin", "");
    rig.version_override = [](const std::string& p) {
        if (p.ends_with("-other.bin"))
            return declares({2, 0});
        if (p.ends_with("-none.bin"))
            return declares({});
        return answers(bv::Outcome::not_binary);
    };
    const Run run = search_filtered(rig, kCtl, "=1.0");
    CHECK(rig.version_calls.size() == 3);
    CHECK(found(run).empty());
    CHECK(count_rows(run, "version|") == 0);
    CHECK(count_rows(run, "gap|") == 0);
    CHECK(complete(run));
}

TEST_CASE("file_search driver: a digest search reports a match, says nothing of a mismatch and reads each file once",
          "[file_search][file_search_driver][digest]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-match.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-other.bin", "");
    rig.digest_override = [](const std::string& p) {
        return hashed(fr::StreamEnd::ok, p.ends_with("-match.bin") ? 0xaa : 0xbb);
    };
    const Run run{{checked_slice(make_digest(), rig.b)}};
    CHECK(found(run) == Strs{"/r/yuzu-fs-control-match.bin"});
    CHECK(count_rows(run, "gap|") == 0);
    CHECK(complete(run));
    CHECK(rig.digest_calls.size() == 2);
    CHECK(rig.version_calls.empty()); // no header is read for a digest
    CHECK(rig.reserved_made == 1);
    Rig plain; // a search with no digest makes no check and asks for none
    plain.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    static_cast<void>(checked_slice(make_request(kCtl), plain.b));
    CHECK(plain.reserved_made == 0);
    CHECK(plain.digest_calls.empty());
}

TEST_CASE("file_search driver: every other end of a digest is a gap, never a silent miss",
          "[file_search][file_search_driver][digest]") {
    using End = fr::StreamEnd;
    const std::vector<std::pair<End, const char*>> ends{
        {End::changed, "hash_unreadable"},   {End::unreadable, "hash_unreadable"}, {End::stopped, "hash_unreadable"},
        {End::too_large, "hash_too_large"},  {End::timed_out, "hash_timed_out"},   {End::busy, "hash_busy"}};
    for (const auto& [end, token] : ends) {
        Rig rig;
        rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
        rig.digest_override = [end](const std::string&) { return hashed(end, 0xaa); }; // a match's digest, unread
        const SliceResult r = checked_slice(make_digest(), rig.b);
        const Run run{{r}};
        CAPTURE(token);
        CHECK(r.status == Status::ok); // a busy content reader never makes the slice busy
        CHECK(found(run).empty());
        CHECK(count_rows(run, "gap|/r/yuzu-fs-control-1.bin|" + std::string(token)) == 1);
        CHECK_FALSE(complete(run));
    }
}

TEST_CASE("file_search driver: a reserved file is a reserved gap and is never read, by one check per slice",
          "[file_search][file_search_driver][digest]") {
    Rig rig;
    for (const char* name : {"/r/yuzu-fs-control-1.bin", "/r/yuzu-fs-control-2.bin", "/r/yuzu-fs-control-3.bin"})
        rig.fs.add_file(name, "");
    rig.reserved_paths = {"/r/yuzu-fs-control-2.bin"};
    rig.digest_override = [](const std::string&) { return hashed(fr::StreamEnd::ok, 0xaa); };
    const Run run{{checked_slice(make_digest(), rig.b)}};
    CHECK(sorted(found(run)) == Strs{"/r/yuzu-fs-control-1.bin", "/r/yuzu-fs-control-3.bin"});
    CHECK(rows_of_kind(run, "gap|") == Strs{"gap|/r/yuzu-fs-control-2.bin|reserved"});
    CHECK(sorted(rig.digest_calls) == Strs{"/r/yuzu-fs-control-1.bin", "/r/yuzu-fs-control-3.bin"});
    CHECK(rig.reserved_made == 1);
    Rig unset; // with no check at all, every file is refused
    unset.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    unset.b.make_reserved_check = {};
    const Run refused{{checked_slice(make_digest(), unset.b)}};
    CHECK(rows_of_kind(refused, "gap|") == Strs{"gap|/r/yuzu-fs-control-1.bin|reserved"});
    CHECK(unset.digest_calls.empty());
}

TEST_CASE("file_search driver: a digest gap is carried by the cursor, so a later slice still reads partial",
          "[file_search][file_search_driver][digest]") {
    Rig rig;
    for (int i = 1; i <= 4; ++i)
        rig.fs.add_file("/r/yuzu-fs-control-" + std::to_string(i) + ".bin", "");
    rig.b.limits.max_entries = 2;
    rig.digest_override = [](const std::string& p) {
        return hashed(p.ends_with("-1.bin") ? fr::StreamEnd::busy : fr::StreamEnd::ok, 0);
    };
    Run run;
    std::string cursor;
    do {
        run.slices.push_back(checked_slice(make_digest(std::string(64, 'a'), cursor), rig.b));
        cursor = run.last().cursor;
    } while (!cursor.empty() && run.slices.size() < 20);
    REQUIRE(run.slices.size() > 1);
    CHECK(count_rows(run, "gap|") == 1);
    CHECK_FALSE(complete(run));
}

TEST_CASE("file_search driver: a file whose header gave no verdict is a version_unreadable gap, never a silent miss",
          "[file_search][file_search_driver]") {
    using O = bv::Outcome;
    for (const O outcome : {O::unreadable, O::changed, O::placeholder, O::limit_exceeded, O::malformed, O::denied,
                            O::absent, O::not_regular}) {
        Rig rig;
        rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
        rig.version_override = [outcome](const std::string&) { return answers(outcome); };
        const Run run = search_filtered(rig, kCtl, "=1");
        INFO(static_cast<int>(outcome));
        CHECK(found(run).empty());
        CHECK(count_rows(run, "version|") == 0);
        CHECK(count_rows(run, "gap|/r/yuzu-fs-control-1.bin|version_unreadable") == 1);
        CHECK_FALSE(complete(run));
    }
}

TEST_CASE("file_search driver: a header read that did not complete is a version_unreadable gap",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    // the fields of a read that did not complete are not meaningful, even when they look like a match
    rig.version_override = [](const std::string&) {
        VersionFacts v = declares({1, 0}, "Windows");
        v.completed = false;
        return v;
    };
    const Run run = search_filtered(rig, kCtl, "=1", "windows");
    CHECK(found(run).empty());
    CHECK(count_rows(run, "gap|/r/yuzu-fs-control-1.bin|version_unreadable") == 1);
    CHECK_FALSE(complete(run));
}

TEST_CASE("file_search driver: the per-directory match cap counts reported matches only", "[file_search][file_search_driver]") {
    Rig rig;
    constexpr int kSkipped = 700, kReported = 100; // 800 name matches in one directory, over the cap of 500
    for (int i = 0; i < kSkipped + kReported; ++i)
        rig.bulk_file("/r", "yuzu-fs-control-" + std::to_string(1000 + i) + ".bin");
    rig.version_override = [](const std::string& p) {
        const int n = std::stoi(p.substr(p.size() - 8, 4));
        return n < 1000 + 700 ? declares({2}) : declares({1});
    };
    rig.b.limits.max_rows = 100'000;
    const Run run = search_filtered(rig, kCtl, "=1");
    CHECK(found(run).size() == static_cast<std::size_t>(kReported));
    CHECK(count_rows(run, "gap|/r|match_cap") == 0); // non-reported name matches never reach the cap
    CHECK(complete(run));

    // and when more than the cap IS reported, the cap stops the READS too: the 501st is a gap, not a call
    Rig capped;
    for (int i = 0; i < 600; ++i)
        capped.bulk_file("/r", "yuzu-fs-control-" + std::to_string(1000 + i) + ".bin");
    capped.version_override = [](const std::string&) { return declares({1}); };
    capped.b.limits.max_rows = 100'000;
    const Run all = search_filtered(capped, kCtl, "=1");
    CHECK(found(all).size() == kMaxMatchesPerDirectory);
    CHECK(capped.version_calls.size() == kMaxMatchesPerDirectory);
    CHECK(count_rows(all, "gap|/r|match_cap") == 1);
    CHECK_FALSE(complete(all));
}

TEST_CASE("file_search driver: with a filter the slice reserves a third row, ends before one would overflow and drops none",
          "[file_search][file_search_driver]") {
    Rig rig;
    std::string base = "/r";
    for (int i = 0; i < 8; ++i)
        base += "/" + std::string(200, static_cast<char>('a' + i));
    constexpr int kDirs = 8, kPerDir = 450, kFiles = kDirs * kPerDir;
    for (int d = 0; d < kDirs; ++d) {
        const std::string dir = base + "/e" + std::to_string(d);
        rig.fs.add_dir(dir);
        for (int i = 0; i < kPerDir; ++i)
            rig.bulk_file(dir, "yuzu-" + std::to_string(1000 + i) + std::string(90, 'x') + ".bin");
    }
    rig.version_override = [](const std::string&) { return declares({3, 1}, "Yuzu Fixture"); };
    rig.b.limits.max_rows = 1'000'000;
    const Run run = search_filtered(rig, "yuzu-*.bin", ">=3");
    REQUIRE(run.slices.size() >= 2);
    const SliceResult& first = run.slices[0];
    CHECK(first.status == Status::ok);
    CHECK(first.reason == "budget_rows");
    std::size_t bytes = 0;
    for (const auto& r : first.rows)
        bytes += r.size() + 1;
    CHECK(bytes < kSliceRowBytes);
    CHECK(bytes > kMatchRowBudget - 3 * kMaxMatchRowBytes - 4096); // it used what it had, with a third row reserved
    const auto all = found(run);
    CHECK(all.size() == static_cast<std::size_t>(kFiles)); // nothing dropped, nothing twice
    CHECK(std::set<std::string>(all.begin(), all.end()).size() == static_cast<std::size_t>(kFiles));
    CHECK(count_rows(run, "version|") == static_cast<std::size_t>(kFiles));
    CHECK(complete(run));
}

TEST_CASE("file_search driver: a cursor is bound to the filter it was issued under", "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-2.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-3.bin", "");
    rig.version_override = [](const std::string&) { return declares({5}, "Windows"); };
    rig.b.limits.max_rows = 1; // one match per slice, so the first slice issues a cursor
    const SliceResult first = checked_slice(make_filtered(kCtl, ">=5"), rig.b);
    REQUIRE(first.status == Status::ok);
    REQUIRE_FALSE(first.cursor.empty());

    const auto reason_with = [&](const std::string& version, const std::string& product) {
        const auto req =
            parse_request("/r", kCtl, "files", first.cursor, fsr::byte_exact(), &normalise_root, version, product, true);
        REQUIRE(req.has_value());
        return checked_slice(*req, rig.b);
    };
    const SliceResult same = reason_with(">=5", "");
    CHECK(same.status == Status::ok); // the control: the same filter continues the search
    const SliceResult other_version = reason_with(">=6", "");
    CHECK(other_version.status == Status::invalid);
    CHECK(other_version.reason == "bad_cursor");
    CHECK(reason_with(">5", "").reason == "bad_cursor");         // another operator
    CHECK(reason_with("", "windows").reason == "bad_cursor");     // a product in place of the version
    CHECK(reason_with(">=5", "windows").reason == "bad_cursor");  // a filter more
    CHECK(reason_with("", "").reason == "bad_cursor");            // the filter removed

    // and a cursor of an unfiltered search is refused once a filter is added
    Rig plain;
    plain.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    plain.fs.add_file("/r/yuzu-fs-control-2.bin", "");
    plain.b.limits.max_rows = 1;
    const SliceResult unfiltered = checked_slice(make_request(kCtl), plain.b);
    REQUIRE_FALSE(unfiltered.cursor.empty());
    const auto added = parse_request("/r", kCtl, "files", unfiltered.cursor, fsr::byte_exact(), &normalise_root, ">=5", "", true);
    REQUIRE(added.has_value());
    CHECK(checked_slice(*added, plain.b).reason == "bad_cursor");
}

TEST_CASE("file_search driver: a product filter is a glob over the declared name, through the walk",
          "[file_search][file_search_driver][product]") {
    const auto rig_of = [] {
        auto rig = std::make_unique<Rig>();
        for (const char* n : {"a", "b", "c", "d"})
            rig->fs.add_file(std::string("/r/yuzu-fs-control-") + n + ".bin", "");
        rig->version_override = [](const std::string& p) {
            if (p.ends_with("-a.bin"))
                return declares({1}, "Microsoft Office Professional");
            if (p.ends_with("-b.bin"))
                return declares({1}, "Microsoft Word");
            if (p.ends_with("-c.bin"))
                return declares({1}, "OFFICE");
            return declares({1}); // no product
        };
        return rig;
    };
    const auto names_for = [&](const std::string& product) {
        const auto rig = rig_of();
        const Run run = search_filtered(*rig, kCtl, "", product);
        CHECK(count_rows(run, "gap|") == 0);
        CHECK(complete(run));
        return found(run);
    };
    CHECK(names_for("*OFFICE*") == Strs{"/r/yuzu-fs-control-a.bin", "/r/yuzu-fs-control-c.bin"});
    CHECK(names_for("office") == Strs{"/r/yuzu-fs-control-c.bin"}); // no wildcard: equal, not a fragment
    CHECK(names_for("Microsoft ?ord") == Strs{"/r/yuzu-fs-control-b.bin"});
    CHECK(names_for("microsoft*") == Strs{"/r/yuzu-fs-control-a.bin", "/r/yuzu-fs-control-b.bin"});
    CHECK(names_for("*").size() == 3); // every file that declares a product; the one that declares none is no match
}

TEST_CASE("file_search driver: a product name too long to judge is a gap, never a miss",
          "[file_search][file_search_driver][product]") {
    Rig rig;
    for (const char* n : {"over", "hit", "miss", "stale"})
        rig.fs.add_file(std::string("/r/yuzu-fs-control-") + n + ".bin", "");
    rig.version_override = [](const std::string& p) {
        if (p.ends_with("-over.bin"))
            return declares_over({1});
        if (p.ends_with("-hit.bin"))
            return declares({1}, "Microsoft Office");
        if (p.ends_with("-miss.bin"))
            return declares({1}, "Microsoft Word");
        return declares_over({2}); // over-long too, but its version fails first
    };
    const Run run = search_filtered(rig, kCtl, "=1", "*office*");
    CHECK(found(run) == Strs{"/r/yuzu-fs-control-hit.bin"});
    CHECK(count_rows(run, "gap|/r/yuzu-fs-control-over.bin|version_unreadable") == 1);
    CHECK(count_rows(run, "gap|") == 1); // not the miss, and not the file whose version is no match
    CHECK_FALSE(complete(run));
    // a search with no product filter does not judge the product: the version alone reports the over-long file
    Rig plain;
    plain.fs.add_file("/r/yuzu-fs-control-over.bin", "");
    plain.version_override = [](const std::string&) { return declares_over({1}); };
    const Run no_product = search_filtered(plain, kCtl, "=1");
    CHECK(found(no_product) == Strs{"/r/yuzu-fs-control-over.bin"});
    CHECK(count_rows(no_product, "gap|") == 0);
    CHECK(complete(no_product));
}

TEST_CASE("file_search driver: a cursor is bound to the product pattern it was issued under",
          "[file_search][file_search_driver][product]") {
    Rig rig;
    for (const char* n : {"1", "2", "3"})
        rig.fs.add_file(std::string("/r/yuzu-fs-control-") + n + ".bin", "");
    rig.version_override = [](const std::string&) { return declares({5}, "Microsoft Office"); };
    rig.b.limits.max_rows = 1; // one match per slice, so the first slice issues a cursor
    const SliceResult first = checked_slice(make_filtered(kCtl, "", "*office*"), rig.b);
    REQUIRE(first.status == Status::ok);
    REQUIRE_FALSE(first.cursor.empty());
    const auto status_with = [&](const std::string& product) {
        const auto req =
            parse_request("/r", kCtl, "files", first.cursor, fsr::byte_exact(), &normalise_root, "", product, true);
        REQUIRE(req.has_value());
        return checked_slice(*req, rig.b);
    };
    CHECK(status_with("*OFFICE*").status == Status::ok); // the same pattern, any case: the control
    CHECK(status_with("*offic?").reason == "bad_cursor"); // another pattern
    CHECK(status_with("office").reason == "bad_cursor");  // the same word without its wildcards
    CHECK(status_with("*office").reason == "bad_cursor");
}

TEST_CASE("file_search driver: the per-directory cap counts reported matches whichever filter rejects a name",
          "[file_search][file_search_driver][product]") {
    Rig rig;
    // 1,200 name matches in one directory: 0-399 fail the product glob, 400-799 fail the version, 800-899 hold
    // both and 900-1199 fail both. Only the 100 reported count toward the cap of 500.
    for (int i = 0; i < 1200; ++i)
        rig.bulk_file("/r", "yuzu-fs-control-" + std::to_string(1000 + i) + ".bin");
    rig.version_override = [](const std::string& p) {
        const int n = std::stoi(p.substr(p.size() - 8, 4)) - 1000;
        const bool product_ok = n >= 400 && n < 900;
        const bool version_ok = n < 400 || (n >= 800 && n < 900);
        return declares({version_ok ? 1u : 2u}, product_ok ? "Microsoft Office" : "Microsoft Word");
    };
    rig.b.limits.max_rows = 100'000;
    const Run run = search_filtered(rig, kCtl, "=1", "*office*");
    CHECK(found(run).size() == 100);
    CHECK(count_rows(run, "gap|") == 0);
    CHECK(complete(run));
}

// ---- the device load check ----

namespace {

using yuzu::shared::DeviceLoadReading;
using yuzu::shared::PowerSource;

/// A reading of a device with the processor at `cpu` percent and everything else idle and readable.
DeviceLoadReading load_at(double cpu) { return {cpu, 0.0, 0.0, {PowerSource::no_battery, -1}}; }

/// A load reader for a rig: `reading(n)` answers the n-th reading of a slice (0 is the check before it).
struct Load {
    std::function<DeviceLoadReading(int)> reading;
    int factories{0};
    void attach(Rig& rig) {
        rig.b.make_load_reader = [this] {
            ++factories;
            return fsr::LoadReader{[this, n = 0]() mutable { return reading(n++); }};
        };
    }
};

/// Every listing takes 20 ms and a reading is due every 10 ms, so a walk reads the load at each step.
void read_often(Rig& rig) {
    rig.b.limits.load.interval = std::chrono::milliseconds{10};
    rig.fs.list_step = std::chrono::milliseconds{20};
}

/// Twenty directories of one control file each.
void add_control_dirs(Rig& rig) {
    for (int i = 10; i < 30; ++i)
        rig.fs.add_file("/r/d" + std::to_string(i) + "/yuzu-fs-control-" + std::to_string(i) + ".bin", "");
}

bool uncounted(const SliceCounters& c) {
    return c.slices == 0 && c.budget_stops == 0 && c.stalled == 0 && c.unstable == 0 && c.timed_out == 0 &&
           c.rejected == 0 && c.failed == 0 && c.gaps == 0;
}

/// The trailer alone, retryable, nothing counted.
void check_device_busy(const SliceResult& r) {
    CHECK(r.status == Status::busy);
    CHECK(r.reason == "device_busy");
    REQUIRE(r.rows.size() == 1);
    CHECK(starts(r.rows[0], "search|busy|device_busy|"));
    CHECK(r.cursor.empty());
    CHECK(uncounted(r.counters));
}

bool coverage_says(const SliceResult& r, const std::string& columns) {
    return row_of(r, "coverage|").ends_with(columns);
}

/// A worker that hangs, with no clock: the runner runs the work on its own thread and gives up on it as soon as
/// the work calls hang(); release() lets it go and waits for it to end.
struct Hang {
    std::promise<void> there, go;
    std::shared_future<void> gate{go.get_future().share()};
    std::atomic<bool> arrived{false};
    std::future<void> worker;

    void arrive() {
        if (!arrived.exchange(true))
            there.set_value();
    }
    void hang() {
        arrive();
        gate.wait();
    }
    BoundedRunner<WorkResult> runner() {
        return [this](std::chrono::milliseconds, std::function<WorkResult()> work) {
            const std::future<void> at_hang = there.get_future(); // taken before any thread can set it
            worker = std::async(std::launch::async, [this, work = std::move(work)] {
                static_cast<void>(work());
                arrive(); // work that never hung must fail the case, not block it
            });
            at_hang.wait();
            return RunOutcome<WorkResult>{RunStatus::timed_out, std::nullopt};
        };
    }
    /// Lets a held worker go and waits for it to end; nothing when it already has.
    void release() {
        if (!worker.valid())
            return;
        go.set_value();
        worker.get();
    }
};

} // namespace

TEST_CASE("file_search driver: a busy device refuses the slice before any search work",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    Load load{[](int) { return load_at(100); }};
    load.attach(rig);
    rig.b.header_read_limit = std::chrono::milliseconds{2'000};
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    check_device_busy(r);
    CHECK(r.load.refused);
    CHECK(rig.state.load_latched() == fsr::kLoadCpu); // a refused start keeps its latch
    CHECK(rig.legs.empty());
    CHECK(rig.user_root_reads == 0);
    CHECK(rig.fs.listed.empty());
    CHECK_FALSE(rig.slot.load());
    // with a load check the measuring window is waited for on top of the grace, never taken out of it
    CHECK(rig.last_timeout == rig.b.limits.slice + rig.b.limits.load.precheck_window + kSliceGrace);
    // and a filtered slice adds the header read's limit to the same sum
    check_device_busy(checked_slice(make_filtered(kCtl, ">=1"), rig.b));
    CHECK(rig.last_timeout ==
          rig.b.limits.slice + rig.b.limits.load.precheck_window + rig.b.header_read_limit + kSliceGrace);
    CHECK(rig.legs.empty()); // refused too: no leg, and no header read
    CHECK(rig.version_calls.empty());
}

TEST_CASE("file_search driver: refused attempts keep the cursor and its sequence and record no stall",
          "[file_search][file_search_driver]") {
    Rig rig;
    for (int i = 0; i < 6; ++i)
        rig.fs.add_file("/r/yuzu-fs-control-" + std::to_string(i) + ".bin", "");
    rig.b.limits.max_entries = 3;
    double cpu = 0;
    Load load{[&cpu](int) { return load_at(cpu); }};
    load.attach(rig);
    const SliceResult first = checked_slice(make_request(kCtl), rig.b);
    REQUIRE_FALSE(first.cursor.empty());
    const Request next = make_request(kCtl, "/r", "files", first.cursor);

    cpu = 100;
    std::string refused_seq;
    for (unsigned attempt = 0; attempt < rig.b.limits.max_stalls; ++attempt) {
        const SliceResult refused = checked_slice(next, rig.b);
        check_device_busy(refused);
        refused_seq = split(refused.rows[0])[4];
    }
    CHECK(rig.state.lineage_count() == 0);

    cpu = 0;
    const SliceResult clear = checked_slice(next, rig.b);
    CHECK(clear.status == Status::ok);
    CHECK(count_rows(Run{{clear}}, "match|") > 0);
    CHECK(refused_seq == "seq=1");
    CHECK(split(row_of(clear, "search|"))[4] == refused_seq);
}

TEST_CASE("file_search driver: a device that stays busy ends the slice early, resumably and with nothing lost",
          "[file_search][file_search_driver]") {
    Rig reference;
    add_control_dirs(reference);
    const Run unpaced = search(reference, kCtl);

    Rig rig;
    add_control_dirs(rig);
    read_often(rig);
    bool busy = true;
    Load load{[&busy](int n) { return load_at(busy && n > 0 ? 100 : 0); }};
    load.attach(rig);
    const SliceResult first = checked_slice(make_request(kCtl), rig.b);
    CHECK(first.status == Status::ok);
    CHECK(first.reason == "device_busy");
    CHECK(first.load.yielded);
    REQUIRE_FALSE(first.cursor.empty());
    CHECK(starts(row_of(first, "volume|"), "volume|/|ext4|partial|device_busy|"));
    CHECK(starts(row_of(first, "search|"), "search|ok|device_busy|"));
    CHECK(coverage_says(first, "|load_busy=cpu|load_unchecked=none"));
    CHECK(first.counters.slices == 1);
    CHECK(first.counters.budget_stops == 0);
    CHECK(count_rows(Run{{first}}, "match|") < found(unpaced).size());

    busy = false;
    Run all{{first}};
    while (!all.last().cursor.empty() && all.slices.size() < 50)
        all.slices.push_back(checked_slice(make_request(kCtl, "/r", "files", all.last().cursor), rig.b));
    CHECK(found(all) == found(unpaced));
    CHECK(complete(all));
}

TEST_CASE("file_search driver: with a filter a slice the load check ends early drops no row",
          "[file_search][file_search_driver]") {
    // every file declares the version but one, whose header gives no verdict
    const std::string unread = "/r/d11/yuzu-fs-control-11.bin";
    const auto header = [unread](const std::string& p) {
        return p == unread ? answers(bv::Outcome::unreadable) : declares({3, 1});
    };
    Rig reference;
    add_control_dirs(reference);
    reference.version_override = header;
    const Run unpaced = search_filtered(reference, kCtl, ">=3");
    REQUIRE(found(unpaced).size() == 19);

    Rig rig;
    add_control_dirs(rig);
    read_often(rig);
    rig.version_override = header;
    bool busy = true;
    Load load{[&busy](int n) { return load_at(busy && n > 0 ? 100 : 0); }};
    load.attach(rig);
    const SliceResult first = checked_slice(make_filtered(kCtl, ">=3"), rig.b);
    CHECK(first.status == Status::ok);
    CHECK(first.reason == "device_busy");
    CHECK(first.load.yielded);
    REQUIRE_FALSE(first.cursor.empty());
    CHECK(coverage_says(first, "|load_busy=cpu|load_unchecked=none"));
    const std::size_t matches = count_rows(Run{{first}}, "match|");
    REQUIRE(matches > 0);
    CHECK(matches < found(unpaced).size());
    for (std::size_t i = 0; i < first.rows.size(); ++i)
        if (starts(first.rows[i], "match|")) { // each match keeps its extents and version rows, in order
            REQUIRE(i + 2 < first.rows.size());
            const std::string id = split(first.rows[i])[3];
            CHECK(starts(first.rows[i + 1], "extents|" + id + "|"));
            CHECK(starts(first.rows[i + 2], "version|" + id + "|"));
        }
    CHECK(count_rows(Run{{first}}, "extents|") == matches);
    CHECK(count_rows(Run{{first}}, "version|") == matches);
    CHECK(count_rows(Run{{first}}, "gap|" + unread + "|version_unreadable") == 1);

    busy = false;
    Run all{{first}};
    while (!all.last().cursor.empty() && all.slices.size() < 50)
        all.slices.push_back(checked_slice(make_filtered(kCtl, ">=3", "", "/r", all.last().cursor), rig.b));
    CHECK(all.last().cursor.empty());    // the search ended, not the loop's cap
    CHECK(found(all) == found(unpaced)); // every satisfying file, once
    CHECK(count_rows(all, "version|") == count_rows(all, "match|"));
    CHECK(count_rows(all, "gap|") == 1);
    CHECK_FALSE(complete(all));
}

TEST_CASE("file_search driver: a device that stays busy ends a slice still re-reading its resume path",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/a/b/c/d/e/f/g/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/a/b/c/d/e/f/g/yuzu-fs-control-2.bin", "");
    read_often(rig);
    bool busy = false;
    std::size_t listed_at_third = 0;
    Load load{[&](int n) {
        if (busy && n == 3)
            listed_at_third = rig.fs.listed.size();
        return load_at(busy && n > 0 ? 100 : 0);
    }};
    load.attach(rig);
    rig.b.limits.max_entries = 8; // seven directories and the first file
    const SliceResult first = checked_slice(make_request(kCtl), rig.b);
    REQUIRE_FALSE(first.cursor.empty());
    rig.b.limits.max_entries = fsr::GovernorLimits{}.max_entries;
    const Request next = make_request(kCtl, "/r", "files", first.cursor);

    busy = true;
    rig.fs.listed.clear();
    check_device_busy(checked_slice(next, rig.b));
    REQUIRE(listed_at_third == 3);
    // only the listing whose pacing took the third reading: nothing deeper on the resume path
    CHECK(rig.fs.listed == Strs{"/r", "/r/a", "/r/a/b", "/r/a/b/c"});
    CHECK(rig.state.lineage_count() == 0);

    busy = false;
    const SliceResult clear = checked_slice(next, rig.b);
    CHECK(clear.status == Status::ok);
    CHECK(found(Run{{clear}}) == Strs{"/r/a/b/c/d/e/f/g/yuzu-fs-control-2.bin"});
}

TEST_CASE("file_search driver: an early end before any progress answers like a refusal and records no stall",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.b.limits.load.interval = std::chrono::milliseconds{10};
    rig.b.limits.load.yield_after = 1;
    rig.b.now = [&rig] { // time passes at every read, so a reading falls due before the root's first entry
        rig.fs.clock += std::chrono::milliseconds{20};
        return rig.fs.clock;
    };
    Load load{[](int n) { return load_at(n > 0 ? 100 : 0); }};
    load.attach(rig);
    for (unsigned attempt = 0; attempt < rig.b.limits.max_stalls; ++attempt) {
        rig.state.set_load_latched(0);
        const SliceResult r = checked_slice(make_request(kCtl), rig.b);
        check_device_busy(r);
        CHECK(r.load.yielded);
        CHECK_FALSE(r.load.refused);
    }
    CHECK(rig.fs.listed.size() == rig.b.limits.max_stalls); // each attempt reached the root listing
    CHECK(rig.facts_calls.empty());
    CHECK(rig.state.lineage_count() == 0);
}

TEST_CASE("file_search driver: a walk that completes on the reading that makes a yield due did not end early",
          "[file_search][file_search_driver]") {
    Rig rig; // an empty root: the one reading falls due before its listing, and nothing is left to cut
    rig.b.limits.load.interval = std::chrono::milliseconds{10};
    rig.b.limits.load.yield_after = 1;
    rig.b.now = [&rig] {
        rig.fs.clock += std::chrono::milliseconds{20};
        return rig.fs.clock;
    };
    Load load{[](int n) { return load_at(n > 0 ? 100 : 0); }};
    load.attach(rig);
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    CHECK(r.status == Status::ok);
    CHECK(r.reason == "none");
    CHECK(r.cursor.empty());
    CHECK(r.load.busy == fsr::kLoadCpu);
    CHECK_FALSE(r.load.yielded);
}

TEST_CASE("file_search driver: a slowed slice that makes no progress on its resume path records no stall",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/a/b/c/d/e/f/g/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/a/b/c/d/e/f/g/yuzu-fs-control-2.bin", "");
    rig.b.limits.max_entries = 8; // seven directories and the first file
    const SliceResult first = checked_slice(make_request(kCtl), rig.b);
    REQUIRE_FALSE(first.cursor.empty());
    const Request next = make_request(kCtl, "/r", "files", first.cursor);

    // every listing takes 300 ms of a one second slice: the deadline falls on the way back down the resume path
    rig.b.limits.max_entries = fsr::GovernorLimits{}.max_entries;
    rig.b.limits.slice = std::chrono::milliseconds{1'000};
    rig.b.limits.load.interval = std::chrono::milliseconds{10};
    rig.fs.list_step = std::chrono::milliseconds{300};
    bool busy = true;
    Load load{[&busy](int n) { return load_at(busy && n == 1 ? 100 : 0); }}; // one busy reading, no yield
    load.attach(rig);
    const SliceResult slowed = checked_slice(next, rig.b);
    check_device_busy(slowed);
    CHECK(slowed.load.busy == fsr::kLoadCpu);
    CHECK_FALSE(slowed.load.yielded);
    CHECK(rig.state.lineage_count() == 0);

    busy = false; // the control: the same lack of progress on a quiet device is a stall
    const SliceResult quiet = checked_slice(next, rig.b);
    CHECK(quiet.status == Status::failed);
    CHECK(quiet.reason == "no_progress");
    CHECK(rig.state.lineage_count() == 1);
}

TEST_CASE("file_search driver: a slice that was slowed but recovered ends on its own budget and says what was busy",
          "[file_search][file_search_driver]") {
    Rig rig;
    add_control_dirs(rig);
    read_often(rig);
    rig.b.limits.max_entries = 8;
    Load load{[](int n) { return load_at(n == 1 ? 100 : 0); }};
    load.attach(rig);
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    CHECK(r.status == Status::ok);
    CHECK(r.reason == "budget_entries");
    CHECK_FALSE(r.load.yielded);
    CHECK(r.counters.budget_stops == 1);
    CHECK(coverage_says(r, "|load_busy=cpu|load_unchecked=none"));
    CHECK(rig.state.load_latched() == 0);
}

TEST_CASE("file_search driver: an unreadable signal is named and never blocks; with nothing readable the pace is the usual one",
          "[file_search][file_search_driver]") {
    using Sleeps = std::vector<std::chrono::milliseconds>;
    const auto run = [](Load* load, Sleeps& sleeps) {
        Rig rig;
        add_control_dirs(rig);
        rig.fs.list_step = std::chrono::milliseconds{200};
        rig.b.sleep = [&rig, &sleeps](std::chrono::milliseconds d) {
            sleeps.push_back(d);
            rig.fs.clock += d;
        };
        if (load != nullptr)
            load->attach(rig);
        return checked_slice(make_request(kCtl), rig.b);
    };
    Load no_disk{[](int) {
        auto r = load_at(0);
        r.disk_ms.reset();
        return r;
    }};
    Sleeps one_sleeps;
    const SliceResult one = run(&no_disk, one_sleeps);
    CHECK(one.status == Status::ok);
    CHECK(count_rows(Run{{one}}, "match|") > 0);
    CHECK(coverage_says(one, "|load_busy=none|load_unchecked=disk"));

    Sleeps golden, blind_sleeps;
    const SliceResult none = run(nullptr, golden);
    Load nothing{[](int) { return DeviceLoadReading{}; }};
    const SliceResult blind = run(&nothing, blind_sleeps);
    CHECK(coverage_says(none, "|load_busy=none|load_unchecked=all"));
    CHECK(coverage_says(blind, "|load_busy=none|load_unchecked=all"));
    CHECK(blind.reason == none.reason);
    REQUIRE_FALSE(golden.empty());
    Sleeps want{std::chrono::milliseconds{1'000}}; // the one measuring window, then the same naps
    want.insert(want.end(), golden.begin(), golden.end());
    CHECK(blind_sleeps == want);
}

TEST_CASE("file_search driver: a cancelled slice prints what its worker checked",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    Load load{[](int) { return load_at(0); }};
    load.attach(rig);
    bool stopping = false; // set after the mount read, as the worker starts
    rig.during_run = [&stopping] { stopping = true; };
    rig.b.stop_requested = [&stopping] { return stopping; };
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    CHECK(r.reason == "cancelled");
    CHECK(coverage_says(r, "|load_busy=none|load_unchecked=none"));
}

TEST_CASE("file_search driver: the load latches carry from one slice to the next",
          "[file_search][file_search_driver]") {
    Rig rig;
    add_control_dirs(rig);
    read_often(rig);
    double cpu = 100;
    bool admit_first = true; // the first slice is admitted, then reads busy
    Load load{[&](int n) { return load_at(admit_first && n == 0 ? 0 : cpu); }};
    load.attach(rig);
    const SliceResult first = checked_slice(make_request(kCtl), rig.b);
    admit_first = false;
    REQUIRE(first.reason == "device_busy");
    REQUIRE_FALSE(first.cursor.empty());
    CHECK(rig.state.load_latched() == fsr::kLoadCpu);
    const Request next = make_request(kCtl, "/r", "files", first.cursor);

    cpu = 80; // between the clear and the busy limit: refused only because the device was busy before
    check_device_busy(checked_slice(next, rig.b));
    cpu = 60;
    const SliceResult admitted = checked_slice(next, rig.b);
    CHECK(admitted.status == Status::ok);
    CHECK(rig.state.load_latched() == 0);
}

TEST_CASE("file_search driver: the load reader is made on the worker, and a slice with no result keeps the latches",
          "[file_search][file_search_driver]") {
    Load quiet{[](int) { return load_at(0); }}; // would clear the latch if its report were kept
    SECTION("a worker that times out") {
        Rig rig;
        rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
        quiet.attach(rig);
        rig.state.set_load_latched(fsr::kLoadCpu);
        rig.mode = Rig::Mode::timeout;
        const SliceResult r = checked_slice(make_request(kCtl), rig.b);
        CHECK(r.reason == "timed_out");
        CHECK(quiet.factories == 0); // not before the runner's work
        CHECK(coverage_says(r, "|load_busy=none|load_unchecked=all"));
        CHECK(rig.state.load_latched() == fsr::kLoadCpu);
        static_cast<void>(rig.held()); // the abandoned worker returns late: it touches no state
        CHECK(quiet.factories == 1);
        CHECK(rig.state.load_latched() == fsr::kLoadCpu);
        CHECK(rig.legs.empty()); // its check came back clear, after the bound: no search is started
        CHECK(rig.fs.listed.empty());
    }
    SECTION("a worker that throws after its check") {
        Rig rig;
        rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
        quiet.attach(rig);
        rig.state.set_load_latched(fsr::kLoadCpu);
        rig.list_hook = [](const std::string&) { throw std::runtime_error("listing"); };
        const SliceResult r = checked_slice(make_request(kCtl), rig.b);
        CHECK(r.reason == "internal_error");
        CHECK(quiet.factories == 1);
        CHECK(coverage_says(r, "|load_busy=none|load_unchecked=all"));
        CHECK(rig.state.load_latched() == fsr::kLoadCpu);
    }
}

TEST_CASE("file_search driver: the slice maximum and an unstable search win over a busy device",
          "[file_search][file_search_driver]") {
    bool busy = false;
    Load load{[&busy](int n) { return load_at(busy && n > 0 ? 100 : 0); }};
    SECTION("the slice maximum") {
        Rig rig;
        rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
        rig.fs.add_file("/r/yuzu-fs-control-2.bin", "");
        read_often(rig);
        rig.b.limits.load.yield_after = 1;
        load.attach(rig);
        busy = true;
        const std::string cursor = encode_volume_cursor(cursor_at(rig, 0, kMaxSlices - 1), rig.b.cursor_key);
        const SliceResult r = checked_slice(make_request(kCtl, "/r", "files", cursor), rig.b);
        CHECK(r.load.yielded);
        CHECK(r.status == Status::failed);
        CHECK(r.reason == "max_slices");
        CHECK(starts(row_of(r, "volume|"), "volume|/|ext4|partial|max_slices|"));
    }
    SECTION("unstable") {
        Rig rig;
        for (int i = 0; i < 6; ++i)
            rig.fs.add_file("/r/noise" + std::to_string(i), "");
        read_often(rig);
        rig.b.limits.load.yield_after = 1;
        rig.b.limits.max_entries = 2;
        rig.bump_root_identity = true; // every resumed slice restarts
        load.attach(rig);
        std::string cursor;
        for (unsigned i = 0; i < rig.b.limits.max_restarts; ++i) {
            const SliceResult r = checked_slice(make_request(kCtl, "/r", "files", cursor), rig.b);
            REQUIRE_FALSE(r.cursor.empty());
            cursor = r.cursor;
        }
        busy = true;
        const SliceResult last = checked_slice(make_request(kCtl, "/r", "files", cursor), rig.b);
        CHECK(last.load.yielded);
        CHECK(last.status == Status::failed);
        CHECK(last.reason == "unstable");
        CHECK(starts(row_of(last, "volume|"), "volume|/|ext4|partial|unstable|"));
    }
}

TEST_CASE("file_search driver: a worker given up on before its leg is charged to its volume and starts no search",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    const std::string key = rig.plan().units[0].key();
    Hang hang;
    // The first reading of a slice has no rate, so the check waits the measuring window.
    Load load{[](int n) { return n == 0 ? DeviceLoadReading{} : load_at(0); }};
    load.attach(rig);
    bool hung = false;
    rig.b.sleep = [&hang, &hung, nap = rig.b.sleep](std::chrono::milliseconds d) {
        if (!std::exchange(hung, true))
            hang.hang(); // the first window outlasts the bound
        nap(d);
    };
    const yuzu::test::ScopeExit let_go{[&hang] { hang.release(); }}; // a failed case must not block on the worker
    const auto run_here = rig.b.run_bounded;
    rig.b.run_bounded = hang.runner();
    const SliceResult first = checked_slice(make_request(kCtl), rig.b);
    CHECK(first.reason == "timed_out");
    CHECK(rig.state.abandoned_count() == 1);
    CHECK(rig.state.is_stalled(key));

    hang.release(); // the window ends and the second reading is clear, but the worker was given up on
    CHECK(rig.legs.empty());
    CHECK(rig.fs.listed.empty());

    rig.b.run_bounded = run_here;
    const SliceResult next = checked_slice(make_request(kCtl), rig.b);
    CHECK(rig.state.abandoned_count() == 0);
    CHECK(found(Run{{next}}) == Strs{"/r/yuzu-fs-control-1.bin"});
}

TEST_CASE("file_search driver: readings that stop answering cost no slice and are named unchecked",
          "[file_search][file_search_driver]") {
    Rig rig;
    add_control_dirs(rig);
    read_often(rig);
    int unanswered = 0;
    Load load{[&unanswered](int n) { // clear before the slice, then what a read that did not complete looks like
        if (n == 0)
            return load_at(0);
        ++unanswered;
        return DeviceLoadReading{};
    }};
    load.attach(rig);
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    REQUIRE(unanswered > 0);
    CHECK(r.status == Status::ok);
    CHECK(found(Run{{r}}).size() == 20);
    CHECK(coverage_says(r, "|load_busy=none|load_unchecked=all"));
    CHECK(r.counters.timed_out == 0);
    CHECK(rig.state.abandoned_count() == 0);
    CHECK(rig.state.lineage_count() == 0);
    CHECK(rig.last_timeout == rig.b.limits.slice + rig.b.limits.load.precheck_window + kSliceGrace);
}

TEST_CASE("file_search driver: a worker blocked in a listing after clear load readings is charged to its volume",
          "[file_search][file_search_driver]") {
    Rig rig;
    add_control_dirs(rig);
    read_often(rig);
    const std::string key = rig.plan().units[0].key();
    Hang hang;
    int readings = 0;
    Load quiet{[&readings](int n) {
        readings = n + 1;
        return load_at(0);
    }};
    quiet.attach(rig);
    Strs asked; // every listing the worker starts
    rig.list_hook = [&](const std::string& dir) {
        asked.push_back(dir);
        if (dir != "/r") // the walk's own readings come back first
            hang.hang();
    };
    const yuzu::test::ScopeExit let_go{[&hang] { hang.release(); }}; // a failed case must not block on the worker
    rig.b.run_bounded = hang.runner();
    const SliceResult r = checked_slice(make_request(kCtl), rig.b);
    CHECK(r.reason == "timed_out");
    CHECK(rig.state.abandoned_count() == 1);
    CHECK(rig.state.is_stalled(key));
    CHECK(readings > 1); // the check before the slice and at least one reading of the walk

    hang.release(); // the listing returns: the worker was given up on, so it lists nothing further
    CHECK(asked.size() == 2); // the root and the directory it was blocked in
}

// ---- the NTFS source of a unit ----

namespace {

/// A `/C:` rig whose one unit takes `source` (the mount entry's source column), and a fake NTFS volume bound to
/// it: pages by start FRN (any other start answers `end`) and one name per record.
struct NtfsRig {
    static constexpr std::uint64_t kSerial = 0x342805EA2805ABC4ULL;
    Rig rig;
    std::map<std::uint64_t, yuzu::agent::win::UsnEnumPage> pages;
    std::map<std::uint64_t, std::vector<std::u16string>> names_of; // every name of a record, by record number
    std::function<void(yuzu::agent::win::UsnEnumPage&, std::uint64_t start)> page_hook;
    int reads_bound{0};

    explicit NtfsRig(const std::string& source = std::string(kNtfsEnumSource)) {
        rig.b.os = Os::windows;
        rig.fs.add_dir("/C:");
        use(source);
        rig.b.make_ntfs_ops = [this](const Unit& u) {
            ++reads_bound;
            CHECK(u.source == UnitSource::ntfs_enum);
            NtfsOps ops;
            ops.page = [this](std::uint64_t start, std::chrono::milliseconds) {
                yuzu::agent::win::UsnEnumPage out;
                const auto it = pages.find(start);
                if (it != pages.end()) {
                    out = it->second;
                } else {
                    out.status = yuzu::agent::BoundedStatus::Completed;
                    out.volume_serial = kSerial;
                    out.end = true;
                }
                if (page_hook)
                    page_hook(out, start);
                return out;
            };
            ops.names = [this](const std::vector<yuzu::agent::win::NtfsFileId>& ids, std::chrono::milliseconds) {
                yuzu::agent::win::FileNames out;
                out.status = yuzu::agent::BoundedStatus::Completed;
                out.volume_serial = kSerial;
                out.processed = static_cast<std::uint32_t>(ids.size());
                for (const auto& id : ids)
                    out.entries.push_back({.paths = names_of.at(id.lo & kNtfsRecordNumberMask)});
                return out;
            };
            return ops;
        };
    }

    /// The volume's mount entry with another source column: what the shell would answer for another choice.
    void use(const std::string& source) {
        rig.mounts = Mounts{};
        rig.mounts.add("/C:", "NTFS", "0:5", "volume-guid", source);
    }

    static std::u16string volume_path(const std::string& path) {
        std::u16string wide(path.begin(), path.end());
        std::ranges::replace(wide, u'/', u'\\');
        return wide;
    }

    /// Another name (a hard link) of record `number`, below the volume. The names read answers it with the first.
    void link(std::uint64_t number, const std::string& path) { names_of.at(number).push_back(volume_path(path)); }

    /// A record of page `start` (whose next page is `next`) named by `path` below the volume, and the same entry
    /// in the rig's tree, so the leg's facts and a walk both find it.
    void record(std::uint64_t start, std::uint64_t next, std::uint64_t number, const std::string& path,
                std::uint32_t attributes = 0x20) {
        const bool dir = (attributes & 0x10) != 0;
        if (dir)
            rig.fs.add_dir("/C:" + path);
        else
            rig.fs.add_file("/C:" + path, "x");
        const std::string leaf = path.substr(path.rfind('/') + 1);
        names_of[number] = {volume_path(path)};
        auto& page = pages[start];
        page.status = yuzu::agent::BoundedStatus::Completed;
        page.volume_serial = kSerial;
        page.next_frn = next;
        yuzu::shared::ntfs::UsnRecord r;
        r.frn_lo = number;
        r.attributes = attributes;
        r.name = std::u16string(leaf.begin(), leaf.end());
        page.records.push_back(std::move(r));
    }

    /// Three matches over two pages.
    void controls() {
        record(0, 100, 20, "/a/yuzu-fs-control-1.bin");
        record(0, 100, 21, "/a/other.txt");
        record(0, 100, 22, "/yuzu-fs-control-2.bin");
        record(100, 200, 101, "/b/c/yuzu-fs-control-3.bin");
    }
};

const Strs kNtfsControls{"/C:/a/yuzu-fs-control-1.bin", "/C:/yuzu-fs-control-2.bin", "/C:/b/c/yuzu-fs-control-3.bin"};

} // namespace

TEST_CASE("file_search driver: an ntfs_enum unit runs the source and never the walk; a walk unit never binds the reads",
          "[file_search][file_search_driver][ntfs]") {
    NtfsRig n;
    n.controls();
    const Run run = search(n.rig, kCtl, "/C:");
    REQUIRE(run.last().status == Status::ok);
    CHECK(run.slices.size() == 1);
    CHECK(found(run) == kNtfsControls);
    CHECK(complete(run));
    CHECK(n.rig.fs.listed.empty()); // nothing was walked
    CHECK(n.reads_bound == 1);
    CHECK(n.rig.facts_calls == kNtfsControls); // size, time and extents come from the leg's own facts
    const auto match = split(rows_of_kind(run, "match|").front());
    CHECK(match[2] == "file");
    CHECK(match[3] == "342805ea2805abc4:0000000000000014"); // the volume serial and the record's file reference
    CHECK(match[4] == "1");

    NtfsRig walked("volume-guid");
    walked.controls();
    const Run other = search(walked.rig, kCtl, "/C:");
    CHECK(sorted(found(other)) == sorted(kNtfsControls));
    CHECK_FALSE(walked.rig.fs.listed.empty());
    CHECK(walked.reads_bound == 0);

    // the reads are bound on the worker: a refused worker binds none
    NtfsRig refused;
    refused.rig.mode = Rig::Mode::reject;
    CHECK(checked_slice(make_request(kCtl, "/C:"), refused.rig.b).reason == "rejected");
    CHECK(refused.reads_bound == 0);
}

TEST_CASE("file_search driver: the NTFS source composes with a version and a product filter",
          "[file_search][file_search_driver][ntfs]") {
    const std::string one = "/C:/a/yuzu-fs-control-1.bin", two = "/C:/a/yuzu-fs-control-2.bin",
                      three = "/C:/a/yuzu-fs-control-3.bin", four = "/C:/b/yuzu-fs-control-4.bin",
                      five = "/C:/b/yuzu-fs-control-5.bin";
    const auto headers = [&](const std::string& p) {
        if (p == one)
            return declares({5}, "Windows");
        if (p == two)
            return declares({4}, "Windows"); // a version the filter rejects
        if (p == three)
            return answers(bv::Outcome::unreadable); // a header that gives no verdict
        if (p == four)
            return declares({6}, "Other"); // a product the filter rejects
        return declares({7}, "Windows");
    };
    const auto rig_of = [&] {
        auto n = std::make_unique<NtfsRig>();
        n->record(0, 100, 20, "/a/yuzu-fs-control-1.bin");
        n->record(0, 100, 21, "/a/yuzu-fs-control-2.bin");
        n->record(0, 100, 22, "/a/yuzu-fs-control-3.bin");
        n->record(0, 100, 23, "/b/yuzu-fs-control-4.bin");
        n->record(0, 100, 24, "/b/yuzu-fs-control-5.bin");
        n->record(0, 100, 25, "/a/other.txt"); // not a name match: its header is never asked
        n->rig.version_override = headers;
        return n;
    };

    // a version and a product predicate together: only the file that satisfies both is reported, with its rows
    const auto both = rig_of();
    const Run run = search_filtered(both->rig, kCtl, ">=5", "windows", "/C:");
    REQUIRE(run.last().status == Status::ok);
    CHECK(found(run) == Strs{one, five});
    CHECK(count_rows(run, "version|") == 2);
    CHECK(count_rows(run, "extents|") == 2);
    const auto& rows = run.slices[0].rows;
    for (std::size_t i = 0; i < rows.size(); ++i)
        if (starts(rows[i], "match|")) { // each match keeps its extents and version rows, in that order
            REQUIRE(i + 2 < rows.size());
            const std::string id = split(rows[i])[3];
            CHECK(starts(rows[i + 1], "extents|" + id + "|"));
            CHECK(starts(rows[i + 2], "version|" + id + "|"));
        }
    // the unreadable header is the only gap; a rejected name adds neither a row nor a gap, and the verdict is partial
    CHECK(count_rows(run, "gap|" + three + "|version_unreadable") == 1);
    CHECK(count_rows(run, "gap|") == 1);
    CHECK_FALSE(complete(run));
    CHECK(both->rig.version_calls == Strs{one, two, three, four, five}); // each name match once, never other.txt
    CHECK(both->rig.fs.listed.empty()); // nothing was walked

    // a version predicate alone reports every file whose version satisfies it, whatever the product
    const auto alone = rig_of();
    CHECK(found(search_filtered(alone->rig, kCtl, ">=5", "", "/C:")) == Strs{one, four, five});

    // the per-folder cap counts REPORTED matches: the 501st is a gap and its header is never read
    NtfsRig capped;
    for (int i = 0; i < 600; ++i)
        capped.record(0, 100, 20 + static_cast<std::uint64_t>(i), "/a/yuzu-fs-control-" + std::to_string(1000 + i) + ".bin");
    capped.rig.version_override = [](const std::string&) { return declares({1}); };
    capped.rig.b.limits.max_rows = 100'000;
    const Run all = search_filtered(capped.rig, kCtl, "=1", "", "/C:");
    CHECK(found(all).size() == kMaxMatchesPerDirectory);
    CHECK(capped.rig.version_calls.size() == kMaxMatchesPerDirectory);
    CHECK(count_rows(all, "gap|/C:/a|match_cap") == 1);
    CHECK_FALSE(complete(all));
}

TEST_CASE("file_search driver: the NTFS source judges a product glob and reports a name too long to judge as a gap",
          "[file_search][file_search_driver][ntfs][product]") {
    const std::string one = "/C:/a/yuzu-fs-control-1.bin", two = "/C:/a/yuzu-fs-control-2.bin",
                      three = "/C:/a/yuzu-fs-control-3.bin", four = "/C:/b/yuzu-fs-control-4.bin";
    NtfsRig n;
    n.record(0, 100, 20, "/a/yuzu-fs-control-1.bin");
    n.record(0, 100, 21, "/a/yuzu-fs-control-2.bin");
    n.record(0, 100, 22, "/a/yuzu-fs-control-3.bin");
    n.record(0, 100, 23, "/b/yuzu-fs-control-4.bin");
    n.rig.version_override = [&](const std::string& p) {
        if (p == one)
            return declares({1}, "Microsoft Office 2021");
        if (p == two)
            return declares({1}, "Microsoft Word");
        if (p == three)
            return declares_over({1});
        return declares({1}, "OFFICE");
    };
    const Run run = search_filtered(n.rig, kCtl, "", "*office*", "/C:");
    REQUIRE(run.last().status == Status::ok);
    CHECK(found(run) == Strs{one, four});
    CHECK(count_rows(run, "version|") == 2);
    CHECK(rows_of_kind(run, "gap|") == Strs{"gap|" + three + "|version_unreadable"});
    CHECK_FALSE(complete(run));
    CHECK(n.rig.version_calls == Strs{one, two, three, four}); // each name match once
    CHECK(n.rig.fs.listed.empty());                            // nothing was walked

    // no wildcard: only the name equal to the filter, case aside
    NtfsRig exact;
    exact.record(0, 100, 20, "/a/yuzu-fs-control-1.bin");
    exact.record(0, 100, 21, "/a/yuzu-fs-control-2.bin");
    exact.rig.version_override = [](const std::string& p) {
        return p.ends_with("-1.bin") ? declares({1}, "Microsoft Office") : declares({1}, "Microsoft Office 2021");
    };
    CHECK(found(search_filtered(exact.rig, kCtl, "", "MICROSOFT OFFICE", "/C:")) == Strs{one});
}

TEST_CASE("file_search driver: the volume row names the NTFS source, and a walked unit's row is unchanged",
          "[file_search][file_search_driver][ntfs]") {
    NtfsRig n;
    n.controls();
    const SliceResult r = checked_slice(make_request(kCtl, "/C:"), n.rig.b);
    CHECK(row_of(r, "volume|") == "volume|/C:|NTFS|complete|none|extents=collected|entries=4,source=ntfs_enum");
    NtfsRig walked("volume-guid");
    walked.rig.fs.add_file("/C:/yuzu-fs-control-2.bin", "x");
    const SliceResult w = checked_slice(make_request(kCtl, "/C:"), walked.rig.b);
    CHECK(row_of(w, "volume|") == "volume|/C:|NTFS|complete|none|extents=collected|entries=1");
    // a slice that returned no result ran no source
    NtfsRig lost;
    lost.rig.mode = Rig::Mode::timeout;
    CHECK(row_of(checked_slice(make_request(kCtl, "/C:"), lost.rig.b), "volume|") ==
          "volume|/C:|NTFS|partial|stalled|extents=collected|entries=0");
}

TEST_CASE("file_search driver: a slice result names the source of its unit and a read it gave up on",
          "[file_search][file_search_driver][ntfs]") {
    Rig walked;
    walked.mode = Rig::Mode::timeout;
    const SliceResult walk = checked_slice(make_request(kCtl), walked.b);
    CHECK(walk.status == Status::failed);
    CHECK(walk.source == std::optional{UnitSource::walk});
    CHECK_FALSE(walk.read_given_up);

    NtfsRig records;
    records.rig.mode = Rig::Mode::timeout;
    CHECK(checked_slice(make_request(kCtl, "/C:"), records.rig.b).source == std::optional{UnitSource::ntfs_enum});

    Rig unread; // ended before a unit was chosen
    unread.b.read_mounts = [](const std::string&) { return std::optional<yuzu::shared::MountTable>{}; };
    CHECK_FALSE(checked_slice(make_request(kCtl), unread.b).source.has_value());

    NtfsRig busy;
    busy.page_hook = [](yuzu::agent::win::UsnEnumPage& p, std::uint64_t) {
        p = {};
        p.status = yuzu::agent::BoundedStatus::Abandoned;
    };
    const SliceResult given_up = checked_slice(make_request(kCtl, "/C:"), busy.rig.b);
    CHECK(given_up.source == std::optional{UnitSource::ntfs_enum});
    CHECK(given_up.read_given_up);
}

TEST_CASE("file_search driver: the failed-slice and given-up log lines name the unit source",
          "[file_search][file_search_driver]") {
    SliceResult r;
    r.status = Status::failed;
    r.reason = "stalled";
    r.query = "0a1b2c3d";
    CHECK(failed_slice_log_text("search", r) == "files: search 0a1b2c3d slice failed: stalled, source=none");
    CHECK(given_up_log_text("search", r).empty());
    r.source = UnitSource::walk;
    CHECK(failed_slice_log_text("search", r) == "files: search 0a1b2c3d slice failed: stalled, source=walk");
    r.source = UnitSource::ntfs_enum;
    CHECK(failed_slice_log_text("search", r) == "files: search 0a1b2c3d slice failed: stalled, source=ntfs_enum");
    // a plan past its step budget answers the token of an unread table, and the log tells the two apart
    SliceResult cut;
    cut.status = Status::failed;
    cut.reason = "mount_table_unreadable";
    cut.query = "0a1b2c3d";
    CHECK(failed_slice_log_text("search", cut) ==
          "files: search 0a1b2c3d slice failed: mount_table_unreadable, source=none");
    cut.plan_budget_cut = true;
    CHECK(failed_slice_log_text("search", cut) == "files: search 0a1b2c3d slice failed: mount_table_unreadable (the "
                                                  "volume plan passed its overlay step budget), source=none");
    r.status = Status::ok;
    r.read_given_up = true;
    CHECK(failed_slice_log_text("search", r).empty());
    CHECK(given_up_log_text("find_by_hash", r) ==
          "files: find_by_hash 0a1b2c3d gave up on a read whose slot stayed busy or abandoned, source=ntfs_enum");
}

TEST_CASE("file_search driver: an NTFS search cut by its budgets resumes by cursor and finds what an uncut one finds",
          "[file_search][file_search_driver][ntfs]") {
    for (const bool by_rows : {true, false}) {
        NtfsRig n;
        n.controls();
        if (by_rows)
            n.rig.b.limits.max_rows = 1;
        else
            n.rig.b.limits.max_entries = 1;
        const Run run = search(n.rig, kCtl, "/C:"); // every cursor passed the transition validator to be issued
        CHECK(run.slices.size() > 2);
        CHECK(run.last().status == Status::ok);
        CHECK(run.last().cursor.empty());
        CHECK(found(run) == kNtfsControls);
        CHECK(complete(run));
        CHECK(row_of(run.slices.front(), "search|").starts_with(by_rows ? "search|ok|budget_rows|"
                                                                        : "search|ok|budget_entries|"));
    }
}

TEST_CASE("file_search driver: a multi-name file the row cap cuts is dropped whole, with its gaps, and counted by the next slice",
          "[file_search][file_search_driver][ntfs]") {
    NtfsRig n;
    n.record(0, 100, 20, "/open/yuzu-fs-control-a.bin");
    n.record(0, 100, 21, "/yuzu-fs-control-b1.bin");
    n.link(21, "/cloud/b2.bin"); // the leg refuses the way to it: a gap and no row
    n.link(21, "/other/b3.bin");
    n.link(21, "/other/b4.bin");
    n.record(0, 100, 22, "/yuzu-fs-control-c.bin");
    n.rig.facts_override = [](const std::string& dir, const DirEntry&) {
        FileFacts f;
        if (under(dir, "/C:/cloud")) {
            f.extents.state = ExtentsState::unsupported;
            f.extents.note = win_rules::kNoteDatalessFolder;
        }
        return f;
    };
    n.rig.b.limits.max_rows = 3; // the file's third row is the fourth of the slice that holds a first file
    const Run run = search(n.rig, kCtl, "/C:");
    REQUIRE(run.slices.size() == 3);
    CHECK(run.last().status == Status::ok);
    CHECK(row_of(run.slices[0], "search|").starts_with("search|ok|budget_rows|"));
    // the slice that cuts the file holds none of it: no row, no gap
    CHECK(found(Run{{run.slices[0]}}) == Strs{"/C:/open/yuzu-fs-control-a.bin"});
    CHECK(rows_of_kind(Run{{run.slices[0]}}, "gap|").empty());
    // the next holds all of it, and the gap once
    CHECK(found(Run{{run.slices[1]}}) ==
          Strs{"/C:/yuzu-fs-control-b1.bin", "/C:/other/b3.bin", "/C:/other/b4.bin"});
    CHECK(rows_of_kind(run, "gap|") == Strs{"gap|/C:/cloud|dataless"});
    CHECK(found(run) == Strs{"/C:/open/yuzu-fs-control-a.bin", "/C:/yuzu-fs-control-b1.bin", "/C:/other/b3.bin",
                             "/C:/other/b4.bin", "/C:/yuzu-fs-control-c.bin"});
}

TEST_CASE("file_search driver: a multi-name file the byte budget cuts is counted whole by the next slice, never twice",
          "[file_search][file_search_driver][ntfs]") {
    // Two files of 55 names, each name about 46 KB (60 folders of 255 characters, each written as three bytes):
    // one fits a slice's match budget, both do not.
    std::string deep;
    for (int i = 0; i < 60; ++i)
        deep += "/" + std::string(255, '%');
    NtfsRig n;
    Strs want;
    for (std::uint64_t file = 0; file < 2; ++file) {
        const std::string tag = std::to_string(file);
        n.record(0, 100, 20 + file, "/yuzu-fs-control-" + tag + ".bin");
        want.push_back("/C:/yuzu-fs-control-" + tag + ".bin");
        for (int i = 1; i < 55; ++i) {
            const std::string name = deep + "/f" + tag + "-" + std::to_string(i) + ".bin";
            n.link(20 + file, name);
            want.push_back("/C:" + name);
        }
    }
    const Run run = search(n.rig, kCtl, "/C:");
    REQUIRE(run.slices.size() == 2);
    CHECK(row_of(run.slices[0], "search|").starts_with("search|ok|budget_rows|"));
    CHECK(found(Run{{run.slices[0]}}).size() == 55); // the first file, and nothing of the second
    CHECK(found(run) == want);                       // each name once, none missed
    CHECK(count_rows(run, "gap|") == 0);
    CHECK(complete(run));
}

TEST_CASE("file_search driver: a name the byte budget leaves out does not count against its folder",
          "[file_search][file_search_driver][ntfs]") {
    std::string deep;
    for (int i = 0; i < 13; ++i)
        deep += "/" + std::string(205, '%');
    const auto name = [&](int i, std::size_t pad) {
        return deep + "/yuzu-fs-control-" + std::to_string(1000 + i) + std::string(pad, 'x') + ".bin";
    };
    // The bytes of each of the first two names' rows, with `pad` more characters in every name.
    const auto sizes = [&](std::size_t pad) {
        NtfsRig n;
        n.record(0, 100, 20, name(0, pad));
        n.link(20, name(1, pad));
        const Run run = search(n.rig, kCtl, "/C:");
        const Strs match = rows_of_kind(run, "match|");
        const Strs extents = rows_of_kind(run, "extents|");
        REQUIRE(match.size() == 2);
        REQUIRE(extents.size() == 2);
        return std::pair{match[0].size() + extents[0].size() + 2, match[1].size() + extents[1].size() + 2};
    };
    // A size at which one file's names fill a slice's match budget one short of the folder's cap.
    const auto [first, linked] = sizes(0);
    const std::size_t each = (kMatchRowBudget + linked - first) / (kMaxMatchesPerDirectory - 1);
    REQUIRE(each >= linked);
    const std::size_t pad = each - linked;
    NtfsRig n;
    n.record(0, 100, 20, name(0, pad));
    for (int i = 1; i <= static_cast<int>(kMaxMatchesPerDirectory); ++i)
        n.link(20, name(i, pad));
    n.record(0, 100, 21, name(900, pad));
    const Run run = search(n.rig, kCtl, "/C:");
    REQUIRE(run.slices.size() == 2);
    CHECK(found(Run{{run.slices[0]}}).size() == kMaxMatchesPerDirectory - 1);
    CHECK(found(Run{{run.slices[1]}}) == Strs{"/C:" + name(900, pad)});
    for (const std::string& gap : rows_of_kind(run, "gap|"))
        CHECK_FALSE(gap.ends_with("|match_cap"));
}

TEST_CASE("file_search driver: matches past the depth limit on the file records give one depth gap at the boundary",
          "[file_search][file_search_driver][ntfs][depth]") {
    std::string boundary; // the first folder no walk enters
    for (std::size_t level = 0; level <= fsr::kMaxPositionDepth; ++level)
        boundary += "/d";
    NtfsRig n;
    SECTION("a match more than one level past it") { n.record(0, 100, 20, boundary + "/e/f/yuzu-fs-control-1.bin"); }
    SECTION("two matches under it") {
        n.record(0, 100, 20, boundary + "/e/yuzu-fs-control-1.bin");
        n.record(0, 100, 21, boundary + "/g/h/yuzu-fs-control-2.bin");
    }
    const Run run = search(n.rig, kCtl, "/C:");
    CHECK(found(run).empty());
    CHECK(rows_of_kind(run, "gap|") == Strs{"gap|/C:" + boundary + "|depth"});
    CHECK_FALSE(complete(run));
}

TEST_CASE("file_search driver: a cursor is bound to its source, and stands when the choice comes back",
          "[file_search][file_search_driver][ntfs]") {
    NtfsRig n;
    n.controls();
    n.rig.b.limits.max_rows = 1;
    const SliceResult first = checked_slice(make_request(kCtl, "/C:"), n.rig.b);
    REQUIRE_FALSE(first.cursor.empty());
    for (const bool issued_by_records : {true, false}) {
        INFO(issued_by_records);
        const std::string cursor = issued_by_records ? first.cursor : [&] {
            n.use("volume-guid");
            n.rig.fs.add_file("/C:/yuzu-fs-control-4.bin", "x");
            return checked_slice(make_request(kCtl, "/C:"), n.rig.b).cursor;
        }();
        REQUIRE_FALSE(cursor.empty());
        n.use(issued_by_records ? std::string("volume-guid") : std::string(kNtfsEnumSource)); // the other choice
        const int calls = n.rig.runner_calls;
        const SliceResult changed = checked_slice(make_request(kCtl, "/C:", "files", cursor), n.rig.b);
        CHECK(changed.status == Status::failed);
        CHECK(changed.reason == "source_changed"); // retryable: the same mounts, the other source
        CHECK(changed.cursor.empty());
        CHECK(n.rig.runner_calls == calls);
        n.use(issued_by_records ? std::string(kNtfsEnumSource) : std::string("volume-guid"));
        CHECK(checked_slice(make_request(kCtl, "/C:", "files", cursor), n.rig.b).status == Status::ok);
    }
}

TEST_CASE("file_search driver: a source flip together with a changed mount set is mount_table_changed, not source_changed",
          "[file_search][file_search_driver][ntfs]") {
    NtfsRig n;
    n.controls();
    n.rig.b.limits.max_rows = 1;
    const SliceResult first = checked_slice(make_request(kCtl, "/C:"), n.rig.b);
    REQUIRE_FALSE(first.cursor.empty());
    n.use("volume-guid"); // the source flips ...
    n.rig.b.read_mounts = [inner = n.rig.b.read_mounts](const std::string& root) {
        auto table = inner(root);
        if (table && !table->entries.empty())
            table->entries.front().dev_minor += 1; // ... and the volume's identity (its label) changes too
        return table;
    };
    const SliceResult both = checked_slice(make_request(kCtl, "/C:", "files", first.cursor), n.rig.b);
    CHECK(both.status == Status::failed);
    CHECK(both.reason == "mount_table_changed");
}

TEST_CASE("file_search driver: a read that gave no answer three times ends stalled, with no volume recorded as blocked",
          "[file_search][file_search_driver][ntfs]") {
    NtfsRig n;
    n.controls();
    n.page_hook = [](yuzu::agent::win::UsnEnumPage& p, std::uint64_t) {
        p = {};
        p.status = yuzu::agent::BoundedStatus::TimedOut;
    };
    for (int attempt = 1; attempt <= 3; ++attempt) {
        INFO(attempt);
        const SliceResult r = checked_slice(make_request(kCtl, "/C:"), n.rig.b);
        CHECK(r.status == Status::failed);
        CHECK(r.reason == (attempt < 3 ? "no_progress" : "stalled"));
        CHECK(r.cursor.empty());
        CHECK(row_of(r, "volume|") == "volume|/C:|NTFS|partial|stalled|extents=collected|entries=0,source=ntfs_enum");
        CHECK(r.counters.stalled == (attempt < 3 ? 0u : 1u));
        CHECK(r.counters.timed_out == 0);
        CHECK(n.rig.state.abandoned_count() == 0);
    }
    CHECK(n.rig.fs.listed.empty());

    // on a busy device it is no stalled attempt: the same cursor is retried and nothing is counted
    NtfsRig busy;
    busy.page_hook = n.page_hook;
    Load load{[](int) { return load_at(100); }};
    load.attach(busy.rig);
    check_device_busy(checked_slice(make_request(kCtl, "/C:"), busy.rig.b));
}

TEST_CASE("file_search driver: a volume that changes under the NTFS source ends mount_table_changed with no cursor",
          "[file_search][file_search_driver][ntfs]") {
    NtfsRig n;
    n.controls();
    n.page_hook = [](yuzu::agent::win::UsnEnumPage& p, std::uint64_t start) {
        if (start == 100)
            p.volume_serial = NtfsRig::kSerial + 1;
    };
    const SliceResult r = checked_slice(make_request(kCtl, "/C:"), n.rig.b);
    CHECK(r.status == Status::failed);
    CHECK(r.reason == "mount_table_changed");
    CHECK(r.cursor.empty());
    CHECK(found(Run{{r}}) == Strs{kNtfsControls[0], kNtfsControls[1]}); // what the first volume held stands
    CHECK(row_of(r, "volume|").empty()); // the reason is the search row's alone
    CHECK(row_of(r, "coverage|").starts_with("coverage|partial|"));
    CHECK(r.counters.failed == 1);
    CHECK(n.rig.state.abandoned_count() == 0);
}

TEST_CASE("file_search driver: a failed NTFS read ends the search ntfs_read_failed on the volume row and the trailer",
          "[file_search][file_search_driver][ntfs]") {
    NtfsRig n;
    n.controls();
    n.page_hook = [](yuzu::agent::win::UsnEnumPage& p, std::uint64_t start) {
        if (start == 100) {
            p.win_error = 5;
            p.records.clear();
        }
    };
    // a busy device does not turn a failed read into a retry
    Load load{[](int reading) { return load_at(reading == 0 ? 0 : 100); }};
    load.attach(n.rig);
    const SliceResult r = checked_slice(make_request(kCtl, "/C:"), n.rig.b);
    CHECK(r.status == Status::failed);
    CHECK(r.reason == "ntfs_read_failed");
    CHECK(r.cursor.empty());
    CHECK(row_of(r, "search|").starts_with("search|failed|ntfs_read_failed|"));
    CHECK(row_of(r, "volume|") ==
          "volume|/C:|NTFS|partial|ntfs_read_failed|extents=collected|entries=3,source=ntfs_enum");
    CHECK(found(Run{{r}}) == Strs{kNtfsControls[0], kNtfsControls[1]});
    CHECK(row_of(r, "coverage|").starts_with("coverage|partial|"));

    // reads nothing is bound to are a failed search, never an empty complete one
    NtfsRig unbound;
    unbound.rig.b.make_ntfs_ops = nullptr;
    CHECK(checked_slice(make_request(kCtl, "/C:"), unbound.rig.b).reason == "ntfs_read_failed");
}

TEST_CASE("file_search driver: an NTFS match behind a cloud folder the leg refuses is not emitted and counts as that folder's gap",
          "[file_search][file_search_driver][ntfs]") {
    NtfsRig n;
    n.record(0, 100, 20, "/open/yuzu-fs-control-1.bin");
    n.record(0, 100, 21, "/cloud/yuzu-fs-control-2.bin");
    n.record(0, 100, 22, "/cloud/sub/yuzu-fs-control-3.bin");
    n.record(0, 100, 23, "/cloud/sub/yuzu-fs-control-dir.bin", 0x10); // a directory is gated the same way
    n.record(0, 100, 24, "/open/yuzu-fs-control-dir.bin", 0x10);
    // the leg's rule: a hop into /C:/cloud is refused, so nothing at or below it is reached
    n.rig.facts_override = [](const std::string& dir, const DirEntry&) {
        FileFacts f;
        if (under(dir, "/C:/cloud")) {
            f.extents.state = ExtentsState::unsupported;
            f.extents.note = win_rules::kNoteDatalessFolder;
        }
        return f;
    };
    const SliceResult r = checked_slice(make_request(kCtl, "/C:", "both"), n.rig.b);
    CHECK(r.status == Status::ok);
    CHECK(found(Run{{r}}) == Strs{"/C:/open/yuzu-fs-control-1.bin", "/C:/open/yuzu-fs-control-dir.bin"});
    CHECK(rows_of_kind(Run{{r}}, "extents|").size() == 1); // nothing about the refused matches is printed
    CHECK(rows_of_kind(Run{{r}}, "gap|") == Strs{"gap|/C:/cloud|dataless"}); // one gap, the folder the walk would name
    CHECK(row_of(r, "coverage|").starts_with("coverage|partial|"));
    for (const auto& row : r.rows)
        CHECK(row.find("dataless_folder") == std::string::npos);
}

TEST_CASE("file_search driver: an NTFS match deeper than the walk enters is a depth gap, never a match",
          "[file_search][file_search_driver][ntfs]") {
    std::string deep;
    for (std::size_t i = 0; i < fsr::kMaxPositionDepth; ++i)
        deep += "/d";
    NtfsRig n;
    n.record(0, 100, 20, deep + "/yuzu-fs-control-1.bin");   // in the deepest folder the walk enters
    n.record(0, 100, 21, deep + "/e/yuzu-fs-control-2.bin"); // one deeper
    n.record(0, 100, 22, deep + "/e/yuzu-fs-control-3.bin");
    const SliceResult r = checked_slice(make_request(kCtl, "/C:"), n.rig.b);
    CHECK(found(Run{{r}}) == Strs{"/C:" + deep + "/yuzu-fs-control-1.bin"});
    CHECK(rows_of_kind(Run{{r}}, "gap|") == Strs{"gap|/C:" + deep + "/e|depth"});
}

TEST_CASE("file_search driver: an NTFS depth gap names the folder at the boundary, however far below it the match lies",
          "[file_search][file_search_driver][ntfs]") {
    std::string deep;
    for (std::size_t i = 0; i < fsr::kMaxPositionDepth; ++i)
        deep += "/d";
    NtfsRig n;
    n.record(0, 100, 20, deep + "/e/yuzu-fs-control-1.bin");         // one level past the limit: the folder itself
    n.record(0, 100, 21, deep + "/e/f/yuzu-fs-control-2.bin");       // two past it
    n.record(0, 100, 22, deep + "/e/f/g/h/yuzu-fs-control-3.bin");   // four past it
    n.record(0, 100, 23, deep + "/other/x/yuzu-fs-control-4.bin");   // a second boundary folder
    const SliceResult r = checked_slice(make_request(kCtl, "/C:"), n.rig.b);
    CHECK(found(Run{{r}}).empty());
    // one gap per boundary folder, named the way a walk of the volume names it, sorted by the gap list
    CHECK(sorted(rows_of_kind(Run{{r}}, "gap|")) ==
          Strs{"gap|/C:" + deep + "/e|depth", "gap|/C:" + deep + "/other|depth"});
}

TEST_CASE("file_search driver: the NTFS source shares the walk's kinds, pattern and per-directory rules",
          "[file_search][file_search_driver][ntfs]") {
    NtfsRig n;
    for (std::uint64_t i = 0; i < kMaxMatchesPerDirectory + 2; ++i)
        n.record(0, 5000, 100 + i, "/many/yuzu-fs-control-" + std::to_string(i) + ".bin");
    n.record(0, 5000, 4000, "/Users/alex/yuzu-fs-control-u.bin");
    n.record(0, 5000, 4001, "/yuzu-fs-control-folder.bin", 0x10);
    const Run run = search(n.rig, kCtl, "/C:");
    CHECK(found(run).size() == kMaxMatchesPerDirectory + 1); // files only: the folder is no match
    CHECK(rows_of_kind(run, "gap|") == Strs{"gap|/C:/many|match_cap"});
    CHECK(scopes_of(run).at("/C:/Users/alex/yuzu-fs-control-u.bin") == "user");
    CHECK(found(search(n.rig, kCtl, "/C:", "directories")) == Strs{"/C:/yuzu-fs-control-folder.bin"});
}

TEST_CASE("file_search driver: a worker given up on while opening a file's facts starts no header read",
          "[file_search][file_search_driver]") {
    Rig rig;
    rig.fs.add_file("/r/yuzu-fs-control-1.bin", "");
    rig.fs.add_file("/r/yuzu-fs-control-2.bin", "");
    Hang hang;
    rig.facts_hook = [&hang](const std::string&) { hang.hang(); };
    const yuzu::test::ScopeExit let_go{[&hang] { hang.release(); }}; // a failed case must not block on the worker
    rig.b.run_bounded = hang.runner();
    const SliceResult r = checked_slice(make_filtered(kCtl, ">=1"), rig.b);
    CHECK(r.reason == "timed_out");

    hang.release(); // the facts open returns: nobody reads this result, so no header is read for it
    CHECK(rig.facts_calls.size() == 1); // and the walk ends before the next entry
    CHECK(rig.version_calls.empty());
}
