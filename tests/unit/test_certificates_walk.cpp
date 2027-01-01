/**
 * test_certificates_walk.cpp -- the pure plan of the certificates `walk` action
 * (agents/plugins/certificates/src/certificates_walk.hpp): the mount and drive rules, the user-directory rule over
 * entries, unit roots and the Windows profile list, the leg wrappers, the stages, the slot and the busy answers, and
 * the acceptance cases over an in-memory tree. No OS call, no file, no process: the shells that read a mount table or
 * a drive list are proven by the real-host run, and the plan they feed is built here from plain data.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - plan: a refused mount that gets no note, a unit under a user directory that is walked, a pruned entry erased
 *    instead of retyped, a profile list judged after its records are filtered fail [plan], [profiles], [prune].
 *  - cursor: a depth the cursor cannot hold, a discover cursor that opens as a walk cursor fail [cursor].
 *  - stages: a plan built before its stage is reached, a changed unit list that resumes fail [stages], [busy].
 *  - acceptance: a certificate in an unlisted directory, in a 50,001-entry directory, a 3 MiB object, 5,000
 *    certificates across slices, a stop inside a page and a second read fail [acceptance].
 *  - relatives: a disk unit that does not read a file of a relatives extension, that reads one inside a key directory,
 *    or that reads a name with no such extension fails [relatives].
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_walk.hpp"

#include "certificates_governor.hpp"
#include <yuzu/agent/action_slot.hpp>

#include <base64.hpp>

#include "cert_corpus_fixtures.hpp"
#include "certificates_counting_fakes.hpp"
#include "cert_request_fixtures.hpp"
#include "cert_revocation_fixtures.hpp"
#include "cert_ssh_openpgp_fixtures.hpp"
#include "fs_walk_fixture_tree.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace cw = yuzu::certificates_walk;
namespace cg = yuzu::certificates_governor;
namespace cd = yuzu::certificates_discover;
namespace scan = yuzu::certificates_scan;
namespace sc = yuzu::shared::cert;
namespace st = yuzu::shared::sealed_token;
namespace fsr = yuzu::shared::file_search;
namespace fsw = yuzu::shared::fs_walk;
namespace fixture = yuzu::shared::fs_walk::fixture;
namespace corpus = yuzu::test::certcorpus;
namespace rv = yuzu::test::revocation_fixtures;
namespace rq = yuzu::test::certrequest;

using yuzu::test::certcorpus::raw_of;
using yuzu::test::certcorpus::pem_of;

namespace {

st::Key test_key() {
    st::Key k{};
    for (std::size_t i = 0; i < k.size(); ++i)
        k[i] = static_cast<unsigned char>(0x30 + i);
    return k;
}

cd::Request request_of(std::map<std::string, std::string> params = {},
                       std::span<const std::string_view> vocabulary = cw::kWalkSourceKinds) {
    return cd::parse_request(
        [&](std::string_view name) {
            const auto it = params.find(std::string(name));
            return it == params.end() ? std::string{} : it->second;
        },
        vocabulary);
}

// ---- mount tables ----

yuzu::shared::MountEntry mount(std::string point, std::string fstype, std::uint32_t minor, std::string root = "/") {
    yuzu::shared::MountEntry e;
    e.mount_point = std::move(point);
    e.fstype = std::move(fstype);
    e.root = std::move(root);
    e.source = "dev";
    e.dev_major = 8;
    e.dev_minor = minor;
    return e;
}

cw::WalkVolumes volumes_over(std::vector<yuzu::shared::MountEntry> entries, fsr::Os os) {
    yuzu::shared::MountTable table;
    table.entries = std::move(entries);
    return cw::volumes_of(fsr::build_plan(table, "/", os), os);
}

std::vector<std::string> unit_paths(const cw::WalkVolumes& v) {
    std::vector<std::string> out;
    for (const auto& u : v.units)
        out.push_back(u.path);
    return out;
}

const cw::WalkNote* note_named(const cw::WalkVolumes& v, const std::string& id) {
    const auto it = std::ranges::find(v.notes, id, &cw::WalkNote::id);
    return it == v.notes.end() ? nullptr : &*it;
}

// ---- Windows facts ----

std::vector<cw::WinDrive> drives() {
    return {{'C', cw::DriveClass::fixed, "vol-c"}, {'D', cw::DriveClass::fixed, "vol-d"}, {'E', cw::DriveClass::not_fixed},
            {'F', cw::DriveClass::unknown}};
}

cw::ProfileFact profile(std::string sid, std::string path, cw::ProfileRoot root = cw::ProfileRoot::ok) {
    cw::ProfileFact f;
    f.sid = std::move(sid);
    f.path = std::move(path);
    f.root = root;
    return f;
}

cw::ProfileListFacts good_list() {
    cw::ProfileListFacts f;
    f.records = {profile("S-1-5-18", "C:\\WINDOWS\\system32\\config\\systemprofile"),
                 profile("S-1-5-21-1-1000", "C:\\Users\\alice"), profile("S-1-5-21-1-1001", "D:\\Profiles\\bob")};
    return f;
}

bool walks_no_drive(const cw::WalkVolumes& v) {
    return v.units.empty();
}

// ---- an in-memory tree ----

struct Rig {
    fixture::MemTree mem;
    std::map<std::string, std::string> data;
    std::size_t chunk_limit = 1024 * 1024;
    std::size_t reads_from_zero = 0;
    std::vector<std::string> touched; ///< every path a listing, a root check or a read was asked about

    void add(const std::string& path, std::string bytes) {
        mem.add_file(path, "");
        data[path] = std::move(bytes);
    }

    [[nodiscard]] cd::FileLeg leg() {
        cd::FileLeg l;
        l.fs = mem.ops();
        const auto list = l.fs.list;
        l.fs.list = [this, list](const std::string& d, std::size_t cap) {
            touched.push_back(d);
            return list(d, cap);
        };
        const auto page = l.fs.list_page;
        l.fs.list_page = [this, page](const std::string& d, const fsw::ListFloor& floor, std::size_t cap,
                                      const std::function<bool()>& stop) {
            touched.push_back(d);
            auto r = page(d, floor, cap, stop);
            r.dev = 1;
            r.file_id = (std::hash<std::string>{}(d) | 1u);
            return r;
        };
        l.root_state = [this](const std::string& p) {
            touched.push_back(p);
            return fsw::RootState::ok;
        };
        l.read_chunk = [this](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
            touched.push_back(path);
            cd::rd::Chunk c;
            const auto it = data.find(path);
            if (it == data.end()) {
                c.status = cd::rd::ReadStatus::not_found;
                return c;
            }
            if (offset == 0)
                ++reads_from_zero;
            c.status = cd::rd::ReadStatus::ok;
            const std::size_t at = static_cast<std::size_t>(std::min<std::uint64_t>(offset, it->second.size()));
            const std::size_t n = std::min({max_bytes, chunk_limit, it->second.size() - at});
            c.bytes = yuzu::shared::SecretBytes(std::string_view(it->second.substr(at, n)));
            c.eof = n < max_bytes;
            c.stamp.size = it->second.size();
            c.stamp.mtime_s = 1;
            return c;
        };
        return l;
    }
};

std::string leaf_pem() {
    return pem_of(raw_of(corpus::kRsaLeafHex));
}

std::string as_string(const corpus::Bytes& b) {
    return std::string(b.begin(), b.end());
}

/// A certificate whose subject is `name` and whose one extension holds `padding` bytes.
std::string synthetic(const std::string& name, std::size_t padding = 0) {
    const corpus::Bytes cn =
        corpus::tlv(0x30, corpus::cat({corpus::oid_of({0x55, 0x04, 0x03}), corpus::tlv(0x0C, corpus::Bytes(name.begin(), name.end()))}));
    corpus::Bytes ext;
    if (padding != 0)
        ext = corpus::tlv(0x30, corpus::cat({corpus::oid_of({0x55, 0x1D, 0x63}), corpus::tlv(0x04, corpus::Bytes(padding, 0x5A))}));
    return as_string(corpus::synthetic_cert(ext, cn));
}

// ---- answers ----

struct Answer {
    std::vector<std::string> rows;
    cd::SliceResult result;
    [[nodiscard]] std::string cursor() const {
        for (const auto& r : rows)
            if (r.starts_with("cursor|"))
                return r.substr(7);
        return {};
    }
    [[nodiscard]] std::string trailer() const { return rows.empty() ? std::string{} : rows.back(); }
    [[nodiscard]] std::size_t count(std::string_view kind) const {
        return static_cast<std::size_t>(std::ranges::count_if(rows, [&](const auto& r) { return r.starts_with(std::string(kind) + "|"); }));
    }
};

std::vector<std::string> columns(const std::string& row) {
    std::vector<std::string> out(1);
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size()) {
            out.back() += row.substr(i, 2);
            ++i;
        } else if (row[i] == '|') {
            out.emplace_back();
        } else {
            out.back() += row[i];
        }
    }
    return out;
}

std::vector<std::string> coverage_ids(const Answer& a) {
    std::vector<std::string> ids;
    for (const auto& r : a.rows)
        if (r.starts_with("coverage|"))
            ids.push_back(columns(r)[1]);
    return ids;
}

sc::ObjectRecord real_decode(sc::Kind kind, std::span<const unsigned char> der, std::optional<std::int64_t> as_of,
                             sc::Budget& budget) {
    return yuzu::certificates_ssh_openpgp::decode_object(kind, der, as_of, budget);
}

cd::SliceEnv walk_env(const cd::Request& req, std::vector<cd::Stage> stages, std::function<bool()> stop = {},
                      std::size_t slice_bytes = sc::kSliceBytes, std::size_t tail = sc::kTailReserve) {
    cd::SliceEnv e;
    e.request = &req;
    e.key.value = test_key();
    e.decode = real_decode;
    e.stages = std::move(stages);
    e.cursor = cw::kWalkCursor;
    e.stop = std::move(stop);
    e.slice_bytes = slice_bytes;
    e.tail_reserve = tail;
    return e;
}

Answer run(cd::SliceEnv env, const cd::Request& req) {
    Answer a;
    env.request = &req;
    a.result = cd::run_slice(env, [&](std::string_view row) { a.rows.emplace_back(row); });
    return a;
}

cw::PlanFn no_sources() {
    return [] { return std::vector<cd::Source>{}; };
}

/// A walk over `rig` with one unit rooted at `root`: no discover or scan sources.
std::vector<cd::Stage> stages_over(Rig& rig, const std::string& root, const cw::WalkCtx& ctx, cw::VolumesFn volumes = {}) {
    if (!volumes)
        volumes = [root] {
            cw::WalkVolumes v;
            v.units.push_back({root, root, {}});
            return v;
        };
    return cw::walk_stages(ctx, no_sources(), no_sources(), std::move(volumes),
                           [&rig](const cw::WalkUnit&, const std::function<bool()>& stop) {
                               cd::FileLeg l = rig.leg();
                               l.stop = stop;
                               return l;
                           });
}

/// Every slice of one walk, run to its end. `before_slice` runs before each slice.
std::vector<Answer> run_walk(Rig& rig, const std::string& root, const cd::Request& base, std::function<bool()> stop = {},
                             std::size_t slice_bytes = sc::kSliceBytes, std::size_t tail = sc::kTailReserve,
                             const std::function<void()>& before_slice = {}, std::map<std::string, std::string> params = {}) {
    std::vector<Answer> out;
    std::string cursor;
    for (int guard = 0; guard < 600; ++guard) {
        if (before_slice)
            before_slice();
        auto p = params;
        if (!cursor.empty())
            p["cursor"] = cursor;
        const cd::Request req = request_of(p);
        cw::WalkCtx ctx;
        ctx.platform.stop = stop;
        out.push_back(run(walk_env(req, stages_over(rig, root, ctx), stop, slice_bytes, tail), req));
        cursor = out.back().cursor();
        if (cursor.empty())
            break;
    }
    (void)base;
    return out;
}

std::size_t rows_of_kind(const std::vector<Answer>& answers, std::string_view kind) {
    std::size_t n = 0;
    for (const auto& a : answers)
        n += a.count(kind);
    return n;
}

} // namespace

TEST_CASE("walk held leg: slices that share one leg finish a directory whose pass outlasts a slice, a leg rebuilt per "
          "slice gives it up",
          "[certificates_walk][kept]") {
    // /r/big is a pass of 25 names; the action's stop is true once a slice has read ten, as the governor's deadline is.
    // The directory leg keeps a cut pass for the next slice only when the same leg serves the next slice (the plugin's
    // held leg); a leg built per slice starts the pass over, so each slice is a stall and the third gives the directory up.
    const auto walk = [](bool held) {
        Rig rig;
        for (int i = 0; i < 25; ++i) {
            char name[16];
            std::snprintf(name, sizeof name, "/r/big/f%02d.pem", i);
            rig.add(name, leaf_pem());
        }
        std::size_t read_in_slice = 0;
        bool listing = false; // the stop is true only while the directory is being read, not while its files are
        const auto stop = [&read_in_slice, &listing] { return listing && read_in_slice >= 10; };
        fsw::KeptPassSlot<std::size_t> kept; // lives across the slices of this walk: the held leg's slot
        std::optional<fsw::HeldPages> kept_pages; // and the set a finished pass leaves for the pages after the first
        std::vector<Answer> answers;
        std::string cursor;
        for (int slice = 0; slice < 8; ++slice) {
            read_in_slice = 0;
            fsw::KeptPassSlot<std::size_t> own; // the slot of a leg built for this slice alone
            std::optional<fsw::HeldPages> own_pages;
            fsw::KeptPassSlot<std::size_t>& slot = held ? kept : own;
            std::optional<fsw::HeldPages>& pages = held ? kept_pages : own_pages;
            const cd::Request req = request_of(cursor.empty() ? std::map<std::string, std::string>{}
                                                              : std::map<std::string, std::string>{{"cursor", cursor}});
            cw::WalkCtx ctx;
            ctx.platform.stop = stop;
            const cw::VolumesFn volumes = [] {
                cw::WalkVolumes v;
                v.units.push_back({"/r", "/r", {}});
                return v;
            };
            auto stages = cw::walk_stages(
                ctx, no_sources(), no_sources(), volumes,
                [&](const cw::WalkUnit&, const std::function<bool()>& s) {
                    cd::FileLeg leg = rig.leg();
                    const auto inner = leg.fs.list_page;
                    leg.fs.list_page = [&, inner](const std::string& dir, const fsw::ListFloor& floor, std::size_t cap,
                                                  const std::function<bool()>& page_stop) {
                        if (dir != "/r/big")
                            return inner(dir, floor, cap, page_stop);
                        fsw::ListResult opened;
                        opened.dev = 1;
                        opened.file_id = 2;
                        if (pages && pages->serves(dir, opened, floor, cap)) { // a later page of a finished pass
                            fsw::ListResult served = pages->set.page(floor, cap);
                            served.dev = 1;
                            served.file_id = 2;
                            return served;
                        }
                        auto pass = slot.take(dir, opened, floor);
                        if (!pass)
                            pass.emplace(fsw::KeptPass<std::size_t>{dir, 1, 2, 0, floor, fsw::PageSet(floor), 0});
                        const auto& names = rig.mem.dirs.at(dir);
                        listing = true;
                        for (; pass->state < names.size(); ++pass->state) {
                            ++read_in_slice;
                            pass->set.add(names[pass->state]);
                            if (page_stop && page_stop()) {
                                ++pass->state;
                                listing = false;
                                slot.keep(std::move(*pass));
                                return fsw::interrupted_page();
                            }
                        }
                        listing = false;
                        pass->set.seal();
                        fsw::ListResult page = pass->set.page(floor, cap);
                        page.dev = 1;
                        page.file_id = 2;
                        pages.emplace(fsw::HeldPages{dir, 1, 2, 0, std::move(pass->set)});
                        return page;
                    };
                    leg.stop = s;
                    return leg;
                });
            answers.push_back(run(walk_env(req, std::move(stages), stop), req));
            cursor = answers.back().cursor();
            if (cursor.empty())
                break;
        }
        return answers;
    };
    const auto walk_state = [](const std::vector<Answer>& answers) {
        for (const auto& row : answers.back().rows)
            if (row.starts_with("coverage|walk:/r|"))
                return columns(row)[3] + "/" + columns(row)[4];
        return std::string{"no coverage row"};
    };

    const auto held = walk(true);
    CHECK(held.size() == 3); // cut after ten, cut after twenty, finished with the last five
    CHECK(walk_state(held) == "complete/-");
    CHECK(rows_of_kind(held, "cert") >= 1);

    const auto rebuilt = walk(false);
    CHECK(walk_state(rebuilt) == "partial/no_progress"); // every slice began again: the third gave the directory up
}

TEST_CASE("walk held leg: a leg dropped between two slices gives the same rows as one kept, because the walk resumes from the "
          "cursor alone",
          "[certificates_walk][kept]") {
    const auto walk = [](bool keep) {
        Rig rig;
        for (int i = 0; i < 6; ++i)
            rig.add("/r/f" + std::to_string(i) + ".pem", leaf_pem());
        std::size_t read_before = 0;
        const auto stop = [&] { return rig.reads_from_zero - read_before >= 2; }; // two files a slice
        std::optional<cd::FileLeg> held;
        std::vector<std::vector<std::string>> slices;
        std::string cursor;
        for (int slice = 0; slice < 10; ++slice) {
            read_before = rig.reads_from_zero;
            const cd::Request req = request_of(cursor.empty() ? std::map<std::string, std::string>{}
                                                              : std::map<std::string, std::string>{{"cursor", cursor}});
            cw::WalkCtx ctx;
            ctx.platform.stop = stop;
            auto stages = cw::walk_stages(ctx, no_sources(), no_sources(),
                                          [] {
                                              cw::WalkVolumes v;
                                              v.units.push_back({"/r", "/r", {}});
                                              return v;
                                          },
                                          [&](const cw::WalkUnit&, const std::function<bool()>& unit_stop) {
                                              if (!keep || !held)
                                                  held = rig.leg(); // the dropped leg is built anew for the slice
                                              cd::FileLeg l = *held;
                                              l.stop = unit_stop;
                                              return l;
                                          });
            const Answer a = run(walk_env(req, std::move(stages), stop), req);
            slices.push_back(a.rows);
            cursor = a.cursor();
            if (cursor.empty())
                break;
        }
        return slices;
    };
    const auto kept = walk(true);
    const auto dropped = walk(false);
    CHECK(kept.size() >= 3); // several slices: the leg was dropped or kept between them
    CHECK(kept == dropped);
}

// ---- vocabulary ----

TEST_CASE("walk kinds: the walk's vocabulary is discover's seven, file and disk; the other actions refuse disk",
          "[certificates_walk][kinds]") {
    std::vector<std::string_view> expected(cd::kSourceKinds.begin(), cd::kSourceKinds.end());
    expected.insert(expected.end(), cd::kScanSourceKinds.begin(), cd::kScanSourceKinds.end());
    expected.push_back("disk");
    CHECK(std::ranges::equal(cw::kWalkSourceKinds, expected));
    // spelled out, so the two lists cannot both drift: firmware is discover's last kind and comes before file and disk
    constexpr std::array<std::string_view, 9> kNine = {"machine", "user", "service", "policy", "enterprise",
                                                       "trust",   "firmware", "file", "disk"};
    CHECK(std::ranges::equal(cw::kWalkSourceKinds, kNine));

    CHECK(request_of({{"source_kinds", "disk"}}).error.empty());
    CHECK(request_of({{"source_kinds", "machine,file,disk"}}).error.empty());
    CHECK(request_of({{"source_kinds", "firmware"}}).error.empty());
    CHECK(request_of({{"source_kinds", "firmware,file,disk"}}).error.empty());
    CHECK(request_of({{"source_kinds", "firmware"}}, cd::kSourceKinds).error.empty()); // discover reads it too
    CHECK(request_of({{"source_kinds", "dsik"}}).error == "bad_source_kinds"); // a typo is never an empty answer
    CHECK(request_of({{"source_kinds", "disk"}}, cd::kSourceKinds).error == "bad_source_kinds");
    CHECK(request_of({{"source_kinds", "disk"}}, cd::kScanSourceKinds).error == "bad_source_kinds");
    CHECK(request_of({{"source_kinds", "firmware"}}, cd::kScanSourceKinds).error == "bad_source_kinds"); // scan has only file
}

// ---- the plan of the disks ----

TEST_CASE("walk plan: every reason a plan refuses a mount is one note, its token is the plan's and is a known reason",
          "[certificates_walk][plan]") {
    const auto v = volumes_over({mount("/", "ext4", 1), mount("/mnt/nas", "nfs", 2), mount("/mnt/nas/sub", "ext4", 5),
                                 mount("/tmp", "ext4", 3, "/systemd-private-a/tmp"), mount("/proc", "proc", 4),
                                 mount("/mnt/twin", "ext4", 1)},
                                fsr::Os::linux_os);
    CHECK(unit_paths(v) == std::vector<std::string>{"/"});
    const std::map<std::string, fsr::Reason> expected = {
        {"walk:/mnt/nas", fsr::Reason::network_mount},          {"walk:/mnt/nas/sub", fsr::Reason::behind_network_mount},
        {"walk:/tmp", fsr::Reason::private_namespace},          {"walk:/proc", fsr::Reason::fstype_not_allowed},
        {"walk:/mnt/twin", fsr::Reason::duplicate_mount}};
    for (const auto& [id, reason] : expected) {
        INFO(id);
        const auto* note = note_named(v, id);
        REQUIRE(note != nullptr);
        CHECK(note->status.state == cd::CoverageState::not_attempted);
        CHECK(note->status.reason.view() == fsr::to_token(reason));
        CHECK(cd::known_reason(note->status.reason.view()));
    }
    // the macOS data volume is a firmlink of the system volume: partial, not refused outright
    const auto mac = volumes_over({mount("/", "apfs", 1), mount("/System/Volumes/Data", "apfs", 2)}, fsr::Os::macos);
    const auto* data = note_named(mac, "walk:/System/Volumes/Data");
    REQUIRE(data != nullptr);
    CHECK(data->status.state == cd::CoverageState::partial);
    CHECK(data->status.reason.view() == "firmlinks_only");
    CHECK(cd::known_reason("firmlinks_only"));
    // every mount reason is in the closed table
    for (const char* token : {"network_mount", "private_namespace", "fstype_not_allowed", "firmlinks_only",
                              "behind_network_mount", "duplicate_mount", "reparse_point_not_read", "volume_unidentified"})
        CHECK(cd::known_reason(token));
}

TEST_CASE("walk plan: the overlay root of a container is walked, one over a network mount or one that cannot be judged is a note",
          "[certificates_walk][plan][overlay]") {
    const auto overlay_root = [](const std::string& options) {
        auto root = mount("/", "overlay", 9);
        root.super_options = options;
        return root;
    };
    const auto local = volumes_over({overlay_root("rw,lowerdir=/var/lib/c/l/A:/var/lib/c/l/B,upperdir=/var/lib/c/u,workdir=/var/lib/c/w"),
                                     mount("/proc", "proc", 4)},
                                    fsr::Os::linux_os);
    CHECK(unit_paths(local) == std::vector<std::string>{"/"});
    CHECK(local.units[0].prune == std::vector<std::string>{"/proc"});
    REQUIRE(note_named(local, "walk:/proc") != nullptr);

    const auto over_nfs = volumes_over({overlay_root("rw,lowerdir=/mnt/nfs/l,upperdir=/u,workdir=/w"), mount("/mnt/nfs", "nfs4", 5)},
                                       fsr::Os::linux_os);
    CHECK(unit_paths(over_nfs).empty());
    const auto* net = note_named(over_nfs, "walk:/");
    REQUIRE(net != nullptr);
    CHECK(net->status.state == cd::CoverageState::not_attempted);
    CHECK(net->status.reason.view() == "network_mount");

    const auto unjudged = volumes_over({overlay_root("rw")}, fsr::Os::linux_os);
    CHECK(unit_paths(unjudged).empty());
    const auto* why = note_named(unjudged, "walk:/");
    REQUIRE(why != nullptr);
    CHECK(why->status.reason.view() == "fstype_not_allowed");
}

TEST_CASE("walk plan: a mount below a network-backed overlay that is not the root is a note, not a walked volume",
          "[certificates_walk][plan][overlay]") {
    auto merged = mount("/o", "overlay", 9);
    merged.super_options = "rw,lowerdir=/mnt/nfs/l,upperdir=/u,workdir=/w";
    const auto v = volumes_over({mount("/", "ext4", 1), mount("/mnt/nfs", "nfs4", 5), merged, mount("/o/disk", "ext4", 2)},
                                fsr::Os::linux_os);
    CHECK(unit_paths(v) == std::vector<std::string>{"/"});
    const auto* why = note_named(v, "walk:/o/disk");
    REQUIRE(why != nullptr);
    CHECK(why->status.reason.view() == "behind_network_mount");
}

TEST_CASE("walk plan: a Linux /home is its own unit and is not pruned from itself; its mount point is pruned from /",
          "[certificates_walk][plan]") {
    const auto v = volumes_over({mount("/", "ext4", 1), mount("/home", "ext4", 2)}, fsr::Os::linux_os);
    REQUIRE(v.units.size() == 2);
    CHECK(v.units[0].path == "/");
    CHECK(v.units[0].prune == std::vector<std::string>{"/home"});
    CHECK(v.units[1].path == "/home");
    CHECK(v.units[1].walk_root == "/home");
    CHECK(v.units[1].prune.empty());
    CHECK(note_named(v, "walk:user_directories") == nullptr); // Linux homes are read
    CHECK_FALSE(cw::in_user_dir("/home/alice", v));
}

TEST_CASE("walk plan: a Linux bind mount of one file is no unit and is not pruned from the unit that holds it",
          "[certificates_walk][plan]") {
    // a container's /etc/hosts and a CA bundle mounted into it: the mount point is a file
    yuzu::shared::MountTable table;
    table.entries = {mount("/", "ext4", 1), mount("/etc/hosts", "ext4", 2, "/var/lib/c/hosts"),
                     mount("/etc/ssl/certs/ca.crt", "ext4", 2, "/srv/ca.crt"), mount("/data", "ext4", 3),
                     mount("/proc/x", "tmpfs", 4)};
    std::vector<std::string> asked;
    const auto is_file = [&asked](const std::string& point) {
        asked.push_back(point);
        return point == "/etc/hosts" || point == "/etc/ssl/certs/ca.crt" || point == "/proc/x";
    };
    const auto v = cw::volumes_of_table(table, fsr::Os::linux_os, is_file);
    CHECK(unit_paths(v) == std::vector<std::string>{"/", "/data"});
    // the files are left to the walk of /, which reads them; a mount of a type the plan refuses stays pruned and named
    CHECK(v.units[0].prune == std::vector<std::string>{"/data", "/proc/x"});
    CHECK(note_named(v, "walk:/etc/hosts") == nullptr);
    CHECK(note_named(v, "walk:/proc/x") != nullptr);
    CHECK(std::ranges::find(asked, "/proc/x") == asked.end()); // only a mount of a local type is asked about
    // the controls: no predicate keeps every mount as the table lists it, and macOS asks none
    CHECK(unit_paths(cw::volumes_of_table(table, fsr::Os::linux_os)) ==
          std::vector<std::string>{"/", "/data", "/etc/hosts", "/etc/ssl/certs/ca.crt"});
    asked.clear();
    (void)cw::volumes_of_table(table, fsr::Os::macos, is_file);
    CHECK(asked.empty()); // a file mount is a Linux case: macOS asks nothing
    // a table that was not read is still the one failed note, with nothing asked
    asked.clear();
    CHECK(note_named(cw::volumes_of_table(std::nullopt, fsr::Os::linux_os, is_file), "walk:mounts") != nullptr);
    CHECK(asked.empty());
}

TEST_CASE("walk plan: the file-mount question is asked only of a mount the plan walks", "[certificates_walk][plan]") {
    std::vector<std::string> asked;
    const auto answers = [&asked](bool file_below_root) {
        return [&asked, file_below_root](const std::string& point) {
            asked.push_back(point);
            return file_below_root && point != "/";
        };
    };
    // a local mount below an nfs mount, and one below an overlay whose layer is on it: refused, and never asked about
    yuzu::shared::MountTable behind;
    auto overlay = mount("/o", "overlay", 5);
    overlay.super_options = "rw,lowerdir=/mnt/nfs/lower,upperdir=/u,workdir=/w";
    behind.entries = {mount("/", "ext4", 1), mount("/mnt/nfs", "nfs4", 2), mount("/mnt/nfs/disk", "ext4", 3), overlay,
                      mount("/o/disk", "ext4", 4)};
    const auto v = cw::volumes_of_table(behind, fsr::Os::linux_os, answers(false));
    CHECK(asked == std::vector<std::string>{"/"});
    for (const char* id : {"walk:/mnt/nfs/disk", "walk:/o/disk"}) {
        CAPTURE(id);
        const auto* why = note_named(v, id);
        REQUIRE(why != nullptr);
        CHECK(why->status.reason.view() == "behind_network_mount");
    }
    // one file bound at two mount points is a unit at neither: the second is asked once it is the one that would be walked
    yuzu::shared::MountTable twice;
    twice.entries = {mount("/", "ext4", 1), mount("/etc/a", "ext4", 2, "/srv/ca.crt"),
                     mount("/etc/b", "ext4", 2, "/srv/ca.crt")};
    asked.clear();
    const auto w = cw::volumes_of_table(twice, fsr::Os::linux_os, answers(true));
    CHECK(unit_paths(w) == std::vector<std::string>{"/"});
    CHECK(note_named(w, "walk:/etc/a") == nullptr);
    CHECK(note_named(w, "walk:/etc/b") == nullptr);
    CHECK(asked == std::vector<std::string>{"/", "/etc/a", "/etc/b"});
}

TEST_CASE("walk plan: a planning the stop ended is one walk_budget note and no unit", "[certificates_walk][plan]") {
    yuzu::shared::MountTable table;
    table.entries = {mount("/", "ext4", 1), mount("/data", "ext4", 2)};
    const auto v = cw::volumes_of_table(table, fsr::Os::linux_os, {}, [] { return true; });
    CHECK(v.units.empty());
    const auto* note = note_named(v, "walk:mounts");
    REQUIRE(note != nullptr);
    CHECK(note->status.state == cd::CoverageState::partial);
    CHECK(note->status.reason.view() == "walk_budget");
    // the control: a stop that is never set plans the table
    CHECK(unit_paths(cw::volumes_of_table(table, fsr::Os::linux_os, {}, [] { return false; })) ==
          std::vector<std::string>{"/", "/data"});
}

TEST_CASE("walk plan: a stop between two file-mount probes ends the planning", "[certificates_walk][plan]") {
    yuzu::shared::MountTable table;
    table.entries = {mount("/", "ext4", 1), mount("/data", "ext4", 2), mount("/srv", "ext4", 3)};
    bool up = false; // the slice's deadline
    std::vector<std::string> asked;
    const auto v = cw::volumes_of_table(
        table, fsr::Os::linux_os,
        [&](const std::string& point) {
            asked.push_back(point);
            up = true; // it passes during this probe
            return false;
        },
        [&up] { return up; });
    CHECK(asked == std::vector<std::string>{"/"});
    CHECK(v.units.empty());
    const auto* note = note_named(v, "walk:mounts");
    REQUIRE(note != nullptr);
    CHECK(note->status.state == cd::CoverageState::partial);
    CHECK(note->status.reason.view() == "walk_budget");
    CHECK(v.unanswered == "deadline_exceeded");
}

TEST_CASE("walk plan: one step budget covers every rebuild of a walk", "[certificates_walk][plan]") {
    yuzu::shared::MountTable table;
    table.entries = {mount("/", "overlay", 1), mount("/etc/hosts", "ext4", 2)};
    table.entries[0].super_options = "rw,lowerdir=/l,upperdir=/u,workdir=/w";
    const auto is_file = [](const std::string& point) { return point == "/etc/hosts"; };
    yuzu::shared::OverlayJudgeBudget spare;
    REQUIRE(fsr::build_plan(table, "/", fsr::Os::linux_os, spare).valid);
    const std::uint64_t one = yuzu::shared::kMaxOverlayJudgeSteps - spare.steps_left;
    REQUIRE(one > 0);
    // one plan's steps are enough for one plan, and not for the rebuild the file mount asks for
    CHECK(unit_paths(cw::volumes_of_table(table, fsr::Os::linux_os, {}, {}, one)).size() == 2);
    const auto refused = cw::volumes_of_table(table, fsr::Os::linux_os, is_file, {}, one);
    CHECK(refused.units.empty());
    const auto* note = note_named(refused, "walk:mounts");
    REQUIRE(note != nullptr);
    CHECK(note->status.reason.view() == "walk_budget");
    CHECK(unit_paths(cw::volumes_of_table(table, fsr::Os::linux_os, is_file, {}, 2 * one)) ==
          std::vector<std::string>{"/"});
}

namespace {

/// A Linux table of two disks, `/` and `/data`.
yuzu::shared::MountTable two_disks() {
    yuzu::shared::MountTable t;
    t.entries = {mount("/", "ext4", 1), mount("/data", "ext4", 2)};
    return t;
}

/// One slice of the walk's own stages (no discover or scan source). `volumes` is this slice's read of the disks, and
/// `stop` the one stop the driver and that read share.
Answer disk_slice(Rig& rig, cw::VolumesFn volumes, const std::function<bool()>& stop, const std::string& cursor = {}) {
    const cd::Request req = request_of(cursor.empty() ? std::map<std::string, std::string>{}
                                                      : std::map<std::string, std::string>{{"cursor", cursor}});
    cw::WalkCtx ctx;
    ctx.platform.stop = stop;
    auto stages = cw::walk_stages(ctx, no_sources(), no_sources(), std::move(volumes),
                                  [&rig](const cw::WalkUnit&, const std::function<bool()>& unit_stop) {
                                      cd::FileLeg l = rig.leg();
                                      l.stop = unit_stop;
                                      return l;
                                  });
    return run(walk_env(req, std::move(stages), stop), req);
}

/// The coverage rows of an answer as `id state reason`.
std::vector<std::string> coverage_of(const Answer& a) {
    std::vector<std::string> out;
    for (const auto& r : a.rows)
        if (r.starts_with("coverage|"))
            out.push_back(columns(r)[1] + " " + columns(r)[3] + " " + columns(r)[4]);
    return out;
}

} // namespace

TEST_CASE("walk plan: a slice parked before the disks names why a plan it could not make walks none",
          "[certificates_walk][plan][stages]") {
    Rig rig;
    bool up = false; // the slice's deadline
    const std::function<bool()> stop = [&up] { return up; };
    // the deadline passes right after the first slice planned, so it parks before the disks with their plan unread
    const Answer first = disk_slice(
        rig,
        [&up] {
            auto v = cw::volumes_of_table(two_disks(), fsr::Os::linux_os);
            up = true;
            return v;
        },
        stop);
    REQUIRE_FALSE(first.cursor().empty());
    REQUIRE(coverage_of(first).empty());

    const cw::VolumesFn failed = [] { return cw::volumes_of_table(std::nullopt, fsr::Os::linux_os); };
    const cw::VolumesFn malformed = [] {
        auto t = two_disks();
        t.malformed = 1;
        return cw::volumes_of_table(t, fsr::Os::linux_os);
    };
    const cw::VolumesFn stopped = [&up, &stop] { // the deadline passes while this slice plans
        up = true;
        return cw::volumes_of_table(two_disks(), fsr::Os::linux_os, {}, stop);
    };
    const cw::VolumesFn over_budget = [] { // judging the overlay at `/` needs more steps than none
        auto t = two_disks();
        t.entries[0] = mount("/", "overlay", 1);
        t.entries[0].super_options = "rw,lowerdir=/l,upperdir=/u,workdir=/w";
        return cw::volumes_of_table(t, fsr::Os::linux_os, {}, {}, 0);
    };
    for (const auto& [read, row] : {std::pair{failed, "walk:disks inaccessible read_failed"},
                                    std::pair{malformed, "walk:disks inaccessible read_failed"},
                                    std::pair{stopped, "walk:disks inaccessible deadline_exceeded"},
                                    std::pair{over_budget, "walk:disks partial walk_budget"}}) {
        CAPTURE(row);
        up = false;
        const Answer a = disk_slice(rig, read, stop, first.cursor());
        CHECK(coverage_of(a) == std::vector<std::string>{row});
        CHECK(a.cursor().empty());
        CHECK(a.trailer().find("coverage=partial") != std::string::npos);
        CHECK(rig.touched.empty());
    }
}

TEST_CASE("walk plan: a resumed disk slice whose plan the deadline ended asks again, and an unread table is named",
          "[certificates_walk][plan][stages]") {
    Rig rig;
    for (const char* name : {"/r/a/1.cer", "/r/a/2.cer", "/r/a/3.cer", "/r/b/4.cer"})
        rig.add(name, synthetic(name));
    const cw::VolumesFn healthy = [] {
        cw::WalkVolumes v;
        v.units.push_back({"/r/a", "/r/a", {}});
        v.units.push_back({"/r/b", "/r/b", {}});
        return v;
    };
    const Answer first = disk_slice(rig, healthy, [&rig] { return rig.reads_from_zero >= 1; });
    REQUIRE_FALSE(first.cursor().empty());
    REQUIRE(coverage_of(first) == std::vector<std::string>{"walk:/r/a continuing -"});

    bool up = false;
    const std::function<bool()> stop = [&up] { return up; };
    const std::size_t read_before = rig.reads_from_zero;
    const Answer cut = disk_slice(
        rig,
        [&up, &stop] {
            up = true;
            return cw::volumes_of_table(two_disks(), fsr::Os::linux_os, {}, stop);
        },
        stop, first.cursor());
    CHECK(cut.trailer().find("|busy|deadline_exceeded|") != std::string::npos);
    CHECK(cut.cursor() == first.cursor());
    CHECK(coverage_of(cut).empty());
    CHECK(rig.reads_from_zero == read_before);

    // a read that failed is an answer: the disk the cursor stood in is gone from it, and the disks are named
    const Answer failed = disk_slice(
        rig, [] { return cw::volumes_of_table(std::nullopt, fsr::Os::linux_os); }, [] { return false; }, first.cursor());
    CHECK(coverage_of(failed) == std::vector<std::string>{"walk:/r/a partial plan_changed",
                                                          "walk:disks inaccessible read_failed"});
    CHECK(failed.cursor().empty());

    const Answer next = disk_slice(rig, healthy, [] { return false; }, cut.cursor());
    CHECK(coverage_ids(next) == std::vector<std::string>{"walk:/r/a", "walk:/r/b"});
    // the rest of the disk the cursor stood in, and the disk after it: every certificate, once
    CHECK(first.count("cert") + next.count("cert") == 4);
    CHECK(next.cursor().empty());
    CHECK(next.trailer().find("coverage=complete") != std::string::npos);
}

TEST_CASE("walk plan: a share spelling the plan gives no row of its own is still a note", "[certificates_walk][plan]") {
    // A local volume listed under the Data volume, and a share listed root-relative inside it: the volume's walk
    // leaves out the share's other spelling, and this walk's leg names nothing there.
    const auto v = volumes_over({mount("/", "apfs", 1), mount("/System/Volumes/Data/mnt", "apfs", 2),
                                 mount("/mnt/x", "nfs4", 3)},
                                fsr::Os::macos);
    const std::string other = "/System/Volumes/Data/mnt/x";
    CHECK(unit_paths(v) == std::vector<std::string>{"/", "/System/Volumes/Data/mnt"});
    CHECK(std::ranges::count(v.units[1].prune, other) == 1);
    const auto* note = note_named(v, "walk:" + other);
    REQUIRE(note != nullptr);
    CHECK(note->status.state == cd::CoverageState::not_attempted);
    CHECK(note->status.reason.view() == "network_mount");
}

TEST_CASE("walk plan: re-spelled share notes past the volume cap are counted, not named", "[certificates_walk][plan]") {
    // 40 shares, each with its own note and a re-spelled entry in the volume under the Data volume.
    std::vector<yuzu::shared::MountEntry> entries{mount("/", "apfs", 1), mount("/System/Volumes/Data/mnt", "apfs", 2)};
    for (std::uint32_t i = 0; i < 40; ++i)
        entries.push_back(mount("/mnt/x" + std::to_string(i), "nfs4", 3 + i));
    const auto v = volumes_over(std::move(entries), fsr::Os::macos);
    const auto* cut = note_named(v, "walk:volumes");
    REQUIRE(cut != nullptr);
    CHECK(cut->status.state == cd::CoverageState::partial);
    CHECK(cut->status.reason.view() == "walk_budget");
    // units and mount notes make the cap; the other two notes are the cut and the user directories
    CHECK(v.units.size() + v.notes.size() - 2 == fsr::kMaxVolumes);
}

TEST_CASE("walk plan: on macOS the data volume is pruned from /, user directories are left and Shared is read",
          "[certificates_walk][plan]") {
    const auto v = volumes_over({mount("/", "apfs", 1), mount("/System/Volumes/Data", "apfs", 2)}, fsr::Os::macos);
    CHECK(unit_paths(v) == std::vector<std::string>{"/"});
    CHECK(v.units[0].prune == std::vector<std::string>{"/System/Volumes/Data"});
    const auto* users = note_named(v, "walk:user_directories");
    REQUIRE(users != nullptr);
    CHECK(users->status.state == cd::CoverageState::not_attempted);
    CHECK(users->status.reason.view() == "user_dir_unmeasured");
    CHECK(cw::user_dir_pruned("/Users", "alice", v));
    CHECK(cw::user_dir_pruned("/private/var", "root", v));
    CHECK_FALSE(cw::user_dir_pruned("/Users", "Shared", v));
    CHECK_FALSE(cw::user_dir_pruned("/Applications", "Safari.app", v));
}

TEST_CASE("walk plan: on macOS a mount the system made under the Data volume is pruned as the walk of / meets it",
          "[certificates_walk][plan]") {
    // autofs's /home is listed as /System/Volumes/Data/home and reached from / through its firmlink as /home
    const auto v = volumes_over({mount("/", "apfs", 1), mount("/System/Volumes/Data", "apfs", 2),
                                 mount("/System/Volumes/Data/home", "autofs", 3), mount("/System/Volumes/Data/Volumes/x", "autofs", 4),
                                 mount("/Volumes/Ext", "msdos", 5)},
                                fsr::Os::macos);
    REQUIRE(unit_paths(v) == std::vector<std::string>{"/"});
    CHECK(v.units[0].prune == std::vector<std::string>{"/System/Volumes/Data", "/Volumes/Ext", "/Volumes/x", "/home"});
    // the control: the same table on Linux keeps the spelling it lists, which is no Data spelling there
    const auto linux_v = volumes_over({mount("/", "ext4", 1), mount("/System/Volumes/Data/home", "ext4", 2)}, fsr::Os::linux_os);
    CHECK(linux_v.units[0].prune == std::vector<std::string>{"/System/Volumes/Data/home"});
    // a walk that starts on the Data volume builds the Data spelling, which it keeps; so does a duplicate fold to one entry
    fsr::Unit data;
    data.walk_root = "/System/Volumes/Data";
    data.prune = {"/System/Volumes/Data/Volumes/x", "/System/Volumes/Data/home"}; // byte order, as the plan leaves it
    CHECK(cw::walked_prune(data, fsr::Os::macos) == data.prune);
    fsr::Unit system;
    system.walk_root = "/";
    system.prune = {"/home", "/System/Volumes/Data", "/System/Volumes/Data/home", "/System/volumes/data/Volumes/x"};
    CHECK(cw::walked_prune(system, fsr::Os::macos) ==
          std::vector<std::string>{"/System/Volumes/Data", "/Volumes/x", "/home"});
}

TEST_CASE("walk plan: a unit carries the network spellings below its root, which the leg takes as folded mounts",
          "[certificates_walk][plan]") {
    // a share listed as /Volumes/NAS is the unit's own network list, in the spellings the plan gives it (the Data volume's too)
    const auto v = volumes_over({mount("/", "apfs", 1), mount("/System/Volumes/Data", "apfs", 2),
                                 mount("/Volumes/NAS", "smbfs", 3), mount("/Volumes/Ext", "msdos", 4)},
                                fsr::Os::macos);
    REQUIRE(unit_paths(v) == std::vector<std::string>{"/"});
    REQUIRE_FALSE(v.units[0].network.empty());
    CHECK(std::ranges::find(v.units[0].network, "/Volumes/NAS") != v.units[0].network.end());
    CHECK(std::ranges::find(v.units[0].prune, "/Volumes/NAS") != v.units[0].prune.end()); // the share is pruned in the same spelling
    CHECK(std::ranges::none_of(v.units[0].network, [](const std::string& n) { return n.ends_with("Ext"); })); // a local mount is no share
    // the control: a table with no network mount gives a unit with an empty list
    const auto local = volumes_over({mount("/", "ext4", 1), mount("/data", "ext4", 2)}, fsr::Os::linux_os);
    REQUIRE(unit_paths(local) == std::vector<std::string>{"/", "/data"});
    for (const auto& unit : local.units)
        CHECK(unit.network.empty());
}

TEST_CASE("walk plan: every tree of a macOS disk container is a disk source of its own, in the plan's order",
          "[certificates_walk][plan]") {
    // the system snapshot and a sibling volume of one container, an external disk, and a snapshot elsewhere
    auto disk = [](std::string point, std::uint32_t minor, std::string source) {
        auto e = mount(std::move(point), "apfs", minor);
        e.source = std::move(source);
        return e;
    };
    const auto v = volumes_over({disk("/", 1, "/dev/disk3s1s1"), disk("/System/Volumes/VM", 2, "/dev/disk3s6"),
                                 disk("/Volumes/Ext", 3, "/dev/disk4s2"),
                                 disk("/Volumes/snap", 4, "snap@/dev/disk4s2")},
                                fsr::Os::macos);
    CHECK(unit_paths(v) == std::vector<std::string>{"/", "/System/Volumes/VM", "/Volumes/Ext"});
    CHECK(v.units[0].prune ==
          std::vector<std::string>{"/System/Volumes/VM", "/Volumes/Ext", "/Volumes/snap"}); // every mount below is pruned
    const auto* snap = note_named(v, "walk:/Volumes/snap"); // a snapshot is a not-attempted note, never a source
    REQUIRE(snap != nullptr);
    CHECK(snap->status.state == cd::CoverageState::not_attempted);
    CHECK(snap->status.reason.view() == "snapshot");
    CHECK(cd::known_reason(snap->status.reason.view()));
    CHECK(cd::known_reason("snapshot"));
}

TEST_CASE("walk plan: D10a holds for a unit root the plan schedules on its own (a volume mounted in a user directory)",
          "[certificates_walk][plan]") {
    const std::vector<yuzu::shared::MountEntry> controls = {mount("/", "apfs", 1), mount("/Users/Shared/vol", "apfs", 20),
                                                            mount("/Volumes/Ext", "apfs", 21),
                                                            mount("/Volumes/Ext/Users/Shared/vol", "apfs", 22)};
    auto with_user_volumes = controls;
    with_user_volumes.push_back(mount("/Users/alice", "apfs", 10));
    with_user_volumes.push_back(mount("/Users/alice/Documents", "apfs", 11));
    with_user_volumes.push_back(mount("/System/Volumes/Data/Users/bob/ext", "apfs", 12));
    with_user_volumes.push_back(mount("/private/var/root/vol", "apfs", 13));
    with_user_volumes.push_back(mount("/Users/alice/nas", "nfs", 14)); // a network mount in a user directory
    // a home on a mounted volume is a user directory too: its own mounts are neither a unit nor a note
    with_user_volumes.push_back(mount("/Volumes/Ext/Users/alice", "apfs", 15));
    with_user_volumes.push_back(mount("/Volumes/Ext/Users/alice/Documents", "apfs", 16));
    with_user_volumes.push_back(mount("/Volumes/Ext/private/var/root/vol", "apfs", 17));
    with_user_volumes.push_back(mount("/Volumes/Ext/Users/alice/nas", "nfs", 18));
    const auto base = volumes_over(controls, fsr::Os::macos);
    const auto v = volumes_over(with_user_volumes, fsr::Os::macos);
    // none of them is a unit or has a note of its own: the plan the walk builds is the same with and without them
    CHECK(unit_paths(v) == unit_paths(base));
    CHECK(unit_paths(v) == std::vector<std::string>{"/", "/Users/Shared/vol", "/Volumes/Ext", "/Volumes/Ext/Users/Shared/vol"});
    std::vector<std::string> ids, base_ids;
    for (const auto& n : v.notes)
        ids.push_back(n.id);
    for (const auto& n : base.notes)
        base_ids.push_back(n.id);
    CHECK(ids == base_ids);
    CHECK(ids == std::vector<std::string>{"walk:user_directories"});
    // and the hash of the stage's sources is the same
    cw::WalkCtx ctx;
    const auto hash_of = [&](const cw::WalkVolumes& vol) {
        auto stages = cw::walk_stages(ctx, no_sources(), no_sources(), [vol] { return vol; },
                                      [](const cw::WalkUnit&, const std::function<bool()>&) { return cd::FileLeg{}; });
        const auto plan = stages[3].make_plan();
        return cd::detail::done_digest(plan, plan.size());
    };
    CHECK(hash_of(v) == hash_of(base));
    // on Linux a volume at /home/alice is an ordinary unit
    const auto linux_home = volumes_over({mount("/", "ext4", 1), mount("/home/alice", "ext4", 2)}, fsr::Os::linux_os);
    CHECK(unit_paths(linux_home) == std::vector<std::string>{"/", "/home/alice"});
}

TEST_CASE("walk plan: on macOS a home below a mounted volume is a user directory, the volume and its Shared are not",
          "[certificates_walk][plan]") {
    const auto v = volumes_over({mount("/", "apfs", 1)}, fsr::Os::macos);
    for (const char* user : {"/Volumes/Ext/Users/alice", "/Volumes/Ext/Users/alice/Documents", "/Volumes/Ext/private/var/root",
                             "/Volumes/Ext/System/Volumes/Data/Users/bob", "/Volumes/My Disk/Users/carol/x"}) {
        INFO(user);
        CHECK(cw::in_user_dir(user, v));
    }
    CHECK(cw::user_dir_pruned("/Volumes/Ext/Users", "alice", v));
    for (const char* read : {"/Volumes", "/Volumes/Ext", "/Volumes/Ext/Users", "/Volumes/Ext/Users/Shared",
                             "/Volumes/Ext/Users/Shared/vol", "/Volumes/Ext/Applications", "/Volumes//Users/alice",
                             "/Volumes/Ext/Volumes/Ext/x"}) {
        INFO(read);
        CHECK_FALSE(cw::in_user_dir(read, v));
    }
    CHECK_FALSE(cw::user_dir_pruned("/Volumes/Ext/Users", "Shared", v));
    // the rule is the macOS rule only: on Linux the same spelling is an ordinary path, and a home kept elsewhere is read
    const auto lin = volumes_over({mount("/", "ext4", 1)}, fsr::Os::linux_os);
    CHECK_FALSE(cw::in_user_dir("/Volumes/Ext/Users/alice", lin));
    CHECK_FALSE(cw::in_user_dir("/Volumes/Ext/home/alice", v));
    CHECK(cw::without_volume("/Volumes/Ext/Users/alice") == "/Users/alice");
    CHECK(cw::without_volume("/Volumes/Ext") == "/Volumes/Ext");
    CHECK(cw::without_volume("/Users/alice") == "/Users/alice");
}

TEST_CASE("walk plan: more than kMaxVolumes mounts, and a mount point of 241 bytes, give one partial|walk_budget note",
          "[certificates_walk][plan]") {
    std::vector<yuzu::shared::MountEntry> many = {mount("/", "ext4", 1)};
    for (std::uint32_t i = 0; i < 70; ++i) {
        char point[16];
        std::snprintf(point, sizeof point, "/m%02u", i);
        many.push_back(mount(point, "ext4", 100 + i));
    }
    const auto capped = volumes_over(many, fsr::Os::linux_os);
    CHECK(capped.units.size() == fsr::kMaxVolumes);
    const auto* dropped = note_named(capped, "walk:volumes");
    REQUIRE(dropped != nullptr);
    CHECK(dropped->status.state == cd::CoverageState::partial);
    CHECK(dropped->status.reason.view() == "walk_budget");

    const std::string at_bound = "/" + std::string(239, 'a'); // 240 bytes
    const std::string over = "/" + std::string(240, 'b');     // 241 bytes
    const auto edge = volumes_over({mount("/", "ext4", 1), mount(at_bound, "ext4", 2), mount(over, "ext4", 3)}, fsr::Os::linux_os);
    CHECK(unit_paths(edge) == std::vector<std::string>{"/", at_bound});
    CHECK(note_named(edge, "walk:volumes") != nullptr);
    const auto fine = volumes_over({mount("/", "ext4", 1), mount(at_bound, "ext4", 2)}, fsr::Os::linux_os);
    CHECK(note_named(fine, "walk:volumes") == nullptr); // the control: 240 bytes alone is no note
}

TEST_CASE("walk plan: a mount-table read plans only when it was read in full and every line of it parsed",
          "[certificates_walk][plan]") {
    const auto good = [] {
        yuzu::shared::MountTable t;
        t.entries = {mount("/", "ext4", 1), mount("/data", "ext4", 2)};
        return t;
    };
    for (const fsr::Os os : {fsr::Os::linux_os, fsr::Os::macos}) {
        // no table: the read failed or passed a bound
        const auto none = cw::volumes_of_table(std::nullopt, os);
        CHECK(none.units.empty());
        CHECK(note_named(none, "walk:mounts") != nullptr);
        // a table with one line that yielded no entry: no volume is walked, and the one failed note says why
        auto cut = good();
        cut.malformed = 1;
        const auto refused = cw::volumes_of_table(cut, os);
        CHECK(refused.units.empty());
        const auto* note = note_named(refused, "walk:mounts");
        REQUIRE(note != nullptr);
        CHECK(note->status.state == cd::CoverageState::inaccessible);
        CHECK(note->status.reason.view() == "read_failed");
        // the control: the same table with every line parsed is a plan
        const auto planned = cw::volumes_of_table(good(), os);
        CHECK(note_named(planned, "walk:mounts") == nullptr);
        CHECK(unit_paths(planned) == std::vector<std::string>{"/", "/data"});
    }
}

TEST_CASE("walk plan: no mount table, or a table that describes no root, is one failed note and no unit; a false view says so",
          "[certificates_walk][plan]") {
    const auto none = cw::volumes_of(std::nullopt, fsr::Os::linux_os);
    CHECK(none.units.empty());
    REQUIRE(none.notes.size() == 1);
    CHECK(none.notes[0].id == "walk:mounts");
    CHECK(none.notes[0].status.state == cd::CoverageState::inaccessible);
    CHECK(none.notes[0].status.reason.view() == "read_failed");
    const auto rootless = volumes_over({mount("/data", "ext4", 1)}, fsr::Os::linux_os);
    CHECK(rootless.units.empty());
    CHECK(note_named(rootless, "walk:mounts") != nullptr);

    for (const bool view_ok : {false, true}) {
        cw::WalkCtx ctx;
        ctx.view_ok = view_ok;
        auto stages = cw::walk_stages(ctx, no_sources(), no_sources(),
                                      [] {
                                          cw::WalkVolumes v;
                                          v.units.push_back({"/", "/", {}});
                                          return v;
                                      },
                                      [](const cw::WalkUnit&, const std::function<bool()>&) { return cd::FileLeg{}; });
        const auto sources = stages[3].make_plan();
        REQUIRE(sources.size() == 1);
        CHECK(sources[0].id == (view_ok ? "walk:/" : "walk:disks")); // the control: a good view gives the unit
        CHECK(sources[0].kind == "disk");
    }
}

TEST_CASE("walk plan: a mount point with a pipe, a newline and a control byte is one coverage row with an escaped id",
          "[certificates_walk][plan]") {
    const std::string odd = "walk:/mnt/a|b\nc\x01" "d";
    const auto req = request_of();
    cd::SliceEnv env = walk_env(req, {{[&] { return std::vector<cd::Source>{cw::note_source({odd, {cd::CoverageState::not_attempted, "network_mount"}})}; }, false}});
    const Answer a = run(env, req);
    REQUIRE(a.count("coverage") == 1);
    for (const auto& row : a.rows) {
        for (const char c : row)
            CHECK(static_cast<unsigned char>(c) >= 0x20); // no raw newline or control byte in any row
        if (row.starts_with("coverage|"))
            CHECK(columns(row).size() == 6); // the pipe in the id did not add a column
    }
}

// ---- Windows: the drives and the profile list ----

TEST_CASE("walk windows: a fixed drive is a unit, a drive that is not fixed or unknown is a note, and a good list gives units",
          "[certificates_walk][plan][profiles]") {
    const auto v = cw::windows_volumes(drives(), good_list());
    CHECK(unit_paths(v) == std::vector<std::string>{"C:/", "D:/"});
    CHECK(v.units[0].walk_root == "C:/");
    const auto* e = note_named(v, "walk:E:/");
    REQUIRE(e != nullptr);
    CHECK(e->status.state == cd::CoverageState::not_attempted);
    CHECK(e->status.reason.view() == "fstype_not_allowed");
    const auto* f = note_named(v, "walk:F:/");
    REQUIRE(f != nullptr);
    CHECK(f->status.state == cd::CoverageState::inaccessible);
    CHECK(f->status.reason.view() == "read_failed");
    CHECK(note_named(v, "walk:user_directories") != nullptr);
    CHECK(v.user_roots == std::vector<std::string>{"/C:/Users/alice", "/D:/Profiles/bob"});
}

TEST_CASE("walk windows: the profile list is judged whole before any record is dropped, and a list that cannot be read walks no drive",
          "[certificates_walk][profiles]") {
    const auto failed = [&](const std::string& why, auto edit) {
        INFO(why);
        auto facts = good_list();
        edit(facts);
        const auto v = cw::windows_volumes(drives(), facts);
        CHECK(walks_no_drive(v));
        const auto* n = note_named(v, "walk:profiles");
        REQUIRE(n != nullptr);
        CHECK(n->status.state == cd::CoverageState::inaccessible);
        CHECK(n->status.reason.view() == "read_failed");
    };
    failed("the key did not open", [](cw::ProfileListFacts& f) { f.root_rc = 5; });
    failed("the walk ended on another code", [](cw::ProfileListFacts& f) { f.last_rc = 5; });
    failed("the cap's probe failed", [](cw::ProfileListFacts& f) {
        f.at_cap = true;
        f.last_rc = cw::kErrorSuccess;
        f.probe_rc = 5;
    });
    failed("a SID key or a path read failed", [](cw::ProfileListFacts& f) { f.record_failures = 1; });
    failed("a relocated profile's path could not be read", [](cw::ProfileListFacts& f) {
        f.records.push_back(profile("S-1-5-21-1-1002", ""));
        f.records.back().unreadable = true;
    });
    failed("a service SID's record is marked unreadable", [](cw::ProfileListFacts& f) { f.records[0].unreadable = true; });
    failed("a path with no drive-absolute label", [](cw::ProfileListFacts& f) {
        f.records.push_back(profile("S-1-5-21-1-1003", "\\\\server\\share\\carol"));
    });
    failed("a profile directory whose root state is unknown", [](cw::ProfileListFacts& f) {
        f.records[1].root = cw::ProfileRoot::unknown;
    });
    // the control: the same list, read whole, gives units
    CHECK_FALSE(walks_no_drive(cw::windows_volumes(drives(), good_list())));
}

TEST_CASE("walk windows: the volume behind a drive letter is the one whose mount points hold the letter's root",
          "[certificates_walk][windows][volumes]") {
    const std::string a = R"(\\?\Volume{aaaaaaaa-0000-0000-0000-000000000001}\)";
    const std::string b = R"(\\?\Volume{bbbbbbbb-0000-0000-0000-000000000002}\)";
    const std::vector<scan::VolumeMounts> listed = {
        {a, {R"(C:\)", R"(E:\)"}},                // one volume with two letters
        {b, {R"(D:\)", R"(C:\Mounts\data\)"}},    // a folder mount is not the root of a letter
        {R"(\\?\Volume{cccccccc-0000-0000-0000-000000000003}\)", {}},
    };
    CHECK(scan::volume_of_letter('C', listed) == a);
    CHECK(scan::volume_of_letter('E', listed) == a);
    CHECK(scan::volume_of_letter('D', listed) == b);
    CHECK(scan::volume_of_letter('c', listed) == a); // either case of the letter
    CHECK(scan::volume_of_letter('F', listed).empty()); // no volume names it
    CHECK(scan::volume_of_letter('C', {}).empty());
    // a mount point that is not a letter's root never names one
    const std::vector<scan::VolumeMounts> odd = {{a, {R"(C:)", R"(C:\x)", R"(\\server\share\)", ""}}};
    CHECK(scan::volume_of_letter('C', odd).empty());
    // two volumes that both claim a letter name neither for it; one volume that lists it twice still names itself
    const std::vector<scan::VolumeMounts> twice = {{a, {R"(C:\)", R"(C:\)"}}};
    CHECK(scan::volume_of_letter('C', twice) == a);
    const std::vector<scan::VolumeMounts> rival = {{a, {R"(C:\)"}}, {b, {R"(C:\)"}}};
    CHECK(scan::volume_of_letter('C', rival).empty());
}

TEST_CASE("walk windows: an unanswered ProfileList read walks no drive, and the disk stage carries its cause",
          "[certificates_walk][profiles]") {
    auto facts = good_list();
    facts.cause = "call_in_progress";
    const auto v = cw::windows_volumes(drives(), facts);
    CHECK(walks_no_drive(v));
    cw::WalkCtx ctx;
    ctx.view_ok = true;
    auto stages = cw::walk_stages(ctx, no_sources(), no_sources(), [v] { return v; },
                                  [](const cw::WalkUnit&, const std::function<bool()>&) { return cd::FileLeg{}; });
    const std::vector<cd::Source> disk = stages[3].make_plan();
    REQUIRE(disk.size() == 1);
    CHECK(disk[0].id == "walk:disks");
    CHECK(disk[0].unanswered == "call_in_progress"); // a resumed disk stage answers busy with it, not bad_cursor
    // the control: a list that answered, and failed, carries no cause
    auto failed = good_list();
    failed.root_rc = 5;
    CHECK(cw::windows_volumes(drives(), failed).unanswered.empty());
}

TEST_CASE("walk windows: a volume whose listing did not answer walks no drive and the disk stage carries the cause",
          "[certificates_walk][volumes]") {
    const auto v = cw::windows_volumes(drives(), good_list(), "deadline_exceeded");
    CHECK(walks_no_drive(v));
    CHECK(v.unanswered == "deadline_exceeded");
    const auto* note = note_named(v, "walk:profiles");
    REQUIRE(note != nullptr);
    CHECK(note->status.state == cd::CoverageState::inaccessible);
    CHECK(note->status.reason.view() == "deadline_exceeded");
    // a listing that did not end whole is a failed read, with no bounded cause to resume on
    const auto failed = cw::windows_volumes(drives(), good_list(), "read_failed");
    CHECK(walks_no_drive(failed));
    CHECK(note_named(failed, "walk:profiles")->status.reason.view() == "read_failed");
    // the control: the same facts with the listing answered walk both drives
    CHECK(unit_paths(cw::windows_volumes(drives(), good_list())) == std::vector<std::string>{"C:/", "D:/"});
    // the profile list's own cause stays the one the disk stage carries
    auto both = good_list();
    both.cause = "call_in_progress";
    CHECK(cw::windows_volumes(drives(), both, "deadline_exceeded").unanswered == "call_in_progress");
}

TEST_CASE("walk windows: a fixed drive no volume names is not walked, and its siblings are", "[certificates_walk][volumes]") {
    std::vector<cw::WinDrive> unnamed = drives();
    unnamed[1].volume.clear(); // D: no listed volume holds its root
    cw::ProfileListFacts plain;
    plain.records = {profile("S-1-5-21-1-1000", "C:\\Users\\alice")};
    const auto v = cw::windows_volumes(unnamed, plain);
    CHECK(unit_paths(v) == std::vector<std::string>{"C:/"});
    const auto* note = note_named(v, "walk:D:/");
    REQUIRE(note != nullptr);
    CHECK(note->status.state == cd::CoverageState::not_attempted);
    CHECK(note->status.reason.view() == "volume_unidentified");
    CHECK(note_named(cw::windows_volumes(drives(), plain), "walk:D:/") == nullptr); // the control: named, walked
    // a profile on that letter cannot be placed under any unit: the list is failed and no drive is walked
    const auto elsewhere = cw::windows_volumes(unnamed, good_list());
    CHECK(walks_no_drive(elsewhere));
    const auto* profiles = note_named(elsewhere, "walk:profiles");
    REQUIRE(profiles != nullptr);
    CHECK(profiles->status.state == cd::CoverageState::inaccessible);
}

TEST_CASE("walk windows: a volume reached by two letters is one unit at its first letter, and a profile is pruned under it",
          "[certificates_walk][volumes]") {
    std::vector<cw::WinDrive> two = drives();
    two[1].volume = "vol-c"; // D: is a second letter of the volume C: names
    cw::ProfileListFacts list;
    list.records = {profile("S-1-5-21-1-1000", "D:\\Profiles\\bob"), profile("S-1-5-21-1-1001", "c:\\Users\\alice")};
    const auto v = cw::windows_volumes(two, list);
    CHECK(unit_paths(v) == std::vector<std::string>{"C:/"}); // not walked twice
    const auto* dup = note_named(v, "walk:D:/");
    REQUIRE(dup != nullptr);
    CHECK(dup->status.state == cd::CoverageState::not_attempted);
    CHECK(dup->status.reason.view() == "duplicate_mount");
    // the profile directory reached through the other letter is spelled onto the unit letter
    CHECK(v.user_roots == std::vector<std::string>{"/C:/Profiles/bob", "/C:/Users/alice"});
    CHECK(cw::in_user_dir("C:/Profiles/bob", v.os, v.user_roots));
    CHECK(cw::in_user_dir("C:/Profiles/bob/Documents", v.os, v.user_roots));
    CHECK_FALSE(cw::in_user_dir("C:/Profiles", v.os, v.user_roots));
    // the control: two volumes, two units, and each profile stays on its own unit
    const auto apart = cw::windows_volumes(drives(), list);
    CHECK(unit_paths(apart) == std::vector<std::string>{"C:/", "D:/"});
    CHECK(apart.user_roots == std::vector<std::string>{"/D:/Profiles/bob", "/C:/Users/alice"});
    // three letters of one volume: one unit, at the first
    std::vector<cw::WinDrive> three = {{'C', cw::DriveClass::fixed, "vol-x"}, {'D', cw::DriveClass::fixed, "vol-x"},
                                       {'E', cw::DriveClass::fixed, "vol-x"}};
    CHECK(unit_paths(cw::windows_volumes(three, cw::ProfileListFacts{})) == std::vector<std::string>{"C:/"});
    CHECK(scan::unit_letter_of(three, three[2]) == 'C');
    CHECK(scan::unit_letter_of(two, two[2]) == '\0'); // not a fixed drive
    CHECK(scan::unit_letter_of(two, cw::WinDrive{'Z', cw::DriveClass::fixed, ""}) == '\0'); // no volume named
}

TEST_CASE("walk windows: a profile path that is not the walker's spelling (an empty, dot or dot-dot component) walks no drive",
          "[certificates_walk][profiles]") {
    // the controls: the plain path, with or without a trailing separator, is the walker's own label
    CHECK(cw::profile_label("C:\\Users\\alice") == "/C:/Users/alice");
    CHECK(cw::profile_label("C:\\Users\\alice\\") == "/C:/Users/alice");
    CHECK(cw::profile_label("d:/Profiles/bob") == "/d:/Profiles/bob");
    for (const char* spelling : {"C:\\Users\\\\alice", "C:\\\\Users\\alice", "C://Users/alice", "C:\\Users\\.\\alice",
                                 "C:\\Users\\alice\\.", "C:\\Users\\..\\Users\\alice", "C:\\Users\\alice\\.."}) {
        INFO(spelling);
        CHECK_FALSE(cw::profile_label(spelling).has_value());
        auto facts = good_list();
        facts.records[1].path = spelling;
        const auto v = cw::windows_volumes(drives(), facts);
        CHECK(walks_no_drive(v)); // the profile is neither walked nor left unnamed: the plan is failed
        const auto* n = note_named(v, "walk:profiles");
        REQUIRE(n != nullptr);
        CHECK(n->status.state == cd::CoverageState::inaccessible);
        CHECK(n->status.reason.view() == "read_failed");
        CHECK(v.user_roots.empty());
    }
    // a record on a drive no unit reaches is still judged: the list is judged whole
    auto elsewhere = good_list();
    elsewhere.records.push_back(profile("S-1-5-21-1-1007", "Z:\\Users\\\\grace"));
    CHECK(walks_no_drive(cw::windows_volumes(drives(), elsewhere)));
    // the control: the plain path with a trailing separator is one label and the drive is walked
    auto plain = good_list();
    plain.records[1].path = "C:\\Users\\alice\\";
    const auto p = cw::windows_volumes(drives(), plain);
    CHECK_FALSE(walks_no_drive(p));
    CHECK(p.user_roots == std::vector<std::string>{"/C:/Users/alice", "/D:/Profiles/bob"});
}

TEST_CASE("walk windows: a truncated list walks no drive and exactly the cap with a probe that found the end is fine",
          "[certificates_walk][profiles]") {
    auto cut = good_list();
    cut.at_cap = true;
    cut.truncated = true;
    cut.last_rc = cw::kErrorSuccess;
    cut.probe_rc = cw::kErrorSuccess;
    const auto v = cw::windows_volumes(drives(), cut);
    CHECK(walks_no_drive(v));
    const auto* n = note_named(v, "walk:profiles");
    REQUIRE(n != nullptr);
    CHECK(n->status.state == cd::CoverageState::partial);
    CHECK(n->status.reason.view() == "walk_budget");
    auto whole = good_list();
    whole.at_cap = true;
    whole.last_rc = cw::kErrorSuccess;
    whole.probe_rc = cw::kErrorNoMoreItems;
    CHECK_FALSE(walks_no_drive(cw::windows_volumes(drives(), whole)));
}

TEST_CASE("walk windows: a linked profile directory stops the disk stage, an absent one stays a user directory, one on another drive is dropped",
          "[certificates_walk][profiles]") {
    auto linked = good_list();
    linked.records[1].root = cw::ProfileRoot::link;
    const auto v = cw::windows_volumes(drives(), linked);
    CHECK(walks_no_drive(v));
    const auto* n = note_named(v, "walk:profiles");
    REQUIRE(n != nullptr);
    CHECK(n->status.state == cd::CoverageState::not_attempted);
    CHECK(n->status.reason.view() == "root_is_link");

    auto absent = good_list();
    absent.records[1].root = cw::ProfileRoot::absent;
    const auto a = cw::windows_volumes(drives(), absent);
    CHECK_FALSE(walks_no_drive(a));
    CHECK(a.user_roots == std::vector<std::string>{"/C:/Users/alice", "/D:/Profiles/bob"}); // the list names it: a directory made there is the user's

    // a profile on a drive that is not fixed is dropped, whatever its root state; the control keeps the drive's units
    auto elsewhere = good_list();
    elsewhere.records.push_back(profile("S-1-5-21-1-1004", "E:\\Users\\dave", cw::ProfileRoot::unknown));
    elsewhere.records.push_back(profile("S-1-5-21-1-1005", "Z:\\Users\\grace", cw::ProfileRoot::link));
    CHECK_FALSE(walks_no_drive(cw::windows_volumes(drives(), elsewhere)));

    // a `.bak` entry is a root; the three service SIDs are not
    auto bak = good_list();
    bak.records.push_back(profile("S-1-5-21-1-1006.bak", "D:\\Profiles\\frank"));
    bak.records.push_back(profile("S-1-5-19", "D:\\Profiles\\service"));
    bak.records.push_back(profile("S-1-5-20", "D:\\Profiles\\network"));
    const auto b = cw::windows_volumes(drives(), bak);
    CHECK(std::ranges::find(b.user_roots, "/D:/Profiles/frank") != b.user_roots.end());
    CHECK(std::ranges::find(b.user_roots, "/D:/Profiles/service") == b.user_roots.end());
    CHECK(std::ranges::find(b.user_roots, "/D:/Profiles/network") == b.user_roots.end());
}

TEST_CASE("walk windows: a drive list with no drive is one failed read and no unit, never a walk of nothing",
          "[certificates_walk][plan]") {
    const auto v = cw::windows_volumes(std::span<const cw::WinDrive>{}, good_list());
    CHECK(v.units.empty());
    const auto* disks = note_named(v, "walk:disks");
    REQUIRE(disks != nullptr);
    CHECK(disks->status.state == cd::CoverageState::inaccessible);
    CHECK(disks->status.reason.view() == "read_failed");
    CHECK(note_named(cw::windows_volumes(drives(), good_list()), "walk:disks") == nullptr); // the control
}

TEST_CASE("walk windows: a drive list that did not answer is one walk:disks row, written by the disk stage with the cause (G8-10)",
          "[certificates_walk][plan]") {
    const auto v = cw::windows_volumes(std::span<const cw::WinDrive>{}, good_list(), "deadline_exceeded");
    CHECK(note_named(v, "walk:disks") == nullptr); // the note stage leaves it to the disk stage
    cw::WalkCtx ctx;
    ctx.view_ok = true;
    auto stages = cw::walk_stages(ctx, no_sources(), no_sources(), [v] { return v; },
                                  [](const cw::WalkUnit&, const std::function<bool()>&) { return cd::FileLeg{}; });
    std::size_t disks_rows = 0;
    for (std::size_t sg : {2u, 3u})
        for (const cd::Source& src : stages[sg].make_plan())
            disks_rows += src.id == "walk:disks";
    CHECK(disks_rows == 1);
    CHECK(stages[3].make_plan()[0].unanswered == "deadline_exceeded");
}

TEST_CASE("walk windows: profile directories are pruned in either letter case, a sibling that only starts with one is not",
          "[certificates_walk][plan]") {
    const auto v = cw::windows_volumes(drives(), good_list());
    CHECK(cw::user_dir_pruned("C:/Users", "alice", v));
    CHECK(cw::user_dir_pruned("c:/users", "ALICE", v));
    CHECK(cw::user_dir_pruned("D:/Profiles", "bob", v)); // a relocated profile root
    CHECK(cw::user_dir_pruned("d:/profiles", "BOB", v));
    CHECK(cw::user_dir_pruned("D:/Profiles/bob", "Documents", v)); // and anything below it
    for (const char* shared : {"Public", "Default", "Default User", "All Users"})
        CHECK_FALSE(cw::user_dir_pruned("C:/Users", shared, v));
    CHECK_FALSE(cw::user_dir_pruned("D:/Profiles", "bobby", v));
    CHECK_FALSE(cw::user_dir_pruned("C:/", "Users", v));
    CHECK_FALSE(cw::user_dir_pruned("C:/Windows", "System32", v));
}

// ---- the leg wrappers ----

TEST_CASE("walk prune: a pruned entry is retyped, never erased, and the page keeps its length, last name and truncated flag",
          "[certificates_walk][prune]") {
    cw::WalkVolumes v;
    v.os = fsr::Os::macos;
    const auto shared = std::make_shared<const cw::WalkVolumes>(v);
    fsw::ListResult page;
    page.truncated = true;
    page.dev = 1;
    page.file_id = 9;
    page.entries = {{"a-mount", fsw::DirEntry::Type::network_mount}, {"alice", fsw::DirEntry::Type::dir},
                    {"Shared", fsw::DirEntry::Type::dir},            {"gap", fsw::DirEntry::Type::dir},
                    {"z-mount", fsw::DirEntry::Type::network_mount}};
    page.entries[3].gap = fsr::GapCause::permission_denied;
    cd::FileLeg leg;
    leg.fs.list_page = [&](const std::string&, const fsw::ListFloor&, std::size_t, const std::function<bool()>&) { return page; };
    leg.fs.list = [&](const std::string&, std::size_t) { return page; };
    const auto wrapped = cw::pruned(leg, shared);
    for (const bool paged : {true, false}) {
        const auto r = paged ? wrapped.fs.list_page("/Users", {}, 10, {}) : wrapped.fs.list("/Users", 10);
        REQUIRE(r.entries.size() == 5); // nothing erased
        CHECK(r.truncated);
        CHECK(r.entries.back().name == "z-mount");
        CHECK(r.entries[0].type == fsw::DirEntry::Type::other);
        CHECK(r.entries[1].type == fsw::DirEntry::Type::other); // /Users/alice
        CHECK(r.entries[2].type == fsw::DirEntry::Type::dir);   // /Users/Shared is read
        CHECK(r.entries[3].type == fsw::DirEntry::Type::dir);   // an entry with a gap of its own keeps it
        CHECK(r.entries[3].gap.has_value());
        CHECK(r.entries[4].type == fsw::DirEntry::Type::other);
        CHECK(r.dev == 1);
        CHECK(r.file_id == 9);
    }
}

TEST_CASE("walk prune: the stop the walker hands to list_page reaches the inner leg through pruned and paced",
          "[certificates_walk][prune][pace]") {
    // ADR-3010 D8: a stop cuts a page part-way. The wrappers a unit's leg wears (pruned, then paced) hand the walker's
    // stop to the shell's list_page unchanged, and its interrupted page back unchanged.
    bool asked = false;
    bool answer = false;
    cd::FileLeg leg;
    leg.fs.list_page = [&](const std::string&, const fsw::ListFloor&, std::size_t, const std::function<bool()>& stop) {
        asked = true;
        answer = stop && stop();
        return answer ? fsw::interrupted_page() : fsw::ListResult{};
    };
    int paces = 0;
    const auto wrapped = cd::paced(cw::pruned(leg, std::make_shared<const cw::WalkVolumes>()), [&paces] { ++paces; }, {});
    const auto cut = wrapped.fs.list_page("/r", {}, 10, [] { return true; });
    CHECK(asked);
    CHECK(answer);
    CHECK(cut.cause == fsw::ListError::interrupted);
    CHECK(paces == 1);
    // the control: a stop that is not true is seen as not true, and the page is whole
    asked = false;
    const auto whole = wrapped.fs.list_page("/r", {}, 10, [] { return false; });
    CHECK(asked);
    CHECK_FALSE(answer);
    CHECK(whole.cause == fsw::ListError::none);
    CHECK(paces == 2);
}

TEST_CASE("walk prune: a first page made only of pruned entries reaches the certificate on the second page",
          "[certificates_walk][prune]") {
    Rig rig;
    auto& entries = rig.mem.dirs["/r/mnt"];
    for (std::size_t i = 0; i < 50'000; ++i) {
        char name[24];
        std::snprintf(name, sizeof name, "m%05zu", i);
        entries.push_back({name, fsw::DirEntry::Type::network_mount}); // every one a mount the plan reports itself
    }
    entries.push_back({"zzz.pem", fsw::DirEntry::Type::file});
    rig.mem.dirs["/r"] = {{"mnt", fsw::DirEntry::Type::dir}};
    rig.data["/r/mnt/zzz.pem"] = leaf_pem();
    const auto shared = std::make_shared<const cw::WalkVolumes>();
    cd::FileLeg leg = cw::pruned(rig.leg(), shared);
    const cd::Source source = cw::disk_source({"/r", "/r", {}}, leg, false);
    std::size_t certs = 0;
    std::vector<cd::SourceStatus> gaps;
    std::string position;
    for (int guard = 0; guard < 20; ++guard) {
        const cd::Chunk c = source.read(position, 256, 1u << 24);
        REQUIRE(c.ok);
        certs += c.items.size();
        gaps.insert(gaps.end(), c.gaps.begin(), c.gaps.end());
        if (c.finished)
            break;
        position = c.end_position;
    }
    CHECK(certs == 1);
    CHECK(gaps.empty()); // never dir_truncated: the empty-looking first page still had its last name
}

TEST_CASE("walk disk source: a bare drive root reaches the leg's root check, any other root with a trailing slash is a failed unit",
          "[certificates_walk][plan]") {
    std::vector<std::string> checked;
    cd::FileLeg leg;
    leg.root_state = [&](const std::string& p) {
        checked.push_back(p);
        return fsw::RootState::not_found;
    };
    for (const char* drive : {"C:/", "z:/"}) {
        INFO(drive);
        const cd::Source source = cw::disk_source({drive, drive, {}}, leg, true);
        CHECK(source.id == std::string("walk:") + drive);
        CHECK(source.kind == "disk");
        const cd::Chunk c = source.read("", 256, 1u << 24);
        CHECK(c.ok);
        CHECK(c.complete_reason.view() == "absent"); // the leg's own answer for the drive root, not the plan's refusal
    }
    CHECK(checked == std::vector<std::string>{"C:/", "z:/"});
    // the controls: a root that is not a bare drive root and not a valid root opens nothing and is one failed unit
    for (const char* bad : {"C:", "C://", "C:/Users/", "/a/b/", "C:/a/../b", "relative"}) {
        INFO(bad);
        const cd::Source source = cw::disk_source({bad, bad, {}}, leg, true);
        const cd::Chunk c = source.read("", 256, 1u << 24);
        CHECK_FALSE(c.ok);
        CHECK(c.failure.state == cd::CoverageState::inaccessible);
        CHECK(c.failure.reason.view() == "read_failed");
        CHECK(source.kind == "disk");
    }
    CHECK(checked.size() == 2); // no refused root reached the leg
}

TEST_CASE("walk pace: the hook runs before every source read of the discover and scan stages and every listing and read of a unit",
          "[certificates_walk][pace]") {
    Rig rig;
    rig.add("/r/a.pem", leaf_pem());
    std::vector<std::string> log;
    const auto source_of = [&](const std::string& id, const std::string& kind) {
        cd::Source s;
        s.id = id;
        s.kind = kind;
        s.read = [&log, id](const std::string&, std::size_t, std::size_t) {
            log.push_back(id); // a store or a keychain read: no leg, so only the source's own read can be paced
            return cd::Chunk{};
        };
        return s;
    };
    const auto walk_once = [&](const cw::WalkCtx& ctx) {
        auto stages = cw::walk_stages(
            ctx, [&] { return std::vector<cd::Source>{source_of("machine:store", "machine")}; },
            [&] { return std::vector<cd::Source>{source_of("scan:/etc", "file")}; },
            [] {
                cw::WalkVolumes v;
                v.units.push_back({"/r", "/r", {}});
                v.notes.push_back({"walk:/proc", {cd::CoverageState::not_attempted, "fstype_not_allowed"}});
                return v;
            },
            [&](const cw::WalkUnit&, const std::function<bool()>&) {
                cd::FileLeg leg = rig.leg();
                const auto page = leg.fs.list_page;
                const auto read = leg.read_chunk;
                leg.fs.list_page = [&log, page](const std::string& d, const fsw::ListFloor& f, std::size_t cap,
                                                const std::function<bool()>& stop) {
                    log.emplace_back("page");
                    return page(d, f, cap, stop);
                };
                leg.read_chunk = [&log, read](const std::string& p, std::uint64_t o, std::size_t n) {
                    log.emplace_back("read");
                    return read(p, o, n);
                };
                return leg;
            });
        const auto req = request_of();
        return run(walk_env(req, std::move(stages)), req);
    };
    cw::WalkCtx ctx;
    ctx.platform.pace = [&] { log.emplace_back("pace"); };
    const Answer a = walk_once(ctx);
    REQUIRE(a.cursor().empty()); // one slice: every stage was reached
    CHECK(std::ranges::count(log, "machine:store") == 1);
    CHECK(std::ranges::count(log, "scan:/etc") == 1);
    CHECK(std::ranges::count(log, "page") >= 1);
    CHECK(std::ranges::count(log, "read") >= 1);
    for (std::size_t i = 0; i < log.size(); ++i)
        if (log[i] != "pace") {
            INFO(log[i]);
            REQUIRE(i > 0);
            CHECK(log[i - 1] == "pace"); // each source read, listing and content read is preceded by the hook
        }
    // the hook runs only for work: one per source read, listing and read, and none for the notes
    CHECK(std::ranges::count(log, "pace") == static_cast<std::ptrdiff_t>(log.size() / 2));
    // the control: no hook, no pace, and the same answer
    log.clear();
    const Answer plain = walk_once(cw::WalkCtx{});
    CHECK(std::ranges::count(log, "pace") == 0);
    CHECK(std::ranges::count(log, "machine:store") == 1);
    CHECK(plain.rows == a.rows);
}

namespace {

/// A disk unit over `unit_root` (/r, or the key directory itself) of a tree with one key directory, /r/home/u/.ssh,
/// whose listing names `dir_owner` as its owner (none: the leg reports no owner), and the stamp each read reports for a
/// file (owner, links).
struct KeyDirRun {
    std::vector<cd::Item> items;
    std::vector<cd::SourceStatus> gaps;
    std::vector<std::string> touched;
};

/// The disk unit over `unit_root` of the tree in `rig`, where the listing of `key_dir` names `dir_owner`.
KeyDirRun walk_rig(Rig& rig, const std::string& key_dir, std::optional<std::uint64_t> dir_owner,
                   std::uint64_t file_owner, std::uint64_t links, const std::string& unit_root) {
    cd::FileLeg leg = rig.leg();
    const auto list = leg.fs.list;
    leg.fs.list = [list, key_dir, dir_owner](const std::string& d, std::size_t cap) {
        fsw::ListResult r = list(d, cap);
        if (d == key_dir)
            r.owner = dir_owner;
        return r;
    };
    const auto read = leg.read_chunk;
    leg.read_chunk = [read, file_owner, links](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        cd::rd::Chunk c = read(path, offset, max_bytes);
        c.stamp.owner = file_owner;
        c.stamp.links = links;
        return c;
    };
    const cd::Source source = cw::disk_source({unit_root, unit_root, {}}, leg, false);
    KeyDirRun out;
    std::string position;
    for (int guard = 0; guard < 50; ++guard) {
        cd::Chunk c = source.read(position, 256, 1u << 24);
        REQUIRE(c.ok);
        for (auto& i : c.items)
            out.items.push_back(std::move(i));
        out.gaps.insert(out.gaps.end(), c.gaps.begin(), c.gaps.end());
        if (c.finished)
            break;
        position = c.end_position;
    }
    out.touched = rig.touched;
    return out;
}

KeyDirRun walk_key_dir(std::optional<std::uint64_t> dir_owner, std::uint64_t file_owner, std::uint64_t links,
                       const std::string& unit_root = "/r") {
    Rig rig;
    const std::string line = std::string(yuzu::test::ssh_openpgp_fixtures::kSshKeys[0].line) + "\n";
    rig.add("/r/home/u/.ssh/authorized_keys", line);
    rig.add("/r/home/u/.ssh/leaf.pem", leaf_pem()); // a certificate file in a key directory is never opened
    rig.add("/r/etc/authorized_keys", line);        // the control: outside a key directory, the candidate rule
    return walk_rig(rig, "/r/home/u/.ssh", dir_owner, file_owner, links, unit_root);
}

/// A disk unit whose root lies BELOW a key directory spelled in mixed case, /r/home/u/.GnuPG/sub (a disk mounted
/// there): the unit's own path is the only place the key directory is named, nothing below the root names one.
constexpr const char* kBelowGnupg = "/r/home/u/.GnuPG/sub";

KeyDirRun walk_below_gnupg(std::optional<std::uint64_t> dir_owner, std::uint64_t file_owner, std::uint64_t links) {
    namespace fx = yuzu::test::ssh_openpgp_fixtures;
    const std::string root = kBelowGnupg;
    Rig rig;
    rig.add(root + "/pubring.gpg",
            std::string(reinterpret_cast<const char*>(fx::kAlice.binary.data()), fx::kAlice.binary.size()));
    rig.add(root + "/leaf.pem", leaf_pem());   // a certificate file: no D4 name, never opened
    rig.add(root + "/server.key", leaf_pem()); // a private-key-looking name: no D4 name, never opened
    return walk_rig(rig, root, dir_owner, file_owner, links, root);
}

std::size_t items_at(const KeyDirRun& r, std::string_view path) {
    return static_cast<std::size_t>(
        std::ranges::count_if(r.items, [&](const cd::Item& i) { return i.occ.store_or_path == path; }));
}

bool refused(const KeyDirRun& r) {
    return std::ranges::any_of(r.gaps, [](const cd::SourceStatus& g) {
        return g.state == cd::CoverageState::partial && g.reason.view() == "owner_or_link_refused";
    });
}

} // namespace

TEST_CASE("walk key directories: a .ssh directory on a disk is read by file name only, under the owner and one-link "
          "rule of ADR-3010 D4",
          "[certificates_walk][key_dir]") {
    SECTION("a file the directory's owner owns, with one link, is parsed; a certificate file there is not opened") {
        const KeyDirRun r = walk_key_dir(1000, 1000, 1);
        REQUIRE(items_at(r, "/r/home/u/.ssh/authorized_keys") == 1);
        CHECK(std::ranges::all_of(r.items, [](const cd::Item& i) { return i.kind == sc::Kind::ssh_key; }));
        CHECK_FALSE(refused(r));
        CHECK(std::ranges::count(r.touched, "/r/home/u/.ssh/leaf.pem") == 0);
    }
    SECTION("root's file is parsed too") {
        CHECK(items_at(walk_key_dir(1000, 0, 1), "/r/home/u/.ssh/authorized_keys") == 1);
    }
    SECTION("another account's file is refused and nothing of it is reported") {
        const KeyDirRun r = walk_key_dir(1000, 2000, 1);
        CHECK(items_at(r, "/r/home/u/.ssh/authorized_keys") == 0);
        CHECK(refused(r));
    }
    SECTION("a file with a second hard link is refused") {
        const KeyDirRun r = walk_key_dir(1000, 1000, 2);
        CHECK(items_at(r, "/r/home/u/.ssh/authorized_keys") == 0);
        CHECK(refused(r));
    }
    SECTION("a directory whose owner is not known refuses its files before any read") {
        const KeyDirRun r = walk_key_dir(std::nullopt, 1000, 1);
        CHECK(items_at(r, "/r/home/u/.ssh/authorized_keys") == 0);
        CHECK(refused(r));
        CHECK(std::ranges::count(r.touched, "/r/home/u/.ssh/authorized_keys") == 0);
    }
    SECTION("the control: the same file outside a key directory is read by the candidate rule, with no owner rule") {
        CHECK(items_at(walk_key_dir(1000, 2000, 2), "/r/etc/authorized_keys") == 1);
    }
    SECTION("a unit whose root is the key directory (a disk mounted there) takes the same rule") {
        const KeyDirRun own = walk_key_dir(1000, 1000, 1, "/r/home/u/.ssh");
        CHECK(items_at(own, "/r/home/u/.ssh/authorized_keys") == 1);
        CHECK_FALSE(refused(own));
        CHECK(std::ranges::count(own.touched, "/r/home/u/.ssh/leaf.pem") == 0);
        const KeyDirRun foreign = walk_key_dir(1000, 2000, 1, "/r/home/u/.ssh");
        CHECK(items_at(foreign, "/r/home/u/.ssh/authorized_keys") == 0);
        CHECK(refused(foreign));
    }
    SECTION("a unit whose root lies below a key directory spelled in mixed case (.GnuPG/sub) takes the same rule") {
        const std::string root = kBelowGnupg;
        const auto opened_only_admitted = [&](const KeyDirRun& r) {
            CHECK(std::ranges::count(r.touched, root + "/leaf.pem") == 0);
            CHECK(std::ranges::count(r.touched, root + "/server.key") == 0);
        };
        const KeyDirRun own = walk_below_gnupg(1000, 1000, 1);
        CHECK(items_at(own, root + "/pubring.gpg") >= 1);
        CHECK(std::ranges::all_of(own.items, [](const cd::Item& i) { return i.kind == sc::Kind::openpgp; }));
        CHECK_FALSE(refused(own));
        opened_only_admitted(own);
        const KeyDirRun foreign = walk_below_gnupg(1000, 2000, 1);
        CHECK(foreign.items.empty());
        CHECK(refused(foreign));
        opened_only_admitted(foreign);
        const KeyDirRun linked = walk_below_gnupg(1000, 1000, 2);
        CHECK(linked.items.empty());
        CHECK(refused(linked));
        opened_only_admitted(linked);
        const KeyDirRun unknown = walk_below_gnupg(std::nullopt, 1000, 1);
        CHECK(unknown.items.empty());
        CHECK(refused(unknown));
        CHECK(std::ranges::count(unknown.touched, root + "/pubring.gpg") == 0);
        opened_only_admitted(unknown);
    }
}

TEST_CASE("walk pace: the governor's pace runs before every listing, page and read; a throwing hook ends the slice, never a clean answer",
          "[certificates_walk][pace]") {
    Rig rig;
    rig.add("/r/a/one.pem", leaf_pem());
    rig.add("/r/two.pem", leaf_pem());
    std::vector<std::string> log;
    cd::FileLeg leg = rig.leg();
    const auto list = leg.fs.list;
    const auto page = leg.fs.list_page;
    const auto read = leg.read_chunk;
    leg.fs.list = [&, list](const std::string& d, std::size_t cap) {
        log.emplace_back("list");
        return list(d, cap);
    };
    leg.fs.list_page = [&, page](const std::string& d, const fsw::ListFloor& f, std::size_t cap, const std::function<bool()>& s) {
        log.emplace_back("page");
        return page(d, f, cap, s);
    };
    leg.read_chunk = [&, read](const std::string& p, std::uint64_t o, std::size_t n) {
        log.emplace_back("read");
        return read(p, o, n);
    };
    const cd::Source source = cw::disk_source({"/r", "/r", {}}, cd::paced(leg, [&] { log.emplace_back("pace"); }, {}), false);
    std::string position;
    for (int guard = 0; guard < 20; ++guard) {
        const cd::Chunk c = source.read(position, 256, 1u << 24);
        REQUIRE(c.ok);
        if (c.finished)
            break;
        position = c.end_position;
    }
    REQUIRE(std::ranges::count(log, "page") >= 2);
    REQUIRE(std::ranges::count(log, "read") >= 2);
    for (std::size_t i = 0; i < log.size(); ++i)
        if (log[i] == "list" || log[i] == "page" || log[i] == "read") {
            REQUIRE(i > 0);
            CHECK(log[i - 1] == "pace"); // each call is preceded by the pace hook
        }

    // a hook that throws is contained: it ends the slice as the action's stop does (an interrupted answer with a cursor), it
    // is never a clean answer, never a gap on a directory or a file that was not at fault and never a failed slice. The
    // root's listing is the first paced call: the slice ends at once, reads nothing, and the unit is continuing
    Rig throwing;
    throwing.add("/r/a.pem", leaf_pem());
    cw::WalkCtx ctx;
    ctx.platform.pace = [] { throw std::runtime_error("pace"); };
    const auto req = request_of();
    const Answer listing = run(walk_env(req, stages_over(throwing, "/r", ctx)), req);
    CHECK(listing.trailer().find("slice_failed") == std::string::npos);
    CHECK_FALSE(listing.cursor().empty()); // the next slice starts where this one ended
    CHECK(listing.count("cert") == 0);
    CHECK(throwing.reads_from_zero == 0);
    std::string unit_state;
    for (const auto& row : listing.rows)
        if (row.starts_with("coverage|") && columns(row)[1] == "walk:/r")
            unit_state = columns(row)[3] + "|" + columns(row)[4];
    CHECK(unit_state == "continuing|-");
    // a hook that throws only in a content read cuts that file's read: the file is read again by the next slice, it is no
    // gap, and the slice ends with no certificate (the root's listing is the first paced call, the read of a.pem the second)
    Rig reads;
    reads.add("/r/a.pem", leaf_pem());
    cw::WalkCtx read_ctx;
    int paced_calls = 0;
    read_ctx.platform.pace = [&] {
        if (++paced_calls == 2)
            throw std::runtime_error("pace");
    };
    const Answer read_answer = run(walk_env(req, stages_over(reads, "/r", read_ctx)), req);
    CHECK(read_answer.trailer().find("slice_failed") == std::string::npos);
    CHECK_FALSE(read_answer.cursor().empty()); // an unfinished slice
    CHECK(read_answer.count("cert") == 0);
    CHECK(reads.reads_from_zero == 0); // the throw came before the read reached the file
    std::string read_unit;
    for (const auto& row : read_answer.rows)
        if (row.starts_with("coverage|") && columns(row)[1] == "walk:/r")
            read_unit = columns(row)[3] + "|" + columns(row)[4];
    CHECK(read_unit == "continuing|-");
    // the control: the same walk with a hook that does not throw delivers the file and the unit is complete
    Rig fine;
    fine.add("/r/a.pem", leaf_pem());
    cw::WalkCtx fine_ctx;
    fine_ctx.platform.pace = [] {};
    const Answer fine_answer = run(walk_env(req, stages_over(fine, "/r", fine_ctx)), req);
    CHECK(fine_answer.count("cert") == 1);
    CHECK(fine_answer.trailer().find("coverage=complete") != std::string::npos);
}

TEST_CASE("walk pace: a stop raised during the pace reads nothing further, and the next slice reads the file",
          "[certificates_walk][pace]") {
    Rig rig;
    rig.add("/r/a.pem", leaf_pem());
    bool stop_up = false;
    int paced_calls = 0;
    cd::FileLeg leg = rig.leg();
    leg.stop = [&] { return stop_up; };
    // the root's listing is the first paced call, the read of a.pem the second: the stop comes up while the pace is
    // sleeping before that read
    const cd::Source source = cw::disk_source({"/r", "/r", {}}, cd::paced(leg, [&] {
                                                   if (++paced_calls == 2)
                                                       stop_up = true;
                                               }, {}),
                                               false);
    const cd::Chunk cut = source.read("", 256, 1u << 24);
    REQUIRE(cut.ok);
    CHECK(cut.interrupted);
    CHECK_FALSE(cut.finished);
    CHECK(cut.items.empty());
    CHECK(cut.gaps.empty()); // the stop is no verdict on the file
    CHECK(cut.unanswered.empty());
    CHECK(rig.reads_from_zero == 0); // the content read was never made
    stop_up = false;
    std::string position = cut.end_position;
    std::size_t items = 0;
    std::size_t gaps = 0;
    for (int guard = 0; guard < 20; ++guard) {
        const cd::Chunk next = source.read(position, 256, 1u << 24);
        REQUIRE(next.ok);
        items += next.items.size();
        gaps += next.gaps.size();
        if (next.finished)
            break;
        position = next.end_position;
    }
    CHECK(items == 1); // the next slice reads the file the stop had cut
    CHECK(gaps == 0);
    CHECK(rig.reads_from_zero >= 1);
}

TEST_CASE("walk pace: a hook that throws ends the leg through its stop, and no read follows", "[certificates_walk][pace]") {
    Rig rig;
    rig.add("/r/a.pem", leaf_pem());
    int calls = 0;
    const cd::FileLeg leg = cd::paced(rig.leg(), [&] {
        ++calls;
        throw std::runtime_error("pace");
    }, {});
    REQUIRE(leg.stop);
    CHECK_FALSE(leg.stop()); // nothing has run yet
    CHECK(leg.read_chunk("/r/a.pem", 0, 16).status == cd::rd::ReadStatus::busy);
    CHECK(rig.reads_from_zero == 0);
    CHECK(leg.stop()); // the slice is over
    CHECK(leg.read_chunk("/r/a.pem", 0, 16).status == cd::rd::ReadStatus::busy);
    CHECK(calls == 1); // a halted leg does not ask the hook again
}

TEST_CASE("walk pace: a source read the stop cuts after the pace, or whose pace threw, is not made", "[certificates_walk][pace]") {
    int inner = 0;
    cd::Source source;
    source.id = "s";
    source.kind = "machine";
    source.read = [&](const std::string&, std::size_t, std::size_t) {
        ++inner;
        return cd::Chunk{};
    };
    const auto read_once = [&](const std::function<void()>& pace, const std::function<bool()>& stop) {
        return cw::paced_sources({source}, pace, stop).front().read("p7", 4, 100);
    };
    bool stop_up = false;
    const cd::Chunk cut = read_once([&] { stop_up = true; }, [&] { return stop_up; });
    CHECK(cut.ok);
    CHECK(cut.interrupted);
    CHECK_FALSE(cut.finished);
    CHECK(cut.end_position == "p7"); // the next slice asks for the same position
    CHECK(cut.items.empty());
    CHECK(inner == 0);
    const cd::Chunk thrown = read_once([] { throw std::runtime_error("pace"); }, {});
    CHECK(thrown.interrupted);
    CHECK_FALSE(thrown.finished);
    CHECK(thrown.end_position == "p7");
    CHECK(inner == 0);
    // the controls: no stop, or a stop that stays down, reads
    const cd::Chunk fine = read_once([] {}, [] { return false; });
    CHECK_FALSE(fine.interrupted);
    CHECK(inner == 1);
    const cd::Chunk no_stop = read_once([] {}, {});
    CHECK_FALSE(no_stop.interrupted);
    CHECK(inner == 2);
}

TEST_CASE("walk pace: a hook that threw is called once for a plan of three sources", "[certificates_walk][pace]") {
    int inner = 0;
    std::vector<cd::Source> plan(3);
    for (std::size_t i = 0; i < plan.size(); ++i) {
        plan[i].id = "s" + std::to_string(i);
        plan[i].kind = "machine";
        plan[i].read = [&](const std::string&, std::size_t, std::size_t) {
            ++inner;
            return cd::Chunk{};
        };
    }
    int calls = 0;
    const std::vector<cd::Source> paced = cw::paced_sources(plan, [&] {
        ++calls;
        throw std::runtime_error("pace");
    }, {});
    for (const cd::Source& s : paced) { // fails without the shared latch: every source asks the hook again
        const cd::Chunk cut = s.read("p1", 4, 100);
        CHECK(cut.interrupted);
        CHECK(cut.end_position == "p1");
    }
    CHECK(calls == 1);
    CHECK(inner == 0);
}

TEST_CASE("walk links: a link the walk skips makes its unit partial|reparse_point_not_read when the shell says so, and the file beside it is read",
          "[certificates_walk][links]") {
    const auto walk = [](bool links_are_gaps) {
        Rig rig;
        rig.mem.add_link("/r/l");
        rig.add("/r/a.pem", leaf_pem());
        cw::WalkCtx ctx;
        ctx.links_are_gaps = links_are_gaps;
        const auto req = request_of();
        const Answer a = run(walk_env(req, stages_over(rig, "/r", ctx)), req);
        std::string unit_state;
        for (const auto& row : a.rows)
            if (row.starts_with("coverage|") && columns(row)[1] == "walk:/r")
                unit_state = columns(row)[3] + "|" + columns(row)[4];
        return std::pair{a.count("cert"), unit_state};
    };
    const auto on = walk(true);
    CHECK(on.first == 1); // the certificate beside the link is delivered
    CHECK(on.second == "partial|reparse_point_not_read");
    const auto off = walk(false); // the control: the same tree, and a link is not a gap on a POSIX shell
    CHECK(off.first == 1);
    CHECK(off.second.starts_with("complete"));
}

namespace {

/// A certificate PEM followed by comment lines up to `size` bytes: one certificate in a file of several chunk calls.
std::string padded_pem(std::size_t size) {
    std::string out = leaf_pem();
    while (out.size() < size)
        out += "# padding line that is not a PEM block, so the file is one certificate and some prose\n";
    return out;
}

/// The slices of one walk over a fake clock: every paced call (a listing, a page, a chunk read) costs `cost`, a slice
/// ends when its own budget is spent, and each slice starts with a whole budget (`first_budget` for the first
/// `short_slices`, whose end is the governor's yield when `by_load`).
std::vector<Answer> run_on_fake_clock(Rig& rig, std::chrono::seconds cost, std::chrono::seconds first_budget, int short_slices = 1,
                                      bool by_load = false) {
    auto now = std::chrono::steady_clock::time_point{} + std::chrono::hours(24);
    auto slice_end = now;
    std::vector<Answer> out;
    std::string cursor;
    for (int slice = 0; slice < 10; ++slice) {
        slice_end = now + (slice < short_slices ? first_budget : cw::kWalkActionBudget);
        std::map<std::string, std::string> p;
        if (!cursor.empty())
            p["cursor"] = cursor;
        const cd::Request req = request_of(p);
        const auto stop = [&] { return now >= slice_end; };
        cw::WalkCtx ctx;
        ctx.platform.stop = stop;
        ctx.platform.pace = [&] { now += cost; };
        if (by_load && slice < short_slices)
            ctx.platform.yielding = stop;
        auto stages = cw::walk_stages(ctx, no_sources(), no_sources(),
                                      [] {
                                          cw::WalkVolumes v;
                                          v.units.push_back({"/r", "/r", {}});
                                          return v;
                                      },
                                      [&](const cw::WalkUnit&, const std::function<bool()>& unit_stop) {
                                          cd::FileLeg l = rig.leg();
                                          l.fs.now = [&] { return now; };
                                          l.stop = unit_stop;
                                          return l;
                                      });
        out.push_back(run(walk_env(req, std::move(stages), stop), req));
        cursor = out.back().cursor();
        if (cursor.empty())
            break;
    }
    return out;
}

} // namespace

TEST_CASE("walk deadline: a sniffed file read in two chunks and verified is cut once late in a slice and delivered once by the next",
          "[certificates_walk][deadline]") {
    Rig rig;
    rig.add("/r/app.conf", padded_pem(1536 * 1024)); // a sniff, a read of two chunk calls, a second read of two
    const auto answers = run_on_fake_clock(rig, std::chrono::seconds(4), std::chrono::seconds(18));
    REQUIRE(answers.size() == 2); // cut inside the second read, then a whole budget
    CHECK(rows_of_kind(answers, "cert") == 1);
    for (const auto& a : answers)
        for (const auto& row : a.rows) {
            CHECK(row.find("deadline_exceeded") == std::string::npos);
            CHECK(row.find("store_changed_during_read") == std::string::npos);
        }
    CHECK(answers.back().trailer().find("coverage=complete") != std::string::npos);
}

TEST_CASE("walk deadline: a file slower than a whole slice is cut on three slices, consumed on the third, and the next file is read",
          "[certificates_walk][deadline]") {
    Rig rig;
    rig.add("/r/app.conf", padded_pem(1536 * 1024));
    rig.add("/r/zz.pem", leaf_pem());
    // the listing, the sniff and the two chunks of the read are 60 s at 15 s a call: the second read never fits
    const auto answers = run_on_fake_clock(rig, std::chrono::seconds(15), cw::kWalkActionBudget);
    REQUIRE(answers.size() == 4);
    for (std::size_t i = 0; i < 2; ++i)
        for (const auto& row : answers[i].rows)
            CHECK(row.find("deadline_exceeded") == std::string::npos); // the first two cuts are tried again
    std::string third;
    for (const auto& row : answers[2].rows)
        third += row + "\n";
    CHECK(third.find("|partial|deadline_exceeded|") != std::string::npos);
    CHECK(rows_of_kind(answers, "cert") == 1); // zz.pem: the file after the consumed one is read
    CHECK(answers.back().cursor().empty());
}

TEST_CASE("walk deadline: a file the device's load cut on three slices is not consumed, and the fourth slice reads it",
          "[certificates_walk][deadline]") {
    Rig rig;
    rig.add("/r/app.conf", padded_pem(1536 * 1024)); // cut inside the second read of its slice, as in the test above
    const auto answers = run_on_fake_clock(rig, std::chrono::seconds(4), std::chrono::seconds(18), 3, true);
    REQUIRE(answers.size() == 4);
    for (const auto& a : answers)
        for (const auto& row : a.rows)
            CHECK(row.find("deadline_exceeded") == std::string::npos); // fails without the fix: the third cut is a gap
    CHECK(rows_of_kind(answers, "cert") == 1);
    CHECK(answers.back().trailer().find("coverage=complete") != std::string::npos);
}

TEST_CASE("walk deadline: a slice the device's load cut before it moved answers busy with device_busy and the cursor it was given, "
          "and the next reads the file",
          "[certificates_walk][deadline]") {
    Rig rig;
    rig.add("/r/app.pem", leaf_pem());
    bool load = true;
    const auto stop = [&] { return load && !rig.touched.empty(); }; // the load shows once the walk reaches the disk
    cw::WalkCtx ctx;
    ctx.platform.stop = stop;
    ctx.platform.yielding = stop;
    const cd::Request first_req = request_of({});
    cd::SliceEnv env = walk_env(first_req, stages_over(rig, "/r", ctx), stop);
    env.yield_reason = [&] { return stop() ? cg::busy::kDevice : std::string_view{}; };
    const Answer first = run(env, first_req); // moved: from the first stage to the disk's unit
    const std::string cursor = first.cursor();
    REQUIRE_FALSE(cursor.empty());
    const cd::Request again = request_of({{"cursor", cursor}});
    const Answer cut = run(env, again);
    REQUIRE(cut.rows.size() == 2);
    CHECK(cut.rows[0] == "cursor|" + cursor); // the cursor it was given
    CHECK(cut.trailer().find("|busy|device_busy|") != std::string::npos);
    CHECK(rig.reads_from_zero == 0); // nothing was read
    load = false;
    const Answer read = run(env, again);
    CHECK(rows_of_kind({read}, "cert") == 1);
    CHECK(read.cursor().empty());
}

TEST_CASE("walk limits: one listing and one read fit the action budget, and the path bounds are the id's",
          "[certificates_walk][limits]") {
    CHECK(cd::kListDeadline + cd::kFileReadDeadline <= cw::kWalkActionBudget);
    CHECK(cw::kWalkDiskDepth == 45);
    CHECK(cw::kWalkMaxPositionBytes == fsr::kMaxCursorTokenBytes);
    CHECK(cw::kMaxWalkPathBytes + std::string_view("walk:").size() <= sc::kMaxIdentityFieldBytes);
}

TEST_CASE("walk limits: the governor's limits for a slice are valid, a slice is the action budget and the duty is half",
          "[certificates_walk][limits]") {
    const fsr::GovernorLimits limits = cw::walk_governor_limits();
    CHECK(fsr::valid(limits));
    CHECK(limits.slice == std::chrono::duration_cast<std::chrono::milliseconds>(cw::kWalkActionBudget));
    CHECK(limits.duty_percent == 50);
    CHECK(fsr::valid(limits.load)); // the file search's default device load check
}

namespace {

/// A device the test owns: a clock that only the walk's own paced calls move, and a load that is calm or busy.
struct FakeDevice {
    fsr::Clock::time_point now = fsr::Clock::time_point{} + std::chrono::hours(24);
    bool busy = false;
};

struct Governed {
    Answer answer;
    std::size_t paced = 0; ///< paced calls of this slice
    fsr::Clock::time_point began, ended, deadline;
};

/// One slice of a walk over `rig` under the REAL governor and load tracker the plugin builds (walk_governor_limits), with
/// the stop the plugin gives the driver (walk_stop) and the governor's pace as the leg's hook; only the clock, the sleep
/// and the load reading are fakes. Each paced call costs 250 ms of fake time.
Governed governed_slice(Rig& rig, FakeDevice& device, std::chrono::seconds slice, const std::string& cursor) {
    fsr::GovernorLimits limits = cw::walk_governor_limits();
    limits.slice = std::chrono::duration_cast<std::chrono::milliseconds>(slice);
    limits.duty_percent = 100; // no naps: the clock moves only by the cost of a paced call
    fsr::LoadTracker load(limits.load,
                          [&device] {
                              yuzu::shared::DeviceLoadReading r;
                              r.cpu_pct = device.busy ? 99.0 : 5.0;
                              r.disk_ms = 1.0;
                              r.memory_pct = 10.0;
                              r.battery.source = yuzu::shared::PowerSource::external;
                              return r;
                          },
                          0);
    fsr::SliceGovernor governor(limits, {[&device] { return device.now; }, [&device](std::chrono::milliseconds d) { device.now += d; }},
                                &load);
    Governed out;
    out.began = device.now;
    out.deadline = governor.deadline();
    const auto stop = [&] { return cw::walk_stop(governor, device.now); };
    cw::WalkCtx ctx;
    ctx.platform.stop = stop;
    ctx.platform.pace = [&] {
        ++out.paced;
        device.now += std::chrono::milliseconds(250);
        governor.pace();
    };
    std::map<std::string, std::string> params;
    if (!cursor.empty())
        params["cursor"] = cursor;
    const cd::Request req = request_of(params);
    auto stages = cw::walk_stages(ctx, no_sources(), no_sources(),
                                  [] {
                                      cw::WalkVolumes v;
                                      v.units.push_back({"/r", "/r", {}});
                                      return v;
                                  },
                                  [&](const cw::WalkUnit&, const std::function<bool()>& unit_stop) {
                                      cd::FileLeg l = rig.leg();
                                      l.fs.now = [&] { return device.now; };
                                      l.stop = unit_stop;
                                      return l;
                                  });
    out.answer = run(walk_env(req, std::move(stages), stop), req);
    out.ended = device.now;
    return out;
}

} // namespace

TEST_CASE("walk governor: a device that stays busy ends the slice with a cursor before its deadline, a calm one runs to it",
          "[certificates_walk][pace][yield]") {
    Rig rig;
    for (int i = 0; i < 40; ++i) {
        char name[32];
        std::snprintf(name, sizeof name, "/r/c%02d.pem", i);
        rig.add(name, pem_of(synthetic("governed-" + std::to_string(i))));
    }
    // a busy device: three busy readings in a row end the slice long before its 60 s deadline
    FakeDevice busy;
    busy.busy = true;
    const Governed yielded = governed_slice(rig, busy, std::chrono::seconds(60), "");
    REQUIRE_FALSE(yielded.answer.cursor().empty());
    CHECK(yielded.ended < yielded.deadline);
    CHECK(yielded.ended - yielded.began < std::chrono::seconds(20));
    CHECK(rows_of_kind({yielded.answer}, "cert") < 40); // it stopped inside the unit
    // the control: a calm device is not stopped by the governor, so the slice runs on to its own deadline
    FakeDevice calm;
    // a slice that costs 250 ms a file read and lists the directory once is out of time after 24 of the 40 files
    const Governed to_deadline = governed_slice(rig, calm, std::chrono::seconds(6), "");
    REQUIRE_FALSE(to_deadline.answer.cursor().empty());
    CHECK(to_deadline.ended >= to_deadline.deadline);
    CHECK(to_deadline.paced > yielded.paced);
    // the next slice, on a calm device, resumes from the yielded cursor and finishes: every file once, no cursor left
    FakeDevice later;
    const Governed rest = governed_slice(rig, later, std::chrono::seconds(60), yielded.answer.cursor());
    CHECK(rest.answer.cursor().empty());
    CHECK(rest.answer.trailer().find("coverage=complete") != std::string::npos);
    CHECK(rows_of_kind({yielded.answer, rest.answer}, "cert") == 40);
}

// ---- the stages ----

namespace {

/// A source that reads nothing and is complete: a stand-in for a discover or a scan source.
cd::Source empty_source(const std::string& id, const std::string& kind, int* reads = nullptr) {
    cd::Source s;
    s.id = id;
    s.kind = kind;
    s.read = [reads](const std::string&, std::size_t, std::size_t) {
        if (reads)
            ++*reads;
        return cd::Chunk{};
    };
    return s;
}

} // namespace

TEST_CASE("walk stages: discover, then scan, then the notes, then the units, each with its coverage row",
          "[certificates_walk][stages]") {
    Rig rig;
    rig.add("/r/a.pem", leaf_pem());
    cw::WalkCtx ctx;
    const auto volumes = [] {
        cw::WalkVolumes v;
        v.units.push_back({"/r", "/r", {}});
        v.notes.push_back({"walk:/proc", {cd::CoverageState::not_attempted, "fstype_not_allowed"}});
        return v;
    };
    const auto stages = [&] {
        return cw::walk_stages(
            ctx, [] { return std::vector<cd::Source>{empty_source("discover:one", "machine")}; },
            [] { return std::vector<cd::Source>{empty_source("scan:one", "file")}; }, volumes,
            [&rig](const cw::WalkUnit&, const std::function<bool()>& stop) {
                cd::FileLeg l = rig.leg();
                l.stop = stop;
                return l;
            });
    };
    const auto req = request_of();
    const Answer all = run(walk_env(req, stages()), req);
    CHECK(coverage_ids(all) == std::vector<std::string>{"discover:one", "scan:one", "walk:/proc", "walk:/r"});
    CHECK(all.count("cert") == 1);
    CHECK(all.cursor().empty());
    // ADR-3010 D12: a walk that was refused a mount reads partial at the trailer, wherever the refusal sits
    CHECK(all.trailer().find("coverage=partial") != std::string::npos);
    CHECK(all.trailer().find("coverage=complete") == std::string::npos);
    // the control: the same walk with no refused mount and no note reads complete
    const auto clean_stages = cw::walk_stages(
        ctx, [] { return std::vector<cd::Source>{empty_source("discover:one", "machine")}; },
        [] { return std::vector<cd::Source>{empty_source("scan:one", "file")}; },
        [] {
            cw::WalkVolumes v;
            v.units.push_back({"/r", "/r", {}});
            return v;
        },
        [&rig](const cw::WalkUnit&, const std::function<bool()>& stop) {
            cd::FileLeg l = rig.leg();
            l.stop = stop;
            return l;
        });
    const Answer clean = run(walk_env(req, clean_stages), req);
    CHECK(clean.trailer().find("coverage=complete") != std::string::npos);
    CHECK(coverage_ids(clean) == std::vector<std::string>{"discover:one", "scan:one", "walk:/r"});

    const auto disk_req = request_of({{"source_kinds", "disk"}});
    const Answer disk = run(walk_env(disk_req, stages()), disk_req);
    CHECK(coverage_ids(disk) == std::vector<std::string>{"walk:/proc", "walk:/r"}); // disk rows only
    for (const auto& row : disk.rows)
        if (row.starts_with("coverage|"))
            CHECK(columns(row)[2] == "disk");
}

namespace {

/// The walk stages over `units` and `notes`, read through `rig`: with `park_on_read` the stop turns true as a file is read,
/// so a slice ends inside the first unit it reads.
std::vector<cd::Stage> parked_stages(Rig& rig, bool& park, std::vector<cw::WalkUnit> units, std::vector<cw::WalkNote> notes = {},
                                     bool park_on_read = true) {
    cw::WalkCtx ctx;
    ctx.platform.stop = [&park] { return park; };
    return cw::walk_stages(ctx, no_sources(), no_sources(),
                           [units, notes] {
                               cw::WalkVolumes v;
                               v.units = units;
                               v.notes = notes;
                               return v;
                           },
                           [&rig, &park, park_on_read](const cw::WalkUnit&, const std::function<bool()>& stop) {
                               cd::FileLeg l = rig.leg();
                               const auto read = l.read_chunk;
                               l.read_chunk = [&park, park_on_read, read](const std::string& p, std::uint64_t o, std::size_t n) {
                                   auto c = read(p, o, n);
                                   park = park || park_on_read;
                                   return c;
                               };
                               l.stop = stop;
                               return l;
                           });
}

} // namespace

TEST_CASE("walk stages: a changed note list never refuses the cursor, a unit before the current one is reported once, an unchanged one resumes",
          "[certificates_walk][stages]") {
    Rig rig;
    rig.add("/r/a.pem", leaf_pem());
    rig.add("/r/b.pem", leaf_pem());
    bool park = false;
    const auto make = [&](std::vector<cw::WalkUnit> units, std::vector<cw::WalkNote> notes) {
        return parked_stages(rig, park, std::move(units), std::move(notes));
    };
    const cw::WalkUnit unit{"/r", "/r", {}};
    const std::vector<cw::WalkNote> notes = {{"walk:/proc", {cd::CoverageState::not_attempted, "fstype_not_allowed"}}};
    const auto req = request_of();
    const Answer first = run(walk_env(req, make({unit}, notes), [&] { return park; }), req);
    REQUIRE_FALSE(first.cursor().empty()); // the slice ended inside the units stage
    CHECK(cd::decode_cursor(first.cursor(), test_key(), cw::kWalkCursor)->stage == 3);
    const auto resume = request_of({{"cursor", first.cursor()}});

    // the notes stage is not built again: its list changing is never seen
    park = false;
    const Answer other_notes = run(walk_env(resume, make({unit}, {{"walk:/sys", {cd::CoverageState::not_attempted, "fstype_not_allowed"}}}),
                                            [&] { return park; }),
                                   resume);
    CHECK(other_notes.result.exit_code == 0);
    // a unit that sorts before the current one is not one the cursor saw: one counted row for the plan, and the unit
    // the cursor stands in is read on
    park = false;
    const Answer other_units = run(walk_env(resume, make({{"/a", "/a", {}}, unit}, notes), [&] { return park; }), resume);
    CHECK(other_units.result.exit_code == 0);
    CHECK(other_units.count("coverage") >= 1);
    const auto reported = coverage_ids(other_units);
    CHECK(std::ranges::find(reported, "plan") != reported.end());
    // the control: unchanged resumes
    park = false;
    const Answer same = run(walk_env(resume, make({unit}, notes), [&] { return park; }), resume);
    CHECK(same.result.exit_code == 0);
    CHECK_FALSE(same.trailer().starts_with("discover|invalid|"));
}

namespace {

/// The slices that follow `cursor` over `units`, to the end of the run.
std::vector<Answer> walk_on(Rig& rig, const std::vector<cw::WalkUnit>& units, std::string cursor) {
    bool park = false; // never turns true: a slice ends only when its room does
    std::vector<Answer> out;
    for (int i = 0; !cursor.empty() && i < 50; ++i) {
        const auto req = request_of({{"cursor", cursor}});
        out.push_back(run(walk_env(req, parked_stages(rig, park, units, {}, false), [&park] { return park; }), req));
        cursor = out.back().cursor();
    }
    return out;
}

} // namespace

TEST_CASE("walk stages: a mount that appears between two slices is read when it sorts after the unit walked and reported when it sorts before",
          "[certificates_walk][stages]") {
    Rig rig;
    rig.add("/r/a.pem", leaf_pem());
    rig.add("/r/b.pem", leaf_pem());
    rig.add("/s/c.pem", leaf_pem());
    rig.add("/a/d.pem", leaf_pem());
    bool park = false;
    const cw::WalkUnit r{"/r", "/r", {}}, s{"/s", "/s", {}}, a{"/a", "/a", {}};
    const auto req = request_of();
    const Answer first = run(walk_env(req, parked_stages(rig, park, {r}), [&] { return park; }), req);
    REQUIRE_FALSE(first.cursor().empty());

    // /s sorts after the unit being walked: the walk resumes /r and reads /s too, and nothing is reported
    rig.touched.clear();
    const auto above = walk_on(rig, {r, s}, first.cursor());
    std::size_t plan_rows = 0;
    for (const auto& ans : above)
        plan_rows += static_cast<std::size_t>(std::ranges::count(coverage_ids(ans), "plan"));
    CHECK(plan_rows == 0);
    CHECK(std::ranges::find(rig.touched, "/s/c.pem") != rig.touched.end());
    CHECK(above.back().trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));

    // /a sorts before it: the sources before the cursor's are not the ones it saw, which is one counted row, and /a is not read
    rig.touched.clear();
    const auto below = walk_on(rig, {a, r}, first.cursor());
    plan_rows = 0;
    for (const auto& ans : below)
        plan_rows += static_cast<std::size_t>(std::ranges::count(coverage_ids(ans), "plan"));
    CHECK(plan_rows == 1);
    CHECK(std::ranges::find(rig.touched, "/a/d.pem") == rig.touched.end());
    CHECK(below.back().trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
}

TEST_CASE("walk stages: the unit being walked unmounted between two slices ends with its own plan_changed row and the next unit is walked",
          "[certificates_walk][stages]") {
    Rig rig;
    rig.add("/r/a.pem", leaf_pem());
    rig.add("/r/b.pem", leaf_pem());
    rig.add("/s/c.pem", leaf_pem());
    bool park = false;
    const cw::WalkUnit r{"/r", "/r", {}}, s{"/s", "/s", {}};
    const auto req = request_of();
    const Answer first = run(walk_env(req, parked_stages(rig, park, {r, s}), [&] { return park; }), req);
    REQUIRE_FALSE(first.cursor().empty());
    REQUIRE(cd::decode_cursor(first.cursor(), test_key(), cw::kWalkCursor)->key == "walk:/r");

    rig.touched.clear();
    const auto rest = walk_on(rig, {s}, first.cursor());
    std::set<std::string> covered;
    for (const auto& ans : rest)
        for (const auto& id : coverage_ids(ans))
            covered.insert(id);
    CHECK(covered == std::set<std::string>{"walk:/r", "walk:/s"});
    CHECK(std::ranges::find(rig.touched, "/s/c.pem") != rig.touched.end());
    CHECK(rest.back().trailer().ends_with("|coverage=partial|gaps=1|not_attempted=0"));
}

TEST_CASE("walk stages: a read_volumes that throws leaves a cursor with no plan set, and a later slice walks the units from the first",
          "[certificates_walk][stages]") {
    Rig rig;
    rig.add("/r/a.pem", leaf_pem());
    bool throws = true;
    int reads = 0;
    const auto make = [&] {
        cw::WalkCtx ctx;
        return cw::walk_stages(ctx, [&] { return std::vector<cd::Source>{empty_source("discover:one", "machine", &reads)}; }, no_sources(),
                               [&] {
                                   if (throws)
                                       throw std::runtime_error("mount table");
                                   cw::WalkVolumes v;
                                   v.units.push_back({"/r", "/r", {}});
                                   return v;
                               },
                               [&rig](const cw::WalkUnit&, const std::function<bool()>& stop) {
                                   cd::FileLeg l = rig.leg();
                                   l.stop = stop;
                                   return l;
                               });
    };
    const auto req = request_of();
    const Answer first = run(walk_env(req, make()), req);
    REQUIRE_FALSE(first.cursor().empty());
    const auto at = cd::decode_cursor(first.cursor(), test_key(), cw::kWalkCursor);
    REQUIRE(at.has_value());
    CHECK(at->stage == 2);
    CHECK_FALSE(at->plan_set);
    CHECK(coverage_ids(first) == std::vector<std::string>{"discover:one"});

    const auto resume = request_of({{"cursor", first.cursor()}});
    const Answer again = run(walk_env(resume, make()), resume);
    CHECK(again.trailer().starts_with("discover|internal_error|plan_failed|"));
    CHECK(again.cursor().empty()); // the trailer alone: the cursor that was sent is still the one to send

    throws = false;
    reads = 0;
    const Answer third = run(walk_env(resume, make()), resume);
    CHECK_FALSE(third.trailer().starts_with("discover|invalid|"));
    CHECK(third.count("cert") == 1);
    CHECK(coverage_ids(third) == std::vector<std::string>{"walk:/r"}); // the earlier stages are not read again
    CHECK(reads == 0);
}

// ---- the cursor ----

TEST_CASE("walk replay: the same cursor sent twice gives the same rows at the discover stage, the notes stage and a parked stage",
          "[certificates_walk][stages][replay]") {
    struct Trace {
        std::vector<std::string> reads;
        std::string last, stop_after; ///< the stop turns true once `stop_after` has been read
    };
    const auto probe = [](Trace& t, const std::string& id, const std::string& kind) {
        cd::Source s;
        s.id = id;
        s.kind = kind;
        s.read = [&t, id](const std::string&, std::size_t, std::size_t) {
            t.reads.push_back(id);
            t.last = id;
            return cd::Chunk{};
        };
        return s;
    };
    // discover: two bound sources; scan: one; the notes: two sources, unbound; the units: one
    const auto stages_of = [&](Trace& t) {
        std::vector<cd::Stage> stages;
        stages.push_back({[&t, probe] { return std::vector<cd::Source>{probe(t, "discover:d1", "machine"), probe(t, "discover:d2", "machine")}; }, true});
        stages.push_back({[&t, probe] { return std::vector<cd::Source>{probe(t, "scan:s1", "file")}; }, true});
        stages.push_back({[&t, probe] { return std::vector<cd::Source>{probe(t, "walk:n1", "disk"), probe(t, "walk:n2", "disk")}; }, false});
        stages.push_back({[&t, probe] { return std::vector<cd::Source>{probe(t, "walk:u1", "disk")}; }, true});
        return stages;
    };
    const auto slice = [&](Trace& t, const std::string& cursor) {
        std::map<std::string, std::string> params;
        if (!cursor.empty())
            params["cursor"] = cursor;
        const cd::Request req = request_of(params);
        return run(walk_env(req, stages_of(t), [&t] { return !t.stop_after.empty() && t.last == t.stop_after; }), req);
    };
    // a cursor that ends a slice after `stop_after` was read, then that cursor sent twice to fresh runs with no stop
    const auto twice = [&](const std::string& stop_after, std::optional<cd::CursorState>& at, Trace& first_run, Trace& second_run,
                           Answer& first_answer, Answer& second_answer) {
        Trace cut;
        cut.stop_after = stop_after;
        const Answer ended = slice(cut, "");
        REQUIRE_FALSE(ended.cursor().empty());
        at = cd::decode_cursor(ended.cursor(), test_key(), cw::kWalkCursor);
        REQUIRE(at.has_value());
        first_answer = slice(first_run, ended.cursor());
        second_answer = slice(second_run, ended.cursor());
    };
    const auto same_rows = [](const Answer& a, const Answer& b) { return a.rows == b.rows && a.result.exit_code == b.result.exit_code; };

    SECTION("at the discover stage: the second source is read from its start, the first is not read again") {
        std::optional<cd::CursorState> at;
        Trace a, b;
        Answer ra, rb;
        twice("discover:d1", at, a, b, ra, rb);
        CHECK(at->stage == 0);
        CHECK(at->plan_set);
        CHECK(same_rows(ra, rb));
        CHECK(a.reads == std::vector<std::string>{"discover:d2", "scan:s1", "walk:n1", "walk:n2", "walk:u1"});
        CHECK(a.reads == b.reads);
        CHECK(ra.cursor().empty()); // each replay finishes the walk
    }
    SECTION("at the notes stage: unbound, so the stage is read again from its first source") {
        std::optional<cd::CursorState> at;
        Trace a, b;
        Answer ra, rb;
        twice("walk:n1", at, a, b, ra, rb);
        CHECK(at->stage == 2);
        CHECK(at->plan_set);
        CHECK(same_rows(ra, rb));
        CHECK(a.reads == std::vector<std::string>{"walk:n1", "walk:n2", "walk:u1"}); // n1 again, no earlier stage
        CHECK(a.reads == b.reads);
        CHECK(coverage_ids(ra) == std::vector<std::string>{"walk:n1", "walk:n2", "walk:u1"});
    }
    SECTION("at a parked stage: no plan was set, the stage's plan is built on resume") {
        std::optional<cd::CursorState> at;
        Trace a, b;
        Answer ra, rb;
        twice("scan:s1", at, a, b, ra, rb); // the slice ends between the scan and the notes
        CHECK(at->stage == 2);
        CHECK_FALSE(at->plan_set);
        CHECK(same_rows(ra, rb));
        CHECK(a.reads == std::vector<std::string>{"walk:n1", "walk:n2", "walk:u1"});
        CHECK(a.reads == b.reads);
    }
}

TEST_CASE("walk cursor: the deepest position seals under the walk's label within the bound; one level more is not held",
          "[certificates_walk][cursor]") {
    const auto deepest = [](std::size_t depth) {
        fsr::Position p;
        p.root_dev = UINT64_MAX;
        p.root_file_id = UINT64_MAX;
        for (std::size_t i = 0; i < depth; ++i)
            p.dirs.push_back({std::string(fsr::kMaxNameBytes, 'n'), UINT64_MAX, UINT64_MAX});
        p.after = std::string(fsr::kMaxNameBytes, 'a');
        cd::rd::FileStamp stamp;
        stamp.dev = stamp.id = stamp.size = UINT64_MAX;
        stamp.mtime_s = stamp.mtime_ns = stamp.ctime_s = stamp.ctime_ns = INT64_MAX;
        cd::CursorState c;
        // every field at the bound its decode holds: the longest text a position can have
        c.position = cd::detail::encode_file_pos({p, cd::kMaxFilePosCount, stamp, cd::kMaxFilePosCount, cd::kMaxReadTries - 1,
                                                  cd::kBatchCandidates, std::string(cd::kPosGuardHex, 'f'),
                                                  cd::kMaxPassSlices - 1});
        REQUIRE(cd::detail::decode_file_pos(c.position).has_value());
        c.sequence = UINT64_MAX;
        c.generation = UINT32_MAX;
        c.prior_gaps = UINT32_MAX;
        c.key = std::string(cw::kMaxWalkUnitIdBytes, 'k');
        c.kind = std::string(cw::kDiskKind);
        c.done_digest.fill(0xFF);
        c.stalls = UINT8_MAX;
        c.pending_occ.fill(0xFF);
        c.pending_row = UINT32_MAX;
        c.stage = 3;
        return c;
    };
    const cd::CursorState c = deepest(cw::kWalkDiskDepth);
    const std::string token = cd::encode_cursor(c, test_key(), cw::kWalkCursor);
    REQUIRE_FALSE(token.empty());
    CHECK(token.size() <= cw::kWalkMaxCursorBytes);
    CHECK(token.size() <= cw::sealed_bytes_of_deepest_walk_cursor(cw::kWalkDiskDepth));
    const auto back = cd::decode_cursor(token, test_key(), cw::kWalkCursor);
    REQUIRE(back.has_value());
    CHECK(back->position == c.position);
    CHECK(cd::encode_cursor(deepest(cw::kWalkDiskDepth + 1), test_key(), cw::kWalkCursor).empty());
}

TEST_CASE("walk cursor: a walk cursor round-trips the root and frame birth stamps", "[certificates_walk][cursor]") {
    fsr::Position p;
    p.root_dev = 7;
    p.root_file_id = 9;
    p.root_birth = 0x0123456789ABCDULL; // seven bytes, the top one set
    p.dirs.push_back({"a", 1, 2, fsr::kBirthMicrosMax});
    p.dirs.push_back({"b", 3, 4, 0x00FEDCBA987654ULL});
    p.dirs.push_back({"c", 5, 6, 0}); // a frame of unknown creation time stays unknown
    p.after = "z";
    cd::CursorState c;
    c.position = cd::detail::encode_file_pos({p, 0, std::nullopt});
    REQUIRE_FALSE(c.position.empty());
    c.stage = 3;
    const std::string token = cd::encode_cursor(c, test_key(), cw::kWalkCursor);
    REQUIRE_FALSE(token.empty());
    const auto back = cd::decode_cursor(token, test_key(), cw::kWalkCursor);
    REQUIRE(back.has_value());
    const auto pos = cd::detail::decode_file_pos(back->position);
    REQUIRE(pos.has_value());
    CHECK(pos->pos.root_birth == p.root_birth);
    REQUIRE(pos->pos.dirs.size() == 3);
    CHECK(pos->pos.dirs[0].birth == fsr::kBirthMicrosMax);
    CHECK(pos->pos.dirs[1].birth == 0x00FEDCBA987654ULL);
    CHECK(pos->pos.dirs[2].birth == 0);
    CHECK(pos->pos == p);
}

TEST_CASE("walk cursor: a directory replaced between two slices with the same file id is a restart",
          "[certificates_walk][cursor]") {
    Rig rig;
    const auto old_one = pem_of(synthetic("kept"));
    const auto first_new = pem_of(synthetic("first"));
    rig.add("/r/d/m.pem", old_one);
    rig.add("/r/d/z.pem", pem_of(synthetic("last")));
    std::uint64_t birth = 1'000'000; // the creation stamp the fake leg reports for /r/d
    bool park = false;
    const auto slice = [&](const std::string& cursor, std::size_t chunk_items = 256) {
        std::map<std::string, std::string> p;
        if (!cursor.empty())
            p["cursor"] = cursor;
        const cd::Request req = request_of(p);
        cw::WalkCtx ctx;
        ctx.platform.stop = [&] { return park; };
        auto stages = cw::walk_stages(ctx, no_sources(), no_sources(),
                                      [] {
                                          cw::WalkVolumes v;
                                          v.units.push_back({"/r", "/r", {}});
                                          return v;
                                      },
                                      [&](const cw::WalkUnit&, const std::function<bool()>& stop) {
                                          cd::FileLeg l = rig.leg();
                                          const auto page = l.fs.list_page;
                                          l.fs.list_page = [&, page](const std::string& d, const fsw::ListFloor& f,
                                                                     std::size_t cap, const std::function<bool()>& s) {
                                              auto r = page(d, f, cap, s);
                                              if (d == "/r/d")
                                                  r.birth = birth;
                                              return r;
                                          };
                                          l.stop = stop;
                                          return l;
                                      });
        cd::SliceEnv env = walk_env(req, std::move(stages), [&] { return park; });
        env.chunk_items = chunk_items;
        env.request = &req;
        Answer a;
        a.result = cd::run_slice(env, [&](std::string_view row) {
            a.rows.emplace_back(row);
            if (chunk_items == 1 && row.starts_with("cert|"))
                park = true; // the first slice ends after its first file: a read of one file ends at the walker's own position
        });
        park = false;
        return a;
    };
    const Answer one = slice({}, 1);
    REQUIRE_FALSE(one.cursor().empty());
    CHECK(rows_of_kind({one}, "cert") == 1); // m.pem; the slice ended before z.pem was delivered

    // The directory is made again under the same device and file id: a name before the recorded position now exists.
    rig.add("/r/d/a.pem", first_new);
    SECTION("the same creation stamp resumes after the recorded position") {
        const Answer two = slice(one.cursor());
        CHECK(rows_of_kind({two}, "cert") == 1); // only z.pem: a.pem sorts before the position
        CHECK(two.cursor().empty());
    }
    SECTION("a different creation stamp restarts the directory and reports what the new one holds") {
        birth = 2'000'000;
        const Answer two = slice(one.cursor());
        CHECK(rows_of_kind({two}, "cert") == 3); // a.pem, m.pem and z.pem, each read from the start
        CHECK(two.cursor().empty());
    }
}

TEST_CASE("walk cursor: a directory one level below the disk depth is a depth gap, never cursor_unavailable",
          "[certificates_walk][cursor]") {
    Rig rig;
    std::string dir = "/r";
    for (std::size_t i = 1; i <= cw::kWalkDiskDepth; ++i)
        dir += "/d";
    rig.add(dir + "/within.pem", leaf_pem()); // the 45th level: walked
    rig.add(dir + "/d/beyond.pem", pem_of(synthetic("beyond"))); // the 46th: not
    const auto req = request_of();
    const auto answers = run_walk(rig, "/r", req);
    std::string all;
    for (const auto& a : answers)
        for (const auto& r : a.rows)
            all += r + "\n";
    CHECK(rows_of_kind(answers, "cert") == 1); // only the one at the walked depth
    CHECK(all.find("cursor_unavailable") == std::string::npos);
    CHECK(all.find("|partial|walk_budget|") != std::string::npos);
}

TEST_CASE("walk cursor: a cursor of another action or another source_kinds is bad_cursor before any read, the issuing one resumes",
          "[certificates_walk][cursor]") {
    int reads = 0;
    // a source that ends its first slice with a cursor: its first read is interrupted
    const auto cutting = [&reads](const std::string& id, const std::string& kind) {
        cd::Source s;
        s.id = id;
        s.kind = kind;
        s.read = [&reads](const std::string& position, std::size_t, std::size_t) {
            ++reads;
            cd::Chunk c;
            if (position.empty()) {
                c.finished = false;
                c.interrupted = true;
                c.end_position = "p1";
            }
            return c;
        };
        return s;
    };
    const auto plain_env = [&](const cd::Request& req, const std::string& id, const std::string& kind, const cd::CursorShape& shape) {
        cd::SliceEnv e;
        e.request = &req;
        e.cursor = shape;
        e.key.value = test_key();
        e.decode = real_decode;
        e.make_plan = [&, id, kind] { return std::vector<cd::Source>{cutting(id, kind)}; };
        return e;
    };
    const auto walk_stages_env = [&](const cd::Request& req, const std::string& id, const std::string& kind) {
        cw::WalkCtx ctx;
        auto stages = cw::walk_stages(ctx, [&, id, kind] { return std::vector<cd::Source>{cutting(id, kind)}; }, no_sources(),
                                      [] { return cw::WalkVolumes{}; },
                                      [](const cw::WalkUnit&, const std::function<bool()>&) { return cd::FileLeg{}; });
        return walk_env(req, std::move(stages));
    };
    const auto is_bad_cursor = [](const Answer& a) { return a.trailer().starts_with("discover|invalid|bad_cursor|"); };

    // Each pair is issued for the SAME request (one query hash) over the same one-source plan (one plan, one stage):
    // the seal label is the only thing that tells a walk cursor from a discover or a scan cursor, so a refusal here is the
    // label's and nothing else's. Each pair names the plain action's own label and vocabulary.
    struct Pair {
        std::string kinds, id, kind;
        std::span<const std::string_view> vocabulary;
        cd::CursorShape shape;
    };
    for (const Pair& pair : {Pair{"machine", "discover:x", "machine", cd::kSourceKinds, cd::CursorShape{}},
                             Pair{"file", "scan:x", "file", cd::kScanSourceKinds, yuzu::certificates_scan::kScanCursor}}) {
        INFO(pair.id);
        const auto plain_req = request_of({{"source_kinds", pair.kinds}}, pair.vocabulary);
        const auto walk_req = request_of({{"source_kinds", pair.kinds}});
        REQUIRE(plain_req.error.empty());
        REQUIRE(walk_req.error.empty());
        REQUIRE(plain_req.query_hash == walk_req.query_hash); // the request is the same: only the label can differ
        const Answer plain_issued = run(plain_env(plain_req, pair.id, pair.kind, pair.shape), plain_req);
        const Answer walk_issued = run(walk_stages_env(walk_req, pair.id, pair.kind), walk_req);
        REQUIRE_FALSE(plain_issued.cursor().empty());
        REQUIRE_FALSE(walk_issued.cursor().empty());

        reads = 0;
        const auto into_walk = request_of({{"source_kinds", pair.kinds}, {"cursor", plain_issued.cursor()}});
        CHECK(is_bad_cursor(run(walk_stages_env(into_walk, pair.id, pair.kind), into_walk)));
        const auto into_plain = request_of({{"source_kinds", pair.kinds}, {"cursor", walk_issued.cursor()}}, pair.vocabulary);
        CHECK(is_bad_cursor(run(plain_env(into_plain, pair.id, pair.kind, pair.shape), into_plain)));
        CHECK(reads == 0); // no source was read by either refusal

        // the controls: each action resumes the cursor it issued, with the same request and plan
        const auto walk_again = request_of({{"source_kinds", pair.kinds}, {"cursor", walk_issued.cursor()}});
        CHECK_FALSE(is_bad_cursor(run(walk_stages_env(walk_again, pair.id, pair.kind), walk_again)));
        const auto plain_again = request_of({{"source_kinds", pair.kinds}, {"cursor", plain_issued.cursor()}}, pair.vocabulary);
        CHECK_FALSE(is_bad_cursor(run(plain_env(plain_again, pair.id, pair.kind, pair.shape), plain_again)));
        CHECK(reads > 0);
    }

    // a walk cursor under another source_kinds is refused by the query hash, before any read
    const auto walk_req = request_of({{"source_kinds", "machine"}});
    const Answer walk_issued = run(walk_stages_env(walk_req, "discover:x", "machine"), walk_req);
    REQUIRE_FALSE(walk_issued.cursor().empty());
    reads = 0;
    const auto other_kinds = request_of({{"source_kinds", "disk"}, {"cursor", walk_issued.cursor()}});
    CHECK(is_bad_cursor(run(walk_stages_env(other_kinds, "discover:x", "machine"), other_kinds)));
    CHECK(reads == 0);
}

// ---- one walk at a time, and the busy answers ----

TEST_CASE("walk slot: a held walk slot answers action_in_progress with the cursor it was given, building no plan and reading no load",
          "[certificates_walk][slot]") {
    // the slot is the action slot of the walk family; a hold is released by its destructor, a throw included
    CHECK_THROWS_AS(([] {
                        const auto hold = yuzu::agent::try_hold_action_slot(yuzu::agent::ActionSlotId::certificates_walk);
                        throw std::runtime_error("slice");
                    })(),
                    std::runtime_error);
    {
        const auto held = yuzu::agent::try_hold_action_slot(yuzu::agent::ActionSlotId::certificates_walk);
        REQUIRE(held); // the next walk runs
        const auto second = yuzu::agent::try_hold_action_slot(yuzu::agent::ActionSlotId::certificates_walk);
        CHECK_FALSE(second);
        int plans = 0;
        int readings = 0;
        cw::WalkCtx ctx;
        const auto req = request_of();
        cd::CursorState good;
        good.query = req.query_hash;
        const std::string token = cd::encode_cursor(good, test_key(), cw::kWalkCursor);
        const auto resume = request_of({{"cursor", token}});
        cd::SliceEnv env = walk_env(resume, cw::walk_stages(ctx, [&] { ++plans; return std::vector<cd::Source>{}; }, no_sources(),
                                                            [&] { ++plans; return cw::WalkVolumes{}; },
                                                            [](const cw::WalkUnit&, const std::function<bool()>&) { return cd::FileLeg{}; }));
        env.busy_reason = [&] {
            return cg::admit(static_cast<bool>(second), [&] {
                ++readings;
                return false;
            });
        };
        const Answer busy = run(env, resume);
        CHECK(busy.trailer().starts_with("discover|busy|action_in_progress|"));
        CHECK(busy.cursor() == token); // the cursor it was given, untouched
        CHECK(plans == 0);             // no plan was built
        CHECK(readings == 0);          // and no load was read
    }
    // the slot is free again
    CHECK(yuzu::agent::try_hold_action_slot(yuzu::agent::ActionSlotId::certificates_walk));
}

TEST_CASE("walk busy: a busy device answers device_busy once the slot admits, and neither busy answer builds a plan",
          "[certificates_walk][busy]") {
    int readings = 0;
    const auto device = [&] {
        ++readings;
        return true;
    };
    int plans = 0;
    cw::WalkCtx ctx;
    const auto stages = [&] {
        return cw::walk_stages(ctx, [&] { ++plans; return std::vector<cd::Source>{}; }, [&] { ++plans; return std::vector<cd::Source>{}; },
                               [&] { ++plans; return cw::WalkVolumes{}; },
                               [](const cw::WalkUnit&, const std::function<bool()>&) { return cd::FileLeg{}; });
    };
    const auto req = request_of();
    for (const bool slot_admitted : {false, true}) {
        readings = 0;
        cd::SliceEnv env = walk_env(req, stages());
        env.busy_reason = [&] { return cg::admit(slot_admitted, device); };
        const Answer a = run(env, req);
        CHECK(a.trailer().starts_with(slot_admitted ? "discover|busy|device_busy|" : "discover|busy|action_in_progress|"));
        CHECK(readings == (slot_admitted ? 1 : 0));
        CHECK(plans == 0); // the discover plan, the scan plan and read_volumes: none ran
    }
    // a refused cursor answers bad_cursor and takes no load reading
    readings = 0;
    const auto bad = request_of({{"cursor", "cd1.garbage.00000000000000000000000000000000"}});
    cd::SliceEnv env = walk_env(bad, stages());
    env.busy_reason = [&] { return cg::admit(true, device); };
    CHECK(run(env, bad).trailer().starts_with("discover|invalid|bad_cursor|"));
    CHECK(readings == 0);
    // the control: neither busy, the slice runs
    cd::SliceEnv free_env = walk_env(req, stages());
    free_env.busy_reason = [&] { return cg::admit(true, [] { return false; }); };
    const Answer ran = run(free_env, req);
    CHECK(ran.trailer().starts_with("discover|ok|"));
    CHECK(plans > 0);
}

// ---- acceptance over an in-memory tree ----

TEST_CASE("walk acceptance: a certificate in a directory no table lists is found", "[certificates_walk][acceptance]") {
    Rig rig;
    rig.add("/r/opt/vendor/lib/app/server.pem", leaf_pem());
    rig.add("/r/opt/vendor/readme.txt", "no certificate here");
    const auto req = request_of();
    const auto answers = run_walk(rig, "/r", req);
    REQUIRE(answers.size() == 1);
    CHECK(rows_of_kind(answers, "cert") == 1);
    const auto occ = std::ranges::find_if(answers[0].rows, [](const std::string& r) { return r.starts_with("occ|"); });
    REQUIRE(occ != answers[0].rows.end());
    CHECK(occ->find("/r/opt/vendor/lib/app/server.pem") != std::string::npos);
    CHECK(columns(*occ)[3] == "disk"); // the row says which stage found it
}

TEST_CASE("walk acceptance: the disk unit opens only the files scan's candidate rule admits; a name it recognises is reported, never read",
          "[certificates_walk][acceptance][admit]") {
    Rig rig;
    rig.add("/r/ok.pem", leaf_pem());
    rig.add("/r/secret.key", leaf_pem()); // an extension the rule skips, holding certificate content: never opened
    rig.add("/r/dump.log", leaf_pem());
    rig.add("/r/cert8.db", "legacy database bytes"); // recognised by name, never read
    cw::WalkCtx ctx;
    const auto req = request_of();
    const Answer a = run(walk_env(req, stages_over(rig, "/r", ctx)), req);
    const auto read = [&](const char* path) { return std::ranges::find(rig.touched, path) != rig.touched.end(); };
    CHECK(read("/r/ok.pem"));
    CHECK_FALSE(read("/r/secret.key"));
    CHECK_FALSE(read("/r/dump.log"));
    CHECK_FALSE(read("/r/cert8.db"));
    CHECK(a.count("cert") == 1); // the .pem only
    std::string unit;
    for (const auto& row : a.rows)
        if (row.starts_with("coverage|") && columns(row)[1] == "walk:/r")
            unit = columns(row)[3] + "|" + columns(row)[4];
    CHECK(unit == "partial|format_unsupported"); // cert8.db is named and not read
    // the control: a walk with no rule (what discover does) opens every file, so the rule is what kept these three shut
    Rig open;
    open.add("/r/secret.key", leaf_pem());
    open.add("/r/cert8.db", "legacy database bytes");
    cd::FileRoot root;
    root.id = "walk:/r";
    root.kind = "disk";
    root.root = "/r";
    root.store_id = "/r";
    root.parse = scan::scan_parser(nullptr);
    const cd::ReadFn read_all = cd::file_reader(root, open.leg());
    for (std::string position;;) {
        const cd::Chunk c = read_all(position, 256, 1u << 24);
        REQUIRE(c.ok);
        if (c.finished)
            break;
        position = c.end_position;
    }
    CHECK(std::ranges::find(open.touched, "/r/secret.key") != open.touched.end());
    CHECK(std::ranges::find(open.touched, "/r/cert8.db") != open.touched.end());
}

TEST_CASE("walk acceptance: the disk unit reads a file of each relatives extension, and never one inside a key directory",
          "[certificates_walk][acceptance][relatives]") {
    const std::string crl = as_string(rv::from_hex(rv::kCrlHex));
    const std::string csr = as_string(rq::from_hex(rq::kRealCsrHex));
    const std::string ocsp = as_string(rv::from_hex(rv::kOcspHex));
    Rig rig;
    rig.add("/r/pki/a.crl", crl);
    rig.add("/r/pki/b.csr", csr);
    rig.add("/r/pki/c.ocsp", ocsp);
    rig.add("/r/pki/d.ac", crl);              // not an extension of a relative: never opened
    rig.add("/r/home/u/.ssh/e.crl", crl);     // a key directory is read by file name only
    cw::WalkCtx ctx;
    const auto req = request_of();
    const Answer a = run(walk_env(req, stages_over(rig, "/r", ctx)), req);
    const auto read = [&](const char* path) { return std::ranges::find(rig.touched, path) != rig.touched.end(); };
    CHECK(read("/r/pki/a.crl"));
    CHECK(read("/r/pki/b.csr"));
    CHECK(read("/r/pki/c.ocsp"));
    CHECK_FALSE(read("/r/pki/d.ac"));
    CHECK_FALSE(read("/r/home/u/.ssh/e.crl"));
    const auto has_cert_row = [&](const std::string& bytes, const char* kind) {
        const std::string prefix = "cert|" + sc::object_id({reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size()}) + "|" + kind + "|";
        return std::ranges::any_of(a.rows, [&](const std::string& r) { return r.starts_with(prefix); });
    };
    CHECK(has_cert_row(crl, "crl"));
    CHECK(has_cert_row(csr, "csr"));
    CHECK(has_cert_row(ocsp, "ocsp_response"));
    CHECK(a.count("cert") == 3); // the three files read; the two never opened add none
    // the request is delivered with no bytes rows, in a disk unit as in a scan root
    const std::string csr_id = sc::object_id({reinterpret_cast<const unsigned char*>(csr.data()), csr.size()});
    CHECK(std::ranges::none_of(a.rows, [&](const std::string& r) { return r.starts_with("bytes|" + csr_id + "|"); }));
}

TEST_CASE("walk acceptance: the disk unit reads a status-only OCSP response (a short-form DER length) by its name",
          "[certificates_walk][acceptance][relatives]") {
    const std::string status = as_string(rv::ocsp_status_only(3)); // `30 03 0a 01 03`
    Rig rig;
    rig.add("/r/pki/answer.ocsp", status);
    rig.add("/r/pki/notes.txt", status); // the same bytes under a tier 2 name are no sniff hit: opened for the sniff only
    cw::WalkCtx ctx;
    const auto req = request_of();
    const Answer a = run(walk_env(req, stages_over(rig, "/r", ctx)), req);
    const std::string prefix =
        "cert|" + sc::object_id({reinterpret_cast<const unsigned char*>(status.data()), status.size()}) + "|ocsp_response|";
    CHECK(a.count("cert") == 1);
    CHECK(std::ranges::any_of(a.rows, [&](const std::string& r) { return r.starts_with(prefix); }));
}

TEST_CASE("walk acceptance: a file reached by two stages is reported by each, as two occurrences of one certificate",
          "[certificates_walk][acceptance][stages]") {
    // ADR-3010 D12: the scan stage walks /r/s and the disk unit walks /r, which holds /r/s: the same file is read by both
    Rig rig;
    rig.add("/r/s/a.pem", leaf_pem());
    cw::WalkCtx ctx;
    const auto stages = cw::walk_stages(
        ctx, no_sources(),
        [&rig] {
            cd::FileLeg leg = rig.leg();
            return std::vector<cd::Source>{scan::scan_source({"/r/s", 2}, leg, nullptr)};
        },
        [] {
            cw::WalkVolumes v;
            v.units.push_back({"/r", "/r", {}});
            return v;
        },
        [&rig](const cw::WalkUnit&, const std::function<bool()>& stop) {
            cd::FileLeg l = rig.leg();
            l.stop = stop;
            return l;
        });
    const auto req = request_of();
    const Answer a = run(walk_env(req, stages), req);
    CHECK(a.cursor().empty());
    CHECK(coverage_ids(a) == std::vector<std::string>{"scan:/r/s", "walk:/r"});
    CHECK(a.count("cert") == 1); // one identity
    REQUIRE(a.count("occ") == 2); // and an occurrence from each stage
    std::vector<std::string> occurrences;
    for (const auto& row : a.rows)
        if (row.starts_with("occ|"))
            occurrences.push_back(row);
    CHECK(occurrences[0] != occurrences[1]);
    CHECK(occurrences[0].find("scan:/r/s") != std::string::npos);
    CHECK(occurrences[1].find("walk:/r") != std::string::npos);
    for (const auto& row : a.rows)
        if (row.starts_with("coverage|"))
            CHECK(columns(row)[5] == "objects=1"); // each stage counts the file it read
}

TEST_CASE("walk acceptance: a request that names no disk kind starts no disk read",
          "[certificates_walk][acceptance][kinds]") {
    // the runner's safety claim (source_kinds `trust`) rests on this: no leg call reaches a path
    Rig rig;
    rig.add("/r/a.pem", leaf_pem());
    cw::WalkCtx ctx;
    for (const char* kinds : {"trust", "machine,file", "trust,user,service,policy,enterprise"}) {
        INFO(kinds);
        const auto req = request_of({{"source_kinds", kinds}});
        REQUIRE(req.error.empty());
        const Answer a = run(walk_env(req, stages_over(rig, "/r", ctx)), req);
        CHECK(rig.touched.empty()); // no listing, no root check, no read
        CHECK(rig.reads_from_zero == 0);
        CHECK(coverage_ids(a).empty()); // and no unit's coverage row
        CHECK(a.cursor().empty());
    }
    // the control: the same walk with `disk` among the kinds opens the unit
    const auto with_disk = request_of({{"source_kinds", "trust,disk"}});
    const Answer a = run(walk_env(with_disk, stages_over(rig, "/r", ctx)), with_disk);
    CHECK_FALSE(rig.touched.empty());
    CHECK(a.count("cert") == 1);
    CHECK(coverage_ids(a) == std::vector<std::string>{"walk:/r"});
}

TEST_CASE("walk acceptance: a certificate inside a 50,001-entry directory is found across two pages and two slices",
          "[certificates_walk][acceptance]") {
    Rig rig;
    auto& entries = rig.mem.dirs["/r/big"];
    for (std::size_t i = 0; i < 50'000; ++i) {
        char name[24];
        std::snprintf(name, sizeof name, "f%05zu.dat", i);
        entries.push_back({name, fsw::DirEntry::Type::file});
    }
    entries.push_back({"zzz.pem", fsw::DirEntry::Type::file});
    rig.mem.dirs["/r"] = {{"big", fsw::DirEntry::Type::dir}};
    rig.data["/r/big/zzz.pem"] = leaf_pem();
    bool park = false;
    bool fired = false;
    const auto before_page = [&](cd::FileLeg& l) {
        const auto page = l.fs.list_page;
        l.fs.list_page = [&, page](const std::string& d, const fsw::ListFloor& f, std::size_t cap, const std::function<bool()>& s) {
            if (d == "/r/big" && !f.name.empty() && !fired) { // the stop fires as the second page is read, once
                fired = true;
                park = true;
                return fsw::interrupted_page();
            }
            return page(d, f, cap, s);
        };
    };
    std::vector<Answer> answers;
    std::string cursor;
    for (int slice = 0; slice < 6; ++slice) {
        std::map<std::string, std::string> p;
        if (!cursor.empty())
            p["cursor"] = cursor;
        const cd::Request req = request_of(p);
        cw::WalkCtx ctx;
        ctx.platform.stop = [&] { return park; };
        auto stages = cw::walk_stages(ctx, no_sources(), no_sources(),
                                      [] {
                                          cw::WalkVolumes v;
                                          v.units.push_back({"/r", "/r", {}});
                                          return v;
                                      },
                                      [&](const cw::WalkUnit&, const std::function<bool()>& stop) {
                                          cd::FileLeg l = rig.leg();
                                          before_page(l);
                                          l.stop = stop;
                                          return l;
                                      });
        answers.push_back(run(walk_env(req, std::move(stages), [&] { return park; }), req));
        park = false; // the next slice has its whole budget
        cursor = answers.back().cursor();
        if (cursor.empty())
            break;
    }
    CHECK(answers.size() == 2); // the first slice ended inside the second page, the second read it again
    CHECK(rows_of_kind(answers, "cert") == 1);
    for (const auto& a : answers)
        CHECK(a.trailer().find("|invalid|") == std::string::npos);
    CHECK(rows_of_kind(answers, "coverage") >= 1);
    CHECK(answers.back().cursor().empty());
}

TEST_CASE("walk acceptance: a 3 MiB object read in more than one chunk is read twice and its bytes reassemble across slices",
          "[certificates_walk][acceptance]") {
    Rig rig;
    const std::string der = synthetic("big", 3u * 1024 * 1024);
    REQUIRE(der.size() > 3u * 1024 * 1024);
    rig.add("/r/data/big.der", der);
    const auto req = request_of();
    const auto answers = run_walk(rig, "/r", req, {}, 600u << 10, 200u << 10);
    CHECK(answers.size() > 2); // the object's rows span several slices
    // each slice that carries rows of the object reads it twice and compares the two reads
    CHECK(rig.reads_from_zero >= 2);
    CHECK(rig.reads_from_zero % 2 == 0);
    std::string assembled;
    std::size_t expected_offset = 0;
    for (const auto& a : answers)
        for (const auto& row : a.rows) {
            if (!row.starts_with("bytes|"))
                continue;
            const auto c = columns(row);
            REQUIRE(c.size() == 5);
            CHECK(std::stoul(c[2]) == expected_offset);
            const auto chunk = yuzu::shared::base64_decode(c[4]);
            REQUIRE(chunk.has_value());
            assembled.append(chunk->begin(), chunk->end());
            expected_offset += chunk->size();
        }
    CHECK(assembled == der);
    CHECK(rows_of_kind(answers, "cert") == 1);
}

TEST_CASE("walk acceptance: 5,000 certificates in 50 directories across slices are each delivered once, the last slice carries no cursor",
          "[certificates_walk][acceptance]") {
    Rig rig;
    for (int dir = 0; dir < 50; ++dir)
        for (int i = 0; i < 100; ++i) {
            char path[64];
            std::snprintf(path, sizeof path, "/r/d%02d/c%03d.pem", dir, i);
            rig.add(path, pem_of(synthetic("cert-" + std::to_string(dir) + "-" + std::to_string(i))));
        }
    const auto req = request_of();
    const auto answers = run_walk(rig, "/r", req, {}, 4u << 20, 1u << 20);
    REQUIRE(answers.size() > 1);
    std::set<std::string> ids;
    std::size_t certs = 0;
    for (const auto& a : answers)
        for (const auto& row : a.rows)
            if (row.starts_with("cert|")) {
                ++certs;
                ids.insert(columns(row)[1]);
            }
    CHECK(certs == 5000);
    CHECK(ids.size() == 5000);
    CHECK(answers.back().cursor().empty());
    for (std::size_t i = 0; i + 1 < answers.size(); ++i)
        CHECK_FALSE(answers[i].cursor().empty());
}

TEST_CASE("walk acceptance: a stop inside the second page and again inside the second read still delivers the 3 MiB object once",
          "[certificates_walk][acceptance]") {
    Rig rig;
    auto& entries = rig.mem.dirs["/r/big"];
    for (std::size_t i = 0; i < 50'000; ++i) {
        char name[24];
        std::snprintf(name, sizeof name, "f%05zu.dat", i);
        entries.push_back({name, fsw::DirEntry::Type::file});
    }
    entries.push_back({"zzz.der", fsw::DirEntry::Type::file});
    rig.mem.dirs["/r"] = {{"big", fsw::DirEntry::Type::dir}};
    const std::string der = synthetic("composed", 3u * 1024 * 1024);
    rig.data["/r/big/zzz.der"] = der;
    bool park = false;
    int pages = 0;
    bool second_read_cut = false;
    std::vector<Answer> answers;
    std::string cursor;
    for (int slice = 0; slice < 40; ++slice) {
        std::map<std::string, std::string> p;
        if (!cursor.empty())
            p["cursor"] = cursor;
        const cd::Request req = request_of(p);
        cw::WalkCtx ctx;
        ctx.platform.stop = [&] { return park; };
        auto stages = cw::walk_stages(ctx, no_sources(), no_sources(),
                                      [] {
                                          cw::WalkVolumes v;
                                          v.units.push_back({"/r", "/r", {}});
                                          return v;
                                      },
                                      [&](const cw::WalkUnit&, const std::function<bool()>& stop) {
                                          cd::FileLeg l = rig.leg();
                                          const auto page = l.fs.list_page;
                                          l.fs.list_page = [&, page](const std::string& d, const fsw::ListFloor& f, std::size_t cap,
                                                                     const std::function<bool()>& s) {
                                              if (d == "/r/big" && ++pages == 2) { // the stop fires inside the second page
                                                  park = true;
                                                  return fsw::interrupted_page();
                                              }
                                              return page(d, f, cap, s);
                                          };
                                          const auto read = l.read_chunk;
                                          l.read_chunk = [&, read](const std::string& p2, std::uint64_t o, std::size_t n) {
                                              if (!second_read_cut && rig.reads_from_zero == 1 && o == 0 && p2.ends_with(".der")) {
                                                  second_read_cut = true; // the second read of the file begins: the stop fires
                                                  park = true;
                                              }
                                              return read(p2, o, n);
                                          };
                                          l.stop = stop;
                                          return l;
                                      });
        answers.push_back(run(walk_env(req, std::move(stages), [&] { return park; }, 600u << 10, 200u << 10), req));
        park = false;
        cursor = answers.back().cursor();
        if (cursor.empty())
            break;
    }
    REQUIRE(second_read_cut);
    CHECK(answers.back().cursor().empty());
    CHECK(rows_of_kind(answers, "cert") == 1); // delivered once
    std::string assembled;
    for (const auto& a : answers)
        for (const auto& row : a.rows)
            if (row.starts_with("bytes|")) {
                const auto chunk = yuzu::shared::base64_decode(columns(row)[4]);
                REQUIRE(chunk.has_value());
                assembled.append(chunk->begin(), chunk->end());
            }
    CHECK(assembled == der);
    for (const auto& a : answers)
        for (const auto& row : a.rows)
            CHECK(row.find("deadline_exceeded") == std::string::npos); // a cut that was tried again is never a gap
}

TEST_CASE("walk acceptance: no leg call reaches a path in a user directory, a volume mounted in one gives no row",
          "[certificates_walk][acceptance]") {
    Rig rig;
    rig.mem.dirs["/"] = {{"Users", fsw::DirEntry::Type::dir}};
    rig.add("/Users/alice/Documents/user.pem", leaf_pem()); // beneath a volume mounted at /Users/alice/Documents
    rig.add("/Users/Shared/vol/shared.pem", leaf_pem());
    // a volume mounted at /Volumes/Ext: its root and its Shared are read, its home and the volume mounted in it are not
    rig.mem.dirs["/"].push_back({"Volumes", fsw::DirEntry::Type::dir});
    rig.add("/Volumes/Ext/ext-root.pem", leaf_pem());
    rig.add("/Volumes/Ext/Users/Shared/ext-shared.pem", leaf_pem());
    rig.add("/Volumes/Ext/Users/alice/ext-home.pem", leaf_pem());
    rig.add("/Volumes/Ext/Users/alice/vol/ext-home-vol.pem", leaf_pem());
    yuzu::shared::MountTable table;
    table.entries = {mount("/", "apfs", 1),      mount("/Users/alice/Documents", "apfs", 2), mount("/Users/Shared/vol", "apfs", 3),
                     mount("/Volumes/Ext", "apfs", 4), mount("/Volumes/Ext/Users/alice/vol", "apfs", 5)};
    const auto volumes = std::make_shared<const cw::WalkVolumes>(cw::volumes_of(fsr::build_plan(table, "/", fsr::Os::macos), fsr::Os::macos));
    REQUIRE(unit_paths(*volumes) == std::vector<std::string>{"/", "/Users/Shared/vol", "/Volumes/Ext"});
    cw::WalkCtx ctx;
    const auto req = request_of();
    const Answer a = run(walk_env(req, cw::walk_stages(ctx, no_sources(), no_sources(), [volumes] { return *volumes; },
                                                       [&rig](const cw::WalkUnit&, const std::function<bool()>& stop) {
                                                           cd::FileLeg l = rig.leg();
                                                           l.stop = stop;
                                                           return l;
                                                       })),
                         req);
    const auto in_user_dir = [&](const std::string& path) { return cw::in_user_dir(path, *volumes); };
    for (const auto& path : rig.touched) {
        INFO(path);
        CHECK_FALSE(in_user_dir(path)); // not a listing, a root check or a read
    }
    std::string all;
    for (const auto& row : a.rows)
        all += row + "\n";
    CHECK(all.find("/Users/alice/Documents") == std::string::npos); // no row names it
    CHECK(all.find("/Volumes/Ext/Users/alice") == std::string::npos);
    CHECK(all.find("/Users/Shared/vol/shared.pem") != std::string::npos); // the control: a certificate outside is found
    CHECK(all.find("/Volumes/Ext/ext-root.pem") != std::string::npos);
    CHECK(all.find("/Volumes/Ext/Users/Shared/ext-shared.pem") != std::string::npos);
}

TEST_CASE("walk acceptance: a cursor sealed under another key is bad_cursor before any read",
          "[certificates_walk][acceptance]") {
    Rig rig;
    rig.add("/r/a.pem", leaf_pem());
    cd::CursorState state;
    state.query = request_of().query_hash;
    state.stage = 3;
    state.plan_set = false; // a cursor at the start of the units stage: no plan digest to compare
    st::Key other = test_key();
    other[0] ^= 0xFF;
    const std::string foreign = cd::encode_cursor(state, other, cw::kWalkCursor);
    cw::WalkCtx ctx;
    const auto bad = request_of({{"cursor", foreign}});
    rig.reads_from_zero = 0;
    const Answer refused = run(walk_env(bad, stages_over(rig, "/r", ctx)), bad);
    CHECK(refused.trailer().starts_with("discover|invalid|bad_cursor|"));
    CHECK(rig.touched.empty());
    // the control: the issuing key resumes
    const auto good = request_of({{"cursor", cd::encode_cursor(state, test_key(), cw::kWalkCursor)}});
    CHECK_FALSE(run(walk_env(good, stages_over(rig, "/r", ctx)), good).trailer().starts_with("discover|invalid|"));
}

namespace {

/// A disk unit whose root IS (or lies below) a key directory: `name` is read from it, and a certificate file and a
/// private-key-looking name beside it are never opened. The listing of `root` names `dir_owner` as its owner.
KeyDirRun walk_rooted(const std::string& root, const std::string& name, const std::string& bytes,
                      std::optional<std::uint64_t> dir_owner, std::uint64_t file_owner, std::uint64_t links) {
    Rig rig;
    rig.add(root + "/" + name, bytes);
    rig.add(root + "/leaf.pem", leaf_pem());
    rig.add(root + "/server.key", leaf_pem());
    return walk_rig(rig, root, dir_owner, file_owner, links, root);
}

/// The four answers of the owner and one-link rule for a unit rooted in a key directory (#10062): the directory's owner's
/// file with one link is read, another account's file is refused, a second hard link is refused, and a directory whose
/// owner is unknown refuses before any read. `own` is how many items the clean file gives.
void check_rooted_key_dir(const std::string& root, const std::string& name, const std::string& bytes, sc::Kind kind) {
    INFO(root);
    const std::string file = root + "/" + name;
    const auto opened_only_admitted = [&](const KeyDirRun& r) {
        CHECK(std::ranges::count(r.touched, root + "/leaf.pem") == 0);
        CHECK(std::ranges::count(r.touched, root + "/server.key") == 0);
    };
    const KeyDirRun own = walk_rooted(root, name, bytes, 1000, 1000, 1);
    CHECK(items_at(own, file) >= 1);
    CHECK(std::ranges::all_of(own.items, [&](const cd::Item& i) { return i.kind == kind; }));
    CHECK_FALSE(refused(own));
    opened_only_admitted(own);
    const KeyDirRun roots_file = walk_rooted(root, name, bytes, 1000, 0, 1); // root's file is the directory owner's rule too
    CHECK(items_at(roots_file, file) >= 1);
    const KeyDirRun foreign = walk_rooted(root, name, bytes, 1000, 2000, 1);
    CHECK(foreign.items.empty());
    CHECK(refused(foreign));
    opened_only_admitted(foreign);
    const KeyDirRun linked = walk_rooted(root, name, bytes, 1000, 1000, 2);
    CHECK(linked.items.empty());
    CHECK(refused(linked));
    opened_only_admitted(linked);
    const KeyDirRun unknown = walk_rooted(root, name, bytes, std::nullopt, 1000, 1);
    CHECK(unknown.items.empty());
    CHECK(refused(unknown));
    CHECK(std::ranges::count(unknown.touched, file) == 0); // refused before any read
    opened_only_admitted(unknown);
}

}  // namespace

TEST_CASE("walk key directories: a unit rooted below .ssh or at .gnupg keeps the owner and one-link rule, whatever the second link or the owner",
          "[certificates_walk][key_dir][roots]") {
    namespace fx = yuzu::test::ssh_openpgp_fixtures;
    const std::string line = std::string(fx::kSshKeys[0].line) + "\n";
    const std::string keyring(reinterpret_cast<const char*>(fx::kAlice.binary.data()), fx::kAlice.binary.size());
    SECTION("a unit rooted below .ssh") {
        check_rooted_key_dir("/r/home/u/.ssh/sub", "authorized_keys", line, sc::Kind::ssh_key);
    }
    SECTION("a unit rooted at .ssh itself, with the second link and the unknown owner") {
        check_rooted_key_dir("/r/home/u/.ssh", "authorized_keys", line, sc::Kind::ssh_key);
    }
    SECTION("a unit rooted at .gnupg") {
        check_rooted_key_dir("/r/home/u/.gnupg", "pubring.gpg", keyring, sc::Kind::openpgp);
    }
    SECTION("a unit rooted below .gnupg, in upper case") {
        check_rooted_key_dir("/r/home/u/.GNUPG/sub", "trustedkeys.gpg", keyring, sc::Kind::openpgp);
    }
}

TEST_CASE("walk user directories: the walk's test and the scan's classifier give one answer over one table of paths",
          "[certificates_walk][classifier]") {
    struct Row {
        fsr::Os os;
        const char* path;
        bool user;
    };
    const std::vector<std::string> roots = {"/D:/Profiles/alice", "/C:/ProgramData/Profiles/bob"};
    const Row table[] = {
        {fsr::Os::windows, "C:/Users/carol", true},
        {fsr::Os::windows, "C:/Users/carol/AppData/k.pem", true},
        {fsr::Os::windows, "D:/Profiles/alice", true},
        {fsr::Os::windows, "d:/profiles/ALICE/x", true},
        {fsr::Os::windows, "C:/ProgramData/Profiles/bob/x", true},
        {fsr::Os::windows, "C:/Users/Public", false},
        {fsr::Os::windows, "C:/ProgramData/App", false},
        {fsr::Os::windows, "D:/Profiles/alicia", false},
        {fsr::Os::macos, "/Users/alice", true},
        {fsr::Os::macos, "/Volumes/X/Users/alice/Documents", true},
        {fsr::Os::macos, "/private/var/root", true},
        {fsr::Os::macos, "/Users/Shared", false},
        {fsr::Os::macos, "/Volumes/X/Users/Shared", false},
        {fsr::Os::macos, "/opt/app", false},
        {fsr::Os::linux_os, "/home/alice", false}, // a Linux home is read, below its owner's rule
    };
    for (const Row& row : table) {
        INFO(row.path);
        scan::Accounts accounts;
        accounts.os = row.os;
        accounts.profile_roots = roots;
        CHECK(cw::in_user_dir(row.path, row.os, roots) == row.user);
        // the classifier's user class, where a Linux home (read) is no user directory for the walk
        if (row.os != fsr::Os::linux_os)
            CHECK((scan::classify_dir(row.path, accounts).cls == scan::DirClass::user) == row.user);
    }
}

TEST_CASE("walk profile list: the drive plan and the scan plan judge every ProfileListFacts row alike",
          "[certificates_walk][classifier][windows]") {
    const std::vector<scan::WinDrive> drives = {{'C', scan::DriveClass::fixed, "vol-c"}};
    const auto whole = [] {
        scan::ProfileListFacts f;
        scan::ProfileFact system;
        system.sid = "S-1-5-18";
        system.path = "C:\\WINDOWS\\system32\\config\\systemprofile";
        system.root = scan::ProfileRoot::ok;
        scan::ProfileFact user;
        user.sid = "S-1-5-21-1-1000";
        user.path = "C:\\ProgramData\\Profiles\\alice";
        user.root = scan::ProfileRoot::ok;
        f.records = {system, user};
        return f;
    };
    struct Row {
        const char* what;
        std::function<void(scan::ProfileListFacts&)> change;
        std::optional<cd::SourceStatus> expect;
    };
    const std::vector<Row> rows = {
        {"a whole list", [](scan::ProfileListFacts&) {}, std::nullopt},
        {"a bounded read that gave no answer in time", [](scan::ProfileListFacts& f) { f.cause = "deadline_exceeded"; },
         cd::SourceStatus{cd::CoverageState::inaccessible, "deadline_exceeded"}},
        {"a bounded read that met a read in flight", [](scan::ProfileListFacts& f) { f.cause = "call_in_progress"; },
         cd::SourceStatus{cd::CoverageState::inaccessible, "call_in_progress"}},
        {"a bounded read whose worker is still blocked", [](scan::ProfileListFacts& f) { f.cause = "abandoned_call_pending"; },
         cd::SourceStatus{cd::CoverageState::inaccessible, "abandoned_call_pending"}},
        {"the key did not open", [](scan::ProfileListFacts& f) { f.root_rc = 5; }, cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"}},
        {"the walk ended on another code", [](scan::ProfileListFacts& f) { f.last_rc = 5; }, cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"}},
        {"a failed SID key or path read", [](scan::ProfileListFacts& f) { f.record_failures = 1; }, cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"}},
        {"a path that could not be read", [](scan::ProfileListFacts& f) { f.records[1].unreadable = true; }, cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"}},
        {"a path with no label", [](scan::ProfileListFacts& f) { f.records[1].path = "alice"; }, cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"}},
        {"a profile directory in an unknown state", [](scan::ProfileListFacts& f) { f.records[1].root = scan::ProfileRoot::unknown; },
         cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"}},
        {"a profile directory that is a link", [](scan::ProfileListFacts& f) { f.records[1].root = scan::ProfileRoot::link; },
         cd::SourceStatus{cd::CoverageState::not_attempted, "root_is_link"}},
        {"a profile directory that is absent", [](scan::ProfileListFacts& f) { f.records[1].root = scan::ProfileRoot::absent; }, std::nullopt},
        {"a truncated list", [](scan::ProfileListFacts& f) { f.truncated = true; }, cd::SourceStatus{cd::CoverageState::partial, "walk_budget"}},
        {"the cap, with a further record",
         [](scan::ProfileListFacts& f) {
             f.at_cap = true;
             f.probe_rc = scan::kErrorSuccess;
         },
         cd::SourceStatus{cd::CoverageState::partial, "walk_budget"}},
    };
    for (const Row& row : rows) {
        INFO(row.what);
        scan::ProfileListFacts facts = whole();
        row.change(facts);
        // the drive plan
        const cw::WalkVolumes volumes = cw::windows_volumes(drives, facts);
        std::optional<cd::SourceStatus> walked;
        for (const cw::WalkNote& note : volumes.notes)
            if (note.id == "walk:profiles")
                walked = note.status;
        // the scan plan, from the same facts
        scan::ScanInputs in;
        in.os = fsr::Os::windows;
        in.program_data = "C:/ProgramData";
        in.program_files = "C:/Program Files";
        in.program_files_x86 = "C:/Program Files (x86)";
        in.system_drive = "C:";
        in.windows = scan::WindowsFacts{drives, facts};
        // a ProgramData holding a Profiles directory that holds `alice`: where a scan of the whole list goes and does not go
        std::vector<std::string> listed;
        in.make_leg = [&listed](std::vector<std::string>) {
            cd::FileLeg leg;
            leg.fs.list = [&listed](const std::string& dir, std::size_t) {
                listed.push_back(dir);
                cd::fsw::ListResult r;
                cd::fsw::DirEntry e;
                e.type = cd::fsw::DirEntry::Type::dir;
                if (dir == "C:/ProgramData")
                    e.name = "Profiles";
                else if (dir == "C:/ProgramData/Profiles")
                    e.name = "alice";
                if (!e.name.empty())
                    r.entries.push_back(std::move(e));
                return r;
            };
            leg.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
            leg.fs.now = [] { return std::chrono::steady_clock::now(); };
            return leg;
        };
        std::optional<cd::SourceStatus> scanned;
        std::size_t roots = 0;
        for (const cd::Source& source : scan::scan_plan(in, nullptr)) {
            if (!source.id.starts_with("scan:C:"))
                continue;
            ++roots;
            if (!row.expect) { // a whole list builds the real root sources: the ProgramData one is read through the listing above
                if (source.id == "scan:C:/ProgramData")
                    (void)source.read("", 256, 1u << 20);
                continue;
            }
            const cd::Chunk chunk = source.read("", 256, 1u << 20);
            REQUIRE_FALSE(chunk.ok);
            const cd::SourceStatus got{chunk.failure.state, chunk.failure.reason};
            if (scanned)
                CHECK((scanned->state == got.state && scanned->reason == got.reason)); // every root says the same
            scanned = got;
        }
        CHECK(roots > 0);
        // the profile directories the list names: the walk's user roots and the scan's walk of ProgramData agree
        const bool whole = !row.expect.has_value();
        CHECK(volumes.user_roots ==
              (whole ? std::vector<std::string>{"/C:/ProgramData/Profiles/alice"} : std::vector<std::string>{}));
        CHECK(cw::user_dir_pruned("C:/ProgramData/Profiles", "alice", volumes) == whole);
        CHECK((std::ranges::find(listed, "C:/ProgramData/Profiles") != listed.end()) == whole);        // the scan reads the root
        CHECK(std::ranges::find(listed, "C:/ProgramData/Profiles/alice") == listed.end());              // and never the profile
        CHECK(walked.has_value() == row.expect.has_value());
        CHECK(scanned.has_value() == row.expect.has_value());
        if (row.expect) {
            REQUIRE(walked);
            REQUIRE(scanned);
            CHECK(walked->state == row.expect->state);
            CHECK(walked->reason == row.expect->reason);
            CHECK(scanned->state == walked->state);
            CHECK(scanned->reason == walked->reason);
        }
    }
}

TEST_CASE("walk stages: a certificate under a discover root, a scan root and a disk unit has one identity and one occurrence per source",
          "[certificates_walk][stages]") {
    // the three stages read the same file: the decision (README, "A file two stages reach") is that the identity rows are
    // written once in a slice and each source that read the file names its own occurrence
    Rig rig;
    rig.add("/disk/etc/ssl/a.pem", leaf_pem());
    const std::string der = raw_of(corpus::kRsaLeafHex);
    const std::string id = sc::object_id({reinterpret_cast<const unsigned char*>(der.data()), der.size()});
    const auto discover_plan = [&] {
        cd::FileRoot root;
        root.id = "linux:trust:/disk/etc/ssl";
        root.kind = "file";
        root.root = "/disk/etc/ssl";
        root.store_id = root.root;
        root.parse = [](const std::string& name, std::string_view bytes, sc::Budget& budget) {
            return cd::parse_cert_file(name, bytes, budget);
        };
        cd::Source source;
        source.id = root.id;
        source.kind = root.kind;
        source.read = cd::file_reader(std::move(root), rig.leg());
        return std::vector<cd::Source>{std::move(source)};
    };
    const auto scan_plan = [&] {
        return std::vector<cd::Source>{scan::scan_source({"/disk/etc", 3}, rig.leg(), nullptr)};
    };
    auto stages = cw::walk_stages(
        cw::WalkCtx{}, discover_plan, scan_plan,
        [] {
            cw::WalkVolumes v;
            v.units.push_back({"/disk", "/disk", {}});
            return v;
        },
        [&rig](const cw::WalkUnit&, const std::function<bool()>& stop) {
            cd::FileLeg l = rig.leg();
            l.stop = stop;
            return l;
        });
    const auto req = request_of();
    const Answer a = run(walk_env(req, std::move(stages)), req);
    REQUIRE(a.cursor().empty()); // one slice reached the three stages
    CHECK(a.count("cert") == 1);
    std::set<std::string> sources, occurrences;
    for (const auto& row : a.rows) {
        if (!row.starts_with("occ|"))
            continue;
        const auto c = columns(row);
        CHECK(c[1] == id); // one identity
        sources.insert(c[4]);
        occurrences.insert(c[2]);
    }
    CHECK(sources == std::set<std::string>{"linux:trust:/disk/etc/ssl", "scan:/disk/etc", "walk:/disk"});
    CHECK(occurrences.size() == 3); // one occurrence per source that read it
    // each source's coverage row counts the file it read
    for (const auto& row : a.rows)
        if (row.starts_with("coverage|") && sources.contains(columns(row)[1])) {
            CHECK(columns(row)[3] == "complete");
            CHECK(columns(row)[5] == "objects=1");
        }
    CHECK(std::ranges::count_if(a.rows, [&](const auto& r) { return r.starts_with("bytes|" + id + "|"); }) >= 1);
}

TEST_CASE("walk pace: a paced source keeps the read it wraps and paces each call", "[certificates_walk][unanswered]") {
    cd::FileRoot root;
    root.id = "walk:/r";
    root.kind = "disk";
    root.root = "/r";
    root.store_id = "/r";
    root.parse = scan::scan_parser(nullptr);
    cd::Source file;
    file.id = "walk:/r";
    file.kind = "disk";
    file.read = cd::file_reader(root, cd::FileLeg{});
    cd::Source store;
    store.id = "store";
    store.kind = "machine";
    store.read = [](const std::string&, std::size_t, std::size_t) { return cd::Chunk{}; };
    int paces = 0;
    const std::vector<cd::Source> paced = cw::paced_sources({file, store}, [&] { ++paces; }, {});
    REQUIRE(paced.size() == 2);
    (void)paced[1].read("", 1, 1);
    CHECK(paces == 1); // the wrapper still paces
}

TEST_CASE("walk disk unit: the certificates of a provisioning profile and the key of a JWK file are objects",
          "[certificates_walk]") {
    std::string der;
    for (std::size_t i = 0; i + 1 < std::string_view(corpus::kEd25519Hex).size(); i += 2)
        der += static_cast<char>(std::stoi(std::string(corpus::kEd25519Hex).substr(i, 2), nullptr, 16));
    yuzu::test::certcount::CountingFs tree;
    tree.add("/r/a.mobileprovision", "<plist version=\"1.0\"><dict><key>DeveloperCertificates</key><array><data>" +
                                         yuzu::shared::base64_encode(der) + "</data></array></dict></plist>");
    tree.add("/r/b.jwk", "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}");
    const cd::Source source = cw::disk_source({"/r", "/r", {}}, tree.leg(), false);
    const auto walked = yuzu::test::certcount::walk_source(source.read);
    CHECK(walked.gaps.empty());
    CHECK(walked.items.size() == 2);
}

TEST_CASE("walk disk: a slice cut by its deadline or a stop reads walk_budget", "[certificates_walk]") {
    CHECK(cd::detail::gap_reason(yuzu::shared::file_search::GapCause::slice_cut) == "walk_budget");
}
