/**
 * test_certificates_container_layers.cpp -- the container layer roots read from a store's own metadata
 * (agents/plugins/certificates/src/certificates_container_layers.hpp), over an in-memory fake of the boundary.
 * Portable, no file, no process, no socket. Every store tree here is invented: the ids are generated, the image
 * names use reserved example domains.
 *
 * MUTATION NOTES (each case FAILS if the named line is removed):
 *  - [docker]: a layer that does not join an image through its diff id, a tag count that is not distinct, a
 *    container layer taken from anywhere but mount-id fail the first case.
 *  - [storage]: a parent chain that stops at the top layer, a container layer taken from the image fails.
 *  - [bound]: the kMaxLayersPerStore check in Run::slot fails the 1,025-layer case; keeping the first roots met
 *    instead of the lowest keys fails the same case (its chain directories sort against its keys); a bound off by one
 *    fails the 1,024-layer case; leaving the image walk at the first dropped root fails the retained-layer provenance
 *    case. The call bound is pinned from both sides (a store of exactly 8,192 calls is complete, one of 8,193 stops
 *    with no further call), the byte bound by a store whose first three 16 MiB configurations leave no room for a
 *    fourth read (the fake sums the bytes it delivers), a file past the boundary's cap by the case that hands one
 *    back, and a cut listing by the cap every listing is asked with and by the store root and the layer directory
 *    each listed past it.
 *  - [path]: deleting is_id from the cache-id, mount-id, layer id or chain name checks yields a root whose path
 *    holds `..` or a non-hex character.
 *  - [secret]: copying any member of the image configuration but rootfs.diff_ids puts the Env sentinel into a
 *    string; reading a container's configuration file records its path in the fake. Deleting the wipe guard that
 *    follows the read, parsing the image configuration into a document (a second parse, or through with_json) or
 *    swapping its SAX parse for a document parse fails the lexical pin; the mutated copies of the header's code in
 *    that case prove the pin sees each of those edits.
 *  - [owner]: deleting the owner test on the store root, the layer directory, a listed metadata directory or a
 *    metadata file (or its single-link test) fails the case named for it; each refusal case holds content no reader
 *    would accept, so a refused file that is parsed shows as format_unsupported.
 *  - [stop]: asking `stop` after a call instead of before it, or ending the walk without the interrupted flag, or
 *    returning the roots met so far, fails the cancellation case. Dropping the poll per image or per step of a parent
 *    chain in the join (both stores) fails the in-loop cases, which answer true only at an ask no call precedes.
 *  - [join]: ending the join at one step more or fewer than kMaxStoreJoinSteps, keeping no root when it ends, or
 *    counting a layer visit without its tags fails the bound case.
 *  - [coverage]: the coverage mappings (an absent store, a refusal on the store root and below it, a first reason in
 *    state/reason with each further one in `more`) and the depth check fail their cases; accepting an image
 *    configuration whose shape is not object/rootfs object/diff_ids array of strings, or a layer whose parent is
 *    present and not a string, fails the shape cases.
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_container_layers.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cl = yuzu::certificates_layers;

namespace {

using Pairs = std::vector<std::pair<std::string, std::string>>;

constexpr const char* kDocker = "/var/lib/docker";
constexpr const char* kStorage = "/var/lib/containers/storage";
constexpr const char* kSentinel = "SENTINEL_ENV_VALUE_7f3a";

std::string hex64(unsigned n) {
    char buf[65];
    std::snprintf(buf, sizeof buf, "%064x", n);
    return buf;
}

std::string quoted(const std::string& s) {
    return "\"" + s + "\"";
}

/// An in-memory tree: a file map, a directory map, and the calls the resolve made.
struct FakeFs {
    std::map<std::string, std::string> files;
    std::map<std::string, std::vector<std::string>> dirs;
    std::map<std::string, cl::ReadState> read_state; ///< overrides, by path
    std::map<std::string, cl::ReadState> list_state;
    std::map<std::string, std::optional<std::uint64_t>> owner_of; ///< the owner a path reports (default 0)
    std::map<std::string, std::optional<std::uint64_t>> links_of; ///< the link count a file reports (default 1)
    std::vector<std::string> reads;
    std::vector<std::size_t> read_caps; ///< the cap each read was asked with
    std::vector<std::string> lists;
    std::vector<std::size_t> caps; ///< the cap each listing was asked with
    bool ignore_read_cap{};        ///< a boundary that hands back a file whole, whatever cap it was asked with
    std::vector<std::size_t> read_rooms; ///< the room each read was handed
    bool reads_twice{};            ///< a boundary that reads every file twice (a second read to compare) when both fit the room
    bool fail_after_reading{};     ///< a `read_state` override is answered after the file was read whole (or to its cap)
    std::size_t delivered{};       ///< every byte the reads took from the store, summed: a second and a failed read counted
    std::size_t stops{};       ///< how many times `stop` was asked
    std::size_t stop_before{}; ///< n > 0: `stop` is true when it is asked before call n (n - 1 calls were made)
    std::size_t stop_at_ask{}; ///< n > 0: `stop` is true at its n-th ask only, whatever the calls made, and false otherwise
    bool throw_on_read{};

    void file(const std::string& path, std::string content) { files[path] = std::move(content); }
    void dir(const std::string& path, std::vector<std::string> names) { dirs[path] = std::move(names); }
    [[nodiscard]] std::size_t calls() const { return reads.size() + lists.size(); }

    using Stamps = std::map<std::string, std::optional<std::uint64_t>>;

    [[nodiscard]] static std::optional<std::uint64_t> stamp(const Stamps& m, const std::string& path,
                                                            std::uint64_t otherwise) {
        const auto it = m.find(path);
        return it == m.end() ? std::optional<std::uint64_t>{otherwise} : it->second;
    }

    cl::StoreFs fs() {
        cl::StoreFs out;
        out.read_small = [this](std::string_view p, std::size_t cap, std::size_t room) {
            const std::string path{p};
            reads.push_back(path);
            read_caps.push_back(cap);
            read_rooms.push_back(room);
            if (throw_on_read)
                throw std::runtime_error("boundary failure");
            cl::ReadSmall r;
            r.owner = stamp(owner_of, path, 0);
            r.links = stamp(links_of, path, 1);
            const auto it = files.find(path);
            const auto took = [&](std::size_t n) { // the bytes this call read from the store
                r.read_bytes = n;
                delivered += n;
            };
            if (const auto o = read_state.find(path); o != read_state.end()) {
                r.state = o->second;
                if (fail_after_reading && it != files.end())
                    took((std::min)(it->second.size(), cap + 1));
                return r;
            }
            if (it == files.end()) {
                r.state = cl::ReadState::absent;
                return r;
            }
            r.state = cl::ReadState::ok;
            const std::size_t size = it->second.size();
            if (size > cap && !ignore_read_cap) { // longer than its cap: read to one byte past it, none delivered
                took(cap + 1);
                r.over = true;
                return r;
            }
            if (reads_twice && size + size + 1 > room) { // the second read does not fit: the file is not used
                took(size);
                r.over = true;
                return r;
            }
            took(reads_twice ? 2 * size : size);
            r.bytes = yuzu::shared::SecretBytes(std::string_view(it->second));
            return r;
        };
        out.list_dir = [this](std::string_view p, std::size_t cap) {
            const std::string path{p};
            lists.push_back(path);
            caps.push_back(cap);
            cl::ListDir r;
            r.owner = stamp(owner_of, path, 0);
            if (const auto o = list_state.find(path); o != list_state.end()) {
                r.state = o->second;
                return r;
            }
            const auto it = dirs.find(path);
            if (it == dirs.end()) {
                r.state = cl::ReadState::absent;
                return r;
            }
            r.state = cl::ReadState::ok;
            r.names = it->second;
            if (r.names.size() > cap) { // the listing the boundary gives is cut at the cap, and says so
                r.names.resize(cap);
                r.truncated = true;
            }
            return r;
        };
        out.stop = [this] {
            ++stops;
            return (stop_before != 0 && calls() + 1 == stop_before) || (stop_at_ask != 0 && stops == stop_at_ask);
        };
        return out;
    }
};

// ---- docker_overlay2 fixture ----
// Two images (alpha/web:1 and beta/app:2) share the base layer; one container.

const std::string kImgA = hex64(0xa1);
const std::string kImgB = hex64(0xb2);
const std::string kDiffBase = hex64(0xd0);
const std::string kDiffA = hex64(0xd1);
const std::string kDiffB = hex64(0xd2);
const std::string kChainBase = hex64(0xc0);
const std::string kChainA = hex64(0xc1);
const std::string kChainB = hex64(0xc2);
const std::string kCacheBase = hex64(0xe0);
const std::string kCacheA = hex64(0xe1);
const std::string kCacheB = hex64(0xe2);
const std::string kContainer = hex64(0xf0);
const std::string kMount = hex64(0xf1);

std::string docker_repositories() {
    return "{\"Repositories\":{\"alpha/web\":{\"alpha/web:1\":\"sha256:" + kImgA +
           "\"},\"beta/app\":{\"beta/app:2\":\"sha256:" + kImgB + "\"}}}";
}

std::string docker_config(const std::vector<std::string>& diffs) {
    std::string ids;
    for (const auto& d : diffs)
        ids += (ids.empty() ? "" : ",") + quoted("sha256:" + d);
    return std::string{"{\"architecture\":\"amd64\",\"config\":{\"Env\":[\"API_TOKEN="} + kSentinel +
           "\"],\"Labels\":{\"maintainer\":\"" + kSentinel + "\"}},\"history\":[{\"created_by\":\"RUN echo " +
           kSentinel + "\"}],\"rootfs\":{\"type\":\"layers\",\"diff_ids\":[" + ids + "]}}";
}

void add_docker_chain(FakeFs& f, const std::string& chain, const std::string& diff, const std::string& cache) {
    const std::string dir = std::string{kDocker} + "/image/overlay2/layerdb/sha256/" + chain;
    f.file(dir + "/diff", "sha256:" + diff);
    f.file(dir + "/cache-id", cache);
}

FakeFs docker_fixture() {
    FakeFs f;
    const std::string base = std::string{kDocker} + "/image/overlay2";
    f.dir(kDocker, {"image", "overlay2"});
    f.dir(std::string{kDocker} + "/overlay2", {kCacheBase, kCacheA, kCacheB, kMount});
    f.dir(base, {"imagedb", "layerdb", "repositories.json"});
    f.file(base + "/repositories.json", docker_repositories());
    f.dir(base + "/imagedb/content/sha256", {kImgB, kImgA});
    f.file(base + "/imagedb/content/sha256/" + kImgA, docker_config({kDiffBase, kDiffA}));
    f.file(base + "/imagedb/content/sha256/" + kImgB, docker_config({kDiffBase, kDiffB}));
    f.dir(base + "/layerdb/sha256", {kChainA, kChainB, kChainBase});
    add_docker_chain(f, kChainBase, kDiffBase, kCacheBase);
    add_docker_chain(f, kChainA, kDiffA, kCacheA);
    add_docker_chain(f, kChainB, kDiffB, kCacheB);
    f.dir(base + "/layerdb/mounts", {kContainer});
    f.file(base + "/layerdb/mounts/" + kContainer + "/mount-id", kMount);
    // a container's configuration holds environment values: it must never be asked for
    f.file(std::string{kDocker} + "/containers/" + kContainer + "/config.v2.json", kSentinel);
    f.file(std::string{kDocker} + "/containers/" + kContainer + "/hostconfig.json", kSentinel);
    return f;
}

const cl::LayerRoot* by_layer(const cl::Layers& l, const std::string& layer) {
    for (const auto& r : l.roots)
        if (r.layer == layer)
            return &r;
    return nullptr;
}

bool anywhere(const cl::Layers& l, std::string_view needle) {
    const auto has = [&](const std::string& s) { return s.find(needle) != std::string::npos; };
    if (has(l.state) || has(l.reason))
        return true;
    for (const auto& r : l.roots)
        if (has(r.path) || has(r.store) || has(r.image_id) || has(r.image_name) || has(r.layer) || has(r.container))
            return true;
    return false;
}

std::vector<std::string> keys_of(const cl::Layers& l) {
    std::vector<std::string> out;
    for (const auto& r : l.roots)
        out.push_back(r.key);
    return out;
}

bool same_roots(const cl::Layers& a, const cl::Layers& b) {
    if (a.roots.size() != b.roots.size())
        return false;
    for (std::size_t i = 0; i < a.roots.size(); ++i) {
        const auto& x = a.roots[i];
        const auto& y = b.roots[i];
        if (x.path != y.path || x.key != y.key || x.store != y.store || x.image_id != y.image_id ||
            x.image_name != y.image_name || x.image_refs != y.image_refs || x.layer != y.layer ||
            x.container != y.container)
            return false;
    }
    return true;
}

// ---- containers_storage fixture ----
// One image of two layers (bottom, top) and one container above the top layer.

const std::string kStoreBottom = hex64(0x11);
const std::string kStoreTop = hex64(0x12);
const std::string kStoreCtrLayer = hex64(0x13);
const std::string kStoreImg = hex64(0x21);
const std::string kStoreCtr = hex64(0x31);

std::string storage_layers(const std::string& bottom_parent = "") {
    return "[{\"id\":\"" + kStoreBottom + "\"" + (bottom_parent.empty() ? "" : ",\"parent\":\"" + bottom_parent + "\"") +
           ",\"created\":\"2026-01-01T00:00:00Z\"},{\"id\":\"" + kStoreTop + "\",\"parent\":\"" + kStoreBottom +
           "\"},{\"id\":\"" + kStoreCtrLayer + "\",\"parent\":\"" + kStoreTop + "\"}]";
}

FakeFs storage_fixture() {
    FakeFs f;
    f.dir(kStorage, {"overlay", "overlay-layers", "overlay-images", "overlay-containers"});
    f.dir(std::string{kStorage} + "/overlay", {kStoreBottom, kStoreTop, kStoreCtrLayer});
    f.file(std::string{kStorage} + "/overlay-layers/layers.json", storage_layers());
    f.file(std::string{kStorage} + "/overlay-images/images.json",
           "[{\"id\":\"" + kStoreImg + "\",\"names\":[\"registry.example/team/svc:3\"],\"layer\":\"" + kStoreTop +
               "\",\"metadata\":\"" + kSentinel + "\"}]");
    f.file(std::string{kStorage} + "/overlay-containers/containers.json",
           "[{\"id\":\"" + kStoreCtr + "\",\"names\":[\"job\"],\"image\":\"" + kStoreImg + "\",\"layer\":\"" +
               kStoreCtrLayer + "\"}]");
    return f;
}

} // namespace

TEST_CASE("docker_overlay2: images sharing a base layer, and a container [docker]", "[certificates][container_layers]") {
    FakeFs f = docker_fixture();
    const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);

    CHECK(out.state == "complete");
    CHECK(out.reason.empty());
    REQUIRE(out.roots.size() == 4);

    const auto* base = by_layer(out, kDiffBase);
    REQUIRE(base != nullptr);
    CHECK(base->path == std::string{kDocker} + "/overlay2/" + kCacheBase + "/diff");
    CHECK(base->store == "docker_overlay2");
    CHECK(base->image_name == "alpha/web:1"); // the lexically first tag that reaches the shared layer
    CHECK(base->image_id == kImgA);
    CHECK(base->image_refs == 2);
    CHECK(base->container.empty());

    const auto* top_a = by_layer(out, kDiffA);
    REQUIRE(top_a != nullptr);
    CHECK(top_a->path == std::string{kDocker} + "/overlay2/" + kCacheA + "/diff");
    CHECK(top_a->image_name == "alpha/web:1");
    CHECK(top_a->image_refs == 1);

    const auto* top_b = by_layer(out, kDiffB);
    REQUIRE(top_b != nullptr);
    CHECK(top_b->image_name == "beta/app:2");
    CHECK(top_b->image_id == kImgB);
    CHECK(top_b->image_refs == 1);

    const auto* ctr = by_layer(out, kMount);
    REQUIRE(ctr != nullptr);
    CHECK(ctr->path == std::string{kDocker} + "/overlay2/" + kMount + "/diff");
    CHECK(ctr->container == kContainer);
    CHECK(ctr->image_refs == 0);
    CHECK(ctr->image_name.empty());

    // the key is the directory's name; the roots come back sorted by it, and the same store gives the same list
    CHECK(base->key == kCacheBase);
    CHECK(ctr->key == kMount);
    CHECK(keys_of(out) == std::vector<std::string>{kCacheBase, kCacheA, kCacheB, kMount});
    CHECK(same_roots(out, cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2)));
}

TEST_CASE("docker_overlay2: a layer no image lists is not a root, an untagged image keeps its id [docker]",
          "[certificates][container_layers]") {
    FakeFs f = docker_fixture();
    const std::string base = std::string{kDocker} + "/image/overlay2";
    f.file(base + "/repositories.json", "{\"Repositories\":{}}"); // no tag at all
    const std::string orphan_chain = hex64(0xc9);
    f.dir(base + "/layerdb/sha256", {kChainA, kChainB, kChainBase, orphan_chain});
    add_docker_chain(f, orphan_chain, hex64(0xd9), hex64(0xe9));

    const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(out.state == "complete");
    CHECK(out.roots.size() == 4); // base, A, B and the container; the orphan is left out
    const auto* shared = by_layer(out, kDiffBase);
    REQUIRE(shared != nullptr);
    CHECK(shared->image_name.empty());
    CHECK(shared->image_refs == 0);
    CHECK(shared->image_id == kImgA); // the lexically first image that reaches it
    CHECK(by_layer(out, hex64(0xd9)) == nullptr);
}

TEST_CASE("containers_storage: the parent chain of an image and a container layer [storage]",
          "[certificates][container_layers]") {
    FakeFs f = storage_fixture();
    const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);

    CHECK(out.state == "complete");
    REQUIRE(out.roots.size() == 3);

    const auto* top = by_layer(out, kStoreTop);
    REQUIRE(top != nullptr);
    CHECK(top->path == std::string{kStorage} + "/overlay/" + kStoreTop + "/diff");
    CHECK(top->store == "containers_storage");
    CHECK(top->image_id == kStoreImg);
    CHECK(top->image_name == "registry.example/team/svc:3");
    CHECK(top->image_refs == 1);

    const auto* bottom = by_layer(out, kStoreBottom); // reached through the parent of the top layer
    REQUIRE(bottom != nullptr);
    CHECK(bottom->image_name == "registry.example/team/svc:3");

    const auto* ctr = by_layer(out, kStoreCtrLayer);
    REQUIRE(ctr != nullptr);
    CHECK(ctr->container == kStoreCtr);
    CHECK(ctr->image_name.empty());
    CHECK_FALSE(anywhere(out, kSentinel));

    CHECK(top->key == kStoreTop);
    CHECK(keys_of(out) == std::vector<std::string>{kStoreBottom, kStoreTop, kStoreCtrLayer});
    CHECK(same_roots(out, cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage)));
}

TEST_CASE("containers_storage: a parent cycle ends the chain as partial|format_unsupported [storage]", "[certificates][container_layers]") {
    FakeFs f = storage_fixture();
    f.file(std::string{kStorage} + "/overlay-layers/layers.json", storage_layers(/*bottom_parent=*/kStoreTop));
    const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);
    CHECK(out.state == "partial");
    CHECK(out.reason == "format_unsupported");
    CHECK(by_layer(out, kStoreTop) != nullptr);
    CHECK(f.calls() == 5); // the cycle costs no call: root, layer directory, the three metadata files

    // a parent that names no entry ends the chain the same way
    FakeFs missing = storage_fixture();
    missing.file(std::string{kStorage} + "/overlay-layers/layers.json", storage_layers(/*bottom_parent=*/hex64(0x99)));
    const auto none = cl::resolve_layers(missing.fs(), kStorage, cl::StoreKind::containers_storage);
    CHECK(none.state == "partial");
    CHECK(none.reason == "format_unsupported");
    CHECK(by_layer(none, kStoreTop) != nullptr);
    CHECK(missing.calls() == 5);
}

TEST_CASE("containers_storage: an id that layers.json lists twice keeps its first parent and is partial|format_unsupported [storage]",
          "[certificates][container_layers]") {
    // the top layer is listed again with another parent: the first entry (the bottom layer) stands, so the image still
    // reaches the bottom layer and the repeat is not followed
    FakeFs f = storage_fixture();
    const std::string other = hex64(0x77);
    f.file(std::string{kStorage} + "/overlay-layers/layers.json",
           "[{\"id\":\"" + kStoreBottom + "\"},{\"id\":\"" + kStoreTop + "\",\"parent\":\"" + kStoreBottom +
               "\"},{\"id\":\"" + kStoreTop + "\",\"parent\":\"" + other + "\"},{\"id\":\"" + kStoreCtrLayer +
               "\",\"parent\":\"" + kStoreTop + "\"}]");
    const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);
    CHECK(out.state == "partial");
    CHECK(out.reason == "format_unsupported");
    CHECK(by_layer(out, kStoreTop) != nullptr);
    CHECK(by_layer(out, kStoreBottom) != nullptr); // the first parent of the top layer stands
    CHECK(by_layer(out, other) == nullptr);        // the repeat's parent is no root

    // the control: the same layers listed once are complete
    FakeFs once = storage_fixture();
    const auto clean = cl::resolve_layers(once.fs(), kStorage, cl::StoreKind::containers_storage);
    CHECK(clean.state == "complete");
}

TEST_CASE("stop is asked before every call; true ends the resolve with no roots [stop]",
          "[certificates][container_layers]") {
    FakeFs whole = docker_fixture();
    const auto full = cl::resolve_layers(whole.fs(), kDocker, cl::StoreKind::docker_overlay2);
    const std::size_t total = whole.calls();
    REQUIRE(full.roots.size() == 4);
    REQUIRE(total > 4);
    CHECK_FALSE(full.interrupted);
    CHECK(whole.stops >= total); // asked before each call; the join asks again per image (the in-loop cases below)

    // before the first call, in the middle, and before the last call (three roots are resolved by then)
    for (const std::size_t n : {std::size_t{1}, total / 2, total}) {
        FakeFs f = docker_fixture();
        f.stop_before = n;
        const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(out.interrupted);
        CHECK(out.roots.empty()); // a cut resolve is retried whole, never used in part
        CHECK(f.calls() == n - 1); // nothing is called once the stop has answered true
        CHECK(f.stops >= n);
    }

    FakeFs s = storage_fixture();
    s.stop_before = 3;
    const auto cut = cl::resolve_layers(s.fs(), kStorage, cl::StoreKind::containers_storage);
    CHECK(cut.interrupted);
    CHECK(cut.roots.empty());
    CHECK(s.calls() == 2);
}

namespace {

/// A docker store of `n` joined layers under one tagged image. The chain directories sort in the reverse order of the
/// cache ids, so the order the walk meets the layers in is not the order of their keys.
FakeFs docker_many(unsigned n) {
    FakeFs f;
    const std::string base = std::string{kDocker} + "/image/overlay2";
    const std::string image = hex64(0xa1);
    f.dir(kDocker, {"image", "overlay2"});
    f.dir(std::string{kDocker} + "/overlay2", {});
    f.dir(base, {"imagedb"});
    f.file(base + "/repositories.json", "{\"Repositories\":{\"bulk/img\":{\"bulk/img:1\":\"sha256:" + image + "\"}}}");
    f.dir(base + "/imagedb/content/sha256", {image});
    std::vector<std::string> diffs;
    std::vector<std::string> chains;
    for (unsigned i = 0; i < n; ++i) {
        diffs.push_back(hex64(0x10000 + i));
        chains.push_back(hex64(0x20000 + (n - 1 - i)));
        add_docker_chain(f, chains.back(), diffs.back(), hex64(0x30000 + i));
    }
    f.file(base + "/imagedb/content/sha256/" + image, docker_config(diffs));
    f.dir(base + "/layerdb/sha256", chains);
    return f;
}

} // namespace

/// True when the answer carries the reason, as its own or as a further one.
bool has_reason(const cl::Layers& l, std::string_view reason) {
    if (l.reason == reason)
        return true;
    for (const auto& m : l.more)
        if (m.second == reason)
            return true;
    return false;
}

namespace {

/// A containers_storage store of `layers` layers in one chain (the bottom has no parent) and `images` images, each of which
/// has the top layer as its own, so each image visits every layer. `id_of(i)` is the id of image i and `names_of(i)` its
/// names; a container is not part of it.
FakeFs storage_chain(unsigned layers, unsigned images, const std::function<std::string(unsigned)>& id_of,
                     const std::function<std::string(unsigned)>& names_of = [](unsigned) { return std::string{}; }) {
    FakeFs f;
    f.dir(kStorage, {"overlay", "overlay-layers", "overlay-images"});
    std::vector<std::string> ids;
    std::string chain = "[";
    for (unsigned i = 0; i < layers; ++i) {
        ids.push_back(hex64(0x1000 + i));
        chain += std::string{i == 0 ? "" : ","} + "{\"id\":\"" + ids.back() + "\"" +
                 (i == 0 ? "" : ",\"parent\":\"" + ids[i - 1] + "\"") + "}";
    }
    f.dir(std::string{kStorage} + "/overlay", ids);
    f.file(std::string{kStorage} + "/overlay-layers/layers.json", chain + "]");
    std::string list = "[";
    for (unsigned i = 0; i < images; ++i)
        list += std::string{i == 0 ? "" : ","} + "{\"id\":\"" + id_of(i) + "\",\"layer\":\"" + ids.back() + "\"" +
                names_of(i) + "}";
    f.file(std::string{kStorage} + "/overlay-images/images.json", list + "]");
    return f;
}

/// A docker store of `images` images that all list one layer, which has one chain.
FakeFs docker_shared(unsigned images) {
    FakeFs f;
    const std::string base = std::string{kDocker} + "/image/overlay2";
    f.dir(kDocker, {"image", "overlay2"});
    f.dir(std::string{kDocker} + "/overlay2", {kCacheBase});
    f.dir(base, {"imagedb", "layerdb"});
    f.file(base + "/repositories.json", "{\"Repositories\":{}}");
    std::vector<std::string> configs;
    for (unsigned i = 0; i < images; ++i) {
        configs.push_back(hex64(0x70000 + i));
        f.file(base + "/imagedb/content/sha256/" + configs.back(),
               "{\"rootfs\":{\"diff_ids\":[\"sha256:" + kDiffBase + "\"]}}");
    }
    f.dir(base + "/imagedb/content/sha256", configs);
    f.dir(base + "/layerdb/sha256", {kChainBase});
    add_docker_chain(f, kChainBase, kDiffBase, kCacheBase);
    return f;
}

} // namespace

TEST_CASE("the stop is asked in the join, once per image and per chain step, and true ends the resolve [stop]",
          "[certificates][container_layers]") {
    SECTION("containers_storage: an ask no call precedes cuts the walk of an image's chain") {
        const auto id_of = [](unsigned i) { return hex64(0x4000 + i); };
        FakeFs control = storage_chain(8, 16, id_of);
        const auto whole = cl::resolve_layers(control.fs(), kStorage, cl::StoreKind::containers_storage);
        REQUIRE(whole.state == "complete");
        REQUIRE(whole.roots.size() == 8);
        // four calls (both listings and both documents), then a poll per image and per step of its chain: 9 per image
        REQUIRE(control.calls() == 5); // and the containers document, which is absent
        CHECK(control.stops == 4 + 16 * 9 + 1);

        FakeFs f = storage_chain(8, 16, id_of);
        f.stop_at_ask = 4 + 2 * 9 + 3; // the third image, in its second chain step
        const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(out.interrupted);
        CHECK(out.roots.empty()); // a cut resolve is resolved again, never used in part
        CHECK(f.calls() == 4);    // nothing is asked of the store after the stop
        CHECK(f.stops == f.stop_at_ask); // and the stop is not asked again once it has answered true
    }
    SECTION("docker_overlay2: an ask no call precedes cuts the loop over the images that list a layer") {
        constexpr unsigned kImages = 64;
        FakeFs control = docker_shared(kImages);
        const auto whole = cl::resolve_layers(control.fs(), kDocker, cl::StoreKind::docker_overlay2);
        REQUIRE(whole.state == "complete");
        REQUIRE(whole.roots.size() == 1);
        const std::size_t before_join = control.calls() - 1; // the container listing comes after the join

        FakeFs f = docker_shared(kImages);
        f.stop_at_ask = before_join + 1 + kImages / 2;
        const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(out.interrupted);
        CHECK(out.roots.empty());
        CHECK(f.calls() == before_join);
        CHECK(f.stops == f.stop_at_ask);
    }
}

TEST_CASE("the stop is asked inside one large image once in every 1,024 names or diff ids [stop]",
          "[certificates][container_layers]") {
    const auto id_of = [](unsigned i) { return hex64(0x4000 + i); };
    const auto names = [](unsigned) {
        std::string n = ",\"names\":[";
        for (unsigned i = 0; i < 3'000; ++i)
            n += std::string{i == 0 ? "" : ","} + "\"a/b:" + std::to_string(i) + "\"";
        return n + "]";
    };
    FakeFs control = storage_chain(1, 1, id_of, names);
    REQUIRE(cl::resolve_layers(control.fs(), kStorage, cl::StoreKind::containers_storage).state == "complete");
    // four asks before the listings and documents, the image, two while its names are read, its one chain step, two
    // while they are inserted into the root, and the containers document
    CHECK(control.stops == 4 + 1 + 2 + 1 + 2 + 1);
    for (const int ask : {4 + 1 + 2, 4 + 1 + 2 + 1 + 1}) { // inside the names, and inside the inserts
        INFO("ask " << ask);
        FakeFs f = storage_chain(1, 1, id_of, names);
        f.stop_at_ask = ask;
        const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(out.interrupted);
        CHECK(out.state == "partial");
        CHECK(out.reason == "walk_budget");
        CHECK(out.roots.empty());
        CHECK(f.stops == ask);
        CHECK(f.calls() == 4); // nothing is asked of the store after the stop
    }

    // the chain's diff id and 2,999 others, so the join is the small store's and only the inserts add asks
    std::string config = "{\"rootfs\":{\"diff_ids\":[\"sha256:" + kDiffBase + "\"";
    for (unsigned i = 1; i < 3'000; ++i)
        config += ",\"sha256:" + hex64(0x90000 + i) + "\"";
    const std::string at = std::string{kDocker} + "/image/overlay2/imagedb/content/sha256/" + hex64(0x70000);
    FakeFs whole = docker_shared(1);
    whole.file(at, config + "]}}");
    REQUIRE(cl::resolve_layers(whole.fs(), kDocker, cl::StoreKind::docker_overlay2).state == "complete");
    FakeFs one = docker_shared(1);
    CHECK(cl::resolve_layers(one.fs(), kDocker, cl::StoreKind::docker_overlay2).state == "complete");
    CHECK(whole.stops == one.stops + 2); // two asks while the 3,000 ids are inserted
}

TEST_CASE("a join of more than 1,048,576 steps ends as partial|walk_budget and keeps the roots met [join]",
          "[certificates][container_layers][cert_bounds]") {
    static_assert(cl::kMaxStoreJoinSteps == 1'048'576);
    static_assert(cl::kMaxLayersPerStore == 1'024);
    // 1,024 layers in one chain, every image visiting all of them with no tag: an image costs 1,024 steps, so 1,024
    // images are exactly the bound. The images share one id, so a set insert costs no memory.
    const std::string shared = hex64(0x4040);
    const auto id_of = [&](unsigned) { return shared; };
    FakeFs exact = storage_chain(1'024, 1'024, id_of);
    const auto full = cl::resolve_layers(exact.fs(), kStorage, cl::StoreKind::containers_storage);
    CHECK(full.state == "complete");
    CHECK(full.reason.empty());
    CHECK(full.roots.size() == 1'024);

    // one image more: its first layer visit is step 1,048,577, so the join ends there. That image has the lowest id, so
    // the roots show whether it was visited: they still name the shared id.
    const std::string lowest = hex64(0x4020);
    FakeFs over = storage_chain(1'024, 1'025, [&](unsigned i) { return i < 1'024 ? shared : lowest; });
    const auto cut = cl::resolve_layers(over.fs(), kStorage, cl::StoreKind::containers_storage);
    CHECK(cut.state == "partial");
    CHECK(cut.reason == "walk_budget");
    CHECK(cut.more.empty());
    CHECK_FALSE(cut.interrupted);
    REQUIRE(cut.roots.size() == 1'024); // the roots met so far are kept
    for (const auto& root : cut.roots)
        CHECK(root.image_id == shared);
    CHECK(over.calls() == 5); // the containers document is read all the same
}

TEST_CASE("a container's writable layer is read at the join bound and one step past it [join]",
          "[certificates][container_layers][cert_bounds]") {
    // 1,024 layers in one chain and images with no tag: 1,024 images are exactly the bound, one more passes it
    const std::string shared = hex64(0x4040);
    const std::string writer = hex64(0x4050);
    const std::string top = hex64(0x1000 + 1'023);
    for (const unsigned images : {1'024u, 1'025u}) {
        INFO("images " << images);
        FakeFs f = storage_chain(1'024, images, [&](unsigned) { return shared; });
        f.file(std::string{kStorage} + "/overlay-containers/containers.json",
               "[{\"id\":\"" + writer + "\",\"layer\":\"" + top + "\"}]");
        const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(out.state == (images == 1'024u ? "complete" : "partial"));
        CHECK(out.reason == (images == 1'024u ? "" : "walk_budget"));
        CHECK(std::ranges::count_if(out.roots, [&](const auto& r) {
                  return r.key == top && r.container == writer;
              }) == 1);
    }
}

TEST_CASE("each tag a join inserts counts a step, so tags reach the bound sooner [join]", "[certificates][container_layers][cert_bounds]") {
    // 1,024 layers, images with 3 names each: an image costs 1,024 x (1 + 3) steps, so 256 images are the bound
    const auto id_of = [](unsigned i) { return hex64(0x4100 + i); };
    const auto names = [](unsigned i) {
        const std::string n = std::to_string(i);
        return std::string{",\"names\":[\"a/b:" + n + "x\",\"a/b:" + n + "y\",\"a/b:" + n + "z\"]"};
    };
    FakeFs over = storage_chain(1'024, 257, id_of, names);
    const auto out = cl::resolve_layers(over.fs(), kStorage, cl::StoreKind::containers_storage);
    CHECK(out.state == "partial");
    CHECK(out.reason == "walk_budget");
    REQUIRE(out.roots.size() == 1'024);
    // image 257 (index 256) is not visited: its names reach no root
    for (const auto& root : out.roots)
        CHECK(root.image_refs == 256 * 3);
}

TEST_CASE("a read the stop cut ends the resolve as interrupted and notes no read_failed [stop]",
          "[certificates][container_layers]") {
    const std::string docker_base = std::string{kDocker} + "/image/overlay2";
    for (const std::string& cut : {docker_base + "/repositories.json", docker_base + "/imagedb/content/sha256/" + kImgA,
                                   docker_base + "/layerdb/sha256/" + kChainA + "/diff",
                                   docker_base + "/layerdb/mounts/" + kContainer + "/mount-id"}) {
        INFO(cut);
        FakeFs f = docker_fixture();
        f.read_state[cut] = cl::ReadState::stopped;
        const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(out.interrupted);
        CHECK(out.roots.empty()); // a cut resolve is resolved again, never used in part
        CHECK_FALSE(has_reason(out, "read_failed"));
        CHECK(out.more.empty());
        CHECK(f.reads.back() == cut); // nothing is asked after the cut read
    }
    FakeFs s = storage_fixture();
    const std::string layers = std::string{kStorage} + "/overlay-layers/layers.json";
    s.read_state[layers] = cl::ReadState::stopped;
    const auto out = cl::resolve_layers(s.fs(), kStorage, cl::StoreKind::containers_storage);
    CHECK(out.interrupted);
    CHECK(out.roots.empty());
    CHECK_FALSE(has_reason(out, "read_failed"));
    CHECK(s.reads.back() == layers);
}

TEST_CASE("layer count over the bound is partial|walk_budget with the lowest keys [bound]",
          "[certificates][container_layers]") {
    static_assert(cl::kMaxLayersPerStore == 1'024);
    FakeFs over = docker_many(1'025);
    const auto out = cl::resolve_layers(over.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(out.state == "partial");
    CHECK(out.reason == "walk_budget");
    REQUIRE(out.roots.size() == 1'024);

    // the kept roots are the 1,024 lowest keys of the store, not the first 1,024 the walk met
    std::vector<std::string> lowest;
    for (unsigned i = 0; i < 1'024; ++i)
        lowest.push_back(hex64(0x30000 + i));
    CHECK(keys_of(out) == lowest);
    CHECK(by_layer(out, hex64(0x10000)) != nullptr);
    CHECK(by_layer(out, hex64(0x10000 + 1'024)) == nullptr);

    FakeFs again = docker_many(1'025);
    CHECK(same_roots(out, cl::resolve_layers(again.fs(), kDocker, cl::StoreKind::docker_overlay2)));

    FakeFs exact = docker_many(1'024);
    const auto full = cl::resolve_layers(exact.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(full.state == "complete");
    CHECK(full.roots.size() == 1'024);
}

TEST_CASE("past the bound, a later image still counts its tags on the layers that were kept [bound]",
          "[certificates][container_layers]") {
    // image one is a 1,030-layer chain, so its layers above 1,023 are dropped; image two sits on layer 500 of it
    const auto layer = [](unsigned i) { return hex64(0x40000 + i); };
    std::string layers;
    for (unsigned i = 0; i < 1'030; ++i)
        layers += std::string{layers.empty() ? "" : ","} + "{\"id\":\"" + layer(i) + "\"" +
                  (i == 0 ? "" : ",\"parent\":\"" + layer(i - 1) + "\"") + "}";
    FakeFs f;
    f.dir(kStorage, {"overlay", "overlay-layers", "overlay-images"});
    f.dir(std::string{kStorage} + "/overlay", {});
    f.file(std::string{kStorage} + "/overlay-layers/layers.json", "[" + layers + "]");
    f.file(std::string{kStorage} + "/overlay-images/images.json",
           "[{\"id\":\"" + hex64(0x41) + "\",\"names\":[\"zzz/first:1\"],\"layer\":\"" + layer(1'029) +
               "\"},{\"id\":\"" + hex64(0x42) + "\",\"names\":[\"aaa/second:1\"],\"layer\":\"" + layer(500) + "\"}]");

    const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);
    CHECK(out.state == "partial");
    CHECK(out.reason == "walk_budget");
    REQUIRE(out.roots.size() == 1'024);
    CHECK(by_layer(out, layer(0)) != nullptr); // the lowest keys are kept, whichever image reaches them first
    CHECK(by_layer(out, layer(1'023)) != nullptr);
    CHECK(by_layer(out, layer(1'024)) == nullptr);
    CHECK(by_layer(out, layer(1'029)) == nullptr); // the top of image one is above the bound
    const auto* shared = by_layer(out, layer(500));
    REQUIRE(shared != nullptr);
    CHECK(shared->image_refs == 2);
    CHECK(shared->image_name == "aaa/second:1");
    CHECK(shared->image_id == hex64(0x42));
    const auto* only_first = by_layer(out, layer(700));
    REQUIRE(only_first != nullptr);
    CHECK(only_first->image_refs == 1);
    CHECK(only_first->image_name == "zzz/first:1");
}

namespace {

constexpr const char* kEmptyImage = "{\"rootfs\":{\"type\":\"layers\",\"diff_ids\":[]}}";

/// A docker store with `images` image configurations and `chains` layer chains, none of them joined: every one costs
/// exactly one call, and no root results. The walk makes 7 + images + chains calls.
FakeFs docker_calls(unsigned images, unsigned chains) {
    FakeFs f;
    const std::string base = std::string{kDocker} + "/image/overlay2";
    f.dir(kDocker, {"image", "overlay2"});
    f.dir(std::string{kDocker} + "/overlay2", {});
    f.dir(base, {"imagedb", "layerdb"});
    f.file(base + "/repositories.json", "{\"Repositories\":{}}");
    std::vector<std::string> configs;
    for (unsigned i = 0; i < images; ++i) {
        configs.push_back(hex64(0x50000 + i));
        f.file(base + "/imagedb/content/sha256/" + configs.back(), kEmptyImage);
    }
    f.dir(base + "/imagedb/content/sha256", configs);
    std::vector<std::string> names;
    for (unsigned i = 0; i < chains; ++i) {
        names.push_back(hex64(0x60000 + i));
        f.file(base + "/layerdb/sha256/" + names.back() + "/diff", "sha256:" + hex64(1));
    }
    f.dir(base + "/layerdb/sha256", names);
    return f;
}

} // namespace

TEST_CASE("a store whose metadata needs call 8,193 stops there as partial|walk_budget [bound]",
          "[certificates][container_layers]") {
    static_assert(cl::kMaxStoreMetaCalls == 8'192);
    FakeFs exact = docker_calls(4'089, 4'096); // 7 + 4,089 + 4,096 = 8,192 calls: the whole store is read
    const auto full = cl::resolve_layers(exact.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(exact.calls() == 8'192);
    CHECK(full.state == "complete");
    CHECK_FALSE(full.interrupted);

    FakeFs over = docker_calls(4'090, 4'096); // the last listing would be call 8,193
    const auto out = cl::resolve_layers(over.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(over.calls() == 8'192); // it is not made, and nothing after it
    CHECK(out.state == "partial");
    CHECK(out.reason == "walk_budget");
    CHECK_FALSE(out.interrupted);
}

TEST_CASE("the roots resolved before the call bound are kept [bound]", "[certificates][container_layers]") {
    // three layers join and resolve; the 4,093 chains that follow them in the walk cost the rest of the calls, so the
    // bound is reached inside that walk and the container listing after it is never asked for
    FakeFs f = docker_fixture();
    const std::string base = std::string{kDocker} + "/image/overlay2";
    std::vector<std::string> chains = {kChainA, kChainB, kChainBase};
    for (unsigned i = 0; i < 4'093; ++i) {
        chains.push_back(hex64(0x80000 + i));
        f.file(base + "/layerdb/sha256/" + chains.back() + "/diff", "sha256:" + hex64(1));
    }
    f.dir(base + "/layerdb/sha256", chains);
    std::vector<std::string> configs = {kImgB, kImgA};
    for (unsigned i = 0; i < 4'090; ++i) {
        configs.push_back(hex64(0x90000 + i));
        f.file(base + "/imagedb/content/sha256/" + configs.back(), "{\"rootfs\":{\"diff_ids\":[]}}");
    }
    f.dir(base + "/imagedb/content/sha256", configs);

    const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(f.calls() == 8'192);
    CHECK(out.state == "partial");
    CHECK(out.reason == "walk_budget");
    CHECK(out.roots.size() == 3); // the layers of both images, resolved from complete metadata
    CHECK(by_layer(out, kDiffBase) != nullptr);
    CHECK(by_layer(out, kMount) == nullptr);
}

namespace {

/// A valid image configuration of exactly `size` bytes: no layer, and white space that holds the rest.
std::string padded_config(std::size_t size) {
    const std::string body = "{\"rootfs\":{\"diff_ids\":[]}}";
    return body + std::string(size - body.size(), ' ');
}

} // namespace

TEST_CASE("metadata bytes never pass 64 MiB: a read is capped at the room the store has left [bound]",
          "[certificates][container_layers][cert_bounds]") {
    static_assert(cl::kMaxStoreMetaBytes == 64u * 1024 * 1024);
    static_assert(cl::kMaxReadBytes == 16u * 1024 * 1024);
    // four image configurations of the boundary's 16 MiB cap: three are read (48 MiB and the repositories file); the
    // fourth is asked for the room that is left, which is less than 16 MiB, so it is over its cap, is dropped unread and
    // is charged that cap, which leaves the store no room: nothing is read after it
    FakeFs f = docker_calls(4, 0);
    const std::string base = std::string{kDocker} + "/image/overlay2";
    for (unsigned i = 0; i < 4; ++i)
        f.file(base + "/imagedb/content/sha256/" + hex64(0x50000 + i), padded_config(cl::kMaxReadBytes));
    const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(out.state == "partial");
    CHECK(out.reason == "walk_budget");
    CHECK(out.more.empty());
    CHECK(f.reads.size() == 5); // repositories.json, three configurations and the fourth, which is over the room left
    CHECK(f.lists.size() == 4); // root, layer directory, image database, configuration directory
    REQUIRE(f.read_caps.size() == 5);
    CHECK(f.read_caps[1] == cl::kMaxReadBytes);
    CHECK(f.read_caps[4] < cl::kMaxReadBytes); // what was left under the bound
    CHECK(f.delivered <= cl::kMaxStoreMetaBytes);
    CHECK(out.roots.empty());
    for (const auto& p : f.reads)
        CHECK(p.find("layerdb") == std::string::npos); // nothing after the read that spent the store's bytes
}

TEST_CASE("a store of small files is read up to 64 MiB, not 48 MiB [bound]", "[certificates][container_layers][cert_bounds]") {
    // five image configurations of 12 MiB are 60 MiB with the repositories file: each is asked for 16 MiB or for what is
    // left, and all five fit, so the store is complete; a sixth does not fit in the room that is left
    FakeFs f = docker_calls(5, 0);
    const std::string base = std::string{kDocker} + "/image/overlay2";
    const std::size_t twelve_mib = std::size_t{12} << 20;
    for (unsigned i = 0; i < 5; ++i)
        f.file(base + "/imagedb/content/sha256/" + hex64(0x50000 + i), padded_config(twelve_mib));
    const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(out.state == "complete");
    CHECK(f.reads.size() == 6); // repositories.json and the five configurations
    CHECK(f.delivered > std::size_t{48} << 20);
    CHECK(f.delivered <= cl::kMaxStoreMetaBytes);
    REQUIRE(f.read_caps.size() == 6);
    CHECK(f.read_caps[5] < cl::kMaxReadBytes); // the fifth was asked for what was left: 64 MiB less the 48 MiB read before it

    FakeFs six = docker_calls(6, 0);
    for (unsigned i = 0; i < 6; ++i)
        six.file(base + "/imagedb/content/sha256/" + hex64(0x50000 + i), padded_config(twelve_mib));
    const auto cut = cl::resolve_layers(six.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(cut.state == "partial");
    CHECK(cut.reason == "walk_budget");
    CHECK(six.delivered <= cl::kMaxStoreMetaBytes);
}

TEST_CASE("a file read twice is charged for both reads, so the store stops sooner [bound]",
          "[certificates][container_layers][cert_bounds]") {
    // five image configurations of 12 MiB all fit when each is read once (the test above); read twice, each is charged
    // 24 MiB. The third is handed the room left (under 16 MiB), so its second read does not fit and it is not used; the
    // fourth is over the room that is then left, which spends the store, and the fifth is never read. Every byte the
    // fake boundary read, both reads counted, stays within the 64 MiB (ADR-3010 D10a)
    FakeFs f = docker_calls(5, 0);
    f.reads_twice = true;
    const std::string base = std::string{kDocker} + "/image/overlay2";
    const std::size_t twelve_mib = std::size_t{12} << 20;
    for (unsigned i = 0; i < 5; ++i)
        f.file(base + "/imagedb/content/sha256/" + hex64(0x50000 + i), padded_config(twelve_mib));
    const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(out.state == "partial");
    CHECK(out.reason == "walk_budget");
    CHECK(f.reads.size() == 5); // repositories.json and four configurations: the fifth finds no room
    REQUIRE(f.read_rooms.size() == 5);
    CHECK(f.read_rooms[3] < 2 * twelve_mib); // the third configuration was handed the room left, not the whole bound
    CHECK(f.delivered > std::size_t{48} << 20);
    CHECK(f.delivered <= cl::kMaxStoreMetaBytes);
}

TEST_CASE("a read that failed, was refused or changed is charged for the bytes it read [bound]",
          "[certificates][container_layers]") {
    // seven image configurations of 12 MiB, each read whole and then answered as not usable: none is used, yet each
    // read took its bytes from the store, so the sixth is read only to the room left and the seventh is never asked for:
    // the store is partial walk_budget (ADR-3010 D10a)
    for (const auto state : {cl::ReadState::failed, cl::ReadState::permission_denied, cl::ReadState::changed}) {
        FakeFs f = docker_calls(7, 0);
        f.fail_after_reading = true;
        const std::string base = std::string{kDocker} + "/image/overlay2";
        for (unsigned i = 0; i < 7; ++i) {
            const std::string path = base + "/imagedb/content/sha256/" + hex64(0x50000 + i);
            f.file(path, padded_config(std::size_t{12} << 20));
            f.read_state[path] = state;
        }
        const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(out.state == "partial");
        const bool budget = out.reason == "walk_budget" ||
                            std::ranges::any_of(out.more, [](const auto& m) { return m.second == "walk_budget"; });
        CHECK(budget);
        CHECK(f.reads.size() == 7); // repositories.json and six configurations: the seventh finds no room
        CHECK(f.delivered <= cl::kMaxStoreMetaBytes);
    }
}

TEST_CASE("a file that changed between its two reads is partial store_changed_during_read and is not used [coverage]",
          "[certificates][container_layers]") {
    const std::string base = std::string{kDocker} + "/image/overlay2";
    FakeFs control = docker_fixture();
    const auto whole = cl::resolve_layers(control.fs(), kDocker, cl::StoreKind::docker_overlay2);
    REQUIRE(whole.state == "complete");
    FakeFs f = docker_fixture(); // image A's configuration differs between its two reads: the layer only A lists goes missing
    f.read_state[base + "/imagedb/content/sha256/" + kImgA] = cl::ReadState::changed;
    const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(out.state == "partial");
    CHECK(out.reason == "store_changed_during_read");
    CHECK(out.more.empty());
    CHECK(by_layer(out, kDiffA) == nullptr);
    CHECK(by_layer(out, kDiffB) != nullptr);
    // a metadata directory is never answered `changed`: a header that is handed it reads it as a failed listing
    FakeFs listing = docker_fixture();
    listing.list_state[base + "/layerdb/sha256"] = cl::ReadState::changed;
    const auto failed = cl::resolve_layers(listing.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(failed.state == "partial");
    CHECK(failed.reason == "read_failed");
}

TEST_CASE("a boundary that hands back a file past the cap it was asked for has it dropped unread [bound]",
          "[certificates][container_layers]") {
    FakeFs f = docker_fixture();
    f.ignore_read_cap = true;
    f.file(std::string{kDocker} + "/image/overlay2/imagedb/content/sha256/" + kImgA, padded_config(cl::kMaxReadBytes + 1));
    const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(out.state == "partial");
    CHECK(out.reason == "walk_budget");
    CHECK(by_layer(out, kDiffA) == nullptr);
    CHECK(by_layer(out, kDiffB) != nullptr);
}

TEST_CASE("a file longer than the boundary's cap is dropped unread [bound]", "[certificates][container_layers]") {
    FakeFs f = docker_fixture();
    f.file(std::string{kDocker} + "/image/overlay2/imagedb/content/sha256/" + kImgA,
           padded_config(cl::kMaxReadBytes + 1));
    const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(out.state == "partial");
    CHECK(out.reason == "walk_budget");
    CHECK(out.more.empty());
    CHECK(by_layer(out, kDiffA) == nullptr); // image A's own layer is joined through that file
    CHECK(by_layer(out, kDiffB) != nullptr); // the other image is read as usual
}

TEST_CASE("a listing that is cut at the cap is partial|walk_budget [bound]", "[certificates][container_layers]") {
    FakeFs f = docker_fixture();
    // 4,097 names in the chain directory; the boundary is asked for 4,096 and says it cut the rest
    std::vector<std::string> chains = {kChainA, kChainB, kChainBase};
    for (unsigned i = 0; i < 4'094; ++i)
        chains.push_back("junk" + std::to_string(i));
    f.dir(std::string{kDocker} + "/image/overlay2/layerdb/sha256", chains);
    const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(out.state == "partial");
    CHECK(out.reason == "walk_budget"); // met when the listing came back, before the junk names were read
    CHECK(out.more == Pairs{{"partial", "format_unsupported"}}); // 4,093 junk names are one pair, not 4,093
    CHECK(out.roots.size() == 4); // what was listed is still resolved
    REQUIRE_FALSE(f.caps.empty());
    for (const auto cap : f.caps)
        CHECK(cap == 4'096);

    FakeFs whole = docker_fixture(); // a listing that is not cut is not a gap
    const auto clean = cl::resolve_layers(whole.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(clean.state == "complete");
}

TEST_CASE("a store root or layer directory listing cut at the cap is partial|walk_budget [bound]",
          "[certificates][container_layers]") {
    const auto junk = [](std::vector<std::string> names, unsigned total) { // pads a listing to `total` names
        for (unsigned i = static_cast<unsigned>(names.size()); i < total; ++i)
            names.push_back("junk" + std::to_string(i));
        return names;
    };
    SECTION("the store root") {
        FakeFs f = docker_fixture();
        f.dir(kDocker, junk({"image", "overlay2"}, 4'097));
        const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(out.state == "partial");
        CHECK(out.reason == "walk_budget");
        CHECK(out.more.empty());
        CHECK(out.roots.size() == 4); // what the metadata names is still resolved
    }
    SECTION("the directory that holds the layer directories") {
        FakeFs f = docker_fixture();
        f.dir(std::string{kDocker} + "/overlay2", junk({kCacheBase, kCacheA, kCacheB, kMount}, 4'097));
        const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(out.state == "partial");
        CHECK(out.reason == "walk_budget");
        CHECK(out.more.empty());
        CHECK(out.roots.size() == 4);
    }
    SECTION("a listing of exactly the cap is not cut") {
        FakeFs f = docker_fixture();
        f.dir(kDocker, junk({"image", "overlay2"}, 4'096));
        CHECK(cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2).state == "complete");
    }
}

TEST_CASE("state and reason hold the first reason met and more every further pair [coverage]",
          "[certificates][container_layers]") {
    FakeFs f = docker_many(1'025);
    f.file(std::string{kDocker} + "/image/overlay2/repositories.json", "not json"); // format_unsupported is met first
    const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(out.state == "partial");
    CHECK(out.reason == "format_unsupported");
    CHECK(out.more == Pairs{{"partial", "walk_budget"}}); // met after it, when the 1,025th root arrives
    CHECK(out.roots.size() == 1'024);

    FakeFs few = docker_many(3); // one reason, nothing further
    few.file(std::string{kDocker} + "/image/overlay2/repositories.json", "not json");
    const auto small = cl::resolve_layers(few.fs(), kDocker, cl::StoreKind::docker_overlay2);
    CHECK(small.state == "partial");
    CHECK(small.reason == "format_unsupported");
    CHECK(small.more.empty());

    FakeFs s = storage_fixture(); // two different reasons from two files
    s.file(std::string{kStorage} + "/overlay-images/images.json", "not json");
    s.read_state[std::string{kStorage} + "/overlay-containers/containers.json"] = cl::ReadState::failed;
    const auto two = cl::resolve_layers(s.fs(), kStorage, cl::StoreKind::containers_storage);
    CHECK(two.state == "partial");
    CHECK(two.reason == "format_unsupported");
    CHECK(two.more == Pairs{{"partial", "read_failed"}});
}

TEST_CASE("an id that is not 64 lowercase hex yields no root [path]", "[certificates][container_layers]") {
    const std::string traversal = "../../../../etc";
    const std::string upper = std::string(64, 'A');
    const std::string short_id(63, 'a');

    SECTION("docker cache-id") {
        for (const auto& bad : {traversal, upper, short_id, std::string(63, 'a') + "g"}) {
            FakeFs f = docker_fixture();
            f.file(std::string{kDocker} + "/image/overlay2/layerdb/sha256/" + kChainA + "/cache-id", bad);
            const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
            CHECK(out.state == "partial");
            CHECK(out.reason == "format_unsupported");
            CHECK(by_layer(out, kDiffA) == nullptr);
            CHECK_FALSE(anywhere(out, ".."));
            CHECK(out.roots.size() == 3);
        }
    }
    SECTION("docker mount-id") {
        FakeFs f = docker_fixture();
        f.file(std::string{kDocker} + "/image/overlay2/layerdb/mounts/" + kContainer + "/mount-id", traversal);
        const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(out.state == "partial");
        CHECK(out.roots.size() == 3);
        CHECK_FALSE(anywhere(out, ".."));
    }
    SECTION("docker chain directory name") {
        FakeFs f = docker_fixture();
        f.dir(std::string{kDocker} + "/image/overlay2/layerdb/sha256", {"../x"});
        const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(out.state == "partial");
        for (const auto& p : f.reads)
            CHECK(p.find("..") == std::string::npos); // no metadata value reached a path
    }
    SECTION("containers storage layer ids") {
        FakeFs f = storage_fixture();
        f.file(std::string{kStorage} + "/overlay-images/images.json",
               "[{\"id\":\"" + kStoreImg + "\",\"names\":[\"x:1\"],\"layer\":\"" + traversal + "\"}]");
        f.file(std::string{kStorage} + "/overlay-containers/containers.json",
               "[{\"id\":\"" + kStoreCtr + "\",\"layer\":\"" + upper + "\"}]");
        const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(out.state == "partial");
        CHECK(out.roots.empty());
        CHECK_FALSE(anywhere(out, ".."));
    }
}

TEST_CASE("an image configuration's other members reach no output and no container file is read [secret]",
          "[certificates][container_layers]") {
    FakeFs f = docker_fixture();
    const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
    REQUIRE(out.roots.size() == 4);
    CHECK_FALSE(anywhere(out, kSentinel));
    for (const auto& p : f.reads) {
        CHECK(p.find("config.v2.json") == std::string::npos);
        CHECK(p.find("hostconfig") == std::string::npos);
        CHECK(p.find("/containers/") == std::string::npos);
    }
    bool config_read = false;
    for (const auto& p : f.reads)
        config_read = config_read || p.find("/imagedb/content/sha256/" + kImgA) != std::string::npos;
    CHECK(config_read); // the image configuration itself is read, for rootfs.diff_ids only
}

namespace {

/// The docker fixture with image A's configuration replaced, resolved.
cl::Layers docker_with_config_a(const std::string& config) {
    FakeFs f = docker_fixture();
    f.file(std::string{kDocker} + "/image/overlay2/imagedb/content/sha256/" + kImgA, config);
    return cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
}

std::string storage_layers_top_parent(const std::string& json_value) {
    return "[{\"id\":\"" + kStoreBottom + "\"},{\"id\":\"" + kStoreTop + "\",\"parent\":" + json_value +
           "},{\"id\":\"" + kStoreCtrLayer + "\",\"parent\":\"" + kStoreTop + "\"}]";
}

} // namespace

TEST_CASE("an image configuration of the wrong shape is a gap, never an image with no layers [coverage]",
          "[certificates][container_layers]") {
    const std::vector<std::string> wrong = {
        "{\"rootfs\":{\"diff_ids\":[42]}}",   // a scalar element
        "{\"rootfs\":{\"diff_ids\":[{}]}}",   // an object element
        "{\"rootfs\":{\"diff_ids\":[[]]}}",   // an array element
        "{\"rootfs\":{\"diff_ids\":\"x\"}}", // diff_ids that is not an array
        "{\"rootfs\":{\"type\":\"layers\"}}", // no diff_ids
        "{\"rootfs\":[]}",                    // rootfs that is not an object
        "{\"rootfs\":5}",
        "{\"architecture\":\"amd64\"}",        // no rootfs
        "[]",                                 // a document that is not an object
    };
    for (const auto& config : wrong) {
        const auto out = docker_with_config_a(config);
        CHECK(out.state == "partial");
        CHECK(out.reason == "format_unsupported");
        CHECK(by_layer(out, kDiffA) == nullptr); // the layer only image A lists is the one that goes missing
        CHECK(by_layer(out, kDiffB) != nullptr);
    }

    // an image with no layers at all is a valid configuration, and is not a gap
    const auto scratch = docker_with_config_a("{\"rootfs\":{\"type\":\"layers\",\"diff_ids\":[]}}");
    CHECK(scratch.state == "complete");
    CHECK(by_layer(scratch, kDiffA) == nullptr);
    CHECK(scratch.roots.size() == 3);
}

TEST_CASE("a layer whose parent is present and not a string is a gap, an absent parent is the bottom [coverage]",
          "[certificates][container_layers]") {
    for (const char* value : {"42", "null", "{}", "[]", "true"}) {
        FakeFs f = storage_fixture();
        f.file(std::string{kStorage} + "/overlay-layers/layers.json", storage_layers_top_parent(value));
        const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(out.state == "partial");
        CHECK(out.reason == "format_unsupported");
        CHECK(by_layer(out, kStoreTop) == nullptr);
    }
    FakeFs ok = storage_fixture(); // the fixture's bottom layer has no parent member at all
    const auto out = cl::resolve_layers(ok.fs(), kStorage, cl::StoreKind::containers_storage);
    CHECK(out.state == "complete");
    CHECK(by_layer(out, kStoreBottom) != nullptr);
}

namespace {

/// What the ownership rule refuses: an owner that is not uid 0, an owner the boundary could not report.
const std::vector<std::optional<std::uint64_t>> kNotRoot = {std::uint64_t{1000}, std::nullopt};

/// A metadata file that is refused: not root-owned, an unknown owner, two links, an unknown link count.
struct Refusal {
    std::optional<std::uint64_t> owner;
    std::optional<std::uint64_t> links;
};
const std::vector<Refusal> kRefusals = {
    {std::uint64_t{1000}, std::uint64_t{1}}, {std::nullopt, std::uint64_t{1}},
    {std::uint64_t{0}, std::uint64_t{2}},    {std::uint64_t{0}, std::nullopt}};

void refuse(FakeFs& f, const std::string& path, const Refusal& r) {
    f.owner_of[path] = r.owner;
    f.links_of[path] = r.links;
}

} // namespace

TEST_CASE("store root not owned by root is inaccessible|owner_or_link_refused with no roots [owner]",
          "[certificates][container_layers]") {
    for (const auto& owner : kNotRoot) {
        FakeFs d = docker_fixture();
        d.owner_of[kDocker] = owner;
        const auto dout = cl::resolve_layers(d.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(dout.state == "inaccessible");
        CHECK(dout.reason == "owner_or_link_refused");
        CHECK(dout.roots.empty());
        CHECK(d.calls() == 1); // nothing below the root is asked for

        FakeFs s = storage_fixture();
        s.owner_of[kStorage] = owner;
        const auto sout = cl::resolve_layers(s.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(sout.state == "inaccessible");
        CHECK(sout.reason == "owner_or_link_refused");
        CHECK(sout.roots.empty());
        CHECK(s.calls() == 1);
    }
}

TEST_CASE("the directory holding the layer directories not owned by root is inaccessible|owner_or_link_refused [owner]",
          "[certificates][container_layers]") {
    for (const auto& owner : kNotRoot) {
        FakeFs d = docker_fixture();
        d.owner_of[std::string{kDocker} + "/overlay2"] = owner;
        const auto dout = cl::resolve_layers(d.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(dout.state == "inaccessible");
        CHECK(dout.reason == "owner_or_link_refused");
        CHECK(dout.roots.empty());
        CHECK(d.calls() == 2); // the root and the layer directory; no metadata is read

        FakeFs s = storage_fixture();
        s.owner_of[std::string{kStorage} + "/overlay"] = owner;
        const auto sout = cl::resolve_layers(s.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(sout.state == "inaccessible");
        CHECK(sout.reason == "owner_or_link_refused");
        CHECK(sout.roots.empty());
        CHECK(s.calls() == 2);
    }
}

TEST_CASE("a metadata directory not owned by root contributes nothing: partial|owner_or_link_refused [owner]",
          "[certificates][container_layers]") {
    const std::string base = std::string{kDocker} + "/image/overlay2";
    struct Case {
        std::string dir;
        std::vector<std::string> keys; ///< the roots that remain
    };
    const std::vector<Case> cases = {
        {base, {}},                                    // the image database: nothing in it is read
        {base + "/imagedb/content/sha256", {kMount}},  // no image configuration is read, so no layer joins an image
        {base + "/layerdb/sha256", {kMount}},          // no chain is read
        {base + "/layerdb/mounts", {kCacheBase, kCacheA, kCacheB}},
    };
    for (const auto& c : cases) {
        for (const auto& owner : kNotRoot) {
            FakeFs f = docker_fixture();
            f.owner_of[c.dir] = owner;
            const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
            CHECK(out.state == "partial");
            CHECK(out.reason == "owner_or_link_refused");
            CHECK(out.more.empty());
            CHECK(keys_of(out) == c.keys);
            for (const auto& p : f.reads)
                CHECK_FALSE(p.starts_with(c.dir + "/")); // nothing in the refused directory is read
        }
    }
}

TEST_CASE("a metadata file that is not root-owned, has an unknown owner or has two links is not parsed [owner]",
          "[certificates][container_layers]") {
    // Every metadata file in turn holds text that no reader accepts: a refused file is not read as a value, so the
    // only gap is the refusal. With the check deleted the text is parsed and the gap is format_unsupported.
    const FakeFs docker = docker_fixture();
    std::size_t files = 0;
    for (const auto& [path, content] : docker.files) {
        if (path.find("/image/overlay2/") == std::string::npos)
            continue; // a container's own configuration is never asked for
        ++files;
        for (const auto& r : kRefusals) {
            FakeFs f = docker_fixture();
            f.file(path, kSentinel);
            refuse(f, path, r);
            const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
            CHECK(out.state == "partial");
            CHECK(out.reason == "owner_or_link_refused");
            CHECK(out.more.empty());
            CHECK_FALSE(anywhere(out, kSentinel));
        }
    }
    CHECK(files == 10); // repositories.json, two image configurations, three chains of two files, one mount-id

    const FakeFs storage = storage_fixture();
    for (const auto& [path, content] : storage.files) {
        for (const auto& r : kRefusals) {
            FakeFs f = storage_fixture();
            f.file(path, kSentinel);
            refuse(f, path, r);
            const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);
            CHECK(out.state == "partial");
            CHECK(out.reason == "owner_or_link_refused");
            CHECK(out.more.empty());
            CHECK_FALSE(anywhere(out, kSentinel));
        }
    }
    CHECK(storage.files.size() == 3);
}

TEST_CASE("a refused file's content reaches no output [owner]", "[certificates][container_layers]") {
    // valid content, so only the refusal keeps it out
    for (const auto& r : kRefusals) {
        FakeFs d = docker_fixture();
        const std::string tag = "sentinel.example/img:9";
        d.file(std::string{kDocker} + "/image/overlay2/repositories.json",
               "{\"Repositories\":{\"sentinel.example/img\":{\"" + tag + "\":\"sha256:" + kImgA + "\"}}}");
        refuse(d, std::string{kDocker} + "/image/overlay2/repositories.json", r);
        const auto dout = cl::resolve_layers(d.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(dout.state == "partial");
        CHECK(dout.reason == "owner_or_link_refused");
        CHECK(dout.roots.size() == 4);
        CHECK_FALSE(anywhere(dout, "sentinel.example"));

        FakeFs s = storage_fixture();
        const std::string images = std::string{kStorage} + "/overlay-images/images.json";
        s.file(images, "[{\"id\":\"" + kStoreImg + "\",\"names\":[\"sentinel.example/svc:9\"],\"layer\":\"" +
                           kStoreTop + "\"}]");
        refuse(s, images, r);
        const auto sout = cl::resolve_layers(s.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(sout.state == "partial");
        CHECK(sout.reason == "owner_or_link_refused");
        CHECK(keys_of(sout) == std::vector<std::string>{kStoreCtrLayer}); // the container layer only
        CHECK_FALSE(anywhere(sout, "sentinel.example"));
    }
}

namespace {

/// The header's code with its comments dropped: what a lexical pin reads (the precedent is
/// test_hardware_estate_parsers.cpp).
std::string header_code() {
    const auto path = std::filesystem::path(YUZU_PLUGIN_SRC_DIR) / "certificates" / "src" /
                      "certificates_container_layers.hpp";
    std::ifstream in(path);
    std::string code, line;
    while (std::getline(in, line)) {
        code += line.substr(0, line.find("//"));
        code += '\n';
    }
    return code;
}

constexpr std::string_view kHolder = "yuzu::shared::SecretBytes bytes;";

std::size_t count_of(const std::string& code, std::string_view needle) {
    std::size_t n = 0;
    for (auto pos = code.find(needle); pos != std::string::npos; pos = code.find(needle, pos + 1))
        ++n;
    return n;
}

/// What breaks the two memory-handling contracts in `code`: a metadata read whose bytes are not held in the wiping type,
/// and an image configuration that is parsed in any way but through the SAX handler.
std::vector<std::string> memory_findings(const std::string& code) {
    std::vector<std::string> out;
    if (count_of(code, "read_small(") == 0)
        out.push_back("no read found");
    if (count_of(code, kHolder) != 1)
        out.push_back("a read result does not hold its bytes in SecretBytes");
    if (count_of(code, "WipeOnExit") != 0)
        out.push_back("a hand-built wipe guard is named");
    if (count_of(code, "parse(") != 2 || count_of(code, "json::parse(") != 1 || count_of(code, "json::sax_parse(") != 1)
        out.push_back("a document is parsed outside with_json, or the SAX parse is gone");
    const auto image = code.find("imagedb/content/sha256/\" + name");
    const auto call = image == std::string::npos ? image : code.rfind("with_", image);
    if (call == std::string::npos || code.compare(call, 10, "with_file(") != 0)
        out.push_back("the image configuration is not read through with_file");
    return out;
}

std::string mutated(std::string code, std::string_view from, std::string_view to) {
    const auto pos = code.find(from);
    REQUIRE(pos != std::string::npos); // a mutation that does not apply would prove nothing
    code.replace(pos, from.size(), to);
    return code;
}

} // namespace

TEST_CASE("metadata buffers are held in the wiping type and the image configuration is only SAX-parsed (lexical pin) [secret]",
          "[certificates][container_layers]") {
    // LEXICAL, not behavioural: the buffer a read returns is freed by the time the call returns, so a wipe cannot
    // be observed from outside, and a throw-away document leaves no trace in any output.
    const std::string code = header_code();
    REQUIRE_FALSE(code.empty());
    CHECK(memory_findings(code).empty());

    // each mutation is a copy of the header's code with one of the edits the pin exists to catch
    const std::string plain_holder = mutated(code, kHolder, "std::string bytes;");
    const std::string second_parse =
        mutated(code, "parsed = json::sax_parse(",
                "const json dom = json::parse(bytes, nullptr, false);\nparsed = json::sax_parse(");
    const std::string through_with_json =
        mutated(code, "with_file(\"image/overlay2/imagedb/content/sha256/\" + name",
                "with_json(\"image/overlay2/imagedb/content/sha256/\" + name");
    const std::string document_parse =
        mutated(code, "parsed = json::sax_parse(bytes, &sax);", "parsed = !json::parse(bytes).is_null();");
    CHECK_FALSE(memory_findings(plain_holder).empty());
    CHECK_FALSE(memory_findings(second_parse).empty());
    CHECK_FALSE(memory_findings(through_with_json).empty());
    CHECK_FALSE(memory_findings(document_parse).empty());
}

TEST_CASE("coverage: absent store, refusal, malformed and too deep metadata [coverage]",
          "[certificates][container_layers]") {
    SECTION("absent store root is complete with no roots") {
        FakeFs f;
        for (const auto kind : {cl::StoreKind::docker_overlay2, cl::StoreKind::containers_storage}) {
            const auto out = cl::resolve_layers(f.fs(), kDocker, kind);
            CHECK(out.state == "complete");
            CHECK(out.reason == "absent");
            CHECK(out.more.empty());
            CHECK(out.roots.empty());
        }
    }
    SECTION("a refusal on the store root is inaccessible") {
        FakeFs f = docker_fixture();
        f.list_state[kDocker] = cl::ReadState::permission_denied;
        const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(out.state == "inaccessible");
        CHECK(out.reason == "permission_denied");
        CHECK(out.roots.empty());
    }
    SECTION("a refusal below the store root is partial|permission_denied and the other roots are kept") {
        const std::string base = std::string{kDocker} + "/image/overlay2";

        FakeFs f = docker_fixture(); // the container's mount-id: its layer is the one that goes missing
        f.read_state[base + "/layerdb/mounts/" + kContainer + "/mount-id"] = cl::ReadState::permission_denied;
        const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(out.state == "partial");
        CHECK(out.reason == "permission_denied");
        CHECK(out.more.empty());
        CHECK(keys_of(out) == std::vector<std::string>{kCacheBase, kCacheA, kCacheB});

        FakeFs image = docker_fixture(); // image A's configuration: the layer only A lists goes missing
        image.read_state[base + "/imagedb/content/sha256/" + kImgA] = cl::ReadState::permission_denied;
        const auto no_a = cl::resolve_layers(image.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(no_a.state == "partial");
        CHECK(no_a.reason == "permission_denied");
        CHECK(keys_of(no_a) == std::vector<std::string>{kCacheBase, kCacheB, kMount});

        FakeFs mounts = docker_fixture(); // a metadata listing
        mounts.list_state[base + "/layerdb/mounts"] = cl::ReadState::permission_denied;
        const auto no_mounts = cl::resolve_layers(mounts.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(no_mounts.state == "partial");
        CHECK(no_mounts.reason == "permission_denied");
        CHECK(keys_of(no_mounts) == std::vector<std::string>{kCacheBase, kCacheA, kCacheB});

        FakeFs dir = docker_fixture(); // the layer directory: no root is returned without its owner
        dir.list_state[std::string{kDocker} + "/overlay2"] = cl::ReadState::permission_denied;
        const auto no_dir = cl::resolve_layers(dir.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(no_dir.state == "partial");
        CHECK(no_dir.reason == "permission_denied");
        CHECK(no_dir.roots.empty());

        FakeFs s = storage_fixture(); // layers.json: nothing can be resolved without it
        s.read_state[std::string{kStorage} + "/overlay-layers/layers.json"] = cl::ReadState::permission_denied;
        const auto no_layers = cl::resolve_layers(s.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(no_layers.state == "partial");
        CHECK(no_layers.reason == "permission_denied");
        CHECK(no_layers.more.empty());
        CHECK(no_layers.roots.empty());

        FakeFs c = storage_fixture(); // containers.json: the image layers are kept
        c.read_state[std::string{kStorage} + "/overlay-containers/containers.json"] = cl::ReadState::permission_denied;
        const auto no_ctrs = cl::resolve_layers(c.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(no_ctrs.state == "partial");
        CHECK(no_ctrs.reason == "permission_denied");
        CHECK(keys_of(no_ctrs) == std::vector<std::string>{kStoreBottom, kStoreTop});
    }
    SECTION("malformed JSON is partial format_unsupported") {
        FakeFs f = storage_fixture();
        f.file(std::string{kStorage} + "/overlay-layers/layers.json", "[{\"id\":");
        const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(out.state == "partial");
        CHECK(out.reason == "format_unsupported");
        CHECK(out.roots.empty());

        FakeFs d = docker_fixture();
        d.file(std::string{kDocker} + "/image/overlay2/repositories.json", "not json");
        const auto dout = cl::resolve_layers(d.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(dout.state == "partial");
        CHECK(dout.reason == "format_unsupported");
    }
    SECTION("nesting over the depth bound is partial format_unsupported") {
        FakeFs f = storage_fixture();
        std::string deep(40, '[');
        deep += std::string(40, ']');
        f.file(std::string{kStorage} + "/overlay-images/images.json", deep);
        const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(out.state == "partial");
        CHECK(out.reason == "format_unsupported");

        FakeFs d = docker_fixture();
        d.file(std::string{kDocker} + "/image/overlay2/imagedb/content/sha256/" + kImgA,
               "{\"rootfs\":" + std::string(40, '[') + std::string(40, ']') + "}");
        const auto dout = cl::resolve_layers(d.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(dout.state == "partial");
        CHECK(dout.reason == "format_unsupported");
    }
    SECTION("a docker root without the overlay2 image database is not read as an empty store") {
        FakeFs f;
        f.dir(kDocker, {"containers"});
        const auto out = cl::resolve_layers(f.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(out.state == "partial");
        CHECK(out.reason == "format_unsupported");

        FakeFs g;
        g.dir(kDocker, {"overlay2"});
        g.dir(std::string{kDocker} + "/overlay2", {});
        const auto layered = cl::resolve_layers(g.fs(), kDocker, cl::StoreKind::docker_overlay2);
        CHECK(layered.state == "partial");
        CHECK(layered.reason == "format_unsupported");
    }
    SECTION("a failed read is partial read_failed") {
        FakeFs f = storage_fixture();
        f.read_state[std::string{kStorage} + "/overlay-images/images.json"] = cl::ReadState::failed;
        const auto out = cl::resolve_layers(f.fs(), kStorage, cl::StoreKind::containers_storage);
        CHECK(out.state == "partial");
        CHECK(out.reason == "read_failed");
    }
}

TEST_CASE("a throw from the boundary does not escape [coverage]", "[certificates][container_layers]") {
    FakeFs f = storage_fixture();
    f.throw_on_read = true;
    const auto fs = f.fs();
    cl::Layers out;
    CHECK_NOTHROW(out = cl::resolve_layers(fs, kStorage, cl::StoreKind::containers_storage));
    CHECK(out.state == "partial");
    CHECK(out.reason == "read_failed");
}
