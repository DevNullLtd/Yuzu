#pragma once

// certificates_container_layers.hpp -- which directories hold the layers of the container images and containers a
// host stores on disk, read from the stores' own metadata files (ADR-3010 container source). Pure over an injected
// boundary (StoreFs): this header opens nothing itself and calls no runtime API; every byte comes
// from a file the wiring reads under the walker's bounds, so a layer root is only ever a path the metadata names.
//
// TWO STORES. docker_overlay2 (store root /var/lib/docker): image tags from image/overlay2/repositories.json; each
// image's `rootfs.diff_ids` from image/overlay2/imagedb/content/sha256/<image id> (that one member, nothing else of
// the image configuration is copied: it can hold environment values and build history); layers from
// image/overlay2/layerdb/sha256/<chain>/{diff,cache-id}, joined to an image through the diff id (two chains that
// hold the same diff id both join every image that lists it); a container's writable layer from
// image/overlay2/layerdb/mounts/<container>/mount-id. A layer's root is overlay2/<cache-id>/diff. containers_storage
// (store root /var/lib/containers/storage): overlay-layers/layers.json (id and parent), overlay-images/images.json
// (id, names, top layer) and overlay-containers/containers.json (id, writable layer); an image's layers are its top
// layer and the parent chain below it, and a layer's root is overlay/<layer id>/diff. A container's merged mount is
// never a root (its layers are), and a container's own configuration files are never read.
//
// NO METADATA VALUE STEERS A PATH. An id is joined into a path only after it is checked to be 64 lowercase hex
// characters (is_id), so `..`, a separator or any other character in a metadata value yields no root and a partial
// answer. Names (image tags) are copied only when short and free of control characters.
//
// COVERAGE. A store root that is absent is complete with reason `absent` and no roots. A permission refusal on the
// store root is inaccessible (permission_denied) with no root; on anything below it the store is partial
// (permission_denied) and the roots resolved from the rest are kept. Metadata that does not parse, holds a malformed
// entry, a member of the wrong type, an id that layers.json lists twice or names an unreadable layer is partial
// (format_unsupported); a read that failed
// is partial (read_failed); a file that differed between its two reads is partial (store_changed_during_read) and is
// not used; a refused owner or link count is partial (owner_or_link_refused) when it is metadata and
// inaccessible when it is the store root or the layer directory; a bound reached is partial (walk_budget). When
// several reasons apply, `state` and `reason` hold the first one met and `more` holds every further pair, each once,
// so the wiring can report each as a gap.
//
// OWNERSHIP. Owned by uid 0, an unknown owner counting as a refusal: the store root, every metadata directory this
// header lists, every metadata file it reads (which must also have exactly one link) and the directory that holds the
// layer directories. The owner is what the boundary reports for the path actually read, never a separate lookup.
// Files inside a layer are image content with any owner and are the scan's concern, not this header's.
//
// WORK BOUNDS. Every boundary call is counted and every metadata byte is summed per store: at most kMaxStoreMetaCalls
// calls and kMaxStoreMetaBytes bytes, each checked before the call it bounds. Every byte the boundary reads is charged,
// a second read and a read that failed, was refused or was cut included. A read is handed the room the store has left
// and is asked for at most kMaxReadBytes, the boundary's largest file, or for one byte less than that room when that is
// less (the byte past the cap says a file is over it); a file the boundary assembled from more than one chunk call is
// read a second time and compared (ADR-3010 D10f) only when that read fits in the room too, so the bytes read never
// pass the bound. A file longer than its cap, or whose second read does not fit, is not used (walk_budget).
// Every listing is asked for kListCap names; a cut listing is a gap. At most
// kMaxLayersPerStore roots are kept, the lowest keys of what the bounds let the walk collect. The join of images to
// layers is bounded as a whole: each layer an image visits and each tag it inserts count one step against
// kMaxStoreJoinSteps, and the step that would pass it ends the join (walk_budget) with the roots joined so far; the
// containers' writable layers are read all the same, since what bounds them is the calls and the bytes. Reaching
// a bound keeps the roots resolved from complete metadata. `stop` is asked before every call, once per image and once
// per step of a parent chain in the join, and a read it cuts (ReadState::stopped) ends the resolve the same way: a true
// answer ends it with `interrupted` and no root and notes no reason, because a cut resolve is retried whole and never
// used in part.
//
// SECRETS. The metadata buffers are read into the wiping type, which zeroes each buffer when it is destroyed. The image configuration is read
// through a SAX handler that keeps `rootfs.diff_ids` only, so no environment value is built into a document;
// the parser's own transient copy of a token is freed, not wiped, which is the residual. The documents read through
// with_json (repositories.json, layers.json, images.json and containers.json) are held as a document tree that is
// freed, not wiped: their values are tags, ids and container metadata. No file content is logged.

#include "certificates_discover.hpp"

#include <nlohmann/json.hpp>
#include <secret_bytes.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::certificates_layers {

namespace cd = ::yuzu::certificates_discover;

inline constexpr std::size_t kMaxLayersPerStore = 1'024;
inline constexpr std::size_t kMaxStoreMetaCalls = 8'192;                 ///< boundary calls per store
inline constexpr std::size_t kMaxStoreMetaBytes = std::size_t{64} << 20; ///< metadata bytes per store: 64 MiB
inline constexpr std::size_t kMaxReadBytes = static_cast<std::size_t>(cd::kFileWindowBytes); ///< most one read delivers
inline constexpr std::size_t kListCap = 4'096;                           ///< names every listing is asked for
inline constexpr std::size_t kMaxStoreJoinSteps = 1'048'576;             ///< layer visits and tag inserts of one store's join
inline constexpr int kMaxJsonDepth = 16;
inline constexpr std::size_t kMaxNameBytes = 256;

/// `stopped`: the action's stop (or the resolve's time budget) cut the read; `changed`: a file assembled from more than
/// one chunk call read differently the second time (or was gone, or was not a regular file then); only `read_small`
/// answers either.
enum class ReadState { ok, absent, permission_denied, failed, stopped, changed };

/// A whole small regular file. `owner` and `links` are the stamp of the read that delivered `bytes`; an unknown value
/// is nullopt. `over`: the file is longer than the cap it was asked for, or its second read would not fit in the room it
/// was handed, and no byte of it is delivered. `read_bytes`: every byte the boundary read from the store for this call,
/// whatever the state, a second read counted; the store is charged at least that.
struct ReadSmall {
    ReadState state{ReadState::failed};
    bool over{};
    std::size_t read_bytes{};
    yuzu::shared::SecretBytes bytes;
    std::optional<std::uint64_t> owner;
    std::optional<std::uint64_t> links;
};

/// One listing of at most the asked number of names. `owner` is the listed directory's; `truncated` holds when the
/// directory has more names than were asked for.
struct ListDir {
    ReadState state{ReadState::failed};
    std::vector<std::string> names;
    std::optional<std::uint64_t> owner;
    bool truncated{};
};

/// The boundary. `stop` is asked before every call to the other two; true ends the resolve. `read_small` delivers a
/// file of at most `cap` bytes, and reads at most `room` bytes in all; a longer one is `over`.
struct StoreFs {
    std::function<ReadSmall(std::string_view path, std::size_t cap, std::size_t room)> read_small;
    std::function<ListDir(std::string_view path, std::size_t cap)> list_dir;
    std::function<bool()> stop;
};

enum class StoreKind { docker_overlay2, containers_storage };

struct LayerRoot {
    std::string path;
    std::string key;        ///< the layer directory's name: a cache id (docker) or a layer id (containers storage)
    std::string store;      ///< docker_overlay2 or containers_storage
    std::string image_id;
    std::string image_name; ///< the lexically first tag that reaches the layer; empty when untagged
    std::size_t image_refs{}; ///< how many tags reach the layer
    std::string layer;      ///< the diff id (docker) or the layer id (containers storage), as 64 hex characters
    std::string container;  ///< the container id when the layer is that container's writable layer
};

struct Layers {
    std::vector<LayerRoot> roots; ///< sorted by key, one root per key
    std::string state;
    std::string reason;
    std::vector<std::pair<std::string, std::string>> more; ///< every further state and reason pair, in the order met
    bool interrupted{}; ///< `stop` ended the resolve: no roots, and the caller resolves again
};

namespace detail {

namespace nl = ::nlohmann;
using json = nl::json;

[[nodiscard]] inline bool is_id(std::string_view s) noexcept {
    return s.size() == 64 &&
           std::all_of(s.begin(), s.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

/// "sha256:<64 hex>" -> the hex.
[[nodiscard]] inline std::optional<std::string> digest_hex(std::string_view s) {
    constexpr std::string_view kPrefix = "sha256:";
    if (!s.starts_with(kPrefix) || !is_id(s.substr(kPrefix.size())))
        return std::nullopt;
    return std::string{s.substr(kPrefix.size())};
}

[[nodiscard]] inline bool name_ok(std::string_view s) noexcept {
    return !s.empty() && s.size() <= kMaxNameBytes &&
           std::none_of(s.begin(), s.end(), [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; });
}

/// The ownership rule: owned by uid 0; an owner the boundary could not report is a refusal.
[[nodiscard]] inline bool root_owned(const std::optional<std::uint64_t>& owner) noexcept {
    return owner.has_value() && *owner == 0;
}

/// A metadata file has exactly one link; a link count the boundary could not report is a refusal.
[[nodiscard]] inline bool single_link(const std::optional<std::uint64_t>& links) noexcept {
    return links.has_value() && *links == 1;
}

/// The text of a value file as a 64-hex id, or nothing.
[[nodiscard]] inline std::optional<std::string> id_of(std::string_view s) {
    if (!is_id(s))
        return std::nullopt;
    return std::string{s};
}

[[nodiscard]] inline std::string_view trimmed(std::string_view s) noexcept {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' '))
        s.remove_suffix(1);
    return s;
}

/// True when no array or object nests deeper than `max_depth`: the check that stands before a document is built.
[[nodiscard]] inline bool depth_ok(std::string_view s, int max_depth) noexcept {
    int depth = 0;
    bool in_string = false;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (in_string) {
            if (c == '\\')
                ++i;
            else if (c == '"')
                in_string = false;
        } else if (c == '"') {
            in_string = true;
        } else if (c == '{' || c == '[') {
            if (++depth > max_depth)
                return false;
        } else if (c == '}' || c == ']') {
            --depth;
        }
    }
    return true;
}

/// Keeps `rootfs.diff_ids` of an image configuration and nothing else: no other member is copied anywhere, and no key
/// is stored (only the names `rootfs` and `diff_ids` are compared). `shaped()` holds when the document is an object
/// whose `rootfs` is an object whose `diff_ids` is an array of strings: any other shape is not read as "no layers".
struct DiffIdSax final : nl::json_sax<json> {
    std::vector<std::string> diff_ids;

    [[nodiscard]] bool shaped() const noexcept { return !bad_ && saw_diff_ids_; }

    bool null() override { return begin(V::other); }
    bool boolean(bool) override { return begin(V::other); }
    bool number_integer(json::number_integer_t) override { return begin(V::other); }
    bool number_unsigned(json::number_unsigned_t) override { return begin(V::other); }
    bool number_float(json::number_float_t, const std::string&) override { return begin(V::other); }
    bool binary(json::binary_t&) override { return begin(V::other); }
    bool string(std::string& v) override {
        begin(V::string);
        if (at_ == At::diff_element)
            diff_ids.push_back(v);
        return true;
    }
    bool start_object(std::size_t) override {
        begin(V::object);
        return ++depth_ <= kMaxJsonDepth;
    }
    bool start_array(std::size_t) override {
        begin(V::array);
        return ++depth_ <= kMaxJsonDepth;
    }
    bool end_object() override {
        --depth_;
        return true;
    }
    bool end_array() override {
        --depth_;
        return true;
    }
    bool key(std::string& k) override {
        if (depth_ == 1) {
            rootfs_key_ = k == "rootfs";
            diff_key_ = false;
        } else if (depth_ == 2) {
            diff_key_ = k == "diff_ids";
        }
        return true;
    }
    bool parse_error(std::size_t, const std::string&, const nl::detail::exception&) override { return false; }

private:
    enum class V { string, object, array, other };
    enum class At { other, document, rootfs, diff_ids, diff_element };

    [[nodiscard]] At where() const noexcept {
        if (depth_ == 0)
            return At::document;
        if (!rootfs_key_)
            return At::other;
        if (depth_ == 1)
            return At::rootfs;
        if (!diff_key_)
            return At::other;
        return depth_ == 2 ? At::diff_ids : depth_ == 3 ? At::diff_element : At::other;
    }

    /// A value of kind `v` begins inside a container at depth_ (0 is the document itself): where it sits decides the
    /// shape it must have. Always true, so the parse goes on and `shaped()` carries the verdict.
    bool begin(V v) {
        at_ = where();
        switch (at_) {
        case At::document:
        case At::rootfs: bad_ = bad_ || v != V::object; break;
        case At::diff_ids:
            if (v == V::array) {
                saw_diff_ids_ = true;
                diff_ids.clear();
            } else {
                bad_ = true;
            }
            break;
        case At::diff_element: bad_ = bad_ || v != V::string; break;
        case At::other: break;
        }
        return true;
    }

    At at_{At::other};
    int depth_{};
    bool rootfs_key_{};
    bool diff_key_{};
    bool saw_diff_ids_{};
    bool bad_{};
};

/// An answer that holds no root.
[[nodiscard]] inline Layers answer(std::string_view state, std::string_view reason) {
    Layers out;
    out.state = state;
    out.reason = reason;
    return out;
}

struct Acc {
    std::string layer;
    std::string container;
    std::map<std::string, std::string> tags; ///< tag -> the image that carries it
    std::set<std::string> images;
};

class Run {
public:
    Run(const StoreFs& fs, std::string_view root, std::string store, std::string layer_dir)
        : fs_(fs), root_(root), store_(std::move(store)), layer_dir_(std::move(layer_dir)) {
        while (root_.size() > 1 && root_.back() == '/')
            root_.pop_back();
    }

    Layers resolve(StoreKind kind) {
        if (!admit())
            return finish();
        const ListDir probe = fs_.list_dir(root_, kListCap);
        if (probe.state == ReadState::absent)
            return answer("complete", "absent");
        if (probe.state == ReadState::permission_denied)
            return answer("inaccessible", "permission_denied");
        if (probe.state != ReadState::ok) // a listing is never cut by the stop: `stopped` is not answered by list_dir
            return answer("partial", "read_failed");
        if (!root_owned(probe.owner))
            return answer("inaccessible", "owner_or_link_refused");
        if (probe.truncated)
            note("walk_budget");
        if (const auto closed = layer_dir_gate())
            return *closed;
        if (kind == StoreKind::docker_overlay2)
            docker();
        else
            containers_storage();
        return finish();
    }

private:
    /// The directory that holds the layer directories must be root-owned, or no root is returned: a root is a path
    /// below it.
    [[nodiscard]] std::optional<Layers> layer_dir_gate() {
        if (!admit())
            return finish();
        const ListDir dir = fs_.list_dir(path_of(layer_dir_), kListCap);
        switch (dir.state) {
        case ReadState::ok: break;
        case ReadState::absent: return answer("partial", "format_unsupported"); // not a store of this driver
        case ReadState::permission_denied: return answer("partial", "permission_denied");
        case ReadState::failed:
        case ReadState::stopped:
        case ReadState::changed: return answer("partial", "read_failed");
        }
        if (!root_owned(dir.owner))
            return answer("inaccessible", "owner_or_link_refused");
        if (dir.truncated)
            note("walk_budget");
        return std::nullopt;
    }

    /// Asked before every call to the boundary; false ends the walk. `stop` is true (the action's stop or the
    /// resolve's time budget): the answer is the interrupted one. Or the store has used its calls: the roots resolved
    /// from complete metadata are kept and the store is partial (walk_budget).
    [[nodiscard]] bool admit() {
        if (!poll())
            return false;
        if (calls_ >= kMaxStoreMetaCalls) {
            note("walk_budget");
            spent_ = true;
            return false;
        }
        ++calls_;
        return true;
    }

    /// The stop asked between calls, once per image and once per step of a parent chain of the join: false when the
    /// resolve has ended, or when the stop is true (`interrupted_`). It makes no call and counts none.
    [[nodiscard]] bool poll() {
        if (interrupted_ || spent_)
            return false;
        if (fs_.stop && fs_.stop()) {
            interrupted_ = true;
            return false;
        }
        return true;
    }

    /// The stop asked while one image's names or diff ids are inserted: once in every 1,024 of them. `n` counts from 1.
    [[nodiscard]] bool poll_insert(std::size_t n) { return n % 1024 != 0 || poll(); }

    /// A stop or a spent bound: nothing more is read.
    [[nodiscard]] bool ended() const noexcept { return interrupted_ || spent_; }

    /// A gap: the store is partial for this reason. Each reason is kept once, in the order it was met.
    void note(std::string_view reason) {
        if (std::find(reasons_.begin(), reasons_.end(), reason) == reasons_.end())
            reasons_.emplace_back(reason);
    }

    [[nodiscard]] std::string path_of(std::string_view rel) const { return root_ + "/" + std::string{rel}; }

    /// What a file read came to: its bytes were handed on, the file is not there, or it could not be used (a stop, a
    /// refusal or a failed read: the reason is noted).
    enum class Got { used, absent, unusable };

    /// Reads one file and hands a view of its bytes to `use`; the buffer wipes itself when this returns. A missing file is a
    /// gap unless `absent_ok`. A file that is not root-owned or does not have exactly one link is not parsed. The
    /// read is handed the room the store has left and asked for kMaxReadBytes, or for one byte less than the room when
    /// that is less; every byte it read is charged before its state is looked at, and a file it found over its cap or
    /// the room is dropped unread (walk_budget), so the store's bytes never pass kMaxStoreMetaBytes.
    template <class F>
    Got with_file(std::string_view rel, bool absent_ok, F&& use) {
        if (bytes_ >= kMaxStoreMetaBytes) { // no room for a byte more: no call is made
            note("walk_budget");
            spent_ = true;
            return Got::unusable;
        }
        if (!admit())
            return Got::unusable;
        const std::size_t room = kMaxStoreMetaBytes - bytes_;
        const std::size_t cap = (std::min)(kMaxReadBytes, room - 1); // the byte past the cap fits in the room
        ReadSmall rs = fs_.read_small(path_of(rel), cap, room);
        // every byte the boundary read for this call is charged, whatever came of it (a file of several chunks is read
        // twice, and a read that failed or was refused or cut still read its bytes)
        bytes_ += (std::max)(rs.read_bytes, rs.bytes.size());
        switch (rs.state) {
        case ReadState::ok:
            if (rs.over || rs.bytes.size() > cap) { // over its cap or the room (or a boundary past it): dropped unread
                note("walk_budget");
                spent_ = spent_ || bytes_ >= kMaxStoreMetaBytes; // the room is spent: no more is read
                return Got::unusable;
            }
            if (!root_owned(rs.owner) || !single_link(rs.links)) {
                note("owner_or_link_refused");
                return Got::unusable;
            }
            use(rs.bytes.view());
            return Got::used;
        case ReadState::absent:
            if (!absent_ok)
                note("format_unsupported");
            return Got::absent;
        case ReadState::permission_denied: note("permission_denied"); return Got::unusable;
        case ReadState::failed: note("read_failed"); return Got::unusable;
        case ReadState::changed: // the second read differed from the first: nothing of the file is used
            note("store_changed_during_read");
            return Got::unusable;
        case ReadState::stopped: // the stop cut the read: the resolve is interrupted, and no reason is noted for it
            interrupted_ = true;
            return Got::unusable;
        }
        return Got::unusable;
    }

    /// A file that holds one value: `valid` applied to its trimmed text. Nothing when the file could not be used (the
    /// reason is noted) or its text is not a value.
    template <class V>
    [[nodiscard]] std::optional<std::string> value_of(std::string_view rel, V&& valid) {
        std::optional<std::string> out;
        const Got got = with_file(rel, false, [&](std::string_view b) { out = valid(trimmed(b)); });
        if (got == Got::used && !out)
            note("format_unsupported");
        return out;
    }

    template <class F>
    Got with_json(std::string_view rel, bool absent_ok, F&& use) {
        return with_file(rel, absent_ok, [&](std::string_view bytes) {
            if (!depth_ok(bytes, kMaxJsonDepth)) {
                note("format_unsupported");
                return;
            }
            const json doc = json::parse(bytes, nullptr, /*allow_exceptions=*/false);
            if (doc.is_discarded())
                note("format_unsupported");
            else
                use(doc);
        });
    }

    [[nodiscard]] std::optional<std::vector<std::string>> list(std::string_view rel, bool absent_ok) {
        if (!admit())
            return std::nullopt;
        ListDir ld = fs_.list_dir(path_of(rel), kListCap);
        switch (ld.state) {
        case ReadState::ok:
            if (!root_owned(ld.owner)) { // what is listed in a directory this header does not trust is not read
                note("owner_or_link_refused");
                return std::nullopt;
            }
            if (ld.truncated) // names beyond the cap are not seen
                note("walk_budget");
            std::sort(ld.names.begin(), ld.names.end());
            return std::move(ld.names);
        case ReadState::absent:
            if (!absent_ok)
                note("format_unsupported");
            return std::nullopt;
        case ReadState::permission_denied: note("permission_denied"); return std::nullopt;
        case ReadState::failed:
        case ReadState::stopped:
        case ReadState::changed: note("read_failed"); return std::nullopt;
        }
        return std::nullopt;
    }

    /// The accumulator of one layer root. acc_ holds the lowest kMaxLayersPerStore keys met: a key above them is
    /// dropped (null), a key below the highest kept one takes its place. The store's order of walking decides nothing.
    [[nodiscard]] Acc* slot(const std::string& root_id) {
        if (const auto it = acc_.find(root_id); it != acc_.end())
            return &it->second;
        if (acc_.size() >= kMaxLayersPerStore) {
            note("walk_budget");
            const auto highest = std::prev(acc_.end());
            if (root_id > highest->first)
                return nullptr;
            acc_.erase(highest);
        }
        return &acc_[root_id];
    }

    /// Adds the image to the root; a root that is not among the lowest keys is dropped, one kept still takes the image.
    /// The layer visit and each tag are counted against kMaxStoreJoinSteps before anything is inserted; past it the
    /// join ends (walk_budget) and the roots resolved so far are kept.
    void add_image(const std::string& root_id, const std::string& layer, const std::string& image_id,
                   const std::set<std::string>& names) {
        if (ended() || join_full_)
            return;
        if (join_steps_ + 1 + names.size() > kMaxStoreJoinSteps) {
            note("walk_budget");
            join_full_ = true; // the join alone ends: the writable layers are still read
            return;
        }
        join_steps_ += 1 + names.size();
        Acc* a = slot(root_id);
        if (a == nullptr)
            return;
        a->layer = layer;
        a->images.insert(image_id);
        std::size_t inserted = 0;
        for (const auto& n : names) {
            if (!poll_insert(++inserted))
                return;
            a->tags.emplace(n, image_id);
        }
    }

    void add_container(const std::string& root_id, const std::string& container) {
        if (Acc* a = slot(root_id)) {
            a->layer = root_id;
            a->container = container;
        }
    }

    [[nodiscard]] Layers finish() {
        Layers out;
        if (interrupted_) { // a cut resolve is never used in part: the caller resolves again
            out.state = "partial";
            out.reason = "walk_budget";
            out.interrupted = true;
            return out;
        }
        for (const auto& [id, a] : acc_) { // acc_ is ordered by key
            LayerRoot r;
            r.path = root_ + "/" + layer_dir_ + "/" + id + "/diff";
            r.key = id;
            r.store = store_;
            r.layer = a.layer;
            r.container = a.container;
            if (!a.tags.empty()) {
                r.image_name = a.tags.begin()->first;
                r.image_id = a.tags.begin()->second;
                r.image_refs = a.tags.size();
            } else if (!a.images.empty()) {
                r.image_id = *a.images.begin();
            }
            out.roots.push_back(std::move(r));
        }
        if (reasons_.empty()) {
            out.state = "complete";
            return out;
        }
        out.state = "partial"; // the first reason met is the answer's; each further one is a pair of its own
        out.reason = reasons_.front();
        for (std::size_t i = 1; i < reasons_.size(); ++i)
            out.more.emplace_back("partial", reasons_[i]);
        return out;
    }

    // ---- docker_overlay2 ----

    void docker() {
        constexpr std::string_view kImage = "image/overlay2";
        if (!list(kImage, /*absent_ok=*/false) || ended())
            return; // no image database: another storage driver, or a store never started

        std::map<std::string, std::set<std::string>> tags; // image id -> tags
        with_json("image/overlay2/repositories.json", true, [&](const json& doc) {
            const auto repos = doc.find("Repositories");
            if (repos == doc.end() || !repos->is_object()) {
                note("format_unsupported");
                return;
            }
            for (const auto& repo : repos->items()) {
                if (!repo.value().is_object()) {
                    note("format_unsupported");
                    continue;
                }
                for (const auto& ref : repo.value().items()) {
                    const auto id = ref.value().is_string() ? digest_hex(ref.value().get_ref<const std::string&>())
                                                            : std::nullopt;
                    if (!id || !name_ok(ref.key()))
                        note("format_unsupported");
                    else
                        tags[*id].insert(ref.key());
                }
            }
        });
        if (ended())
            return;

        std::map<std::string, std::set<std::string>> joins; // diff id -> images that list it
        const auto images = list("image/overlay2/imagedb/content/sha256", true);
        for (const auto& name : images.value_or(std::vector<std::string>{})) {
            if (!is_id(name)) {
                note("format_unsupported");
                continue;
            }
            DiffIdSax sax;
            bool parsed = false;
            const Got got =
                with_file("image/overlay2/imagedb/content/sha256/" + name, false,
                          [&](std::string_view bytes) { parsed = json::sax_parse(bytes, &sax); });
            if (ended())
                return;
            if (got != Got::used)
                continue; // the reason is noted, and no layer joins through this image
            if (!parsed || !sax.shaped())
                note("format_unsupported");
            std::size_t inserted = 0;
            for (const auto& d : sax.diff_ids) {
                if (!poll_insert(++inserted))
                    return;
                if (const auto hex = digest_hex(d))
                    joins[*hex].insert(name);
                else
                    note("format_unsupported");
            }
        }
        if (ended())
            return;

        const auto chains = list("image/overlay2/layerdb/sha256", true);
        for (const auto& chain : chains.value_or(std::vector<std::string>{})) {
            if (ended() || join_full_)
                break;
            if (!is_id(chain)) {
                note("format_unsupported");
                continue;
            }
            const std::string dir = "image/overlay2/layerdb/sha256/" + chain;
            const auto diff = value_of(dir + "/diff", digest_hex);
            if (!diff)
                continue;
            const auto joined = joins.find(*diff);
            if (joined == joins.end())
                continue; // a layer no image lists: not reached from an image
            const auto cache = value_of(dir + "/cache-id", id_of);
            if (!cache)
                continue;
            for (const auto& image : joined->second) {
                if (!poll())
                    return; // the stop, or the join bound: the answer is made by the caller of this walk
                const auto t = tags.find(image);
                static const std::set<std::string> kNone;
                add_image(*cache, *diff, image, t == tags.end() ? kNone : t->second);
            }
        }
        if (ended())
            return;

        const auto mounts = list("image/overlay2/layerdb/mounts", true);
        for (const auto& container : mounts.value_or(std::vector<std::string>{})) {
            if (ended())
                break;
            if (!is_id(container)) {
                note("format_unsupported");
                continue;
            }
            if (const auto mount = value_of("image/overlay2/layerdb/mounts/" + container + "/mount-id", id_of))
                add_container(*mount, container);
        }
    }

    // ---- containers_storage ----

    void containers_storage() {
        std::map<std::string, std::string> parents; // layer id -> parent id ("" at the bottom)
        const Got layered = with_json("overlay-layers/layers.json", true, [&](const json& doc) {
            if (!doc.is_array()) {
                note("format_unsupported");
                return;
            }
            for (const auto& l : doc) {
                const auto id = string_member(l, "id");
                const auto parent = string_member(l, "parent", /*optional=*/true);
                if (!id || !is_id(*id) || !parent || (!parent->empty() && !is_id(*parent))) {
                    note("format_unsupported");
                    continue;
                }
                if (!parents.emplace(*id, *parent).second) // the first entry of an id stands; the repeat is a gap
                    note("format_unsupported");
            }
        });
        if (ended() || layered == Got::unusable)
            return; // the layers are not known, so what names them resolves to nothing

        with_json("overlay-images/images.json", true, [&](const json& doc) {
            if (!doc.is_array()) {
                note("format_unsupported");
                return;
            }
            for (const auto& im : doc) {
                if (join_full_ || !poll())
                    return;
                const auto id = string_member(im, "id");
                const auto top = string_member(im, "layer");
                if (!id || !is_id(*id) || !top || !is_id(*top)) {
                    note("format_unsupported");
                    continue;
                }
                std::set<std::string> names;
                if (const auto n = im.find("names"); n != im.end() && n->is_array()) {
                    std::size_t inserted = 0;
                    for (const auto& v : *n) {
                        if (!poll_insert(++inserted))
                            return;
                        if (v.is_string() && name_ok(v.get_ref<const std::string&>()))
                            names.insert(v.get_ref<const std::string&>());
                        else
                            note("format_unsupported");
                    }
                }
                std::set<std::string> seen;
                for (std::string cur = *top; !cur.empty() && !join_full_;) {
                    if (!poll())
                        return;
                    const auto p = parents.find(cur);
                    if (p == parents.end() || !seen.insert(cur).second) {
                        note("format_unsupported"); // a layer layers.json does not hold, or a parent cycle
                        break;
                    }
                    add_image(cur, cur, *id, names);
                    cur = p->second;
                }
            }
        });
        if (ended())
            return;

        with_json("overlay-containers/containers.json", true, [&](const json& doc) {
            if (!doc.is_array()) {
                note("format_unsupported");
                return;
            }
            for (const auto& c : doc) {
                const auto id = string_member(c, "id");
                const auto layer = string_member(c, "layer");
                if (!id || !is_id(*id) || !layer || !is_id(*layer) || !parents.contains(*layer)) {
                    note("format_unsupported");
                    continue;
                }
                add_container(*layer, *id);
            }
        });
    }

    /// A string member. An absent one reads as "" when `optional` and as no value otherwise; a present member of
    /// any other type has no value either way, so a wrong type is never taken for an absent member.
    [[nodiscard]] static std::optional<std::string> string_member(const json& obj, const char* key,
                                                                  bool optional = false) {
        if (!obj.is_object())
            return std::nullopt;
        const auto it = obj.find(key);
        if (it == obj.end())
            return optional ? std::optional<std::string>{std::string{}} : std::nullopt;
        if (!it->is_string())
            return std::nullopt;
        return it->get<std::string>();
    }

    const StoreFs& fs_;
    std::string root_;
    std::string store_;
    std::string layer_dir_;
    std::map<std::string, Acc> acc_;
    std::vector<std::string> reasons_; ///< the partial reasons met, each once, in order
    std::size_t calls_{};
    std::size_t bytes_{};
    std::size_t join_steps_{};
    bool spent_{};    ///< the calls or the bytes are used up: nothing more is read
    bool join_full_{}; ///< the join is at its step bound: no further image is joined
    bool interrupted_{};
};

} // namespace detail

/// The layer roots of the store at `store_root`. Nothing escapes: a throw anywhere below (an allocation, the
/// boundary) reads as a partial answer.
[[nodiscard]] inline Layers resolve_layers(const StoreFs& fs, std::string_view store_root, StoreKind kind) noexcept {
    try {
        if (kind == StoreKind::docker_overlay2)
            return detail::Run{fs, store_root, "docker_overlay2", "overlay2"}.resolve(kind);
        return detail::Run{fs, store_root, "containers_storage", "overlay"}.resolve(kind);
    } catch (...) {
        return detail::answer("partial", "read_failed");
    }
}

} // namespace yuzu::certificates_layers
