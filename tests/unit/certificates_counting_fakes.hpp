#pragma once

/**
 * certificates_counting_fakes.hpp -- what the resume tests of the certificates actions count with: the rows of the slices
 * of one scan reduced to what must not depend on where the slices fell (scan_equal), and fakes that count every page,
 * listing and read made through them. Pure: no OS call, no file, no process, no clock.
 *
 * SCAN EQUALITY. Two runs of one scan over a source that did not change (one slice against many, a carried tail held
 * against dropped) are scan-equal when they agree on three things and on nothing else (ADR-3010, the decision of the plan
 * gate):
 *   E1 the object and occurrence rows in the same order, each identity's rows once (the driver writes them once per
 *      identity per slice, so a run of more slices writes them more often);
 *   E2 the coverage of every source (its states and reasons, never their counts, a `continuing` or clean row of a slice that
 *      did not end the source left out) and its objects summed over the slices, and the trailer's verdict and counts;
 *   E3 the set of gap places.
 * The slice a row lands in, and a gap row or identity row that a read made again repeats, may differ.
 */

#include <certificates_discover.hpp>

#include <algorithm>
#include <cstddef>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

namespace yuzu::test::certcount {

namespace cd = ::yuzu::certificates_discover;
namespace sc = ::yuzu::shared::cert;
namespace st = ::yuzu::shared::sealed_token;

using SliceRows = std::vector<std::string>;

/// A row's columns, `\|` kept as one escaped pipe inside its column.
[[nodiscard]] inline std::vector<std::string> columns(const std::string& row) {
    std::vector<std::string> out(1);
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|') {
            out.back() += "\\|";
            ++i;
        } else if (row[i] == '|') {
            out.emplace_back();
        } else {
            out.back() += row[i];
        }
    }
    return out;
}

/// What two runs of one scan must agree on (the banner).
struct ScanView {
    std::vector<std::string> rows;
    std::map<std::string, std::set<std::string>> coverage; ///< source id -> `state/reason` entries
    std::map<std::string, std::string> objects;            ///< source id -> the `objects=` counts summed, as text
    std::set<std::string> gaps;                            ///< `source|reason|at`
    std::string verdict;                                   ///< the last trailer without its slice number
    bool operator==(const ScanView&) const = default;
};

namespace detail {

[[nodiscard]] inline bool identity_kind(std::string_view kind) {
    return kind == "field" || kind == "name" || kind == "san" || kind == "ext" || kind == "bytes";
}

/// Joins the columns back, the slice number of a trailer left out.
[[nodiscard]] inline std::string without_seq(const std::vector<std::string>& c) {
    std::string out;
    for (std::size_t i = 0; i < c.size(); ++i)
        if (i != 3)
            out += (out.empty() ? "" : "|") + c[i];
    return out;
}

} // namespace detail

/// The view of the rows of every slice of a run, in the order the slices ran.
[[nodiscard]] inline ScanView scan_view_of(const std::vector<SliceRows>& slices) {
    ScanView v;
    std::set<std::string> seen;
    std::map<std::string, std::uint64_t> sums;
    bool skipping = false; // the identity rows of an identity already written
    for (const SliceRows& slice : slices)
        for (const std::string& row : slice) {
            const std::vector<std::string> c = columns(row);
            const std::string& kind = c[0];
            if (kind == "cursor")
                continue;
            if ((kind == "discover" || kind == "protocols") && c.size() > 3 && c[3].starts_with("seq=")) {
                v.verdict = detail::without_seq(c);
            } else if (kind == "gap" && c.size() >= 4) {
                v.gaps.insert(c[1] + "|" + c[2] + "|" + c[3]);
            } else if (kind == "coverage" && c.size() >= 6) {
                const std::size_t eq = c[5].find('=');
                sums[c[1]] += eq == std::string::npos ? 0 : std::stoull(c[5].substr(eq + 1));
                std::set<std::string>& entries = v.coverage[c[1]];
                std::size_t at = 0;
                while (at <= c[4].size()) {
                    const std::size_t comma = c[4].find(',', at);
                    std::string reason = c[4].substr(at, (comma == std::string::npos ? c[4].size() : comma) - at);
                    at = comma == std::string::npos ? c[4].size() + 1 : comma + 1;
                    if (const std::size_t star = reason.find('*'); star != std::string::npos)
                        reason.resize(star);
                    if (c[3] == "continuing" || (c[3] == "complete" && reason == "-"))
                        continue;
                    entries.insert(c[3] + "/" + reason);
                }
            } else if (kind == "cert") {
                skipping = !seen.insert(c.size() > 1 ? c[1] : row).second;
                if (!skipping)
                    v.rows.push_back(row);
            } else if (detail::identity_kind(kind)) {
                if (!skipping)
                    v.rows.push_back(row);
            } else {
                skipping = false;
                v.rows.push_back(row);
            }
        }
    for (const auto& [id, n] : sums)
        v.objects[id] = std::to_string(n);
    for (auto& [id, entries] : v.coverage)
        if (entries.empty())
            entries.insert("complete/-");
    return v;
}

/// True when the two runs are scan-equal; a difference names the first row that differs.
[[nodiscard]] inline bool scan_equal(const std::vector<SliceRows>& a, const std::vector<SliceRows>& b) {
    const ScanView x = scan_view_of(a), y = scan_view_of(b);
    if (x == y)
        return true;
    const std::size_t n = (std::min)(x.rows.size(), y.rows.size());
    std::size_t at = 0;
    while (at < n && x.rows[at] == y.rows[at])
        ++at;
    UNSCOPED_INFO("rows: " << x.rows.size() << " against " << y.rows.size() << ", the first difference at " << at << ": "
                           << (at < x.rows.size() ? x.rows[at] : std::string("(none)")) << " against "
                           << (at < y.rows.size() ? y.rows[at] : std::string("(none)")));
    UNSCOPED_INFO("coverage equal: " << (x.coverage == y.coverage) << ", objects equal: " << (x.objects == y.objects)
                                     << ", gaps equal: " << (x.gaps == y.gaps) << ", verdict: " << x.verdict << " against "
                                     << y.verdict);
    return false;
}

/// A keyed store of certificates (by their text) paged like an OS page read, that counts every page it is asked for by the
/// floor it was asked from: a floor read twice is a page read twice.
struct CountingKeyedStore {
    std::vector<std::string> certs;
    std::size_t page_items = 256;
    std::map<std::string, std::size_t> reads; ///< floor -> times that page was read
    std::size_t page_calls = 0;
    std::size_t items_returned = 0; ///< the certificates the pages gave, a certificate read again counted again

    [[nodiscard]] cd::KeyedPage page(const std::string& floor, std::size_t max_items) {
        ++page_calls;
        ++reads[floor];
        std::vector<std::pair<std::string, const std::string*>> all; // id, text
        for (const std::string& c : certs)
            all.emplace_back(sc::object_id(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(c.data()), c.size())), &c);
        std::ranges::stable_sort(all, {}, &std::pair<std::string, const std::string*>::first);
        const std::size_t cap = (std::min)(max_items, page_items);
        cd::KeyedPage p;
        std::size_t at = 0;
        while (at < all.size() && all[at].first <= floor)
            ++at;
        while (at < all.size()) {
            std::size_t end = at;
            while (end < all.size() && all[end].first == all[at].first)
                ++end;
            if (p.items.size() + (end - at) > cap) {
                p.more = true;
                break;
            }
            for (std::size_t k = at; k < end; ++k) {
                cd::KeyedItem it;
                it.id = all[k].first;
                it.der.assign(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(all[k].second->data()),
                                                             all[k].second->size()));
                it.der_len = it.der.size();
                it.dup_index = static_cast<std::uint32_t>(k - at);
                it.occ.source_kind = "machine";
                it.occ.source_id = "counting";
                it.occ.store_id = "Counting\\Store";
                it.occ.store_or_path = "Counting\\Store";
                it.occ.discriminator = std::to_string(it.dup_index);
                p.items.push_back(std::move(it));
            }
            at = end;
        }
        items_returned += p.items.size();
        return p;
    }

    /// The source over this store; the store must outlive it.
    [[nodiscard]] cd::Source source(const std::string& id, const std::string& kind) {
        cd::Source s;
        s.id = id;
        s.kind = kind;
        s.read = cd::keyed_reader([this](const std::string& floor, std::size_t items, std::size_t, const std::string&, std::size_t) { return page(floor, items); });
        return s;
    }

    /// Pages read more than once.
    [[nodiscard]] std::size_t pages_read_again() const {
        return static_cast<std::size_t>(std::ranges::count_if(reads, [](const auto& r) { return r.second > 1; }));
    }
};


/// An in-memory tree behind the file reader's seam that counts what the reader asks of it: listings per directory (whole
/// and paged), content reads per file and polls of the stop hook a paged listing was handed. A file is a path and its bytes;
/// a directory exists from the first file below it. Listings are sorted by name bytes, with a page cut at `cap` the way a
/// leg cuts it. `paged` off leaves `list_page` empty, as a leg that does not page does.
struct CountingFs {
    std::map<std::string, std::string> files;
    std::map<std::string, std::size_t> lists;  ///< directory -> whole listings asked (FsOps::list)
    std::map<std::string, std::size_t> pages;  ///< directory -> pages asked (FsOps::list_page)
    std::map<std::string, std::size_t> reads;  ///< path -> content chunk calls
    std::size_t page_stop_polls = 0;           ///< polls of the stop hook the pages were handed, in total
    bool paged = true;
    std::map<std::string, std::uint64_t> replaced; ///< directory -> times it was made again since the tree was built

    void add(const std::string& path, std::string bytes = {}) { files[path] = std::move(bytes); }

    /// The directory is made again: its listings report another file id from now on.
    void replace_dir(const std::string& dir) { ++replaced[dir]; }
    [[nodiscard]] std::uint64_t id_of(const std::string& dir) const {
        const auto it = replaced.find(dir);
        return (std::hash<std::string>{}(dir) | 1) + 2 * (it == replaced.end() ? 0 : it->second);
    }

    [[nodiscard]] std::size_t lists_of(const std::string& dir) const {
        const auto it = lists.find(dir);
        return it == lists.end() ? 0 : it->second;
    }
    [[nodiscard]] std::size_t pages_of(const std::string& dir) const {
        const auto it = pages.find(dir);
        return it == pages.end() ? 0 : it->second;
    }
    /// Every listing of `dir`, whole or paged.
    [[nodiscard]] std::size_t listings_of(const std::string& dir) const { return lists_of(dir) + pages_of(dir); }
    [[nodiscard]] std::size_t reads_of(const std::string& path) const {
        const auto it = reads.find(path);
        return it == reads.end() ? 0 : it->second;
    }
    [[nodiscard]] std::size_t total_reads() const {
        std::size_t n = 0;
        for (const auto& [path, count] : reads)
            n += count;
        return n;
    }

    /// The names of `dir`, sorted, with the type of each.
    [[nodiscard]] std::vector<cd::fsw::DirEntry> names_of(const std::string& dir) const {
        std::map<std::string, cd::fsw::DirEntry::Type> seen;
        const std::string prefix = dir == "/" ? "/" : dir + "/";
        for (auto it = files.lower_bound(prefix); it != files.end() && it->first.starts_with(prefix); ++it) {
            const std::string rest = it->first.substr(prefix.size());
            const auto slash = rest.find('/');
            if (slash == std::string::npos)
                seen[rest] = cd::fsw::DirEntry::Type::file;
            else
                seen.try_emplace(rest.substr(0, slash), cd::fsw::DirEntry::Type::dir);
        }
        std::vector<cd::fsw::DirEntry> out;
        for (const auto& [name, type] : seen) {
            cd::fsw::DirEntry e;
            e.name = name;
            e.type = type;
            e.file_id = 1000 + out.size() + 1; // the same entry has the same id in every listing
            out.push_back(std::move(e));
        }
        return out;
    }

    [[nodiscard]] cd::FileLeg leg() {
        cd::FileLeg l;
        l.fs.list = [this](const std::string& dir, std::size_t cap) {
            ++lists[dir];
            cd::fsw::ListResult r;
            r.entries = names_of(dir);
            r.dev = 1;
            r.file_id = id_of(dir);
            if (r.entries.size() > cap) {
                r.entries.resize(cap);
                r.truncated = true;
            }
            return r;
        };
        if (paged)
            l.fs.list_page = [this](const std::string& dir, const cd::fsw::ListFloor& floor, std::size_t cap,
                                    const std::function<bool()>& stop) {
                ++pages[dir];
                if (stop && stop())
                    ++page_stop_polls;
                cd::fsw::ListResult r;
                for (auto& e : names_of(dir))
                    if (floor.inclusive ? e.name >= floor.name : e.name > floor.name)
                        r.entries.push_back(std::move(e));
                r.dev = 1;
                r.file_id = id_of(dir);
                if (r.entries.size() > cap) {
                    r.entries.resize(cap);
                    r.truncated = true;
                }
                return r;
            };
        l.root_state = [](const std::string&) { return cd::fsw::RootState::ok; };
        l.read_chunk = [this](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
            cd::rd::Chunk c;
            const auto it = files.find(path);
            if (it == files.end()) {
                c.status = cd::rd::ReadStatus::not_found;
                return c;
            }
            ++reads[path];
            const std::size_t at = static_cast<std::size_t>(std::min<std::uint64_t>(offset, it->second.size()));
            const std::size_t n = std::min(max_bytes, it->second.size() - at);
            c.status = cd::rd::ReadStatus::ok;
            c.bytes = yuzu::shared::SecretBytes(std::string_view(it->second).substr(at, n));
            c.eof = n < max_bytes;
            c.stamp.size = it->second.size();
            c.stamp.mtime_s = 1;
            return c;
        };
        l.fs.now = [] { return std::chrono::steady_clock::time_point{}; }; // a fixed time: no deadline of a read or a walk is ever reached
        return l;
    }
};

/// A root over `root` whose files are read whole and parsed as certificate files (PEM or DER), every name admitted unless
/// `admit` says otherwise, with its directories paged.
inline cd::FileRoot counting_root(const std::string& root, std::function<cd::Admit(const std::string&)> admit = {},
                                  bool paged_dirs = true) {
    cd::FileRoot r;
    r.id = "test:" + root;
    r.kind = "file";
    r.root = root;
    r.store_id = root;
    r.parse = [](const std::string& name, std::string_view bytes, sc::Budget& budget) {
        return cd::parse_cert_file(name, bytes, budget);
    };
    r.admit = std::move(admit);
    r.paged_dirs = paged_dirs;
    return r;
}

/// What a read-until-finished of one source gave, with the reads it took.
struct WalkedSource {
    std::vector<cd::Item> items;
    std::vector<cd::SourceStatus> gaps;
    std::size_t reads = 0;        ///< read calls made
    std::vector<std::string> positions; ///< the position each read was asked at
    bool restarted = false;
    bool no_progress = false;     ///< a read gave nothing and moved nowhere (the driver would end the source with no_progress)
};

/// Reads `read` from `position` until it finishes, as the driver does with no stop and a slice that never ends.
inline WalkedSource walk_source(const cd::ReadFn& read, std::size_t max_items = 256, std::size_t max_bytes = 1u << 24,
                                std::string position = {}) {
    WalkedSource out;
    for (int guard = 0; guard < 100000; ++guard) {
        out.positions.push_back(position);
        cd::Chunk c = read(position, max_items, max_bytes);
        ++out.reads;
        REQUIRE(c.ok);
        out.restarted = out.restarted || c.restarted;
        for (auto& g : c.gaps)
            out.gaps.push_back(std::move(g));
        const bool empty = c.items.empty();
        for (auto& i : c.items)
            out.items.push_back(std::move(i));
        if (c.finished)
            return out;
        if (empty && c.end_position == position) {
            out.no_progress = true;
            return out;
        }
        position = std::move(c.end_position);
    }
    FAIL("the walk did not finish");
    return out;
}

/// A carry holder that keeps one carry as the plugin's does (the one under the token a slice ended with; a key that is not
/// the kept one finds nothing and forgets it), and counts what is asked of it. `off` makes it a holder that keeps nothing:
/// the run the carried one must be scan-equal to.
struct CountingCarry final : cd::CarrySlot {
    struct Kept {
        std::size_t items = 0;
        std::string first;        ///< the position of its first item
        std::string end_position;
        bool finished = false;
        std::size_t gaps = 0;         ///< the gap entries it holds
        std::size_t gap_places = 0;   ///< those of them that name a place
    };
    bool off = false;
    std::optional<std::pair<std::string, cd::CarriedChunk>> held;
    std::size_t hits = 0;
    std::size_t misses = 0;
    std::vector<Kept> kept; ///< every carry kept, in order

    [[nodiscard]] std::optional<cd::CarriedChunk> take(const std::string& key) override {
        if (held && held->first == key) {
            ++hits;
            std::optional<cd::CarriedChunk> out(std::move(held->second));
            held.reset();
            return out;
        }
        ++misses;
        held.reset();
        return std::nullopt;
    }
    void keep(const std::string& key, cd::CarriedChunk&& carried) override {
        if (off)
            return;
        kept.push_back({carried.items.size(), carried.items.front().position_before, carried.end_position, carried.finished,
                        carried.gaps.size(),
                        static_cast<std::size_t>(std::ranges::count_if(carried.gaps, [](const cd::SourceStatus& g) { return !g.at.empty(); }))});
        held.emplace(key, std::move(carried));
    }
    [[nodiscard]] bool holds() const { return held.has_value(); }
};

/// A decoder over fake bytes: the id is the hash of the bytes, the subject the bytes as text. Nothing is parsed.
[[nodiscard]] inline sc::ObjectRecord counting_decode(sc::Kind, std::span<const unsigned char> bytes, std::optional<std::int64_t>,
                                                      sc::Budget&) {
    sc::ObjectRecord rec;
    rec.id = sc::object_id(bytes);
    rec.decode = sc::DecodeStatus::ok;
    rec.walked_as_object = true;
    rec.subject = "CN=" + std::string(bytes.begin(), bytes.end());
    rec.issuer = "CN=fake";
    rec.fields.push_back({"x509.subject_name", sc::FieldType::text, rec.subject, sc::Span{0, bytes.size()}});
    return rec;
}

/// What the slices of one scan wrote, in the order they ran.
struct SlicesRun {
    std::vector<SliceRows> slices;
    std::vector<std::string> status; ///< each slice's status
    [[nodiscard]] std::size_t count(std::string_view kind) const {
        std::size_t n = 0;
        for (const SliceRows& rows : slices)
            n += static_cast<std::size_t>(std::ranges::count_if(rows, [&](const std::string& r) { return r.starts_with(std::string(kind) + "|"); }));
        return n;
    }
};

/// The key the slices of these tests seal their cursors under.
[[nodiscard]] inline st::Key test_key() {
    st::Key key{};
    for (std::size_t i = 0; i < key.size(); ++i)
        key[i] = static_cast<unsigned char>(0x42 + i);
    return key;
}

/// What one slice wrote and the cursor it answered with (empty: the scan is done).
struct OneSlice {
    SliceRows rows;
    std::string status;
    std::string cursor;
};

/// One slice over `plan` from `cursor`. `slice_bytes` and `tail` are the slice's size and the room it keeps for its closing
/// rows; `adjust` sets anything else of the slice's environment (the stop, the load's yield).
[[nodiscard]] inline OneSlice run_one_slice(std::vector<cd::Source>& plan, cd::CarrySlot* carry, const std::string& cursor,
                                            std::size_t slice_bytes = 1u << 20, std::size_t tail = 256u << 10,
                                            const std::function<void(cd::SliceEnv&)>& adjust = {}) {
    const cd::Request req = cd::parse_request([&](std::string_view name) { return name == "cursor" ? cursor : std::string{}; });
    cd::SliceEnv env;
    env.request = &req;
    env.make_plan = [&plan] { return plan; };
    env.key.value = test_key();
    env.decode = counting_decode;
    env.slice_bytes = slice_bytes;
    env.tail_reserve = tail;
    env.carry = carry;
    if (adjust)
        adjust(env);
    OneSlice out;
    const cd::SliceResult result = cd::run_slice(env, [&](std::string_view row) { out.rows.emplace_back(row); });
    out.status = result.status;
    for (const std::string& row : out.rows)
        if (row.starts_with("cursor|"))
            out.cursor = row.substr(7);
    return out;
}

/// Runs the slices of one scan over `plan` to its end under the cursor each one answers with. `carry` null: every slice asks
/// its source.
[[nodiscard]] inline SlicesRun run_slices(std::vector<cd::Source>& plan, cd::CarrySlot* carry = nullptr, std::size_t slice_bytes = 1u << 20,
                                          std::size_t tail = 256u << 10, std::size_t max_slices = 5000) {
    SlicesRun out;
    std::string cursor;
    for (std::size_t n = 0; n < max_slices; ++n) {
        OneSlice slice = run_one_slice(plan, carry, cursor, slice_bytes, tail);
        out.status.push_back(slice.status);
        cursor = slice.cursor;
        out.slices.push_back(std::move(slice.rows));
        if (cursor.empty())
            break;
    }
    return out;
}

/// A source of `n` small objects that answers a read at the position of item k with the items from k on in ONE chunk, as a
/// whole-file or whole-list source does, and counts the positions it was asked at. Every read of it meets `gaps`. Each
/// object carries `props` properties of `prop_bytes` text bytes: small bytes, heavy metadata.
struct ListSource {
    std::size_t n = 0;
    std::size_t props = 0;
    std::size_t prop_bytes = 0;
    std::vector<std::string> reads;
    std::vector<cd::SourceStatus> gaps;
    std::string id = "fake:list";

    [[nodiscard]] static std::string position_of(std::size_t k) { return "pos-" + std::to_string(k); }

    [[nodiscard]] cd::Source source() {
        cd::Source src;
        src.id = id;
        src.kind = "file";
        src.read = [this](const std::string& position, std::size_t, std::size_t) {
            reads.push_back(position);
            const std::size_t start = position.empty() ? 0 : std::stoull(position.substr(4));
            cd::Chunk c;
            c.gaps = gaps;
            for (std::size_t k = start; k < n; ++k) {
                cd::Item item;
                item.id = "unused";
                const std::string text = "list-item-" + std::to_string(k);
                item.bytes.assign(std::vector<unsigned char>(text.begin(), text.end()));
                item.der_len = item.bytes.size();
                item.occ.source_kind = "file";
                item.occ.source_id = id;
                item.occ.store_or_path = "/list/" + std::to_string(k);
                item.occ.discriminator = std::to_string(k);
                item.position_before = position_of(k);
                for (std::size_t p = 0; p < props; ++p)
                    item.occ.props.push_back({"p" + std::to_string(p), sc::FieldType::text, std::string(prop_bytes, 'v'), prop_bytes, false});
                c.items.push_back(std::move(item));
            }
            return c;
        };
        return src;
    }
};

} // namespace yuzu::test::certcount
