#pragma once

/**
 * component_scan.hpp -- the portable scan of the components plugin: the walk's candidates
 * become Java component rows, outer archives and the libraries nested in them.
 *
 * Portable: no OS header. Every directory listing, every byte of every archive and every clock read
 * goes through the FsOps seam of component_walk.hpp, so the unit test drives scan() over an
 * in-memory tree and a fake clock. The one non-std dependency is zlib, for raw inflate of at most
 * two small entries per archive.
 *
 * ONE DEADLINE. scan() computes (limits.clock_start, else fs.now()) + limits.max_wall once, hands it to
 * the walk, and checks the same instant before every archive, so the budget covers the walk, the archive reads, the inflate
 * and the parsing together. Expiry in either phase is Stop::budget_time. The check sits between
 * archives, before every read of an archive (deadline_bounded refuses one that would begin at or after
 * it) and once more on the final clock read, so the last archive running past the deadline is seen too.
 * A read in flight is not interrupted (reads are bounded by the 16 MiB directory cap and the 64 KiB
 * entry caps, and a hang inside a read is the OS leg's residual, stated in its banner).
 *
 * ONE OPEN PER ARCHIVE. open_file is called once per candidate and every byte (the tail, the
 * directory, a local header, an entry) is read through that FileView, never by path again; the file
 * a name pointed at when it was opened is the file that is read, whatever happens to the name.
 *
 * COMPLETENESS RULE (ADR-0028 Decision 4). Nothing that hides rows may read as complete.
 *   Enumeration failure  an archive that cannot be opened, whose tail or directory cannot be read or
 *                        parsed (any ZipError: ZIP64, an over-size directory, a corrupt record) may
 *                        hold libraries this answer does not list. The outer row is still emitted
 *                        and the scan records Stop::archive_unenumerated.
 *   Changed while read   unchanged() false after the reads records Stop::archive_changed.
 *   Version gap          an outer archive whose version no source gives is a row with version ''
 *                        and version_source `unreadable`. That is an item-level gap: the row exists,
 *                        nothing is hidden, the scan stays complete.
 * The first cause recorded is the reported one, walk causes first.
 *
 * Nested libraries are listed from the central directory alone: name and version from the entry
 * name, size = the entry's uncompressed size, mtime = the outer file's. No nested entry is inflated.
 *
 * REPORTED, NOT BLOCKING (ADR-0028 Decisions 1 and 4: never a silent skip). The leg follows no link,
 * so a link inside a tree is not entered and a link to an archive is not listed; the walk counts each
 * (WalkStats::links_skipped) and a complete scan says so with the informational token `link_skipped`,
 * as `root_link_skipped` does for a root and `network_fs_skipped` for a network mount.
 *
 * Also here, so the plugin TU holds no decision: the wire row, the status verdict (level, tokens,
 * typed result), the six heartbeat cost values, and the whole `scan` answer around them. The
 * answer (the unreadable-mount-table guard included), its emission (rows, typed result, heartbeat
 * KV) and the catch-all's own answer are templates over the OS leg's targets and the host's
 * command/plugin contexts, so a unit test drives each with fakes and never walks the real host.
 */

#include "component_cursor.hpp"
#include "component_java_parsers.hpp"
#include "component_root.hpp"
#include "component_walk.hpp"
#include "zip_directory.hpp"

#include <inventory_status_row.hpp> // yuzu::shared::StatusLevel (agents/shared)
#include <wire_utf8.hpp>            // yuzu::shared::scrub_wire_bytes (agents/shared)
#include <yuzu/plugin.h>            // YUZU_RESULT_STATUS_* / YUZU_RESULT_COMPLETENESS_*
#include <yuzu/string_utils.hpp>    // yuzu::util::safe_output_field

#include <zlib.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::components {

inline constexpr std::string_view kSourceFilename = "filename";
inline constexpr std::string_view kSourcePom = "pom";
inline constexpr std::string_view kSourceManifest = "manifest";
inline constexpr std::string_view kSourceUnreadable = "unreadable";

/// An entry read for its version is at most this many bytes compressed and this many inflated.
inline constexpr std::size_t kMaxEntryBytes = 64 * 1024;

struct Row {
    std::string kind{"java"}; // the wire row's second field: java | native | python | node
    std::string name;
    std::string version;
    std::string version_source; // java: filename | pom | manifest | unreadable; native: filename | elf | macho | unreadable;
                                // python: metadata | filename | unreadable; node: package_json | unreadable
    std::string path;           // nested: <outer>!<entry>
    std::uint64_t size{0};
    std::int64_t mtime{0};
    std::string anchor_app;
};

struct ScanResult {
    std::vector<Row> rows;
    Stop stop{Stop::complete};
    WalkStats stats;
    std::vector<OrderedGap> gaps; // where the walk could not read (see SharedWalkResult::gaps)
    std::size_t gaps_dropped{0};
    std::size_t version_unreadable{0}; // rows whose version_source is unreadable (informational)
    std::uint64_t elapsed_ms{0};
};

[[nodiscard]] inline std::string format_component_row(const Row& r); // defined with the output below

namespace scan_detail {

struct Nested {
    std::string entry;
    std::uint64_t size{0};
};

struct ArchiveRead {
    bool enumerated{false}; // the directory was read and parsed; `nested` is the whole list
    bool changed{false};
    std::uint64_t size{0};
    std::int64_t mtime{0};
    std::optional<std::pair<std::string, std::string_view>> version; // value, source
    std::vector<Nested> nested;
};

/// Exactly `len` bytes at `offset`, or nullopt (I/O error or a short read): every read here lies
/// inside the size the file had when it was opened, so a short read means it changed or failed.
[[nodiscard]] inline std::optional<std::string> read_exact(const FileView& fv, std::uint64_t offset,
                                                           std::size_t len) {
    auto s = fv.read_at(offset, len);
    if (!s || s->size() != len)
        return std::nullopt;
    return s;
}

/// Raw deflate (no zlib header) of `in` into at most `cap` bytes. Z_FINISH over a buffer of exactly
/// `cap`: anything that would need one more byte is Z_BUF_ERROR, so nothing past the cap is ever
/// produced, and an output of exactly `cap` bytes is accepted. nullopt for any error or an over-cap
/// stream.
[[nodiscard]] inline std::optional<std::string> inflate_raw_capped(std::string_view in, std::size_t cap) {
    // Allocated before inflateInit2: a throw here must not strand zlib state (no inflateEnd runs).
    std::string out(cap, '\0');
    z_stream zs{};
    if (inflateInit2(&zs, -15) != Z_OK)
        return std::nullopt;
    // Casts, with their proof: zlib declares next_in as z_const Bytef* (older headers: Bytef*) and
    // inflate() only ever reads through it, so dropping const writes nothing; `in` is a caller-owned view
    // that outlives this call; char and unsigned char (Bytef) may alias any object, so reading the
    // chars as bytes, and writing `out`'s chars as bytes, are permitted accesses. No alignment is assumed.
    zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(in.data()));
    zs.avail_in = static_cast<uInt>(in.size());
    zs.next_out = reinterpret_cast<Bytef*>(out.data());
    zs.avail_out = static_cast<uInt>(cap);
    const int rc = inflate(&zs, Z_FINISH);
    const auto produced = static_cast<std::size_t>(zs.total_out);
    inflateEnd(&zs);
    if (rc != Z_STREAM_END)
        return std::nullopt;
    out.resize(produced);
    return out;
}

/// The text of a small entry: stored or deflated, at most kMaxEntryBytes compressed and inflated.
/// nullopt = unreadable (an item-level gap for the caller, never an enumeration failure).
[[nodiscard]] inline std::optional<std::string> read_entry_text(const FileView& fv, const ZipTail& tail,
                                                                const ZipEntry& e) {
    if (e.comp_size > kMaxEntryBytes || e.uncomp_size > kMaxEntryBytes)
        return std::nullopt;
    if (e.method != 0 && e.method != 8)
        return std::nullopt;
    const auto at = local_header_at(tail, e);
    if (!at)
        return std::nullopt;
    const auto header = read_exact(fv, *at, kLocalHeaderLen);
    if (!header)
        return std::nullopt;
    const auto data_off = local_data_offset(std::as_bytes(std::span{*header}), e, tail.prefix);
    if (!data_off)
        return std::nullopt;
    auto data = read_exact(fv, *data_off, static_cast<std::size_t>(e.comp_size));
    if (!data)
        return std::nullopt;
    if (e.method == 0) {
        if (e.comp_size != e.uncomp_size)
            return std::nullopt;
        return data;
    }
    return inflate_raw_capped(*data, kMaxEntryBytes);
}

/// Open once; read the tail, the directory and (only when `want_version`: the file name gave no
/// version, or gave one that is not `exact`) the pom.properties and MANIFEST.MF entries, all through
/// the one FileView.
///
/// WHICH pom. A shaded archive carries its dependencies' META-INF/maven/<g>/<a>/pom.properties beside
/// its own, and a dependency's version is not this archive's. So a pom is read only when it can only
/// be this archive's: the sole pom.properties in the directory, or, among several, the one whose <a>
/// is `artifact` (the outer row's name) when exactly one is. Otherwise no pom is read and the manifest
/// decides, else the version is unreadable. Directory order is never the tie-break.
/// Known limit: an archive with no pom of its own that bundles exactly one dependency's reads that
/// dependency's version. The sole pom is still trusted because a renamed archive (app.jar, ROOT.war)
/// has no pom named for it, so a name match would send every such archive to the manifest.
[[nodiscard]] inline ArchiveRead read_archive(const FsOps& fs, const std::string& path, bool want_version,
                                              std::string_view artifact) {
    ArchiveRead r;
    const auto fv = fs.open_file(path);
    if (!fv)
        return r;
    r.size = fv->size;
    r.mtime = fv->mtime;
    // Evaluated on every exit below, after the reads.
    const auto finish = [&] {
        r.changed = !fv->unchanged();
        return std::move(r);
    };

    const auto tail_len = static_cast<std::size_t>(std::min<std::uint64_t>(fv->size, kMaxTailBytes));
    const auto tail_bytes = read_exact(*fv, fv->size - tail_len, tail_len);
    if (!tail_bytes)
        return finish();
    const auto tail = find_central_directory(std::as_bytes(std::span{*tail_bytes}), fv->size);
    if (!tail)
        return finish();
    const auto cd = read_exact(*fv, tail->cd_offset, static_cast<std::size_t>(tail->cd_size));
    if (!cd)
        return finish();

    std::optional<ZipEntry> first_pom, named_pom, manifest;
    std::size_t poms = 0, named = 0;
    const auto walked = for_each_central_entry(
        std::as_bytes(std::span{*cd}), tail->entries, [&](const ZipEntry& e) {
            const auto pom_artifact = want_version ? pom_properties_artifact(e.name) : std::nullopt;
            if (is_nested_lib_entry(e.name)) {
                r.nested.push_back({std::string(e.name), e.uncomp_size});
            } else if (pom_artifact) {
                if (++poms == 1)
                    first_pom = e;
                if (*pom_artifact == artifact && ++named == 1)
                    named_pom = e;
            } else if (want_version && !manifest && e.name == kManifestEntry) {
                manifest = e;
            }
            return true;
        });
    if (!walked) {
        r.nested.clear(); // a directory that does not parse lists nothing it can vouch for
        return finish();
    }
    r.enumerated = true;

    std::optional<ZipEntry> pom;
    if (poms == 1)
        pom = first_pom;
    else if (named == 1)
        pom = named_pom;
    if (pom)
        if (const auto text = read_entry_text(*fv, *tail, *pom))
            if (auto v = parse_pom_properties_version(*text))
                r.version.emplace(std::move(*v), kSourcePom);
    if (!r.version && manifest)
        if (const auto text = read_entry_text(*fv, *tail, *manifest))
            if (auto v = parse_manifest_version(*text))
                r.version.emplace(std::move(*v), kSourceManifest);
    return finish();
}

[[nodiscard]] inline std::string_view leaf_of(std::string_view path) noexcept {
    const auto i = path.rfind('/');
    return i == std::string_view::npos ? path : path.substr(i + 1);
}

/// Name and version from a file name. A name parse_jar_filename refuses (non-ASCII, over-long) still
/// gets a row, so the inventory hides nothing: bytes outside printable ASCII become '?', no version.
[[nodiscard]] inline JarName name_of(std::string_view leaf) {
    if (auto n = parse_jar_filename(leaf))
        return std::move(*n);
    if (leaf.size() > 4)
        leaf.remove_suffix(4);
    std::string s(leaf.substr(0, kMaxJarFilenameBytes));
    for (char& c : s)
        if (c < 0x20 || c > 0x7E)
            c = '?';
    return JarName{std::move(s), {}};
}

/// The file-name prefix an archive's own version anchors: `value` (from a pom, or a manifest whose
/// Bundle-Version uses '_') must follow it in the stem as <prefix>-<V> or <prefix>-<V>-... Without the
/// anchor the archive's value may belong to something it bundles, and the file name stands. `leaf` is a
/// name `parse_jar_filename` accepted, so it is at least 5 bytes and ends in a 4-byte archive suffix.
[[nodiscard]] inline std::optional<std::string_view> anchored_prefix(std::string_view leaf, std::string_view value,
                                                                     std::string_view source) {
    const auto stem = leaf.substr(0, leaf.size() - 4);
    if (const auto p = archive_version_prefix(stem, value, '-'))
        return p;
    return source == kSourceManifest ? archive_version_prefix(stem, value, '_') : std::nullopt;
}

/// Where `add` left a row.
enum class Added { ok, anchor_full, section_full };

/// Appends a finished row, counting one whose version no source gave.
inline void keep_row(ScanResult& out, Row&& r) {
    if (r.version_source == kSourceUnreadable)
        ++out.version_unreadable;
    out.rows.push_back(std::move(r));
}

/// The bytes of row text one scan holds, against its bound (WalkLimits::max_row_bytes). A row is charged
/// its wire line and the newline after it, the same as the sweep's row budget; one that does not fit is
/// not kept and `full` says the kind takes no more.
struct RowBytes {
    std::size_t cap{0};
    std::size_t used{0};
    bool full{false};

    [[nodiscard]] bool take(const Row& r) {
        const std::size_t line = format_component_row(r).size() + 1;
        if (line > cap - used) {
            full = true;
            return false;
        }
        used += line;
        return true;
    }
    /// What the sink answers for a candidate whose reader asked for no more rows (`stop`) or did not.
    [[nodiscard]] SinkVerdict verdict(bool stop) const {
        return full ? SinkVerdict::bytes_full : stop ? SinkVerdict::kind_full : SinkVerdict::more;
    }
};

/**
 * Walks `roots` for one kind and reads each candidate as the walk finds it: `read(c, record)` answers
 * SinkVerdict::more, or kind_full when no more rows are wanted (and `record(Stop)` takes a cause of its
 * own). A candidate found after `deadline` is not read and ends the walk. In a sliced pass, a candidate
 * whose read ran past `deadline` leaves nothing behind and the next slice reads it again. The walk's
 * cause, when it has one, is the result's `stop` and replaces what `record` took first; `stats` are the
 * walk's.
 */
template <class Read>
inline void walk_and_read(ScanResult& out, std::span<const std::string> roots, const WalkLimits& limits,
                          const FsOps& fs, std::chrono::steady_clock::time_point deadline,
                          const WalkPolicy& policy, Read&& read) {
    Stop readers = Stop::complete;
    const auto record = [&readers](Stop s) {
        if (readers == Stop::complete)
            readers = s;
    };
    const KindWalk one{roots, policy, limits.max_depth, limits.max_rows_per_anchor, limits.max_rows,
                       limits.local_mounts};
    SliceState* slice = limits.pass != nullptr ? &limits.pass->state : nullptr;
    const SharedWalkResult walked = walk_kinds(
        {&one, 1}, {}, limits.max_entries, limits.max_dir_entries, fs, deadline,
        [&](std::size_t, Candidate&& c) {
            if (fs.now() >= deadline)
                return SinkVerdict::stop_time;
            if (slice == nullptr) // no later slice: the row stands, and the scan's last check says budget_time
                return read(c, record);
            const std::size_t rows = out.rows.size();
            const std::size_t unreadable = out.version_unreadable;
            const Stop first = readers;
            const auto& quota = slice->reader_rows;
            const std::size_t held = quota.kept ? quota.kept(0, c.root, c.anchor_app) : 0;
            const SinkVerdict verdict = read(c, record);
            if (fs.now() < deadline)
                return verdict;
            // A read of this candidate may have been refused, so nothing of it is kept, the folder's count
            // included: the cursor carries that count.
            out.rows.resize(rows);
            out.version_unreadable = unreadable;
            readers = first;
            if (quota.seed)
                quota.seed(0, c.root, c.anchor_app, held);
            return SinkVerdict::stop_time;
        },
        kMaxOrderedRetainedBytes, slice);
    out.stats = walked.kinds[0].stats;
    out.stop = walked.kinds[0].stop != Stop::complete ? walked.kinds[0].stop : readers;
    out.gaps = walked.gaps;
    out.gaps_dropped = walked.gaps_dropped;
    // What the readers recorded is part of the pass's first cause: the next slice must have it.
    if (slice != nullptr && slice->more)
        slice->next.carry.kinds[0].stop = out.stop;
}

/// Outer + nested rows per (root, application folder): the walk counts its candidates the same way,
/// so same-named folders under different roots (/opt/acme, /usr/local/lib/acme) never share a quota.
struct AnchorQuota {
    std::size_t cap{0};
    std::map<std::pair<std::size_t, std::string>, std::size_t> rows;

    [[nodiscard]] bool full(std::size_t root, const std::string& anchor) const {
        const auto f = rows.find({root, anchor});
        return f != rows.end() && f->second >= cap;
    }
    /// Counts one more row; false when the folder already holds `cap`.
    [[nodiscard]] bool take(std::size_t root, const std::string& anchor) {
        std::size_t& n = rows[{root, anchor}];
        if (n >= cap)
            return false;
        ++n;
        return true;
    }
    /// The rows counted for a folder.
    [[nodiscard]] std::size_t held(std::size_t root, const std::string& anchor) const {
        const auto f = rows.find({root, anchor});
        return f == rows.end() ? 0 : f->second;
    }
    /// Starts a folder's count at `n`: what the cursor carried across a cut.
    void seed(std::size_t root, const std::string& anchor, std::size_t n) { rows[{root, anchor}] = n; }

    /// The hooks that make the count of the folder the cursor lies inside continue across a cut: what the walk asks
    /// of `slice` when a slice ends with work left and when one resumes (SliceState::reader_rows). `kind` is the
    /// kind this quota counts for.
    [[nodiscard]] SliceState::ReaderRows hooks(std::size_t kind) {
        return {[this, kind](std::size_t k, std::size_t root, const std::string& folder) {
                    return k == kind ? held(root, folder) : std::size_t{0};
                },
                [this, kind](std::size_t k, std::size_t root, const std::string& folder, std::size_t n) {
                    if (k == kind)
                        seed(root, folder, n);
                }};
    }
};

/**
 * Reads the candidate archive `c`: the outer row, then one row per nested library, each offered to
 * `add(Row&&)` until it answers anything but ok; `record(Stop)` takes the archive's own causes. true
 * when `add` said the section is full: no further archive is to be read.
 */
template <class Add, class Record>
bool read_java(const Candidate& c, const FsOps& fs, Add&& add, Record&& record) {
    const std::string_view leaf = leaf_of(c.path);
    JarName jn = name_of(leaf);
    // The archive is asked when the name gave no version, or gave one that is not exact.
    const auto ar = read_archive(fs, c.path, jn.version.empty() || !jn.exact, jn.artifact);
    if (!ar.enumerated)
        record(Stop::archive_unenumerated);
    if (ar.changed)
        record(Stop::archive_changed);

    Row outer;
    // An archive version replaces the file name's split only when the file name anchors it.
    if (!jn.version.empty() && ar.version)
        if (const auto prefix = anchored_prefix(leaf, ar.version->first, ar.version->second)) {
            jn.artifact = std::string(*prefix);
            jn.version = ar.version->first;
            outer.version_source = std::string(ar.version->second);
        }
    outer.name = std::move(jn.artifact);
    if (!jn.version.empty()) {
        outer.version = std::move(jn.version);
        if (outer.version_source.empty())
            outer.version_source = std::string(kSourceFilename);
    } else if (ar.version) {
        outer.version = ar.version->first;
        outer.version_source = std::string(ar.version->second);
    } else {
        outer.version_source = std::string(kSourceUnreadable);
    }
    outer.path = c.path;
    outer.size = ar.size;
    outer.mtime = ar.mtime;
    outer.anchor_app = c.anchor_app;
    const Added o = add(std::move(outer));
    if (o != Added::ok)
        return o == Added::section_full;

    for (const auto& n : ar.nested) {
        JarName nn = name_of(leaf_of(n.entry));
        Row row;
        row.name = std::move(nn.artifact);
        row.version_source = std::string(nn.version.empty() ? kSourceUnreadable : kSourceFilename);
        row.version = std::move(nn.version);
        row.path = c.path + '!' + n.entry;
        row.size = n.size;
        row.mtime = ar.mtime;
        row.anchor_app = c.anchor_app;
        const Added a = add(std::move(row));
        if (a != Added::ok)
            return a == Added::section_full;
    }
    return false;
}

} // namespace scan_detail

/**
 * Walk `roots` and read each candidate archive as the walk finds it. `policy` is the walk's directory
 * exclusion (WalkPolicy::skip_dir); the default excludes nothing, which is every POSIX leg's scan. Its
 * `is_candidate` is left at the default: the scan reads Java archives.
 */
[[nodiscard]] inline ScanResult scan(std::span<const std::string> roots, const WalkLimits& limits,
                                     const FsOps& fs, const WalkPolicy& policy = {}) {
    ScanResult out;
    const auto started = limits.clock_start.value_or(fs.now());
    const auto deadline = started + limits.max_wall;

    scan_detail::AnchorQuota quota{limits.max_rows_per_anchor, {}};
    scan_detail::RowBytes bytes{limits.max_row_bytes};
    if (limits.pass != nullptr)
        limits.pass->state.reader_rows = quota.hooks(0); // the one kind of a scan
    using scan_detail::Added;
    // The readers' copy: a read that would begin after the deadline answers nullopt.
    const FsOps bounded = deadline_bounded(fs, deadline);
    scan_detail::walk_and_read(out, roots, limits, fs, deadline, policy, [&](const Candidate& c, auto& record) {
        // A full anchor takes no more rows, so its archives are not opened (the cause is still recorded).
        if (quota.full(c.root, c.anchor_app)) {
            record(Stop::anchor_rows);
            return SinkVerdict::more;
        }
        // section_full = stop reading archives; anchor_full = this anchor takes no more rows.
        const auto add = [&](Row&& r) {
            if (out.rows.size() >= limits.max_rows) {
                record(Stop::section_rows);
                return Added::section_full;
            }
            if (!quota.take(c.root, r.anchor_app)) {
                record(Stop::anchor_rows);
                return Added::anchor_full;
            }
            if (!bytes.take(r))
                return Added::section_full;
            scan_detail::keep_row(out, std::move(r));
            return Added::ok;
        };
        // An archive left unread or half read because the deadline passed is the time bound's cause.
        const auto cause = [&](Stop s) { record(fs.now() >= deadline ? Stop::budget_time : s); };
        return bytes.verdict(scan_detail::read_java(c, bounded, add, cause));
    });
    if (limits.pass != nullptr)
        limits.pass->state.reader_rows = {}; // the hooks name this call's quota

    // The last archive (or the walk's last listing) can itself run past the deadline, and no later
    // check would see it: the budget covers the whole scan, so the final clock read is checked too.
    const auto finished = fs.now();
    if (finished >= deadline && out.stop == Stop::complete)
        out.stop = Stop::budget_time;
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(finished - started).count();
    out.elapsed_ms = elapsed > 0 ? static_cast<std::uint64_t>(elapsed) : 0;
    return out;
}

// ---- output: the wire row, the status verdict and the cost values (pure) ----

/// A text field as it may cross the plugin ABI: a NUL or a byte outside well-formed UTF-8 becomes '?'
/// first (the row travels as a C string and is parsed as UTF-8, so a NUL would cut it and a bad byte
/// would cost the host's whole response), then every other control character (C0 below 0x20 and DEL,
/// the unit and record separators 0x1E/0x1F among them) becomes '?' too, then the pipe/backslash/CR/LF
/// escape; CR and LF are left to that escape, which folds them to a space. `path` and `anchor_app`
/// carry file-system and archive-entry bytes verbatim (names are attacker-plantable); the other three
/// are printable ASCII by construction and are scrubbed all the same, so the row's safety does not
/// rest on the parsers or on a later layer.
[[nodiscard]] inline std::string wire_field(std::string_view v) {
    std::string s(v);
    yuzu::shared::scrub_wire_bytes(s);
    for (char& c : s) {
        const auto u = static_cast<unsigned char>(c);
        if ((u < 0x20 && u != '\r' && u != '\n') || u == 0x7F)
            c = '?';
    }
    return yuzu::util::safe_output_field(s);
}

/// comp|<kind>|name|version|version_source|path|size|mtime|anchor_app, every text field scrubbed and
/// escaped (kind is java for the scan, native for the native action). The Row keeps its raw bytes (the
/// real name is what acquisition opens); only the wire copy is changed.
[[nodiscard]] inline std::string format_component_row(const Row& r) {
    std::string s = "comp|";
    s += wire_field(r.kind);
    s += '|';
    s += wire_field(r.name);
    s += '|';
    s += wire_field(r.version);
    s += '|';
    s += wire_field(r.version_source);
    s += '|';
    s += wire_field(r.path);
    s += '|';
    s += std::to_string(r.size);
    s += '|';
    s += std::to_string(r.mtime);
    s += '|';
    s += wire_field(r.anchor_app);
    return s;
}

struct ScanVerdict {
    yuzu::shared::StatusLevel level{yuzu::shared::StatusLevel::constrained};
    std::string tokens; // comma-joined, '' when none (the status row writes '-')
    bool complete{false}; // typed result OK/FULL when true, CONSTRAINED/PARTIAL when false
};

[[nodiscard]] inline std::string component_token(std::string_view os, std::string_view cause) {
    std::string t(os);
    t += ":components:";
    t += cause;
    return t;
}

/**
 * The status row's level, tokens and typed result as a pure function of how the scan ended.
 * `os` is windows, linux or macos. Anything other than a complete scan (a stop cause, or an
 * unreadable mount table or an operator root that cannot be walked, in which case no walk ran) is
 * constrained and names its cause alone. Only
 * a complete scan is supported; the informational tokens ride that row and never change the level.
 * `roots_link_skipped` counts roots dropped for a link, `links_skipped` the links the walk passed
 * over inside the trees (it follows none), and `network_skipped` the network roots dropped plus the
 * network mounts the walk passed over. `dirs_excluded` is the package-owned trees the walk kept out
 * of (the native scan's package trees, the Windows scan's WindowsApps; 0 on a POSIX scan):
 * informational `package_tree_skipped`.
 */
[[nodiscard]] inline ScanVerdict scan_verdict(std::string_view os, Stop stop, bool mount_table_unreadable,
                                              std::size_t roots_link_skipped, std::size_t links_skipped,
                                              std::size_t network_skipped, std::size_t version_unreadable,
                                              std::size_t dirs_excluded = 0,
                                              std::optional<RootCause> root_cause = std::nullopt) {
    ScanVerdict v;
    if (root_cause || mount_table_unreadable || stop != Stop::complete) {
        // An operator root that cannot be walked names why (root_not_found, root_link, ...): nothing was
        // searched, so the answer is never supported with no rows.
        v.level = yuzu::shared::StatusLevel::constrained;
        v.tokens = component_token(os, root_cause                ? to_token(*root_cause)
                                       : mount_table_unreadable ? "mount_table_unreadable"
                                                                : to_token(stop));
        return v;
    }
    v.level = yuzu::shared::StatusLevel::supported;
    v.complete = true;
    const auto info = [&](bool on, std::string_view cause) {
        if (!on)
            return;
        if (!v.tokens.empty())
            v.tokens += ',';
        v.tokens += component_token(os, cause);
    };
    info(roots_link_skipped > 0, "root_link_skipped");
    info(links_skipped > 0, "link_skipped");
    info(network_skipped > 0, "network_fs_skipped");
    info(version_unreadable > 0, "version_unreadable");
    info(dirs_excluded > 0, "package_tree_skipped");
    return v;
}

/// Writes the six cost keys through `kv` (yuzu::PluginContext in the plugin, a recorder in tests); the
/// agent publishes each as yuzu.plugin.components.<suffix>. `roots_skipped` is the targets'
/// dropped roots (links plus network); the other five come from the scan.
template <class Kv>
inline void write_heartbeat(Kv& kv, const ScanResult& r, std::size_t roots_skipped) {
    kv.storage_set("heartbeat.walk_entries", std::to_string(r.stats.entries));
    kv.storage_set("heartbeat.walk_rows", std::to_string(r.rows.size()));
    kv.storage_set("heartbeat.walk_ms", std::to_string(r.elapsed_ms));
    kv.storage_set("heartbeat.roots_skipped", std::to_string(roots_skipped));
    kv.storage_set("heartbeat.links_skipped", std::to_string(r.stats.links_skipped));
    kv.storage_set("heartbeat.mounts_skipped", std::to_string(r.stats.mounts_skipped));
}

// ---- the rows of a slice of a pass ----

/// What a slice adds to its answer, in the grammar of file_search's coverage rows:
///   gap|<path>|<cause>        one for each place the slice could not read (the path scrubbed like a comp row's)
///   gaps_dropped|<n>          the places past the walk's list of them
///   coverage|<complete|partial>|slices=<n>|prior_gaps=<n>|consistency=<single_pass|not_a_snapshot>
///   cursor|<token>            only while work remains: the next slice's cursor parameter
/// `complete` is said only of a finished pass in which every kind was complete and no place was unread, in this
/// slice or (prior_gaps) any before it; a pass of several slices is not a snapshot and says so.
[[nodiscard]] inline std::vector<std::string> format_pass_rows(const PassContext& pass,
                                                               const std::vector<OrderedGap>& gaps,
                                                               std::size_t gaps_dropped, bool kinds_complete,
                                                               const PassStep& step) {
    std::vector<std::string> rows;
    for (const auto& g : gaps)
        rows.push_back("gap|" + wire_field(g.path) + "|" + yuzu::shared::file_search::to_token(g.cause));
    if (gaps_dropped != 0)
        rows.push_back("gaps_dropped|" + std::to_string(gaps_dropped));
    const std::uint64_t slices = pass.previous ? pass.previous->cursor.sequence + 1 : 1;
    const std::uint32_t prior = pass.previous ? pass.previous->cursor.prior_gaps : 0;
    const bool more = step.what == PassEnd::more;
    const bool complete = !more && step.what == PassEnd::finished && kinds_complete && gaps.empty() &&
                          gaps_dropped == 0 && prior == 0;
    rows.push_back(std::string("coverage|") + (complete ? "complete" : "partial") + "|slices=" +
                   std::to_string(slices) + "|prior_gaps=" + std::to_string(prior) + "|consistency=" +
                   (slices > 1 || more ? "not_a_snapshot" : "single_pass"));
    if (more)
        rows.push_back("cursor|" + step.token);
    return rows;
}

// ---- the `java` action around the scan: answer, emit, and the catch-all's answer ----

inline constexpr std::string_view kJavaAction = "java";

/// Everything one `java` says, built in full before the first write, so a failure while building
/// can still answer with its own single status row.
struct Answer {
    ScanResult res;
    ScanVerdict verdict;
    std::vector<std::string> lines; // the status row first, then one comp row per result row
    std::size_t roots_skipped{0};   // the targets' dropped roots (links plus network)
};

/// Why an operator root is not walked, from the leg's targets (a leg whose targets carry no operator root,
/// as the unit tests' fakes, has none).
template <class Targets>
[[nodiscard]] inline std::optional<RootCause> root_cause_of_targets(const Targets& t) {
    if constexpr (requires { t.root_cause; })
        return t.root_cause;
    else
        return std::nullopt;
}

/// Whether the targets name nothing the walk may open: an unreadable mount table, or an operator root
/// that failed its check. The walk is not run and the leg's factory is not reached.
template <class Targets>
[[nodiscard]] inline bool walks_nothing(const Targets& t) {
    return t.mount_table_unreadable || root_cause_of_targets(t).has_value();
}

/// The local mounts the leg refuses below the operator root (empty for a leg without them).
template <class Targets>
[[nodiscard]] inline std::span<const std::string> local_mounts_of(const Targets& t) {
    if constexpr (requires { t.local_mounts_below; })
        return std::span<const std::string>{t.local_mounts_below};
    else
        return {};
}

/// The verdict, the status row for `action` and the comp rows of a finished scan: one builder for
/// `scan` and `native`.
template <class Targets>
[[nodiscard]] inline Answer assemble_answer(std::string_view action, std::string_view os, const Targets& t,
                                            ScanResult res, PassContext* pass = nullptr) {
    Answer a;
    a.res = std::move(res);
    PassStep step; // finished, unless the walk is a slice of a pass that goes on
    if (pass != nullptr) {
        step = step_pass(pass->previous, pass->plan, pass->request, pass->key, pass->state,
                         a.res.gaps.size() + a.res.gaps_dropped);
        a.res.stop = pass_cause(a.res.stop, pass->state.work_left[0], step.what, pass->state.yielded);
    }
    a.roots_skipped = t.roots_link_skipped + t.roots_network_skipped;
    a.verdict = scan_verdict(os, a.res.stop, t.mount_table_unreadable, t.roots_link_skipped,
                             a.res.stats.links_skipped,
                             t.roots_network_skipped + a.res.stats.mounts_skipped,
                             a.res.version_unreadable, a.res.stats.dirs_excluded, root_cause_of_targets(t));
    a.lines.reserve(a.res.rows.size() + 1);
    a.lines.push_back(yuzu::shared::format_status_row(action, a.verdict.level, a.verdict.tokens));
    for (const auto& r : a.res.rows)
        a.lines.push_back(format_component_row(r));
    if (pass != nullptr)
        for (auto& l : format_pass_rows(*pass, a.res.gaps, a.res.gaps_dropped, a.verdict.complete, step))
            a.lines.push_back(std::move(l));
    return a;
}

/**
 * Scan what the OS leg offers, or nothing. `Targets` is the leg's struct (roots,
 * mount_table_unreadable, roots_link_skipped, roots_network_skipped); `make_fs(t)` builds its FsOps.
 * An unreadable mount table means a network mount cannot be told from a local one: nothing is
 * walked, `make_fs` is not even called, and the answer is constrained with that cause. So is an operator
 * root that failed its check (root_cause): zero rows, never supported. Pure over
 * its arguments, so a test passes a factory that fails if it is ever reached. `policy` is passed
 * to the walk (see scan()); the default excludes nothing.
 */
template <class Targets, class MakeFs>
[[nodiscard]] inline Answer answer_scan(std::string_view os, const Targets& t, MakeFs&& make_fs,
                                        const WalkLimits& limits, const WalkPolicy& policy = {}) {
    ScanResult res;
    if (!walks_nothing(t)) {
        const FsOps fs = make_fs(t);
        WalkLimits walk_limits = limits;
        walk_limits.local_mounts = local_mounts_of(t);
        res = scan(t.roots, walk_limits, fs, policy);
    }
    return assemble_answer(kJavaAction, os, t, std::move(res), limits.pass);
}

/**
 * Write the answer: rows, then the typed result, then the cost keys (`kv` null = no plugin
 * context). `wrote` goes true only after a row has really been written, so the caller's catch-all
 * knows whether its own single status row is still owed. Rows found are written at both levels.
 * `wrote` is an output parameter on purpose: this function can throw part-way, and a return value
 * would not survive the throw, while the caller's catch (components_plugin.cpp) must know
 * whether a row already went out.
 */
template <class Ctx, class Kv>
inline void emit_answer(Ctx& ctx, Kv* kv, const Answer& a, bool& wrote) {
    for (const auto& l : a.lines) {
        ctx.write_output(l);
        wrote = true;
    }
    if (a.verdict.complete)
        ctx.set_result_status(YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL);
    else
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              a.verdict.tokens);
    if (kv != nullptr)
        write_heartbeat(*kv, a.res, a.roots_skipped);
}

/**
 * The catch-all's answer: a constrained status row for `action` when no row was written yet, then the
 * typed result, both with `token` (a literal built at compile time, so nothing here allocates outside
 * the guarded calls). Each step is guarded on its own: a second failure while answering is
 * swallowed, never allowed to cross the plugin ABI. The caller returns 1.
 */
template <class Ctx>
inline void answer_internal_error(Ctx& ctx, std::string_view token, bool wrote,
                                  std::string_view action = kJavaAction) noexcept {
    if (!wrote) {
        try {
            ctx.write_output(yuzu::shared::format_status_row(
                action, yuzu::shared::StatusLevel::constrained, token));
        } catch (...) {
        }
    }
    try {
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL, token);
    } catch (...) {
    }
}

} // namespace yuzu::components
