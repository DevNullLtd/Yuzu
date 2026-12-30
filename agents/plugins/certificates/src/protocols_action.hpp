#pragma once

// protocols_action.hpp -- the pure driver of the certificates `protocols` action: the resolver that turns a
// binding's certificate reference into the identity discover reports, the request, the sealed cursor and the
// one-slice paging loop. No OS call, no file, no process: every read is a Boundaries entry, so the whole loop
// is tested over fakes and the three shells (protocols_{win,linux,macos}.cpp) only bind the real ones.
//
// RESOLVING A BINDING (ADR-3010). A binding row NAMES a certificate: by SHA-1 thumbprint in a system store
// (Windows) or by a path in a configuration file. The resolver answers `cert_id`, the same 64-hex SHA-256 that
// discover reports as the `id` of that certificate's cert row, so the two actions join on it. It computes it
// with discover's own parse_cert_file (the same block labels, the same cut of the trust record from a
// TRUSTED CERTIFICATE block, objects in block order) and then discover's own decoder, whose walked_as_object
// is the one recognition rule: an object counts only when it walked as a certificate, so a body a label framed
// but no reader reads as one (a PKCS#8 key under CERTIFICATE) is handed to the decoder and rejected: never counted,
// its digest discarded, nothing of it delivered.
//
//   - A path goes through path_refused (a `..`, a secret-store spelling, a data stream) and the macOS alias
//     before ONE bounded read of at most kMaxObjectBytes into a buffer the caller owns. The bytes can hold a
//     private key block (a file often holds the key and the chain): the buffer is zero-filled on every exit,
//     a throw included. A private key block is never decoded (parse_cert_file counts a block with another
//     label and does nothing else with it) and nothing of the file but a certificate identity reaches a row.
//   - A sha1 reference is ONE find call in the store the parser names (MY when it names none); no DER leaves
//     agent-core and a store is never paged per binding.
//   - Nothing is followed: a link, a refused mount and a refused spelling are never opened, and the token says
//     which (link_not_followed, refused_path).
//
// ONE MAPPING. map_read_status and map_store_find are the ONE place a read status or a store answer becomes a
// token and a coverage effect, each a switch over every enumerator with no default (a new status is a compile
// warning here). A read that was TRIED and could not find out (permission denied, a changed file, an I/O
// error, a mount table that could not be read, a call that did not answer; a store error, Busy, TimedOut,
// Abandoned) is `unreadable` and a gap: its source ends partial, binding_unresolved. A host fact (the file or
// certificate is not there, is not a certificate, holds several) or a fixed product rule (a link, a refused
// path or mount, over the object bound) is a token on the row and is NOT a gap: on a certbot host every binding
// is a link, and coverage could never be complete if that made the source partial.
//
// THE MEMO holds USE-INDEPENDENT facts of one reference (read status, certificate count, first id, whether a
// block did not decode) at most kMaxResolveMemo per slice, and select_for_use applies the use rule on EVERY
// lookup, so an answer never depends on the order the directives came in. An answer the clock cut is never
// stored. A failed read IS stored: the same reference twice is one boundary call.
//
// ONE SLICE. protocols_slice_env turns a ProtoEnv into the env of cd::run_slice (certificates_discover.hpp), the driver
// every certificate action runs through: the request check, the sealed cursor (the driver's, under a label of its own),
// the busy answer, the paging, the coverage rows, the counts and the trailer are the driver's. What protocols adds is
// its sources. 1. The request: a closed `family` and `implementation`; a typo is `invalid` with no boundary call.
// 2. The sources it selects, by SourceSpec family and implementation alone (every source has one of each, so there is
// no row filter). 3. The boundaries, built once per slice by the stage's plan with a fresh work deadline
// (kProtocolsSliceWork), so a throw is the driver's `plan_failed`. 4. One cd::Source per selected spec
// (protocol_source), read once per slice; a source failing or throwing is one coverage row and moves no other source.
//
// RESUMING INSIDE A SOURCE. A source's position is the index R of the first row not yet delivered and the digest of
// rows 0..R-1 AS THE LEG EMITTED THEM, before resolution (a resolve answer may differ between slices and must not read
// as a changed source). A source is COLLECTED once: the leg runs over it, its rows are held as the leg emitted them with
// the running digest after each (a ProtoCollection), and every read serves rows from the collection, resolving each
// binding as its row is delivered. A read at (R, digest) serves from a collection only when the collection's own digest
// at R equals the cursor's: the cursor's sealed digest is the validator, so a collection that is not this cursor's is never
// served, and row 0 always collects anew. Otherwise the source is collected again from its start: the R rows before the
// cursor are counted and digested, never kept, and the digest is compared the moment the count reaches R. A source whose
// prefix was not validated is never complete: it is partial, source_changed unless it has a reason of its own.
// A collection holds at most kMaxCollectionBytes of rows (each charged by what it owns) and the leg's own kMaxSourceRows;
// a source over the bound is collected in windows, each window one run of the leg with the rows before it only digested.
// The rows a collection holds are as old as the read that made them (the same as a page the walker holds); the slice
// owns it (SliceState) and the plugin keeps it between two dispatches (CollectionSlot).
//
// THE CLOCK. Every row a collection holds is delivered, even when the clock ran out during the collection, and the
// source's position follows the rows delivered. The slice's first read that delivers no row ends its source partial,
// source_work_budget (its own reason when it has one), so no cursor repeats: a source whose collection cannot reach its
// next row inside the slice clock is the case that ends so.
//
// COVERAGE. A source's gap is counted once, by the driver, when the source ends. is_gap is the one closed table of
// agents/shared/cert_coverage.hpp: partial, inaccessible and not_attempted are gaps; complete, unsupported (a source
// this host does not have, such as no system policy file) and continuing (cut by the slice, read again from the
// cursor) are not (each such source still has its coverage row in every answer). A binding that could not be read is
// the row's own gap, binding_unresolved, counted when its row is written. The trailer's coverage is `complete` only
// when the plan is finished and no gap was counted.

#include "certificates_discover.hpp"
#include "protocols_legs.hpp"

#include <cert_object.hpp>
#include <cert_rows.hpp>
#include <fs_walk_kept.hpp>
#include <row_byte_budget.hpp>
#include <sealed_token.hpp>
#include <sha256.hpp>


#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace yuzu::certificates_protocols {

/// Distinct references one slice keeps the facts of; the next one resolves again each time it is named.
inline constexpr std::size_t kMaxResolveMemo = 256;

// ---------------------------------------------------------------------------
// The one mapping
// ---------------------------------------------------------------------------

/// The token a failed read or find gives its binding, and whether it is a gap (the source is partial,
/// binding_unresolved).
struct Mapped {
    Resolve token = Resolve::not_attempted;
    bool gap = false;
};

/// The file read. `ok` is decided by the file's content, so its entry here is never read; `out_of_time` is no
/// token at all (the row is not written), and its entry is never read either.
[[nodiscard]] constexpr Mapped map_read_status(ReadStatus s) noexcept {
    switch (s) {
    case ReadStatus::ok:
    case ReadStatus::out_of_time:
        return {Resolve::not_attempted, false};
    case ReadStatus::absent:
        return {Resolve::not_found, false};
    case ReadStatus::link:
        return {Resolve::link_not_followed, false};
    case ReadStatus::refused_mount:
    case ReadStatus::invalid:
        return {Resolve::refused_path, false};
    case ReadStatus::over_bound:
        return {Resolve::over_object_bound, false};
    case ReadStatus::permission_denied:
    case ReadStatus::changed:
    case ReadStatus::unreadable:
    case ReadStatus::mount_table_unreadable:
    case ReadStatus::unanswered:
        return {Resolve::unreadable, true};
    }
    return {Resolve::unreadable, true}; // an unlisted status fails closed
}

/// The find by thumbprint. `resolved` carries an id. NOT FOUND is two answers and no others: the open said there
/// is no such store (ERROR_FILE_NOT_FOUND), or the open succeeded and the find answered CRYPT_E_NOT_FOUND. Every
/// other answer could not find out and is a gap: a call that did not complete, any other open error, and a find
/// that returned nothing with any other error, or with none at all.
[[nodiscard]] inline Mapped map_store_find(const yuzu::agent::win::CertStoreFind& f) {
    namespace win = yuzu::agent::win;
    switch (f.status) {
    case yuzu::agent::BoundedStatus::Completed:
        break;
    case yuzu::agent::BoundedStatus::Busy:
    case yuzu::agent::BoundedStatus::TimedOut:
    case yuzu::agent::BoundedStatus::Abandoned:
    case yuzu::agent::BoundedStatus::Rejected:
        return {Resolve::unreadable, true};
    }
    if (f.open_error != 0)
        return f.open_error == win::kStoreAbsentError ? Mapped{Resolve::not_found, false} : Mapped{Resolve::unreadable, true};
    if (!f.found)
        return f.find_error == win::kCryptENotFound ? Mapped{Resolve::not_found, false} : Mapped{Resolve::unreadable, true};
    if (f.over_object_bound)
        return {Resolve::over_object_bound, false};
    if (f.id.size() != 64) // found with no identity: the find did not say what it found
        return {Resolve::unreadable, true};
    return {Resolve::resolved, false};
}

// ---------------------------------------------------------------------------
// Facts and use
// ---------------------------------------------------------------------------

/// What reading one reference found, whatever the binding that named it wants of it.
struct RefFacts {
    /// `resolved`: the content decides (certificates, first_id, undecodable_block). Any other token is final
    /// for every use.
    Resolve fixed = Resolve::resolved;
    bool gap = false;
    std::size_t certificates = 0;
    std::string first_id;
    bool undecodable_block = false; ///< a certificate block of the file did not decode
};

struct Resolution {
    Resolve resolve = Resolve::not_attempted;
    std::string cert_id = "-";
};

/// The use rule, applied on every lookup. A file with a block that did not decode is not a certificate source
/// for either use (never a wrong identity from skipping a broken leaf); none is not_a_certificate; one is
/// resolved; several: a presented binding takes the FIRST (a server needs its leaf first) and a trust anchor
/// is multiple_certificates, since a bundle is not one identity.
[[nodiscard]] inline Resolution select_for_use(const RefFacts& f, Use use) {
    if (f.fixed != Resolve::resolved)
        return {f.fixed, "-"};
    if (f.undecodable_block || f.certificates == 0)
        return {Resolve::not_a_certificate, "-"};
    if (f.certificates > 1 && use == Use::trust_anchor)
        return {Resolve::multiple_certificates, "-"};
    return {Resolve::resolved, f.first_id};
}

/// The facts of the references one slice has resolved, keyed by (kind, store, reference as read), and the OS
/// the paths are spelled for.
struct ResolveMemo {
    ResolveMemo(bool macos_paths, bool windows_paths) : macos(macos_paths), windows(windows_paths) {}
    const bool macos, windows;

    using Key = std::tuple<RefKind, std::string, std::string>;
    [[nodiscard]] const RefFacts* find(const Key& k) const {
        const auto it = facts_.find(k);
        return it == facts_.end() ? nullptr : &it->second;
    }
    void keep(Key k, RefFacts f) {
        if (facts_.size() < kMaxResolveMemo)
            facts_.emplace(std::move(k), std::move(f));
    }


private:
    std::map<Key, RefFacts> facts_;
};

struct ResolveResult {
    bool out_of_time = false; ///< the clock ran out: the binding is unchanged and its row must not be written
    bool gap = false;         ///< the reference could not be read (see map_read_status): the source is partial
};

namespace detail {

/// The 20 bytes of a 40-hex thumbprint; nullopt when the reference is not exactly one.
[[nodiscard]] inline std::optional<std::array<std::uint8_t, 20>> sha1_bytes(std::string_view hex) {
    if (hex.size() != 40)
        return std::nullopt;
    std::array<std::uint8_t, 20> out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        const char* const at = hex.data() + 2 * i;
        unsigned byte = 0;
        const auto [end, ec] = std::from_chars(at, at + 2, byte, 16); // two hex digits: a sign or a `0x` is no digit
        if (ec != std::errc{} || end != at + 2)
            return std::nullopt;
        out[i] = static_cast<std::uint8_t>(byte);
    }
    return out;
}

[[nodiscard]] inline std::string last_component(std::string_view path) {
    return std::string(path.substr(path.find_last_of("/\\") == std::string_view::npos ? 0 : path.find_last_of("/\\") + 1));
}

[[nodiscard]] inline RefFacts fixed_facts(Mapped m) {
    RefFacts f;
    f.fixed = m.token;
    f.gap = m.gap;
    return f;
}

} // namespace detail

/// Resolves the certificate `b` names, in place (cert_id and resolve). The certificate file is read into a wiping
/// buffer local to the read.
[[nodiscard]] inline ResolveResult resolve_binding(Binding& b, const Boundaries& bd, ResolveMemo& memo) {
    ResolveResult res;
    if (b.resolve == Resolve::unsupported_ref || b.ref_kind == RefKind::none)
        return res; // a reference make_binding cut, or none: nothing to read
    if (bd.out_of_time && bd.out_of_time()) {
        res.out_of_time = true;
        return res;
    }
    const bool by_sha1 = b.ref_kind == RefKind::sha1;
    const std::string store = by_sha1 ? (b.store.empty() ? std::string("MY") : b.store) : std::string{};
    const ResolveMemo::Key key{b.ref_kind, lower_ascii(store), b.ref};
    const auto apply = [&](const RefFacts& facts) {
        auto r = select_for_use(facts, b.use);
        b.resolve = r.resolve;
        b.cert_id = std::move(r.cert_id);
        res.gap = facts.gap;
    };
    if (const auto* hit = memo.find(key)) {
        apply(*hit);
        return res;
    }

    RefFacts facts;
    if (by_sha1) {
        const auto sha1 = detail::sha1_bytes(b.ref);
        if (!sha1) {
            facts.fixed = Resolve::unsupported_ref;
        } else if (!bd.find_cert) {
            facts.fixed = Resolve::not_attempted;
        } else {
            const auto found = bd.find_cert(store, *sha1);
            const auto m = map_store_find(found);
            facts = detail::fixed_facts(m);
            if (m.token == Resolve::resolved) {
                facts.certificates = 1;
                facts.first_id = found.id;
            }
        }
    } else if (b.ref.empty()) {
        facts.fixed = Resolve::unsupported_ref;
    } else if (path_refused(b.ref, memo.macos, memo.windows)) {
        facts.fixed = Resolve::refused_path;
    } else if (!bd.read_cert_file) {
        facts.fixed = Resolve::not_attempted;
    } else {
        const std::string path = memo.macos ? macos_private_alias(b.ref) : b.ref;
        yuzu::shared::SecretBytes scratch; // it may hold a private key block
        const auto status = bd.read_cert_file(path, scratch);
        if (status == ReadStatus::out_of_time) {
            res.out_of_time = true;
            return res;
        }
        if (status != ReadStatus::ok) {
            facts = detail::fixed_facts(map_read_status(status));
        } else {
            auto budget = yuzu::shared::cert::production_budget(bd.out_of_time); // the file's own budget, the slice's clock as its stop
            auto parsed = yuzu::certificates_discover::parse_cert_file(detail::last_component(b.ref), scratch.view(), budget);
            if (budget.stopped() == yuzu::shared::cert::BudgetStop::stop) { // the clock ran out in the framing: as for a read cut by it
                res.out_of_time = true;
                return res;
            }
            // every object's DER is a wiping buffer: a throw mid-loop leaves no rejected key body behind
            facts.undecodable_block = !parsed.gaps.empty();
            for (auto& object : parsed.objects) {
                // the slice's clock is asked between two decodes: one step of the file's budget each. A stop keeps
                // and applies nothing
                if (!budget.step() && budget.stopped() == yuzu::shared::cert::BudgetStop::stop) {
                    res.out_of_time = true;
                    return res;
                }
                // discover's own recognition rule, by its own production decoder: an object counts as a
                // certificate only when it walked as one, so a body framed by a label alone (a PKCS#8 key under
                // CERTIFICATE) is handed to the decoder and rejected: never counted, its digest discarded and
                // nothing of it in a row, and discover never lists what is not counted here
                if (yuzu::cert_x509::decode_x509(object.der.view(), std::nullopt).walked_as_object) {
                    if (facts.certificates++ == 0)
                        facts.first_id = yuzu::shared::cert::object_id(object.der.view());
                } else {
                    facts.undecodable_block = true;
                }
            }
        }
    }
    apply(facts);
    memo.keep(key, std::move(facts));
    return res;
}

// ---------------------------------------------------------------------------
// The request
// ---------------------------------------------------------------------------

using ParamFn = yuzu::certificates_discover::ParamFn;
namespace st = ::yuzu::shared::sealed_token;
namespace sc = ::yuzu::shared::cert;

/// The most work one slice does before it ends with a cursor.
inline constexpr std::chrono::seconds kProtocolsSliceWork{30};
inline constexpr std::size_t kMaxImplementationBytes = 64;
inline constexpr std::string_view kProtocolsCursorLabel = "yuzu.certificates.protocols.cursor";
/// The most a protocols cursor token may take, as the definition's `cursor` parameter bounds it (a token is far smaller).
inline constexpr std::size_t kMaxProtocolsCursorBytes = 1024;
static_assert(yuzu::certificates_discover::sealed_cursor_bytes(yuzu::certificates_discover::cursor_body_bytes(
                  yuzu::certificates_discover::kMaxSourceKeyBytes, yuzu::certificates_discover::kMaxSourceKindBytes, 4 + 16)) <=
                  kMaxProtocolsCursorBytes,
              "a protocols cursor of the longest source key and kind and a position of a row and its digest seals within the bound");

/// The driver's request (cursor, query hash and a closed `error` token: bad_family, unknown_implementation) with the two
/// parameters protocols adds.
struct ProtoRequest : ::yuzu::certificates_discover::Request {
    std::string family;         ///< empty (every family), tls, ssh or ipsec
    std::string implementation; ///< empty (every implementation) or one a plan names
};

namespace detail {

// discover's own copies: one cursor codec primitive set for both actions, never a second spelling of it
using ::yuzu::certificates_discover::detail::hash16;

/// True when some OS plan has a source of this implementation in this family (an empty family names every family). A pair
/// that is known on another OS is valid everywhere: a fleet dispatch must not fail on the OS that lacks it. A pair no OS
/// has, such as an SSH implementation under family `tls`, can never name a source, so it is invalid rather than an empty
/// answer.
[[nodiscard]] inline bool known_implementation(std::string_view family, std::string_view impl) {
    for (const auto plan : {plan_windows(), plan_linux(), plan_macos()})
        for (const auto& spec : plan)
            if (spec.implementation == impl && (family.empty() || token(spec.family) == family))
                return true;
    return false;
}

} // namespace detail

/// Reads and validates the parameters. `get(name)` returns the parameter's text, empty when it is absent.
[[nodiscard]] inline ProtoRequest parse_protocols_request(const ParamFn& get) {
    ProtoRequest r;
    r.cursor = get("cursor");
    std::string family = get("family");
    if (family == "all")
        family.clear();
    std::string implementation = get("implementation");
    if (!family.empty() && !family_named(family))
        r.error = "bad_family";
    else if (implementation.size() > kMaxImplementationBytes ||
             (!implementation.empty() && !detail::known_implementation(family, implementation)))
        r.error = "unknown_implementation";
    if (implementation.size() <= kMaxImplementationBytes) // an over-long value is refused and never kept or hashed
        r.implementation = std::move(implementation);
    r.family = std::move(family);
    r.query_hash = detail::hash16("protocols\nfamily=" + (r.family.empty() ? std::string("all") : r.family) +
                                  "\nimplementation=" + r.implementation + "\n");
    return r;
}

/// The sources of `plan` the request selects, in plan order, by family and implementation alone.
[[nodiscard]] inline std::vector<const SourceSpec*> select_sources(std::span<const SourceSpec> plan, const ProtoRequest& r) {
    std::vector<const SourceSpec*> out;
    for (const auto& spec : plan)
        if ((r.family.empty() || token(spec.family) == r.family) &&
            (r.implementation.empty() || spec.implementation == r.implementation))
            out.push_back(&spec);
    return out;
}

// ---------------------------------------------------------------------------
// One call
// ---------------------------------------------------------------------------

/// The most the rows of one collection may charge: each row counts what it owns (its strings' capacities and its slot),
/// the allocator's own overhead is not counted. A source with more rows than that is collected in windows.
inline constexpr std::size_t kMaxCollectionBytes = 16u << 20;

struct ProtoCollection;

/// Where the collection of a source waits between two dispatches. `get` hands out the one it keeps (empty when it kept
/// none), which the slice reads and replaces in place; the holder, not the slice, decides when it is dropped.
class CollectionSlot {
public:
    virtual ~CollectionSlot() = default;
    [[nodiscard]] virtual ProtoCollection& get() = 0;
};

struct ProtoEnv {
    const ProtoRequest* request = nullptr;
    std::span<const SourceSpec> plan; ///< plan_windows(), plan_linux() or plan_macos()
    yuzu::shared::SecretArray<st::kKeyBytes> key{}; ///< the cursor key, wiped with the env
    /// Asked once, after the cursor and the source selection and ahead of any boundary call: a token ends the slice as
    /// `busy|<token>` with the cursor it was given; an empty answer or an empty function runs the slice.
    std::function<std::string_view()> busy_reason;
    /// The real boundaries with `deadline` as the slice's work deadline (out_of_time and every file read use it).
    std::function<Boundaries(std::chrono::steady_clock::time_point deadline)> make_boundaries;
    std::function<std::chrono::steady_clock::time_point()> clock;
    std::chrono::steady_clock::duration work = kProtocolsSliceWork;
    bool macos = false, windows = false; ///< how paths are spelled
    std::size_t slice_bytes = sc::kSliceBytes;
    std::size_t tail_reserve = sc::kTailReserve;
    /// Where a source's collection is kept between two dispatches; null: the slice collects its own and drops it at its end.
    CollectionSlot* collection = nullptr;
    std::size_t collection_bytes = kMaxCollectionBytes; ///< what one collection may hold
};

namespace detail {

// discover's big-endian codec, not a second copy
using ::yuzu::certificates_discover::detail::get_be;
using ::yuzu::certificates_discover::detail::put_be;

[[nodiscard]] inline std::array<unsigned char, 16> digest_of(const ::yuzu::shared::Sha256& running) {
    auto copy = running;
    const auto d = copy.raw_digest();
    std::array<unsigned char, 16> out{};
    std::copy_n(d.begin(), 16, out.begin());
    return out;
}

} // namespace detail

// ---------------------------------------------------------------------------
// The sources of the driver
// ---------------------------------------------------------------------------
// Each selected SourceSpec is one cd::Source of cd::run_slice (certificates_discover.hpp), so protocols pages, counts,
// seals its cursor and answers its trailer as every other action does. A read collects the source ONCE, skips the
// rows the position names, resolves the bindings of the rows past it and returns them as text items.

// A fresh slice always has room for one row, a coverage row and the tail, so a slice that wrote nothing past
// its cursor can only be one the clock ended: no cursor can repeat for ever.
static_assert(kMaxProtoRowBytes + 1 + sc::kCoverageRowBytes + sc::kTailReserve <= sc::kSliceBytes);

/// Where a source stands: the index of the first row not yet delivered and the digest of the leg's rows before it AS THE
/// LEG EMITTED THEM, before resolution (a resolve answer may differ between slices and must not read as a changed
/// source). Row 0 is the empty position.
struct ProtoPosition {
    std::uint32_t row = 0;
    std::array<unsigned char, 16> digest{};
};

[[nodiscard]] inline std::string encode_position(std::uint32_t row, const std::array<unsigned char, 16>& digest) {
    std::string out;
    if (row == 0)
        return out;
    detail::put_be(out, row, 4);
    out.append(reinterpret_cast<const char*>(digest.data()), digest.size());
    return out;
}

[[nodiscard]] inline std::optional<ProtoPosition> decode_position(std::string_view text) {
    ProtoPosition p;
    if (text.empty())
        return p;
    std::size_t at = 0;
    const auto row = detail::get_be(text, at, 4);
    if (!row || *row == 0 || text.size() - at != p.digest.size())
        return std::nullopt;
    p.row = static_cast<std::uint32_t>(*row);
    std::copy_n(text.data() + at, p.digest.size(), p.digest.begin());
    return p;
}

/// The unresolved rows of ONE source, held so that every read of it is served from them and the leg is not run again.
struct ProtoCollection {
    struct Entry {
        Row row;                               ///< as the leg emitted it: a binding is not resolved
        std::array<unsigned char, 16> after{}; ///< the digest of the leg's rows up to and including this one
    };
    /// How the run that made it ended. `whole`: the source's own end, `end` is its tally. `bytes`: the window is full and
    /// the source goes on. `clock`: the slice's work deadline. `unanswered`: a boundary call did not answer.
    enum class Ended { whole, bytes, clock, unanswered };

    std::string source;                          ///< the id of the source it holds; empty: it serves no read
    std::uint32_t base = 0;                      ///< the source row of entries[0]
    std::array<unsigned char, 16> base_digest{}; ///< the digest of the rows before it
    std::deque<Entry> entries;
    std::size_t bytes = 0; ///< what the entries charge
    Ended ended = Ended::whole;
    SourceEnd end; ///< how the run ended

    /// The source row after the last one held.
    [[nodiscard]] std::size_t next() const noexcept { return base + entries.size(); }
    /// The digest of the rows before source row `row`, which lies in [base, next()].
    [[nodiscard]] const std::array<unsigned char, 16>& digest_before(std::size_t row) const {
        return row == base ? base_digest : entries[row - base - 1].after;
    }
    /// True when a read of source `id` at `at` is served from it: a row past the first, inside the collection, at the digest
    /// the cursor sealed, with a row to give or the source's end to answer.
    [[nodiscard]] bool serves(std::string_view id, const ProtoPosition& at) const {
        if (source != id || at.row == 0 || at.row < base || at.row > next() || digest_before(at.row) != at.digest)
            return false;
        return at.row < next() || ended == Ended::whole;
    }
    void clear() { *this = ProtoCollection{}; }
};

[[nodiscard]] inline std::size_t collection_charge(const Row& row) {
    return sizeof(ProtoCollection::Entry) + std::visit(
        [](const auto& r) {
            std::size_t owned = r.implementation.capacity() + r.source_id.capacity() + r.locator.capacity() + r.scope.capacity();
            if constexpr (std::is_same_v<std::decay_t<decltype(r)>, Setting>)
                owned += r.key.capacity() + r.value.capacity();
            else
                owned += r.endpoint.capacity() + r.ref.capacity() + r.cert_id.capacity() + r.store.capacity();
            return owned;
        },
        row);
}

/// What the sources of one slice share: the boundaries, the facts of the references resolved so far, whether the
/// slice has read a source yet (the slice's first read is the one that must move the cursor) and the collection its reads
/// serve from (the one `held` keeps between two dispatches, or the slice's own).
struct SliceState {
    Boundaries bd;
    ResolveMemo memo;
    bool read_yet = false;
    std::size_t collection_limit = kMaxCollectionBytes;
    CollectionSlot* held = nullptr;
    ProtoCollection own;
    SliceState(Boundaries b, bool macos, bool windows) : bd(std::move(b)), memo(macos, windows) {}
    [[nodiscard]] ProtoCollection& collection() { return held ? held->get() : own; }
};

namespace detail {

/// Runs the leg over `spec` from its start into `c`, keeping the rows from source row `from.row` on (those before it are
/// counted and digested, never kept) until the source ends, the window is full (`limit`) or the clock runs out. False when
/// the rows before the cursor are not the ones its digest names, or the source ends before them: `c.end` is then the leg's
/// end and `c` serves nothing. True otherwise; a run the clock or an unanswered call cut before the cursor row serves nothing
/// either (`c.source` is empty) and is read for what it says, `ended` and `end`.
[[nodiscard]] inline bool collect_window(const SourceSpec& spec, const Boundaries& bd, const ProtoPosition& from, std::size_t limit,
                                         ProtoCollection& c) {
    c.clear();
    c.base = from.row;
    ::yuzu::shared::Sha256 running; // the leg's rows 0..index-1, before resolution
    std::size_t index = 0;
    bool validated = from.row == 0;
    if (validated)
        c.base_digest = digest_of(running);
    enum class Stop { none, mismatch, bytes, clock } stop = Stop::none;
    const RowSink sink = [&](const Row& row) {
        const std::string text = format_row(row);
        const auto absorb = [&] {
            running.update(text.data(), text.size());
            running.update("\n", 1);
            ++index;
        };
        if (index < from.row) { // the rows before the cursor: counted and digested, never kept
            absorb();
            if (index == from.row) {
                c.base_digest = digest_of(running);
                if (c.base_digest != from.digest) {
                    stop = Stop::mismatch;
                    return false;
                }
                validated = true;
            }
            return true;
        }
        if (bd.out_of_time && bd.out_of_time()) {
            stop = Stop::clock;
            return false;
        }
        const std::size_t charge = collection_charge(row);
        if (c.bytes + charge > limit && !c.entries.empty()) {
            stop = Stop::bytes;
            return false;
        }
        absorb();
        c.entries.push_back({row, digest_of(running)});
        c.bytes += charge;
        return true;
    };

    SourceEnd end;
    bool threw = false;
    try {
        end = collect_source(spec, bd, sink);
    } catch (...) {
        threw = true; // the rows it gave before stand: the source ends partial, source_failed
        end = ended_in(CoverageState::partial, reason::source_failed);
    }
    const bool missed = stop == Stop::none && !threw && !end.unanswered.empty();
    const bool cut = !threw && (stop == Stop::bytes || stop == Stop::clock || (stop == Stop::none && end.interrupted));
    c.end = std::move(end);
    if (stop == Stop::mismatch || (!cut && !missed && !validated && !threw)) // the prefix changed, or the source ends before it
        return false;
    c.ended = missed ? ProtoCollection::Ended::unanswered
              : stop == Stop::bytes ? ProtoCollection::Ended::bytes
              : cut ? ProtoCollection::Ended::clock
                    : ProtoCollection::Ended::whole;
    if (validated)
        c.source = std::string(spec.id);
    return true;
}

/// One read of a source: the rows from `from` on, resolved, as text items, up to `max_bytes`, served from `c`.
///  - A row's binding is resolved as its row is delivered, against the slice's memo.
///  - A read the clock cut is `interrupted`; when it is the slice's first read and delivers no row the source ends
///    `partial|source_work_budget` (its own gap when it has one), so no cursor repeats.
///  - A boundary call that did not answer ended the collection (SourceEnd::unanswered): the rows before it are delivered,
///    the chunk names the cause, is not finished and carries no gap, and its end position is where the next slice asks the
///    call again. The driver turns a second miss into `inaccessible|<cause>`.
[[nodiscard]] inline ::yuzu::certificates_discover::Chunk serve_collection(const ProtoCollection& c, SliceState& slice,
                                                                           const ProtoPosition& from, const std::string& position,
                                                                           std::size_t max_bytes, bool first_read) {
    namespace cd = ::yuzu::certificates_discover;
    cd::Chunk chunk;
    const Boundaries& bd = slice.bd;
    std::size_t at = from.row, bytes = 0;
    enum class Stop { none, size, clock } stop = Stop::none;
    for (; at < c.next(); ++at) {
        if (bytes >= max_bytes && !chunk.items.empty()) {
            stop = Stop::size;
            break;
        }
        const Row& kept = c.entries[at - c.base].row; // a row that needs no read is delivered whatever the clock says
        std::optional<sc::SourceStatus> gap;
        cd::Item item;
        if (const auto* binding = std::get_if<Binding>(&kept)) {
            Binding resolved = *binding; // only a binding is changed by its resolution, so only it is copied
            const auto r = resolve_binding(resolved, bd, slice.memo);
            if (r.out_of_time) {
                stop = Stop::clock;
                break;
            }
            if (r.gap)
                gap = sc::SourceStatus{CoverageState::partial, reason::binding_unresolved};
            item.row = format_row(resolved);
        } else {
            item.row = format_row(kept);
        }
        item.position_before = encode_position(static_cast<std::uint32_t>(at), c.digest_before(at));
        item.gap = std::move(gap);
        bytes += item.row.size() + 1;
        chunk.items.push_back(std::move(item));
    }
    const auto where = [&] {
        return chunk.items.empty() ? position : encode_position(static_cast<std::uint32_t>(at), c.digest_before(at));
    };
    const bool run_ended = stop == Stop::none;
    if (stop == Stop::size || (run_ended && c.ended == ProtoCollection::Ended::bytes)) { // the next read starts here; the read that finishes the source answers for the whole of it
        chunk.finished = false;
        chunk.end_position = where();
        return chunk;
    }
    if (run_ended && c.ended == ProtoCollection::Ended::whole) {
        chunk.tally = c.end.tally;
        return chunk;
    }
    chunk.finished = false;
    chunk.end_position = where();
    if (run_ended && c.ended == ProtoCollection::Ended::unanswered) { // the call is asked again at that position by the next slice, and what the source met before it stands
        chunk.tally = c.end.tally;
        chunk.unanswered = std::string(c.end.unanswered);
        return chunk;
    }
    if (run_ended) // the clock ended the collection: what it met stands
        chunk.tally = c.end.tally;
    if (first_read && chunk.items.empty()) { // NO PROGRESS: the slice's first read moved nothing, so the source ends here
        chunk.finished = true;
        chunk.end_position.clear();
        chunk.tally = sc::is_gap(c.end.state()) && !c.end.reason().empty()
                          ? c.end.tally // a reason of its own stays
                          : ended_in(CoverageState::partial, reason::source_work_budget).tally;
        return chunk;
    }
    chunk.interrupted = true;
    return chunk;
}

/// One read of a source: its rows past `position`, as text items, up to `max_bytes`.
///  - The rows come from the slice's collection of the source when it holds the cursor's row at the cursor's digest;
///    otherwise the leg runs again from the source's start (collect_window) and the rows before the cursor are counted and
///    digested, never resolved or returned: a digest that differs, or a source that ends before them, is
///    `partial|source_changed` (the source's own gap when it has one).
///  - A source that throws is `partial|source_failed`, the rows it gave before kept; an unresolved binding is the
///    item's own gap, counted when its row is written.
[[nodiscard]] inline ::yuzu::certificates_discover::Chunk read_protocol_source(const SourceSpec& spec, SliceState& slice,
                                                                              const std::string& position,
                                                                              std::size_t max_bytes) {
    namespace cd = ::yuzu::certificates_discover;
    const bool first_read = !std::exchange(slice.read_yet, true);
    const auto from = decode_position(position);
    if (!from) { // a position this plugin sealed that it cannot read: the source is not what the cursor saw
        cd::Chunk chunk;
        chunk.tally.add(CoverageState::partial, reason::source_changed);
        return chunk;
    }
    ProtoCollection& c = slice.collection();
    if (!c.serves(spec.id, *from) && !collect_window(spec, slice.bd, *from, slice.collection_limit, c)) {
        cd::Chunk chunk;
        const bool own = sc::is_gap(c.end.state()) && !c.end.reason().empty(); // a reason of its own
        if (own)
            chunk.tally = c.end.tally;
        else
            chunk.tally.add(CoverageState::partial, reason::source_changed);
        c.clear();
        return chunk;
    }
    return serve_collection(c, slice, *from, position, max_bytes, first_read);
}

} // namespace detail

/// What a plugin keeps between two `protocols` dispatches: the collection of the source the cursor stands in. Touched only
/// by the call that holds the action's slot and by shutdown; the next call that finds it unused past the holder's idle limit
/// drops it (ADR-3008 forbids a timer thread that would do it sooner).
using CollectionHolder = ::yuzu::shared::fs_walk::KeptLeg<ProtoCollection>;

/// The driver's view of a CollectionHolder: the collection it keeps, or an empty one the slice fills.
class HeldCollection final : public CollectionSlot {
public:
    explicit HeldCollection(CollectionHolder& held) noexcept : held_(held) {}
    [[nodiscard]] ProtoCollection& get() override {
        static const std::string kKey = "protocols";
        return held_.take(kKey, CollectionHolder::Clock::now(), [] { return ProtoCollection{}; });
    }

private:
    CollectionHolder& held_;
};

/// A selected source as a driver source: `slice` is the state of the slice that reads it.
[[nodiscard]] inline ::yuzu::certificates_discover::Source protocol_source(const SourceSpec& spec, std::shared_ptr<SliceState> slice) {
    ::yuzu::certificates_discover::Source s;
    s.id = std::string(spec.id);
    s.kind = std::string(spec.source_kind);
    s.unit = "rows";
    s.read = [spec, slice](const std::string& position, std::size_t, std::size_t max_bytes) {
        return detail::read_protocol_source(spec, *slice, position, max_bytes);
    };
    return s;
}

/// The driver's env for one protocols call: the stage's plan builds the boundaries (a throw is the driver's
/// `plan_failed`) and the sources the request selects over them, the clock is the slice's work deadline, and the cursor is
/// the driver's under a label of its own. A source is read once per slice, so the read's room is the slice's.
[[nodiscard]] inline ::yuzu::certificates_discover::SliceEnv protocols_slice_env(const ProtoEnv& env) {
    namespace cd = ::yuzu::certificates_discover;
    const auto slice = std::make_shared<SliceState>(Boundaries{}, env.macos, env.windows);
    cd::SliceEnv out;
    out.request = env.request;
    out.key.value = env.key.value;
    out.make_plan = [plan = env.plan, request = env.request, make = env.make_boundaries, clock = env.clock, work = env.work, slice] {
        const auto selected = select_sources(plan, *request);
        std::vector<cd::Source> sources;
        if (selected.empty())
            return sources; // a family or implementation this OS has no source for: nothing to read, nothing to build
        slice->bd = make(clock() + work);
        for (const SourceSpec* spec : selected)
            sources.push_back(protocol_source(*spec, slice));
        return sources;
    };
    slice->collection_limit = env.collection_bytes;
    slice->held = env.collection;
    out.stop = [slice] { return slice->bd.out_of_time && slice->bd.out_of_time(); };
    out.slice_bytes = env.slice_bytes;
    out.tail_reserve = env.tail_reserve;
    out.chunk_bytes = env.slice_bytes - env.tail_reserve;
    out.cursor.label = kProtocolsCursorLabel;
    out.cursor.max_token = kMaxProtocolsCursorBytes;
    out.trailer_kind = "protocols";
    out.row_unit = "rows"; // its sources count rows: so does the plan_changed row the driver writes
    out.busy_reason = env.busy_reason;
    return out;
}

} // namespace yuzu::certificates_protocols
