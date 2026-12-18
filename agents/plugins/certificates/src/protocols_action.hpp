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
// ONE SLICE (run_protocols_slice). 1. The request (a closed `family` and `implementation`; a typo is `invalid`
// with no boundary call). 2. The cursor `cp1` (agent-sealed under the key discover draws, a label of its own):
// its mac, then the query it names, before ANY boundary call; no agent state, so a replayed cursor repeats its
// slice. 3. The sources the request selects, by SourceSpec family and implementation alone (every source has
// one of each, so there is no row filter). 4. The busy hook: a call another call holds the slot of, or a device
// whose load reads busy, answers `busy` with the cursor it was given and builds no boundary (ProtoEnv::busy_reason,
// certificates_governor.hpp). 5. Boundaries built once with a fresh work deadline (kProtocolsSliceWork) and sources
// one at a time from the cursor's index. Each source's rows reach the sink as the leg reads them; a source
// failing, or throwing, is one coverage row and moves no other source.
//
// RESUMING INSIDE A SOURCE. The cursor holds the source's index, the index R of the first row not yet written,
// and the digest of rows 0..R-1 AS THE LEG EMITTED THEM, before resolution (a resolve answer may differ between
// slices and must not read as a changed source). On resume the sink counts and digests those R rows without
// resolving or writing them and compares the digest the moment the count reaches R. A source whose prefix was
// not validated is never complete: if the clock ended the slice first, no row past the cursor was written and
// the NO-PROGRESS rule closes the source (partial, source_work_budget) so no cursor repeats; otherwise (it ended
// before row R, or the digest differs) it is partial, source_changed unless it has a reason of its own, counted
// as one gap, and the cursor moves to the next source. A source that ends exactly at R with a matching digest is
// validated and ends as it ends. The cursor also carries one flag, `unresolved`: a binding of this source could
// not be read in an EARLIER slice, so the source ends partial, binding_unresolved whichever slice it ends in.
//
// COVERAGE. A source's gap is counted once, when the source ends. is_gap is the one closed table of
// agents/shared/cert_coverage.hpp: partial, inaccessible and not_attempted are gaps; complete, unsupported (a source
// this host does not have, such as no system policy file) and continuing (cut by the slice, read again from the
// cursor) are not (each such source still has its coverage row in every answer). The
// trailer's coverage is `complete` only when the plan is finished and no gap was counted.

#include "certificates_discover.hpp"
#include "protocols_legs.hpp"

#include <cert_object.hpp>
#include <cert_rows.hpp>
#include <row_byte_budget.hpp>
#include <sealed_token.hpp>
#include <sha256.hpp>


#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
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

/// Ends a source that had a binding it could not find out about partial, binding_unresolved, unless it already
/// ended for a reason of its own (the first reason stays).
inline void note_binding_unresolved(SourceEnd& e) {
    e.tally.add(CoverageState::partial, reason::binding_unresolved);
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
class ResolveMemo {
public:
    ResolveMemo(bool macos, bool windows) : macos_(macos), windows_(windows) {}
    [[nodiscard]] bool macos() const { return macos_; }
    [[nodiscard]] bool windows() const { return windows_; }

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
    bool macos_, windows_;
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
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < 20; ++i) {
        const int hi = nibble(hex[2 * i]), lo = nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return std::nullopt;
        out[i] = static_cast<std::uint8_t>(hi * 16 + lo);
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
    } else if (path_refused(b.ref, memo.macos(), memo.windows())) {
        facts.fixed = Resolve::refused_path;
    } else if (!bd.read_cert_file) {
        facts.fixed = Resolve::not_attempted;
    } else {
        const std::string path = memo.macos() ? macos_private_alias(b.ref) : b.ref;
        yuzu::shared::SecretBytes scratch; // it may hold a private key block
        const auto status = bd.read_cert_file(path, scratch);
        if (status == ReadStatus::out_of_time) {
            res.out_of_time = true;
            return res;
        }
        if (status != ReadStatus::ok) {
            facts = detail::fixed_facts(map_read_status(status));
        } else {
            auto budget = yuzu::shared::cert::production_budget({}, bd.out_of_time); // the file's own budget, the slice's clock as its stop
            auto parsed = yuzu::certificates_discover::parse_cert_file(detail::last_component(b.ref), scratch.view(), budget);
            if (budget.stopped() == yuzu::shared::cert::BudgetStop::stop) { // the clock ran out in the framing: as for a read cut by it
                res.out_of_time = true;
                return res;
            }
            // every object's DER is a wiping buffer: a throw mid-loop leaves no rejected key body behind
            facts.undecodable_block = !parsed.gaps.empty();
            for (auto& object : parsed.objects) {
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
using RowWriter = yuzu::certificates_discover::RowWriter;
using SliceResult = yuzu::certificates_discover::SliceResult;
namespace st = ::yuzu::shared::sealed_token;
namespace sc = ::yuzu::shared::cert;

/// The most work one slice does before it ends with a cursor.
inline constexpr std::chrono::seconds kProtocolsSliceWork{30};
inline constexpr std::size_t kMaxImplementationBytes = 64;
inline constexpr std::string_view kProtocolsCursorPrefix = "cp1";
inline constexpr std::string_view kProtocolsCursorLabel = "yuzu.certificates.protocols.cursor";
inline constexpr unsigned char kProtocolsCursorVersion = 1;
inline constexpr std::size_t kMaxProtocolsCursorBytes = 1024;

/// The driver's request (cursor, query hash and a closed `error` token: bad_family, unknown_implementation) with the two
/// parameters protocols adds.
struct ProtoRequest : ::yuzu::certificates_discover::Request {
    std::string family;         ///< empty (every family), tls, ssh or ipsec
    std::string implementation; ///< empty (every implementation) or one a plan names
};

namespace detail {

// discover's own copies: one cursor codec primitive set for both actions, never a second spelling of it
using ::yuzu::certificates_discover::detail::hash16;

/// True when some OS plan has a source of this implementation (an implementation known on another OS is valid
/// everywhere: a fleet dispatch must not fail on the OS that lacks it).
[[nodiscard]] inline bool known_implementation(std::string_view impl) {
    for (const auto plan : {plan_windows(), plan_linux(), plan_macos()})
        for (const auto& spec : plan)
            if (spec.implementation == impl)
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
    r.implementation = get("implementation");
    if (!family.empty() && family != "tls" && family != "ssh" && family != "ipsec")
        r.error = "bad_family";
    else if (!r.implementation.empty() &&
             (r.implementation.size() > kMaxImplementationBytes || !detail::known_implementation(r.implementation)))
        r.error = "unknown_implementation";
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
// The cursor
// ---------------------------------------------------------------------------

struct ProtoCursor {
    std::array<unsigned char, 16> query{};
    std::uint64_t sequence = 0;
    std::uint32_t gaps = 0;         ///< sources that ended with a gap, over every slice so far
    std::uint32_t source_index = 0; ///< into the SELECTED sources
    std::uint32_t row_index = 0;    ///< the first row of that source not yet written
    bool unresolved = false;        ///< a binding of that source was unreadable in an earlier slice
    std::array<unsigned char, 16> digest{}; ///< of the leg's rows 0..row_index-1 (0 rows: not compared)
};

namespace detail {
using ::yuzu::certificates_discover::detail::get_be; // discover's big-endian codec, not a second copy
using ::yuzu::certificates_discover::detail::put_be;
} // namespace detail

[[nodiscard]] inline std::string encode_cursor(const ProtoCursor& c, const st::Key& key) {
    std::string body;
    body += static_cast<char>(kProtocolsCursorVersion);
    body.append(reinterpret_cast<const char*>(c.query.data()), c.query.size());
    detail::put_be(body, c.sequence, 8);
    detail::put_be(body, c.gaps, 4);
    detail::put_be(body, c.source_index, 4);
    detail::put_be(body, c.row_index, 4);
    body += static_cast<char>(c.unresolved ? 1 : 0);
    body.append(reinterpret_cast<const char*>(c.digest.data()), c.digest.size());
    return st::seal(kProtocolsCursorPrefix, kProtocolsCursorLabel, body, key);
}

/// The state a token carries, when it is a protocols token this process issued (its mac). nullopt otherwise;
/// the caller checks the query hash.
[[nodiscard]] inline std::optional<ProtoCursor> decode_cursor(std::string_view token, const st::Key& key) {
    const auto body = st::open(kProtocolsCursorPrefix, kProtocolsCursorLabel, token, key, kMaxProtocolsCursorBytes);
    if (!body || body->empty() || static_cast<unsigned char>((*body)[0]) != kProtocolsCursorVersion)
        return std::nullopt;
    ProtoCursor c;
    std::size_t at = 1;
    if (body->size() - at < c.query.size())
        return std::nullopt;
    std::copy_n(body->data() + at, c.query.size(), c.query.begin());
    at += c.query.size();
    const auto seq = detail::get_be(*body, at, 8);
    const auto gaps = detail::get_be(*body, at, 4);
    const auto idx = detail::get_be(*body, at, 4);
    const auto row = detail::get_be(*body, at, 4);
    const auto flag = detail::get_be(*body, at, 1);
    if (!seq || !gaps || !idx || !row || !flag || *flag > 1 || body->size() - at != c.digest.size())
        return std::nullopt;
    std::copy_n(body->data() + at, c.digest.size(), c.digest.begin());
    c.sequence = *seq;
    c.gaps = static_cast<std::uint32_t>(*gaps);
    c.source_index = static_cast<std::uint32_t>(*idx);
    c.row_index = static_cast<std::uint32_t>(*row);
    c.unresolved = *flag == 1;
    return c;
}

// ---------------------------------------------------------------------------
// One slice
// ---------------------------------------------------------------------------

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
};

namespace detail {

struct Covered {
    std::string_view id, kind;
    ::yuzu::shared::cert::CoverageTally tally;
    std::size_t rows = 0;
};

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

/// What the sources of one slice share: the boundaries, the facts of the references resolved so far and whether the
/// slice has read a source yet (the slice's first read is the one that must move the cursor).
struct SliceState {
    Boundaries bd;
    ResolveMemo memo;
    bool read_yet = false;
    SliceState(Boundaries b, bool macos, bool windows) : bd(std::move(b)), memo(macos, windows) {}
};

namespace detail {

/// One read of a source: its rows past `position`, as text items, up to `max_bytes`.
///  - The prefix the position names is counted and digested, never resolved: a digest that differs, or a source that
///    ends before it, is `partial|source_changed` (the source's own gap when it has one).
///  - Every row a read collected is returned even when the clock ran out meanwhile (finding R1). A read the clock cut
///    is `interrupted` and its end position follows the rows it holds; when it is the slice's first read and holds no
///    row the source ends `partial|source_work_budget` (its own gap when it has one), so no cursor repeats.
///  - A source that throws is `partial|source_failed`, the rows it gave before kept; an unresolved binding is the
///    item's own gap, counted when its row is written.
[[nodiscard]] inline ::yuzu::certificates_discover::Chunk read_protocol_source(const SourceSpec& spec, SliceState& slice,
                                                                              const std::string& position,
                                                                              std::size_t max_bytes) {
    namespace cd = ::yuzu::certificates_discover;
    cd::Chunk chunk;
    const bool first_read = !std::exchange(slice.read_yet, true);
    const auto from = decode_position(position);
    if (!from) { // a position this plugin sealed that it cannot read: the source is not what the cursor saw
        chunk.tally.add(CoverageState::partial, reason::source_changed);
        return chunk;
    }
    const Boundaries& bd = slice.bd;
    ::yuzu::shared::Sha256 running; // the leg's rows 0..index-1, before resolution
    std::size_t index = 0, bytes = 0;
    bool validated = from->row == 0;
    enum class Stop { none, mismatch, size, clock } stop = Stop::none;
    const RowSink sink = [&](const Row& row) {
        const std::string text = format_row(row);
        const auto before = digest_of(running);
        const auto absorb = [&] {
            running.update(text.data(), text.size());
            running.update("\n", 1);
            ++index;
        };
        if (index < from->row) { // the prefix: counted and digested, never resolved or returned
            absorb();
            if (index == from->row) {
                if (digest_of(running) != from->digest) {
                    stop = Stop::mismatch;
                    return false;
                }
                validated = true;
            }
            return true;
        }
        if (bytes >= max_bytes && !chunk.items.empty()) {
            stop = Stop::size;
            return false;
        }
        if (bd.out_of_time && bd.out_of_time()) {
            stop = Stop::clock;
            return false;
        }
        Row out = row;
        std::optional<sc::SourceStatus> gap;
        if (auto* binding = std::get_if<Binding>(&out)) {
            const auto r = resolve_binding(*binding, bd, slice.memo);
            if (r.out_of_time) {
                stop = Stop::clock;
                return false;
            }
            if (r.gap)
                gap = sc::SourceStatus{CoverageState::partial, reason::binding_unresolved};
        }
        cd::Item item;
        item.row = format_row(out);
        item.position_before = encode_position(static_cast<std::uint32_t>(index), before);
        item.gap = std::move(gap);
        bytes += item.row.size() + 1;
        chunk.items.push_back(std::move(item));
        absorb();
        return true;
    };

    SourceEnd end;
    try {
        end = collect_source(spec, bd, sink);
    } catch (...) {
        chunk.tally.add(CoverageState::partial, reason::source_failed);
        return chunk;
    }
    const bool own = sc::is_gap(end.state()) && !end.reason().empty(); // a reason of its own
    const bool cut = stop == Stop::size || stop == Stop::clock || (stop == Stop::none && end.interrupted);
    if (stop == Stop::mismatch || (!cut && !validated)) { // the prefix changed, or the source ends before it: truncated or replaced
        chunk.items.clear();
        if (own)
            chunk.tally = end.tally;
        else
            chunk.tally.add(CoverageState::partial, reason::source_changed);
        return chunk;
    }
    if (!cut) {
        chunk.tally = end.tally;
        return chunk;
    }
    chunk.finished = false;
    chunk.end_position = chunk.items.empty() ? position : encode_position(static_cast<std::uint32_t>(index), digest_of(running));
    if (stop == Stop::size) // the next read starts at the row that did not fit, and its tally is the whole source's
        return chunk;
    chunk.tally = end.tally;
    if (first_read && chunk.items.empty()) { // NO PROGRESS: the slice's first read moved nothing, so the source ends here
        chunk.finished = true;
        chunk.end_position.clear();
        if (!own)
            chunk.tally = ended_in(CoverageState::partial, reason::source_work_budget).tally;
        return chunk;
    }
    chunk.interrupted = true;
    return chunk;
}

} // namespace detail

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
    out.stop = [slice] { return slice->bd.out_of_time && slice->bd.out_of_time(); };
    out.slice_bytes = env.slice_bytes;
    out.tail_reserve = env.tail_reserve;
    out.chunk_bytes = env.slice_bytes - env.tail_reserve;
    out.cursor.label = kProtocolsCursorLabel;
    out.trailer_kind = "protocols";
    out.busy_reason = env.busy_reason;
    return out;
}

/// Writes one slice of the answer through `write` (no newline: the caller adds it).
[[nodiscard]] inline SliceResult run_protocols_slice(const ProtoEnv& env, const RowWriter& write) {
    SliceResult result;
    const ProtoRequest& req = *env.request;
    const std::string q8 = sc::der::hex(std::span<const unsigned char>(req.query_hash.data(), 4));
    const auto trailer = [&](std::string_view status, std::string_view why, std::uint64_t seq, const sc::TrailerCounts& counts = {}) {
        write(sc::trailer_row("protocols", status, why, seq, q8, std::nullopt, counts));
        result.status = std::string(status);
        result.reason = std::string(why);
    };
    const auto invalid = [&](std::string_view why) {
        trailer("invalid", why, 0);
        result.exit_code = 1;
        return result;
    };
    if (!req.error.empty())
        return invalid(req.error);
    if (!st::key_is_set(env.key.value)) {
        trailer("internal_error", "key_unavailable", 0);
        return result;
    }

    // 1. the cursor, before any boundary call
    ProtoCursor cur;
    if (!req.cursor.empty()) {
        const auto decoded = decode_cursor(req.cursor, env.key.value);
        if (!decoded || decoded->query != req.query_hash)
            return invalid("bad_cursor");
        cur = *decoded;
    } else {
        cur.query = req.query_hash;
    }

    // 2. the sources this request selects
    const auto selected = select_sources(env.plan, req);
    if (cur.source_index > selected.size())
        return invalid("bad_cursor");
    if (selected.empty()) { // an implementation or family this OS has no source for: not a failure, not a read
        trailer("ok", reason::no_source_here.view(), cur.sequence + 1, {true, 0, 0});
        return result;
    }

    // 3. a busy answer builds no boundary and reads nothing
    if (env.busy_reason) {
        if (const std::string_view why = env.busy_reason(); !why.empty()) {
            if (!req.cursor.empty())
                write(sc::cursor_row(req.cursor));
            trailer("busy", why, cur.sequence); // nothing was read: never `complete`
            return result;
        }
    }

    // 4. the sources
    Boundaries bd;
    try {
        bd = env.make_boundaries(env.clock() + env.work);
    } catch (...) {
        trailer("internal_error", "boundaries_failed", cur.sequence);
        return result;
    }
    ResolveMemo memo(env.macos, env.windows);
    yuzu::shared::RowByteBudget budget;
    budget.max_bytes = env.slice_bytes - env.tail_reserve;
    std::vector<detail::Covered> covered;
    std::uint32_t gaps = cur.gaps;
    bool ended = false;
    ProtoCursor next = cur;

    for (std::size_t si = cur.source_index; si < selected.size() && !ended; ++si) {
        const SourceSpec& spec = *selected[si];
        const bool resumed = si == cur.source_index;
        const std::uint32_t first_row = resumed ? cur.row_index : 0;
        const auto stay_here = [&] { // end the slice before this source, the cursor as it was given
            next.source_index = static_cast<std::uint32_t>(si);
            next.row_index = first_row;
            next.unresolved = resumed && cur.unresolved;
            next.digest = resumed ? cur.digest : std::array<unsigned char, 16>{};
            ended = true;
        };
        if (!budget.charge(sc::kCoverageRowBytes, 0)) { // no room for this source's coverage row
            stay_here();
            break;
        }

        ::yuzu::shared::Sha256 running; // the leg's rows 0..index-1, before resolution
        std::size_t index = 0, written = 0;
        bool validated = first_row == 0, unresolved = resumed && cur.unresolved;
        enum class Stop { none, mismatch, budget, clock } stop = Stop::none;
        const RowSink sink = [&](const Row& row) {
            const std::string text = format_row(row);
            const auto digest_row = [&] {
                running.update(text.data(), text.size());
                running.update("\n", 1);
                ++index;
            };
            if (index < first_row) { // the prefix: counted and digested, never resolved or written
                digest_row();
                if (index == first_row) {
                    if (detail::digest_of(running) != cur.digest) {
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
            Row out = row;
            bool gap = false;
            if (auto* binding = std::get_if<Binding>(&out)) {
                const auto r = resolve_binding(*binding, bd, memo);
                if (r.out_of_time) {
                    stop = Stop::clock;
                    return false;
                }
                gap = r.gap;
            }
            const std::string line = format_row(out);
            if (!budget.charge(line.size() + 1)) {
                stop = Stop::budget;
                return false;
            }
            write(line);
            unresolved = unresolved || gap; // only a row that was written carries its gap: a refused one is resolved again
            digest_row();
            ++written;
            return true;
        };

        SourceEnd end;
        bool threw = false;
        try {
            end = collect_source(spec, bd, sink);
        } catch (...) {
            threw = true;
        }
        const auto own_gap = [&] { return sc::is_gap(end.state()) && !end.reason().empty(); }; // a reason of its own
        const auto close_source = [&](const sc::CoverageTally& tally) { // this source is over; the next is next
            covered.push_back({spec.id, spec.source_kind, tally, written});
            if (sc::is_gap(tally.state()))
                ++gaps;
            next.source_index = static_cast<std::uint32_t>(si + 1);
            next.row_index = 0;
            next.unresolved = false;
            next.digest = {};
        };
        // a source that is over without a validated prefix, or whose prefix changed: its own reason when it has one
        const auto close_changed = [&] {
            const bool own = own_gap();
            close_source(own ? end.tally : ended_in(CoverageState::partial, reason::source_changed).tally);
        };

        if (threw) {
            close_source(ended_in(CoverageState::partial, reason::source_failed).tally);
            continue;
        }
        const bool clock_stop = stop == Stop::clock || (stop == Stop::none && source_outcome(end) == SourceOutcome::continuing);
        if (stop == Stop::mismatch) {
            close_changed();
        } else if (clock_stop || stop == Stop::budget) {
            const bool own = own_gap();
            if (resumed && written == 0) { // NO PROGRESS: this slice moved the cursor nowhere, so the source ends here
                close_source(own ? end.tally : ended_in(CoverageState::partial, reason::source_work_budget).tally);
                if (si + 1 < selected.size())
                    ended = true; // the clock (or the budget) is spent: the next source starts the next slice
            } else {
                covered.push_back({spec.id, spec.source_kind,
                                   own ? end.tally : ended_in(CoverageState::continuing, Reason{}).tally, written});
                next.source_index = static_cast<std::uint32_t>(si);
                next.row_index = static_cast<std::uint32_t>(index);
                next.unresolved = unresolved;
                next.digest = detail::digest_of(running);
                ended = true;
            }
        } else if (!validated) { // it ended before the row the cursor names: truncated, replaced or deleted
            close_changed();
        } else {
            if (unresolved)
                note_binding_unresolved(end);
            close_source(end.tally);
        }
    }

    // coverage rows (their room was reserved), the cursor, the trailer
    result.slice_gap = std::ranges::any_of(
        covered, [](const detail::Covered& c) { return sc::is_gap(c.tally.state()); });
    for (const auto& c : covered)
        write(sc::coverage_row(c.id, c.kind, sc::token(c.tally.state()), c.tally.reasons(), c.rows, "rows"));
    next.gaps = gaps;
    next.sequence = cur.sequence + 1;
    if (ended) {
        const std::string tok = encode_cursor(next, env.key.value);
        if (tok.empty()) { // a key that cannot seal: refuse rather than loop
            trailer("internal_error", "cursor_unavailable", cur.sequence);
            return result;
        }
        write(sc::cursor_row(tok));
    }
    const auto not_attempted = std::ranges::count_if(covered, [](const detail::Covered& c) { return c.tally.state() == CoverageState::not_attempted; });
    trailer("ok", "", next.sequence, {!ended, gaps, static_cast<std::uint32_t>(not_attempted)});
    return result;
}

} // namespace yuzu::certificates_protocols
