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
// TRUSTED CERTIFICATE block, the same whole-DER shape check, objects in block order), never by a second scan.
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

#include "certificates_discover.hpp"
#include "protocols_legs.hpp"

#include <cert_object.hpp>

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>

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

/// The find by thumbprint. `resolved` carries an id; a store that does not exist (ERROR_FILE_NOT_FOUND 2) or a
/// thumbprint it does not hold is not_found; anything else, and a call that did not complete, could not find out.
[[nodiscard]] inline Mapped map_store_find(const yuzu::agent::win::CertStoreFind& f) {
    constexpr std::uint32_t kStoreAbsent = 2;
    switch (f.status) {
    case yuzu::agent::BoundedStatus::Completed:
        break;
    case yuzu::agent::BoundedStatus::Busy:
    case yuzu::agent::BoundedStatus::TimedOut:
    case yuzu::agent::BoundedStatus::Abandoned:
    case yuzu::agent::BoundedStatus::Rejected:
        return {Resolve::unreadable, true};
    }
    if (f.win_error != 0 && f.win_error != kStoreAbsent)
        return {Resolve::unreadable, true};
    if (f.win_error == kStoreAbsent || !f.found)
        return {Resolve::not_found, false};
    if (f.over_object_bound)
        return {Resolve::over_object_bound, false};
    if (f.id.size() != 64) // found with no identity: the find did not say what it found
        return {Resolve::unreadable, true};
    return {Resolve::resolved, false};
}

/// Ends a source that had a binding it could not find out about partial, binding_unresolved, unless it already
/// ended for a reason of its own (the first reason stays).
inline void note_binding_unresolved(SourceEnd& e) {
    if (e.state == CoverageState::complete) {
        e.state = CoverageState::partial;
        e.reason = reason::binding_unresolved;
    }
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

/// Resolves the certificate `b` names, in place (cert_id and resolve). `scratch` is the caller's buffer for a
/// certificate file; it is zero-filled before this returns, by return or by a throw.
[[nodiscard]] inline ResolveResult resolve_binding(Binding& b, const Boundaries& bd, ResolveMemo& memo, std::string& scratch) {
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
        const detail::WipeOnExit wipe_scratch{scratch}; // it may hold a private key block
        const auto status = bd.read_cert_file(path, scratch);
        if (status == ReadStatus::out_of_time) {
            res.out_of_time = true;
            return res;
        }
        if (status != ReadStatus::ok) {
            facts = detail::fixed_facts(map_read_status(status));
        } else {
            const auto parsed = yuzu::certificates_discover::parse_cert_file(detail::last_component(b.ref), scratch);
            facts.certificates = parsed.objects.size();
            facts.undecodable_block = !parsed.gaps.empty();
            if (!parsed.objects.empty())
                facts.first_id = yuzu::shared::cert::object_id(parsed.objects.front().der);
        }
    }
    apply(facts);
    memo.keep(key, std::move(facts));
    return res;
}

} // namespace yuzu::certificates_protocols
