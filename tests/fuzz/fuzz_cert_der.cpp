// libFuzzer harness for the PURE closure of the certificate extractor: agents/shared/cert_der.hpp (the
// bounds-checked DER reader, the certificate walk with its value spans, the extension records and the
// typed extension decoders) and agents/shared/cert_object.hpp (der_object_length, certificate-only PEM
// framing, the object and occurrence ids). Every byte of a certificate is chosen by whoever planted the
// file, so each function must be total (never read out of range, never throw) and what it returns must stay
// inside its input (the harness aborts otherwise).
//
// It includes no libcrypto header: the container build (.clusterfuzzlite/build.sh) compiles harnesses
// directly with no dependency manager and has no OpenSSL. decode_x509 (cert_x509.hpp) is libcrypto's and is
// covered by a truncate-and-flip sweep in the unit suite instead.
//
// The first input byte modulo 5 picks the target, the rest is its input: 0 the object framing, 1 the whole
// certificate walk, 2 PEM framing over the bytes as text (and the windows of a body it names oversize, which must hash to its id), 3 the small value decoders (the second byte picks
// one: OID, time, string, address, name), 4 the opening check of an object over 4 MiB (the next three bytes
// are the object's claimed length, the rest is the head the check is handed).
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh - keep the two in sync when adding
// sources. A source outside agents/shared/cert_der* and agents/shared/cert_object* also needs the path
// filter of both cflite workflows (cflite-pr.yml, cflite-batch.yml); the .clusterfuzzlite/README.md targets
// table carries this target's row.

#include "../../agents/shared/cert_object.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace cert = yuzu::shared::cert;
namespace der = yuzu::shared::cert::der;

namespace {

void require(bool ok) {
    if (!ok)
        std::abort();
}

void in_bounds(cert::Span s, std::size_t size) {
    require(s.off <= size && s.len <= size - s.off);
}

void walk(std::span<const unsigned char> bytes) {
    const cert::CertWalk w = cert::walk_certificate(bytes);
    require(w.object_len <= bytes.size());
    in_bounds(w.tbs, bytes.size());
    in_bounds(w.spki, bytes.size());
    for (const auto& f : w.fields)
        if (f.span)
            in_bounds(*f.span, bytes.size());
    std::size_t order = 0;
    for (const auto& e : w.exts) {
        in_bounds(e.value, bytes.size());
        require(e.order == order++);
    }
    for (const auto& n : w.names)
        in_bounds(n.span, bytes.size());
    for (const auto& s : w.sans)
        in_bounds(s.span, bytes.size());
    if (w.complete)
        require(w.framed);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0)
        return 0;
    const std::span<const unsigned char> body{data + 1, size - 1};
    switch (data[0] % 5) {
    case 0: {
        const auto n = cert::der_object_length(body);
        if (n)
            require(*n <= body.size() && *n >= 2);
        const auto s = der::check_structure(body, 0, body.size());
        (void)s;
        break;
    }
    case 1:
        walk(body);
        break;
    case 2: {
        const std::string_view text(reinterpret_cast<const char*>(body.data()), body.size());
        cert::Budget budget(cert::BudgetLimits{}, {}, std::nullopt, {});
        const cert::PemScan scan = cert::scan_pem(text, budget);
        std::size_t last = 0;
        for (const auto& b : scan.blocks) {
            require(b.offset >= last && b.offset < text.size() && b.length <= text.size() - b.offset);
            require(b.label == "CERTIFICATE" || b.label == "TRUSTED CERTIFICATE" || b.label == "X509 CERTIFICATE");
            last = b.offset + 1;
        }
        // an object limit of 64 octets makes a short body oversize: its windows are the body, whatever the text
        cert::BudgetLimits small;
        small.object = 64;
        cert::Budget small_budget(small, {}, std::nullopt, {});
        for (const auto& b : cert::scan_pem(text, small_budget).blocks) {
            if (!b.oversize || b.oversize->octets > 4096)
                continue;
            const auto& ov = *b.oversize;
            yuzu::shared::Sha256 hash;
            std::uint64_t got = 0;
            for (std::uint64_t off = 0; off < ov.octets; off += 48) {
                const auto w = cert::decode_pem_window(text, ov.body_from, ov.body_to, off, 48);
                require(w.has_value() && w->size() == (std::min<std::uint64_t>)(48, ov.octets - off));
                hash.update(w->data(), w->size());
                got += w->size();
            }
            require(got == ov.octets && hash.hex_digest() == ov.id);
        }
        break;
    }
    case 4: {
        if (body.size() < 3)
            break;
        const std::size_t claimed = static_cast<std::size_t>(body[0]) | static_cast<std::size_t>(body[1]) << 8 |
                                    static_cast<std::size_t>(body[2]) << 16;
        const auto head = body.subspan(3);
        (void)cert::x509_head_admits(head, claimed);
        (void)cert::crl_head_admits(head, claimed);
        // a head that is the whole object opens as a certificate only when the walk reads it as one
        if (cert::x509_head_admits(head, head.size()))
            require(cert::walk_certificate(head).certificate_shaped());
        break;
    }
    default: {
        if (body.empty())
            break;
        const auto rest = body.subspan(1);
        switch (body[0] % 5) {
        case 0: (void)der::oid_to_string(rest); break;
        case 1:
            if (!rest.empty()) {
                const auto t = der::parse_time(rest[0] % 2 ? der::kUtcTime : der::kGenTime, rest.subspan(1));
                if (t)
                    require(t->rfc3339.size() == 20);
            }
            break;
        case 2:
            if (!rest.empty())
                (void)der::to_utf8(rest[0], rest.subspan(1));
            break;
        case 3: (void)der::ip_text(rest); break;
        default: {
            const auto t = der::read(rest, 0, rest.size());
            if (t) {
                std::string dn;
                std::vector<cert::NameAttr> attrs;
                (void)der::walk_name(rest, *t, "subject", &attrs, dn);
                for (const auto& a : attrs)
                    in_bounds(a.span, rest.size());
            }
            break;
        }
        }
        break;
    }
    }
    return 0;
}
