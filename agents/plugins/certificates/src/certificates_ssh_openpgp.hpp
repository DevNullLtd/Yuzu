// certificates_ssh_openpgp.hpp -- SSH and OpenPGP in the certificates plugin: the one decode seam that picks the
// decoder of an object by its kind. The decoders themselves are pure and live in agents/shared (cert_x509.hpp,
// cert_ssh.hpp, cert_openpgp.hpp); this header adapts them to the slice driver (certificates_discover.hpp), which
// carries each object's kind from the source that found it to the decode.
//
// PRIVACY AND TOTALITY of what these kinds return are stated where they are decided: the decoders' header banners
// and ADR-3010 D4 and D9 (a key comment, an option value and a known_hosts host name never reach a row; a blob or a
// packet stream the decoder refuses is never an object).
#pragma once

#include "certificates_discover.hpp"

#include <cert_openpgp.hpp>
#include <cert_ssh.hpp>
#include <cert_x509.hpp>

#include <cstdint>
#include <optional>
#include <span>

namespace yuzu::certificates_ssh_openpgp {

namespace sc = ::yuzu::shared::cert;

/// The decode of one object: the decoder of its kind. SHA-1 for an OpenPGP fingerprint is libcrypto's, injected.
[[nodiscard]] inline sc::ObjectRecord decode_object(sc::Kind kind, std::span<const unsigned char> bytes,
                                                    std::optional<std::int64_t> as_of) {
    switch (kind) {
    case sc::Kind::x509:
        return ::yuzu::certificates_x509::decode_x509(bytes, as_of);
    case sc::Kind::ssh_cert:
    case sc::Kind::ssh_key:
        return sc::decode_ssh(bytes);
    case sc::Kind::openpgp:
        return sc::decode_openpgp(bytes, [](std::span<const unsigned char> d) {
            return ::yuzu::certificates_x509::detail::digest_hex(EVP_sha1(), d);
        });
    }
    return {};
}

} // namespace yuzu::certificates_ssh_openpgp
