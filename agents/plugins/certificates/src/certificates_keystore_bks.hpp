// certificates_keystore_bks.hpp -- the BKS (BouncyCastle keystore) layout reader of the certificates `scan` action
// (ADR-3010), versions 1 and 2. Layout only, no crypto, no OpenSSL (see certificates_keystore_java.hpp, whose byte
// reader and entry types it shares): the integrity value is checked by certificates_keystore_pkcs.hpp.
//
// LAYOUT (read from BouncyCastle's BcKeyStoreSpi and confirmed against real fixtures: a BKS version 1 file from the
// 2011 writer and from the current one, and a version 2 file; tests/unit/certificates_keystore_fixtures.hpp):
//     version (4, 1 or 2) | salt length (4) | salt | iteration count (4) | entries | 0x00 | HMAC-SHA1 (20)
//     entry: type (1: 1 certificate, 2 key, 3 secret, 4 sealed) | alias (UTF) | date (8) | chain count (4) |
//            chain: {type name (UTF) | length (4) | bytes} | then by type:
//              1: {type name | length | certificate bytes}
//              2: {key type (1) | format (UTF) | algorithm (UTF) | length (4) | key bytes}
//              3 and 4: {length (4) | bytes}
// A key, secret or sealed entry is skipped by its length and never inspected; the public chain before it is read.
// The integrity value covers everything after the iteration count up to the HMAC; the key is derived from the
// password with the iteration count the FILE states, which is why the caller asks Budget::admit_kdf first.
//
// THE FILE'S NUMBERS ARE BOUNDED BEFORE USE: the salt length is judged against the bytes that remain and against
// kBksMaxSaltBytes, the iteration count is only read (never looped on here), every length is checked before a view
// is made, and a vector grows one certificate at a time.
#pragma once

#include "certificates_keystore_java.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace yuzu::certificates_keystore {

inline constexpr std::size_t kBksMacBytes = 20;
inline constexpr std::size_t kBksMaxSaltBytes = 64;

/// A BKS file read as far as its layout allows.
struct BksStore {
    std::uint32_t version = 0;
    std::span<const unsigned char> salt;
    std::uint32_t iterations = 0;
    std::vector<StoreEntry> entries;
    StoreEnd end = StoreEnd::complete;
    CertTally tally;
    /// What the HMAC covers and the stored value; empty unless the whole file read.
    std::span<const unsigned char> signed_part;
    std::span<const unsigned char> mac;
};

/// The layout of a BKS file; nullopt when the header is not one (a version other than 1 or 2, a salt that is empty
/// or too long, no iteration count, or a first entry type that no entry has): a BKS file has no magic, so this is
/// the whole of its recognition.
[[nodiscard]] inline std::optional<BksStore> read_bks_store(std::span<const unsigned char> bytes,
                                                          ::yuzu::shared::cert::Budget& budget) {
    detail::ByteReader r(bytes);
    BksStore out;
    out.version = r.u32();
    const auto salt_len = r.u32();
    if (!r.ok() || (out.version != 1 && out.version != 2) || salt_len == 0 || salt_len > kBksMaxSaltBytes)
        return std::nullopt;
    out.salt = r.take(salt_len);
    out.iterations = r.u32();
    if (!r.ok() || out.iterations == 0)
        return std::nullopt;
    const std::size_t body_at = r.pos();
    bool first = true;
    for (;;) {
        const auto type = r.u8();
        if (!r.ok()) {
            out.end = StoreEnd::truncated;
            return out;
        }
        if (first && type > 4)
            return std::nullopt;
        first = false;
        if (type == 0)
            break;
        if (type > 4) {
            out.end = StoreEnd::unsupported_entry;
            return out;
        }
        if (!budget.step()) {
            out.end = StoreEnd::budget;
            return out;
        }
        StoreEntry entry;
        entry.key_entry = type != 1;
        entry.alias = r.utf();
        (void)r.u64(); // the entry's date
        const auto chain = r.u32();
        if (!r.ok()) {
            out.end = StoreEnd::truncated;
            return out;
        }
        const auto take_cert = [&] {
            const auto got = detail::read_cert(r, /*typed=*/true, budget);
            if (got.cert)
                entry.certs.push_back(*got.cert);
            out.tally.foreign |= got.foreign;
            out.tally.capped |= got.capped;
        };
        for (std::uint32_t c = 0; c < chain && r.ok() && !out.tally.capped; ++c)
            take_cert();
        if (r.ok() && !out.tally.capped) {
            if (type == 1) {
                take_cert();
            } else if (type == 2) {
                (void)r.u8();
                (void)r.utf();
                (void)r.utf();
                (void)r.take(r.u32());
            } else {
                (void)r.take(r.u32());
            }
        }
        if (!r.ok()) {
            out.end = StoreEnd::truncated;
            return out;
        }
        if (!entry.certs.empty()) // an entry with no certificate is read past and not kept (certificates_keystore_java.hpp)
            out.entries.push_back(std::move(entry));
        if (out.tally.capped) {
            out.end = StoreEnd::budget;
            return out;
        }
    }
    if (r.remaining() != kBksMacBytes) {
        out.end = StoreEnd::truncated;
        return out;
    }
    out.signed_part = bytes.subspan(body_at, bytes.size() - kBksMacBytes - body_at);
    out.mac = bytes.last(kBksMacBytes);
    return out;
}

} // namespace yuzu::certificates_keystore
