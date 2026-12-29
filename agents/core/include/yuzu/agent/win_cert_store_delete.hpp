#pragma once

/**
 * win_cert_store_delete.hpp -- the bounded delete of ONE certificate from a Windows system certificate store, for the
 * certificates plugin's `delete` action (ADR-3010 D2, ADR-3008).
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * CertOpenStore on a system store and CertDeleteCertificateFromStore have no deadline of their own (win_cert_store_read.hpp
 * says why). A blocking store call runs as one exported agent-core function behind the single-flight driver, never on a
 * thread of the plugin (ADR-3008 D1).
 *
 * WHAT IT DOES
 * ------------
 * The store is opened existing-only (no create flag) and walked once. Each context's encoding is hashed (SHA-256, the
 * object id `discover` shows) and the first context whose id equals the requested one is removed; the walk stops there.
 * Nothing is deleted on a name that is not the object's: the caller names an object id, never a position. A context whose
 * encoding is over kMaxCertObjectBytes has no id and is never matched. The worker owns every handle and context, and
 * the caller gets copied numbers only. Every field of a result but `status` is meaningful only when status == Completed.
 *
 * A worker that outlives its deadline can still complete: the answer for that call is TimedOut, and whether the
 * certificate is gone is not known to the caller (the plugin reports it as unverified).
 *
 * The delete removes the certificate context from the store. A key container the certificate names is left in place.
 */

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <sha256.hpp>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/agent/win_cert_store_read.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent::win {

inline constexpr std::chrono::milliseconds kCertStoreDeleteDeadline{15000};

/// The answer of one delete. `open_error` is the store open's last error (kStoreAbsentError: no such store; 120 off
/// Windows); `enum_error` is a walk that stopped on a real fault before it met the certificate; `delete_error` is the
/// delete call's last error after a match. `found` is a certificate whose id matched; `deleted` is that match removed.
struct CertStoreDelete {
    BoundedStatus status = BoundedStatus::Rejected;
    std::uint32_t open_error = 0;
    std::uint32_t enum_error = 0;
    std::uint32_t delete_error = 0;
    bool found = false;
    bool deleted = false;
};

/// Removes the certificate whose object id is `object_id_hex` (SHA-256 of its encoding, 64 lowercase hex digits) from the
/// system store `store_name` of the machine, in ONE bounded call. A `store_name` that is not valid_cert_store_name and
/// any `location` but LocalMachine answer Completed with open_error kStoreNameRefusedError at once, on every OS, before
/// any worker starts. Off Windows: Completed with open_error 120.
YUZU_EXPORT CertStoreDelete delete_cert_store_item(CertStoreLocation location, const std::string& store_name,
                                                   const std::string& object_id_hex, std::chrono::milliseconds deadline);

/// Test seam: same driver and process-wide slot, injected body. The body must own everything it touches. No default
/// arguments (see keychain_read.hpp).
YUZU_EXPORT CertStoreDelete delete_cert_store_item_for_test(std::chrono::milliseconds deadline,
                                                            const std::function<CertStoreDelete()>& body);

/// What the walk needs of an open store: the Windows leg wraps CertEnumCertificatesInStore and
/// CertDeleteCertificateFromStore; a test wraps a vector.
struct CertStoreDeleteOps {
    std::uint32_t open_error = 0; ///< non-zero: the store could not be opened
    /// The next context's encoded bytes, or nothing at the end of the walk. The span is valid until the next call.
    std::function<std::optional<std::span<const std::uint8_t>>()> next;
    /// Removes the context `next` last returned; 0 on success, else the call's last error.
    std::function<std::uint32_t()> remove_current;
};

namespace detail {

/// The walk. Pure apart from the calls on `ops`. Removes the first context whose SHA-256 is `object_id_hex` and stops;
/// a context over kMaxCertObjectBytes is skipped unhashed.
[[nodiscard]] inline CertStoreDelete delete_matching_item(CertStoreDeleteOps& ops, std::string_view object_id_hex) {
    CertStoreDelete out;
    out.status = BoundedStatus::Completed;
    if (ops.open_error != 0) {
        out.open_error = ops.open_error;
        return out;
    }
    while (const auto der = ops.next()) {
        if (der->size() > kMaxCertObjectBytes)
            continue;
        const std::string id = ::yuzu::shared::sha256_hex(
            std::string_view(reinterpret_cast<const char*>(der->data()), der->size()));
        if (id != object_id_hex)
            continue;
        out.found = true;
        out.delete_error = ops.remove_current();
        out.deleted = out.delete_error == 0;
        return out;
    }
    return out;
}

} // namespace detail

} // namespace yuzu::agent::win
