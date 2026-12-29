// win_cert_store_delete.cpp -- the bounded delete of one certificate from a Windows system store: the CryptoAPI calls.
// The walk and its answers are in yuzu/agent/win_cert_store_delete.hpp (detail::delete_matching_item), which also says
// why this lives in agent-core.
//
// No key API is called here: not CryptAcquireCertificatePrivateKey, not CryptAcquireContext, not NCryptOpenKey, not any
// call that opens or exports a key, and no certificate property is read.

#include <yuzu/agent/win_cert_store_delete.hpp>

#include "bounded_run.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>

#include <spdlog/spdlog.h>

#include "win_str.hpp" // yuzu::win::to_wide (agents/shared)

#endif

namespace yuzu::agent::win {

namespace {

// Process-wide: one delete in flight, in a slot of its own.
SingleFlightSlot& g_cert_delete_slot = bounded_run::new_slot();

#ifdef _WIN32

static_assert(kStoreAbsentError == static_cast<std::uint32_t>(ERROR_FILE_NOT_FOUND));
static_assert(kStoreNameRefusedError == static_cast<std::uint32_t>(ERROR_INVALID_NAME));
static_assert(kCryptENotFound == static_cast<std::uint32_t>(CRYPT_E_NOT_FOUND));

/// One open store handle and the context of the walk in progress; the worker owns both, and only the destructor
/// releases them.
struct OpenStore {
    HCERTSTORE handle = nullptr;
    PCCERT_CONTEXT current = nullptr;
    std::uint32_t enum_error = 0;

    OpenStore() = default;
    OpenStore(const OpenStore&) = delete;
    OpenStore& operator=(const OpenStore&) = delete;
    ~OpenStore() {
        if (current)
            CertFreeCertificateContext(current);
        if (handle)
            CertCloseStore(handle, 0);
    }

    std::optional<std::span<const std::uint8_t>> next() {
        current = CertEnumCertificatesInStore(handle, current); // frees the previous context
        if (current == nullptr) {
            const DWORD err = GetLastError();
            if (err != CRYPT_E_NOT_FOUND && enum_error == 0)
                enum_error = static_cast<std::uint32_t>(err); // a real fault, not the end of the store
            return std::nullopt;
        }
        return std::span<const std::uint8_t>(current->pbCertEncoded, current->cbCertEncoded);
    }

    /// Removes the context `next` last returned from the store. The call takes the reference it is given and releases it
    /// whatever it answers, so it is handed a duplicate and the walk's own context stays the destructor's.
    std::uint32_t remove_current() {
        PCCERT_CONTEXT duplicate = CertDuplicateCertificateContext(current);
        if (duplicate == nullptr)
            return static_cast<std::uint32_t>(GetLastError());
        if (CertDeleteCertificateFromStore(duplicate))
            return 0;
        const DWORD err = GetLastError();
        spdlog::warn("cert_store_delete: CertDeleteCertificateFromStore failed ({})", err);
        return err != 0 ? static_cast<std::uint32_t>(err) : 1u; // a failed delete never reads as success
    }
};

CertStoreDelete delete_raw(const std::string& store_name, const std::string& object_id_hex) {
    OpenStore store;
    CertStoreDeleteOps ops;
    // existing-only (no create flag) and writable: the one place a store is opened for change
    store.handle = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG,
                                 yuzu::win::to_wide(store_name).c_str());
    if (store.handle == nullptr) {
        const auto err = static_cast<std::uint32_t>(GetLastError());
        ops.open_error = err != 0 ? err : 1u; // a failed open never reads as an open store
    }
    ops.next = [&store] { return store.next(); };
    ops.remove_current = [&store] { return store.remove_current(); };
    CertStoreDelete out = detail::delete_matching_item(ops, object_id_hex);
    if (!out.found)
        out.enum_error = store.enum_error; // a walk that stopped on a fault never read as "not in this store"
    return out;
}

#else

CertStoreDelete delete_raw(const std::string&, const std::string&) {
    CertStoreDelete out;
    out.status = BoundedStatus::Completed;
    out.open_error = 120; // ERROR_CALL_NOT_IMPLEMENTED: no certificate stores on this OS
    return out;
}

#endif

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

CertStoreDelete delete_cert_store_item(CertStoreLocation location, const std::string& store_name,
                                       const std::string& object_id_hex, std::chrono::milliseconds deadline) {
    // Only the machine's own stores are deleted from, and the name is host data: both are refused before any worker or open.
    if (location != CertStoreLocation::LocalMachine || !valid_cert_store_name(store_name)) {
        CertStoreDelete refused;
        refused.status = BoundedStatus::Completed;
        refused.open_error = kStoreNameRefusedError;
        return refused;
    }
    // The worker owns copies of the request: it can outlive this call.
    return bounded_run::run_bounded_read<CertStoreDelete>(
        g_cert_delete_slot, deadline, "cert_store_delete",
        [store = store_name, id = object_id_hex] { return delete_raw(store, id); });
}

CertStoreDelete delete_cert_store_item_for_test(std::chrono::milliseconds deadline,
                                                const std::function<CertStoreDelete()>& body) {
    return bounded_run::run_bounded_read<CertStoreDelete>(g_cert_delete_slot, deadline, "cert_store_delete", body);
}

} // namespace yuzu::agent::win
