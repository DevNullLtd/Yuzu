// win_cert_store_read.cpp -- bounded reads of the Windows system certificate stores: the CryptoAPI
// calls. The paging decisions are in yuzu/agent/win_cert_store_read.hpp (detail::page_cert_store), which
// also says why this lives in agent-core and what the properties rule is.
//
// No key API is called here: not CryptAcquireCertificatePrivateKey, not CryptAcquireContext, not
// NCryptOpenKey, not any call that opens or exports a key. A property is read with
// CertGetCertificateContextProperty after its id passes cert_prop_readable.

#include <yuzu/agent/win_cert_store_read.hpp>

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

#include "win_str.hpp" // yuzu::win::to_wide, from_wide (agents/shared)

#endif

namespace yuzu::agent::win {

namespace {

// Process-wide: one read of each kind in flight, each in a slot of its own.
SingleFlightSlot& g_cert_names_slot = bounded_run::new_slot();
SingleFlightSlot& g_cert_page_slot = bounded_run::new_slot();
SingleFlightSlot& g_cert_find_slot = bounded_run::new_slot();

#ifdef _WIN32

// The refusal table and the flattened property are by the SDK's own symbols.
static_assert(prop_id::kKeyProvHandle == CERT_KEY_PROV_HANDLE_PROP_ID);
static_assert(prop_id::kKeyProvInfo == CERT_KEY_PROV_INFO_PROP_ID);
static_assert(prop_id::kKeyContext == CERT_KEY_CONTEXT_PROP_ID);
static_assert(prop_id::kKeySpec == CERT_KEY_SPEC_PROP_ID);
static_assert(prop_id::kSmartCardData == CERT_SMART_CARD_DATA_PROP_ID);
static_assert(prop_id::kFortezzaData == CERT_FORTEZZA_DATA_PROP_ID);
static_assert(prop_id::kSmartCardRootInfo == CERT_SMART_CARD_ROOT_INFO_PROP_ID);
static_assert(prop_id::kNcryptKeyHandle == CERT_NCRYPT_KEY_HANDLE_PROP_ID);
static_assert(prop_id::kHcryptProvOrNcryptKeyHandle == CERT_HCRYPTPROV_OR_NCRYPT_KEY_HANDLE_PROP_ID);
static_assert(prop_id::kScardPinId == CERT_SCARD_PIN_ID_PROP_ID);
static_assert(prop_id::kScardPinInfo == CERT_SCARD_PIN_INFO_PROP_ID);
static_assert(prop_id::kNcryptKeyHandleTransfer == CERT_NCRYPT_KEY_HANDLE_TRANSFER_PROP_ID);
static_assert(prop_id::kHcryptProvTransfer == CERT_HCRYPTPROV_TRANSFER_PROP_ID);

// The find's error numbers are by the SDK's own symbols too.
static_assert(kStoreAbsentError == static_cast<std::uint32_t>(ERROR_FILE_NOT_FOUND));
static_assert(kStoreNameRefusedError == static_cast<std::uint32_t>(ERROR_INVALID_NAME));
static_assert(kCryptENotFound == static_cast<std::uint32_t>(CRYPT_E_NOT_FOUND));

[[nodiscard]] DWORD location_flag(CertStoreLocation l) noexcept {
    switch (l) {
    case CertStoreLocation::LocalMachine: return CERT_SYSTEM_STORE_LOCAL_MACHINE;
    case CertStoreLocation::LocalMachineGroupPolicy: return CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY;
    case CertStoreLocation::LocalMachineEnterprise: return CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE;
    case CertStoreLocation::Services: return CERT_SYSTEM_STORE_SERVICES;
    case CertStoreLocation::Users: return CERT_SYSTEM_STORE_USERS;
    case CertStoreLocation::CurrentUser: return CERT_SYSTEM_STORE_CURRENT_USER;
    case CertStoreLocation::CurrentUserGroupPolicy: return CERT_SYSTEM_STORE_CURRENT_USER_GROUP_POLICY;
    case CertStoreLocation::CurrentService: return CERT_SYSTEM_STORE_CURRENT_SERVICE;
    }
    return CERT_SYSTEM_STORE_LOCAL_MACHINE;
}

struct NameSink {
    CertStoreNames* out = nullptr;
};

BOOL WINAPI collect_store_name(const void* system_store, DWORD /*flags*/, PCERT_SYSTEM_STORE_INFO /*info*/,
                               void* /*reserved*/, void* arg) {
    auto* sink = static_cast<NameSink*>(arg);
    if (sink->out->names.size() >= kMaxCertStoreNames) {
        sink->out->truncated = true;
        return FALSE; // stop the enumeration
    }
    try { // an exception must not unwind through crypt32's frames
        sink->out->names.push_back(yuzu::win::from_wide(static_cast<const wchar_t*>(system_store)));
    } catch (...) {
        sink->out->truncated = true; // the list stopped short: reported as cut, never as complete
        return FALSE;
    }
    return TRUE;
}

CertStoreNames read_names_raw(CertStoreLocation location) {
    CertStoreNames out;
    out.status = BoundedStatus::Completed;
    NameSink sink{&out};
    SetLastError(0);
    if (!CertEnumSystemStore(location_flag(location), nullptr, &sink, collect_store_name) && !out.truncated)
        out.win_error = static_cast<std::uint32_t>(GetLastError());
    return out;
}

/// One open store handle and the context of the pass in progress; the worker owns both.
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

    void rewind() {
        if (current)
            CertFreeCertificateContext(current);
        current = nullptr;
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

    /// CERT_KEY_PROV_INFO_PROP_ID is read once and flattened; its presence is the key association.
    void read_key_prov_info(CertStoreItem& item) const {
        DWORD cb = 0;
        if (!CertGetCertificateContextProperty(current, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &cb) || cb == 0 ||
            cb > kMaxCertPropBytes)
            return;
        std::vector<std::uint8_t> buf(cb);
        if (!CertGetCertificateContextProperty(current, CERT_KEY_PROV_INFO_PROP_ID, buf.data(), &cb) ||
            cb < sizeof(CRYPT_KEY_PROV_INFO))
            return;
        // `buf` comes from operator new, so it is aligned for the struct; the strings are pointers into `buf`
        // that a planted blob can aim anywhere, so each is read only as far as `buf` runs (key_prov_string).
        const auto* info = reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(buf.data());
        const auto base = reinterpret_cast<std::uintptr_t>(buf.data());
        const auto text = [&](const wchar_t* p) {
            const std::u16string s = key_prov_string(buf, base, reinterpret_cast<std::uintptr_t>(p));
            return yuzu::win::from_wide(reinterpret_cast<const wchar_t*>(s.c_str()));
        };
        item.key_provider = text(info->pwszProvName);
        item.key_container = text(info->pwszContainerName);
        item.key_type = info->dwProvType;
        item.key_spec = info->dwKeySpec;
    }

    void read_props(CertStoreItem& item) const {
        DWORD id = 0;
        std::size_t seen = 0;
        std::size_t long_kept = 0; // bytes of the properties over kMaxCertPropBytes copied so far
        while ((id = CertEnumCertificateContextProperties(current, id)) != 0) {
            if (id == CERT_KEY_PROV_INFO_PROP_ID) {
                item.key_prov_info_present = true;
                read_key_prov_info(item);
                continue;
            }
            if (!cert_prop_readable(id))
                continue; // a key handle, a transfer or smart-card data: never sized, never copied
            if (++seen > kMaxCertProps) {
                item.props_cut = true;
                break;
            }
            DWORD cb = 0;
            if (!CertGetCertificateContextProperty(current, id, nullptr, &cb))
                continue;
            CertStoreProp prop;
            prop.id = id;
            prop.real_len = cb;
            if (!cert_prop_copied(cb, long_kept)) {
                prop.over_bound = true;
            } else if (cb != 0) {
                prop.bytes.resize(cb);
                if (!CertGetCertificateContextProperty(current, id, prop.bytes.data(), &cb))
                    continue;
                prop.bytes.resize(cb);
                prop.real_len = cb;
                if (cb > kMaxCertPropBytes)
                    long_kept += cb;
            }
            item.props.push_back(std::move(prop));
        }
    }
};

CertStorePage read_page_raw(CertStoreLocation location, const std::string& store_name, const std::string& floor_id,
                            std::size_t max_items, std::size_t max_bytes, const std::string& piece_id,
                            std::size_t piece_offset) {
    OpenStore store;
    CertStoreOps ops;
    store.handle = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                 location_flag(location) | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG,
                                 yuzu::win::to_wide(store_name).c_str());
    if (store.handle == nullptr)
        ops.open_error = static_cast<std::uint32_t>(GetLastError());
    ops.next = [&store] { return store.next(); };
    ops.rewind = [&store] { store.rewind(); };
    ops.read_props = [&store](CertStoreItem& item) { store.read_props(item); };
    CertStorePage page = detail::page_cert_store(ops, floor_id, max_items, max_bytes, piece_id, piece_offset);
    if (store.enum_error != 0) { // a failed enumeration is an error, never a short page
        page = CertStorePage{};
        page.status = BoundedStatus::Completed;
        page.win_error = store.enum_error;
    }
    return page;
}

CertStoreFind find_by_sha1_raw(CertStoreLocation location, const std::string& store_name,
                               const std::array<std::uint8_t, 20>& sha1) {
    CertStoreFind out;
    out.status = BoundedStatus::Completed;
    OpenStore store;
    store.handle = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                                 location_flag(location) | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG,
                                 yuzu::win::to_wide(store_name).c_str());
    if (store.handle == nullptr) {
        out.open_error = static_cast<std::uint32_t>(GetLastError()); // 0 here is no "no such store": it stays an unreadable read
        return out;
    }
    std::array<std::uint8_t, 20> hash = sha1; // the blob wants a writable pointer; the worker's own copy, no cast
    CRYPT_HASH_BLOB blob{static_cast<DWORD>(hash.size()), hash.data()};
    SetLastError(0);
    store.current = CertFindCertificateInStore(store.handle, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                                               CERT_FIND_SHA1_HASH, &blob, nullptr);
    if (store.current == nullptr) {
        // The find's own error, kept apart from the open's: CRYPT_E_NOT_FOUND is "not in the store"; anything
        // else, none at all included, is a find that could not say (the caller reads it as unreadable).
        out.find_error = static_cast<std::uint32_t>(GetLastError());
        return out;
    }
    out.found = true;
    if (store.current->cbCertEncoded > kMaxCertObjectBytes)
        out.over_object_bound = true;
    else
        out.id = ::yuzu::shared::sha256_hex(std::string_view(reinterpret_cast<const char*>(store.current->pbCertEncoded),
                                                             store.current->cbCertEncoded));
    return out;
}

#else

CertStoreFind find_by_sha1_raw(CertStoreLocation, const std::string&, const std::array<std::uint8_t, 20>&) {
    CertStoreFind out;
    out.status = BoundedStatus::Completed;
    out.open_error = 120; // ERROR_CALL_NOT_IMPLEMENTED: no certificate stores on this OS
    return out;
}

CertStoreNames read_names_raw(CertStoreLocation) {
    CertStoreNames out;
    out.status = BoundedStatus::Completed;
    out.win_error = 120; // ERROR_CALL_NOT_IMPLEMENTED: no certificate stores on this OS
    return out;
}

CertStorePage read_page_raw(CertStoreLocation, const std::string&, const std::string&, std::size_t, std::size_t,
                            const std::string&, std::size_t) {
    CertStorePage out;
    out.status = BoundedStatus::Completed;
    out.win_error = 120;
    return out;
}

#endif

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

CertStoreNames read_cert_store_names(CertStoreLocation location, std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<CertStoreNames>(g_cert_names_slot, deadline, "cert_store_names",
                                                    [location] { return read_names_raw(location); });
}

CertStorePage read_cert_store_page(CertStoreLocation location, const std::string& store_name,
                                   const std::string& floor_id, std::size_t max_items, std::size_t max_bytes,
                                   const std::string& piece_id, std::size_t piece_offset,
                                   std::chrono::milliseconds deadline) {
    // The worker owns copies of the request: it can outlive this call.
    return bounded_run::run_bounded_read<CertStorePage>(
        g_cert_page_slot, deadline, "cert_store_page",
        [location, store = store_name, floor = floor_id, max_items, max_bytes, id = piece_id, piece_offset] {
            return read_page_raw(location, store, floor, max_items, max_bytes, id, piece_offset);
        });
}

CertStoreFind read_cert_store_item_by_sha1(CertStoreLocation location, const std::string& store_name,
                                           const std::array<std::uint8_t, 20>& sha1,
                                           std::chrono::milliseconds deadline) {
    if (!valid_cert_store_name(store_name)) { // host data reaches here: refused before any worker or open
        CertStoreFind refused;
        refused.status = BoundedStatus::Completed;
        refused.open_error = kStoreNameRefusedError;
        return refused;
    }
    return bounded_run::run_bounded_read<CertStoreFind>(
        g_cert_find_slot, deadline, "cert_store_find",
        [location, store = store_name, sha1] { return find_by_sha1_raw(location, store, sha1); });
}

CertStoreNames read_cert_store_names_for_test(std::chrono::milliseconds deadline,
                                              const std::function<CertStoreNames()>& reader) {
    return bounded_run::run_bounded_read<CertStoreNames>(g_cert_names_slot, deadline, "cert_store_names", reader);
}

CertStorePage read_cert_store_page_for_test(std::chrono::milliseconds deadline,
                                            const std::function<CertStorePage()>& reader) {
    return bounded_run::run_bounded_read<CertStorePage>(g_cert_page_slot, deadline, "cert_store_page", reader);
}

CertStoreFind read_cert_store_item_by_sha1_for_test(std::chrono::milliseconds deadline,
                                                    const std::function<CertStoreFind()>& reader) {
    return bounded_run::run_bounded_read<CertStoreFind>(g_cert_find_slot, deadline, "cert_store_find", reader);
}

} // namespace yuzu::agent::win
