#pragma once

/**
 * win_cert_store_read.hpp -- bounded reads of the Windows system certificate stores, for the
 * certificates plugin's `discover` and `protocols` actions (ADR-3010).
 *
 * WHY THIS LIVES IN AGENT-CORE
 * ----------------------------
 * CertEnumSystemStore and CertOpenStore on a system store have no deadline of their own: opening one
 * can reach a directory server or a stalled registry hive. Bounding the wait needs a detached worker,
 * whose code must not live in a plugin the agent can unload (bounded_single_flight.hpp, ADR-3008 D1).
 * Plugins call the three exported functions and never the driver.
 *
 * THREE READS, ONE SLOT EACH
 * --------------------------
 * `read_cert_store_names` lists the system store names of one location (slot g_cert_names_slot).
 * `read_cert_store_page` opens one store read-only and existing-only, and returns one page of its
 * certificates in identity order (slot g_cert_page_slot). `read_cert_store_item_by_sha1` opens one store
 * the same way and finds ONE certificate by its SHA-1 thumbprint, answering only its SHA-256 identity: no
 * encoded bytes leave agent-core (slot g_cert_find_slot; the protocols action resolves a binding's
 * thumbprint with it and never pages a store per binding). Each waits behind a healthy read inside its
 * own deadline, answers Abandoned after a deadline hit until the blocked worker returns, and takes no
 * slot on the shared bounded_call ceiling. The worker owns every handle; the caller gets copies.
 * Every field of a result but `status` is meaningful only when status == Completed.
 *
 * PAGING (the paged read, per ADR-3010 D8). The store is walked TWICE on the one open handle. Pass 1
 * computes each context's identity (the SHA-256 of its encoded bytes, 64 lowercase hex digits) and
 * offers it to yuzu::shared::fs_walk::PageSelector (name = identity, floor exclusive), which keeps the
 * `max_items` smallest identities above the floor in bounded memory. Pass 2 walks the handle again,
 * RECOMPUTES each context's identity and copies the encoded bytes and the properties of a context only
 * when its identity is in the selected set; it never copies by ordinal, so no bytes can be delivered
 * under another certificate's identity. `changed` is set when a selected identity was not met the same
 * number of times in pass 2, or the two passes counted different numbers of contexts: the store changed
 * between them, and the caller reads the page once more. The page always carries at least one item when
 * one exists above the floor, even when that item alone is over `max_bytes` (one window of a certificate and its
 * properties); a run of identical certificates longer than `max_items`, or one whose bytes no page holds,
 * is not split and gives an empty page with `more` set, which the caller reports as duplicate_run_over_page.
 *
 * WHAT A PAGE HOLDS (cert_page_budget.hpp, one rule for this reader and the keychain's). `max_bytes` is charged the window
 * of every certificate AND every property value the page copied (cert_item_bytes). Pass 1 selects the ids whose windows fit;
 * pass 2 charges the properties as it copies, in store order, and gives up the largest copied id (and every id above it,
 * which it then copies no more) whenever what it holds is over `max_bytes`, so the page ends at a run boundary and the
 * copies hold at most `max_bytes` (or the page's first item, when that alone is more) and one place beyond it, the item
 * whose copy found a run over. The page's first id is given up too when its run is several items that no page holds. A
 * property value is never cut to fit.
 *
 * PIECES. A certificate over kMaxCertObjectBytes and at most kMaxCertPiecedBytes is returned as ONE WINDOW of
 * kCertPieceBytes: `der` holds the window, `der_len` the whole object's length and `piece_offset` the window's
 * start. The caller names the window it wants with `piece_id` and `piece_offset`: the window at `piece_offset` is
 * copied only for a context whose RECOMPUTED identity is `piece_id`, and the window at offset 0 for any other
 * (a store that changed since the caller read the previous piece answers from the start in the same call, never
 * with bytes of one object under the offset of another). A larger certificate is an item with its `id` and
 * `der_len` and no bytes.
 *
 * PROPERTIES. Ids come from CertEnumCertificateContextProperties. `cert_prop_readable` refuses, by id,
 * every property that yields or transfers a key handle or carries smart-card data; every other id is
 * sized first and copied raw when at most kMaxCertPropBytes (64 KiB). A larger one (a long property) is copied
 * raw too while the long properties of the certificate hold at most kMaxCertPiecedPropBytes (4 MiB) in total
 * (`cert_prop_copied`); past that it is returned with its real length and no value. CERT_KEY_PROV_INFO_PROP_ID is never copied raw (it holds pointers): it is
 * read once and flattened to the provider, container, type and key spec, and its presence is the key
 * association. No key API is ever called.
 */

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <fs_walk.hpp> // PageSelector (agents/shared)
#include <sha256.hpp>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/agent/cert_page_budget.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent::win {

/// Where a system store lives. The names are the canonical store id's first part.
enum class CertStoreLocation {
    LocalMachine,
    LocalMachineGroupPolicy,
    LocalMachineEnterprise,
    Services,
    Users,
    CurrentUser,
    CurrentUserGroupPolicy,
    CurrentService,
};

inline constexpr std::chrono::milliseconds kCertStoreNamesDeadline{5000};
inline constexpr std::chrono::milliseconds kCertStorePageDeadline{15000};
inline constexpr std::chrono::milliseconds kCertStoreFindDeadline{5000};
inline constexpr std::size_t kMaxCertStoreNames = 1024;
inline constexpr std::size_t kMaxCertProps = 64;
inline constexpr std::size_t kMaxCertPropBytes = 64u * 1024;
/// The most the long properties (each over kMaxCertPropBytes) of one certificate hold in total: the row layer's
/// kMaxPiecedPropBytes, pinned by certificates_win_blob.hpp.
inline constexpr std::size_t kMaxCertPiecedPropBytes = 4u * 1024 * 1024;
inline constexpr std::size_t kMaxCertObjectBytes = 4u * 1024 * 1024;
/// The most one certificate delivered in pieces is, and the bytes of one piece (85 rows of 48 KiB): the row layer's
/// kMaxPiecedObjectBytes and kPieceBytes, pinned by certificates_win_blob.hpp.
inline constexpr std::size_t kMaxCertPiecedBytes = 16u * 1024 * 1024;
inline constexpr std::size_t kCertPieceBytes = 85u * 48 * 1024;

/// The bytes of an object of `size` that one item carries, and where they start: the whole object up to
/// kMaxCertObjectBytes; over it and up to kMaxCertPiecedBytes the piece of kCertPieceBytes at `asked`, or at 0 when
/// `asked` is not the start of a piece inside the object; none past kMaxCertPiecedBytes. Pure.
struct CertWindow {
    std::size_t offset = 0;
    std::size_t length = 0;
};
[[nodiscard]] constexpr CertWindow cert_window(std::size_t size, std::size_t asked) noexcept {
    if (size <= kMaxCertObjectBytes)
        return {0, size};
    if (size > kMaxCertPiecedBytes)
        return {0, 0};
    const std::size_t at = asked < size && asked % kCertPieceBytes == 0 ? asked : 0;
    return {at, (std::min)(kCertPieceBytes, size - at)};
}

/// Whether a property of `cb` bytes is copied, when the long properties already copied hold `long_kept` bytes: one of at
/// most kMaxCertPropBytes always; a longer one while it fits kMaxCertPiecedPropBytes with them. The row layer's prop_fit
/// states the same rule, pinned by certificates_win_blob.hpp. Pure.
[[nodiscard]] constexpr bool cert_prop_copied(std::uint64_t cb, std::uint64_t long_kept) noexcept {
    return cb <= kMaxCertPropBytes || (long_kept <= kMaxCertPiecedPropBytes && cb <= kMaxCertPiecedPropBytes - long_kept);
}

[[nodiscard]] constexpr const char* cert_store_location_name(CertStoreLocation l) noexcept {
    switch (l) {
    case CertStoreLocation::LocalMachine: return "LocalMachine";
    case CertStoreLocation::LocalMachineGroupPolicy: return "LocalMachineGroupPolicy";
    case CertStoreLocation::LocalMachineEnterprise: return "LocalMachineEnterprise";
    case CertStoreLocation::Services: return "Services";
    case CertStoreLocation::Users: return "Users";
    case CertStoreLocation::CurrentUser: return "CurrentUser";
    case CertStoreLocation::CurrentUserGroupPolicy: return "CurrentUserGroupPolicy";
    case CertStoreLocation::CurrentService: return "CurrentService";
    }
    return "LocalMachine";
}

/// A system store name, split: the Users and Services locations name a store `<SID or service>\<store>`.
struct CertStoreName {
    std::string principal; ///< the SID or the service name; empty for the other locations
    std::string store;     ///< the store name
};

[[nodiscard]] inline CertStoreName split_cert_store_name(CertStoreLocation l, const std::string& name) {
    if (l != CertStoreLocation::Users && l != CertStoreLocation::Services)
        return {{}, name};
    const std::size_t bs = name.find('\\');
    if (bs == std::string::npos)
        return {{}, name};
    return {name.substr(0, bs), name.substr(bs + 1)};
}

// ---- property ids (the Windows SDK symbol of each is named; win_cert_store_read.cpp asserts it) ----

namespace prop_id {
inline constexpr std::uint32_t kKeyProvHandle = 1;                  // CERT_KEY_PROV_HANDLE_PROP_ID
inline constexpr std::uint32_t kKeyProvInfo = 2;                    // CERT_KEY_PROV_INFO_PROP_ID
inline constexpr std::uint32_t kKeyContext = 5;                     // CERT_KEY_CONTEXT_PROP_ID
inline constexpr std::uint32_t kKeySpec = 6;                        // CERT_KEY_SPEC_PROP_ID
inline constexpr std::uint32_t kSmartCardData = 16;                 // CERT_SMART_CARD_DATA_PROP_ID
inline constexpr std::uint32_t kFortezzaData = 18;                  // CERT_FORTEZZA_DATA_PROP_ID
inline constexpr std::uint32_t kSmartCardRootInfo = 76;             // CERT_SMART_CARD_ROOT_INFO_PROP_ID
inline constexpr std::uint32_t kNcryptKeyHandle = 78;               // CERT_NCRYPT_KEY_HANDLE_PROP_ID
inline constexpr std::uint32_t kHcryptProvOrNcryptKeyHandle = 79;   // CERT_HCRYPTPROV_OR_NCRYPT_KEY_HANDLE_PROP_ID
inline constexpr std::uint32_t kScardPinId = 90;                    // CERT_SCARD_PIN_ID_PROP_ID
inline constexpr std::uint32_t kScardPinInfo = 91;                  // CERT_SCARD_PIN_INFO_PROP_ID
inline constexpr std::uint32_t kNcryptKeyHandleTransfer = 99;       // CERT_NCRYPT_KEY_HANDLE_TRANSFER_PROP_ID
inline constexpr std::uint32_t kHcryptProvTransfer = 100;           // CERT_HCRYPTPROV_TRANSFER_PROP_ID
} // namespace prop_id

/// The refusal table: every id that yields or transfers a key handle, or carries smart-card data.
inline constexpr std::uint32_t kRefusedCertPropIds[] = {
    prop_id::kKeyProvHandle,           prop_id::kKeyContext,   prop_id::kKeySpec,
    prop_id::kSmartCardData,           prop_id::kFortezzaData, prop_id::kSmartCardRootInfo,
    prop_id::kNcryptKeyHandle,         prop_id::kHcryptProvOrNcryptKeyHandle,
    prop_id::kScardPinId,              prop_id::kScardPinInfo, prop_id::kNcryptKeyHandleTransfer,
    prop_id::kHcryptProvTransfer,
};

/// false for an id on the refusal table. Pure: the worker asks it before it sizes or copies anything.
[[nodiscard]] constexpr bool cert_prop_readable(std::uint32_t id) noexcept {
    for (const std::uint32_t refused : kRefusedCertPropIds)
        if (id == refused)
            return false;
    return true;
}

/// The UTF-16 string that a CRYPT_KEY_PROV_INFO pointer names inside the property buffer `buf`, whose first
/// byte is at address `base`. Empty unless the pointer lies inside the buffer at an even offset and a NUL ends
/// the string before the buffer does. The property is read from a store a user can write (an imported blob,
/// a profile's store), so the pointers are data and nothing in the SDK promises the strings are terminated:
/// an unbounded read from one would run past the buffer. Pure, so it is tested on every OS.
[[nodiscard]] inline std::u16string key_prov_string(std::span<const std::uint8_t> buf, std::uintptr_t base,
                                                    std::uintptr_t ptr) {
    if (ptr < base || ptr - base >= buf.size() || (ptr - base) % 2 != 0)
        return {};
    std::u16string out;
    for (std::size_t at = static_cast<std::size_t>(ptr - base); at + 1 < buf.size(); at += 2) {
        const char16_t c = static_cast<char16_t>(buf[at] | (buf[at + 1] << 8)); // little-endian: the only Windows
        if (c == 0)
            return out;
        out.push_back(c);
    }
    return {}; // no terminator inside the buffer: the field is left empty, never read past the end
}

// ---- results ----

struct CertStoreNames {
    BoundedStatus status = BoundedStatus::Rejected;
    std::uint32_t win_error = 0; ///< a failed enumeration; 120 off Windows
    bool truncated = false;      ///< the list stopped at kMaxCertStoreNames
    std::vector<std::string> names; ///< UTF-8, in the order the system gave them
};

struct CertStoreProp {
    std::uint32_t id = 0;
    std::uint32_t real_len = 0;       ///< the property's real length
    bool over_bound = false;          ///< cert_prop_copied refused it: `bytes` is empty, real_len is its length
    std::vector<std::uint8_t> bytes;
};

struct CertStoreItem {
    std::string id; ///< SHA-256 of the encoded bytes, 64 lowercase hex digits
    std::vector<std::uint8_t> der;     ///< the encoded bytes, or the window of them at piece_offset; empty when over_object_bound
    std::uint64_t der_len = 0;         ///< the whole encoding's length
    std::uint64_t piece_offset = 0;    ///< where `der` starts in the encoding: 0, or the start of a piece of an object over kMaxCertObjectBytes
    bool over_object_bound = false;    ///< der_len is over kMaxCertPiecedBytes: not copied
    std::uint32_t dup_index = 0;       ///< the index of this context among those with the same id, in enumeration order
    std::vector<CertStoreProp> props;  ///< every readable property but the key provider information
    bool props_cut = false;            ///< more than kMaxCertProps properties: the rest are not read
    bool key_prov_info_present = false;
    std::string key_provider;          ///< flattened CERT_KEY_PROV_INFO_PROP_ID: provider name, container name, type, spec
    std::string key_container;
    std::optional<std::uint32_t> key_type;
    std::optional<std::uint32_t> key_spec;
};

/// The bytes an item charges its page: its window and every property value it copied (cert_page_budget.hpp). Pure.
[[nodiscard]] inline std::uint64_t cert_item_bytes(const CertStoreItem& item) noexcept {
    std::uint64_t n = item.der.size() + item.key_provider.size() + item.key_container.size();
    for (const CertStoreProp& p : item.props)
        n += p.bytes.size();
    return n;
}

struct CertStorePage {
    BoundedStatus status = BoundedStatus::Rejected;
    std::uint32_t win_error = 0; ///< the store could not be opened, or enumeration failed; 120 off Windows
    bool more = false;           ///< certificates remain above this page
    bool changed = false;        ///< the store changed between the two passes
    std::vector<CertStoreItem> items; ///< in id order, a run of identical ids in dup_index order
};

/// The error numbers a find answers with, named so the worker, the resolver and the tests spell one value.
inline constexpr std::uint32_t kStoreAbsentError = 2;        ///< ERROR_FILE_NOT_FOUND from CertOpenStore: no such store
inline constexpr std::uint32_t kStoreNameRefusedError = 123; ///< ERROR_INVALID_NAME: a name refused before any open
inline constexpr std::uint32_t kCryptENotFound = 0x80092004; ///< CRYPT_E_NOT_FOUND from the find: not in the store

/// The answer of a find by thumbprint. Every field but `status` is meaningful only when status == Completed.
/// The OPEN and the FIND each carry their own last error, so a failed find is never read as an absent store or an
/// absent certificate: the thumbprint is not in the store only when the open succeeded and the find answered
/// kCryptENotFound (or the open answered kStoreAbsentError, no such store); any other error, a find that
/// answered nothing and no error at all included, is a read that could not find out.
struct CertStoreFind {
    BoundedStatus status = BoundedStatus::Rejected;
    std::uint32_t open_error = 0;  ///< CertOpenStore failed: its last error (kStoreAbsentError, kStoreNameRefusedError, 120 off Windows)
    std::uint32_t find_error = 0;  ///< the open succeeded and the find returned no context: its last error (kCryptENotFound: not in the store)
    bool found = false;
    std::string id;                  ///< SHA-256 of the encoded bytes, 64 lowercase hex digits; empty unless found and not over the bound
    bool over_object_bound = false;  ///< found, but the encoding is over kMaxCertObjectBytes: no id
};

/// True for a name this agent will hand to CertOpenStore as the system store to find in. A deny rule: any valid UTF-8 name
/// of 1 to 255 UTF-16 code units (the length of a registry key name, which a system store name is) is a store name, except
/// one that would aim a SYSTEM-context open at something no configuration of a local store names: a name with a `\`
/// (the one separator the open honours, so no `\\host\store` computer prefix and no path), a control byte (below 0x20 or
/// DEL, NUL included), a byte sequence that is not UTF-8 (an overlong form, a surrogate, a value past U+10FFFF, a cut
/// sequence) and a name made only of dots (`.`, `..`). Letters of any script, spaces, parentheses, `&`, `+`, `#`, `/` and
/// `:` are admitted: the store API itself refuses a name it has no store for, and a name no real store holds is a store
/// that is absent. The name of a binding comes from host data (the HTTP.sys SslCertStoreName value, an IIS store name), so
/// this is the trust-boundary check for every caller of read_cert_store_item_by_sha1, made in that function before the
/// worker starts. Pure.
[[nodiscard]] constexpr bool valid_cert_store_name(std::string_view name) noexcept {
    std::size_t units = 0;
    bool dots = true; // every character so far is a dot
    for (std::size_t i = 0; i < name.size();) {
        const auto lead = static_cast<unsigned char>(name[i]);
        std::size_t len = 1;
        char32_t cp = lead;
        if (lead >= 0x80) {
            if (lead >= 0xC2 && lead <= 0xDF) {
                len = 2;
                cp = lead & 0x1Fu;
            } else if (lead >= 0xE0 && lead <= 0xEF) {
                len = 3;
                cp = lead & 0x0Fu;
            } else if (lead >= 0xF0 && lead <= 0xF4) {
                len = 4;
                cp = lead & 0x07u;
            } else {
                return false; // a continuation byte alone, 0xC0, 0xC1 or 0xF5 and above
            }
            if (name.size() - i < len)
                return false;
            for (std::size_t k = 1; k < len; ++k) {
                const auto next = static_cast<unsigned char>(name[i + k]);
                if ((next & 0xC0u) != 0x80u)
                    return false;
                cp = (cp << 6) | (next & 0x3Fu);
            }
            const bool overlong = (len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000);
            if (overlong || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
                return false;
        }
        if (cp < 0x20 || cp == 0x7F || cp == U'\\')
            return false;
        dots = dots && cp == U'.';
        units += cp >= 0x10000 ? 2 : 1;
        if (units > 255)
            return false;
        i += len;
    }
    return units != 0 && !dots;
}

/// The names of the system stores of `location`, in ONE bounded call. Off Windows: Completed with
/// win_error 120 (ERROR_CALL_NOT_IMPLEMENTED).
YUZU_EXPORT CertStoreNames read_cert_store_names(CertStoreLocation location, std::chrono::milliseconds deadline);

/// One page of the store `store_name` of `location`, opened read-only and existing-only, whose ids are
/// above `floor_id` (empty: from the start), at most `max_items` items and, past the first, about
/// `max_bytes` of certificate bytes. `max_items` of 0 reads one. `piece_id` and `piece_offset` name the window
/// of a certificate over kMaxCertObjectBytes that the caller goes on from (empty and 0: none; see PIECES). In ONE
/// bounded call.
YUZU_EXPORT CertStorePage read_cert_store_page(CertStoreLocation location, const std::string& store_name,
                                               const std::string& floor_id, std::size_t max_items,
                                               std::size_t max_bytes, const std::string& piece_id,
                                               std::size_t piece_offset, std::chrono::milliseconds deadline);

/// The certificate of `store_name` in `location` (opened read-only and existing-only) whose SHA-1 thumbprint
/// is `sha1`, in ONE bounded call. A `store_name` that is not valid_cert_store_name answers Completed with
/// open_error kStoreNameRefusedError at once, on every OS, before any worker starts. Off Windows: Completed with
/// open_error 120.
YUZU_EXPORT CertStoreFind read_cert_store_item_by_sha1(CertStoreLocation location, const std::string& store_name,
                                                       const std::array<std::uint8_t, 20>& sha1,
                                                       std::chrono::milliseconds deadline);

/// Test seams: same driver and process-wide slots, injected reader. The reader must own everything it
/// touches. No default arguments (see keychain_read.hpp).
YUZU_EXPORT CertStoreNames read_cert_store_names_for_test(std::chrono::milliseconds deadline,
                                                          const std::function<CertStoreNames()>& reader);
YUZU_EXPORT CertStorePage read_cert_store_page_for_test(std::chrono::milliseconds deadline,
                                                        const std::function<CertStorePage()>& reader);
YUZU_EXPORT CertStoreFind read_cert_store_item_by_sha1_for_test(std::chrono::milliseconds deadline,
                                                                const std::function<CertStoreFind()>& reader);

// ---- the two-pass paging, over an injected store walk ----

/// What the paging needs of an open store: the same handle walked again and again. The Windows leg wraps
/// CertEnumCertificatesInStore; a test wraps a vector.
struct CertStoreOps {
    std::uint32_t open_error = 0; ///< non-zero: the store could not be opened (the page carries it)
    /// The next context's encoded bytes, or nothing at the end of a pass. The span is valid until the
    /// next call.
    std::function<std::optional<std::span<const std::uint8_t>>()> next;
    /// Starts another pass over the same handle.
    std::function<void()> rewind;
    /// Fills the properties of the context `next` last returned.
    std::function<void(CertStoreItem&)> read_props;
};

namespace detail {

/// The two passes. See the banner. Pure apart from the calls on `ops`.
[[nodiscard]] inline CertStorePage page_cert_store(CertStoreOps& ops, const std::string& floor_id,
                                                   std::size_t max_items, std::size_t max_bytes,
                                                   const std::string& piece_id, std::size_t piece_offset) {
    namespace fw = ::yuzu::shared::fs_walk;
    CertStorePage page;
    page.status = BoundedStatus::Completed;
    if (ops.open_error != 0) {
        page.win_error = ops.open_error;
        return page;
    }
    if (max_items == 0)
        max_items = 1;

    // pass 1: every context's identity into the bounded selector
    fw::PageSelector selector(fw::ListFloor{floor_id, false}, max_items);
    std::size_t counted = 0;
    while (const auto der = ops.next()) {
        fw::DirEntry e;
        e.name = ::yuzu::shared::sha256_hex(
            std::string_view(reinterpret_cast<const char*>(der->data()), der->size()));
        e.type = fw::DirEntry::Type::file;
        e.file_id = der->size();
        e.leg_hint = counted;
        selector.add(std::move(e));
        ++counted;
    }
    fw::ListResult listing = selector.finish();
    page.more = listing.truncated;

    // the bytes cap: keep whole runs of equal ids by the one page rule (cert_page_budget.hpp). A run is counted here by the bytes
    // its items carry as windows (a window of an object over kMaxCertObjectBytes, none of one over kMaxCertPiecedBytes); pass 2
    // adds the properties. A run of several that the page cannot hold is held by no page, whatever its place: an empty page
    // with `more` set.
    std::map<std::string, std::uint32_t> expected; // id -> how many contexts carry it
    PageHold planned;
    for (std::size_t i = 0; i < listing.entries.size();) {
        std::size_t j = i, run_bytes = 0;
        const std::size_t window_asked = listing.entries[i].name == piece_id ? piece_offset : 0;
        while (j < listing.entries.size() && listing.entries[j].name == listing.entries[i].name) {
            run_bytes += cert_window(static_cast<std::size_t>(listing.entries[j].file_id), window_asked).length;
            ++j;
        }
        if (!page_run_held(planned, j - i, run_bytes, max_bytes)) {
            page.more = true;
            break;
        }
        planned.items += j - i;
        planned.bytes += run_bytes;
        expected[listing.entries[i].name] = static_cast<std::uint32_t>(j - i);
        i = j;
    }

    // pass 2: the same handle again; copy by recomputed identity only, never by ordinal. The copies are kept by id, a run of
    // one id together, and charged their windows and their properties. The page is the runs from the smallest id that the
    // rule holds, so when what is held is over `max_bytes` the largest id held cannot be in the page: it is given up, with
    // everything above it, and nothing of those ids is copied from then on. The page's first id is kept whatever it weighs only
    // while its run is one item (the rule holds a page for that item); met again, it is a run of several and is given up the
    // same way, so the copies hold at most `max_bytes` (or that first item when it alone is more) and one place beyond it, the
    // item whose copy found a run over.
    ops.rewind();
    struct Run {
        std::vector<CertStoreItem> items;
        std::uint64_t bytes = 0;
    };
    std::map<std::string, Run> runs;
    std::map<std::string, std::uint32_t> seen;
    std::uint64_t copied = 0;
    std::optional<std::string> cut; // the first id the page does not reach
    std::size_t counted_again = 0;
    bool surplus = false;
    while (const auto der = ops.next()) {
        ++counted_again;
        const std::string id = ::yuzu::shared::sha256_hex(
            std::string_view(reinterpret_cast<const char*>(der->data()), der->size()));
        if (cut && id >= *cut)
            continue;
        const auto want = expected.find(id);
        if (want == expected.end())
            continue;
        if (seen[id] >= want->second) { // more copies than pass 1 counted: never copied, so the page stays bounded
            surplus = true;
            continue;
        }
        CertStoreItem item;
        item.id = id;
        item.dup_index = seen[id]++;
        item.der_len = der->size();
        const CertWindow window = cert_window(der->size(), id == piece_id ? piece_offset : 0);
        item.piece_offset = window.offset;
        if (der->size() > kMaxCertPiecedBytes)
            item.over_object_bound = true;
        else
            item.der.assign(der->begin() + static_cast<std::ptrdiff_t>(window.offset),
                            der->begin() + static_cast<std::ptrdiff_t>(window.offset + window.length));
        ops.read_props(item);
        const std::uint64_t cost = cert_item_bytes(item);
        Run& run = runs[id];
        run.bytes += cost;
        copied += cost;
        run.items.push_back(std::move(item));
        while (copied > max_bytes && !runs.empty()) {
            const auto last = std::prev(runs.end());
            if (last->first == expected.begin()->first &&
                page_run_held(PageHold{}, last->second.items.size(), last->second.bytes, max_bytes))
                break; // the page's first run of one item: held whatever it weighs
            copied -= last->second.bytes;
            cut = last->first;
            runs.erase(last);
            page.more = true;
        }
    }
    page.changed = counted_again != counted || surplus;
    for (const auto& [id, want] : expected) {
        if (cut && id >= *cut)
            break; // the ids from the cut on are not this page's, whatever they gave
        if (seen[id] != want)
            page.changed = true;
    }
    PageHold held;
    for (auto& [id, run] : runs) { // id order, a run of identical ids in dup_index order: the order they were copied in
        if (!page_run_held(held, run.items.size(), run.bytes, max_bytes)) {
            page.more = true;
            break;
        }
        held.items += run.items.size();
        held.bytes += run.bytes;
        for (CertStoreItem& item : run.items)
            page.items.push_back(std::move(item));
    }
    return page;
}

} // namespace detail

} // namespace yuzu::agent::win
