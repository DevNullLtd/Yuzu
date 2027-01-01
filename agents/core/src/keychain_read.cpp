// keychain_read.cpp -- bounded, raw SecItem keychain read (#3246, #2318a).
// See keychain_read.hpp for why this lives in agent-core rather than in the
// plugin that consumes it (detached-thread lifetime vs plugin dlclose()).

#include <yuzu/agent/keychain_read.hpp>

#include <bounded_wait.hpp> // yuzu::shared::bounded_call_ex (agents/shared)

#include "bounded_run.hpp" // the single-flight shell the discover reads below use (portable)

#include <spdlog/spdlog.h>

#include <cstddef>
#include <optional>
#include <span>
#include <string>

#if defined(__APPLE__) && defined(YUZU_HAVE_SECURITY_FRAMEWORK)
#include <sha256.hpp>

#include <set>

#include <Security/Security.h> // SecKeychainOpen/SecItemCopyMatching

#include <yuzu/agent/scoped_cfref.hpp>
#endif

namespace yuzu::agent {

#if defined(__APPLE__) && defined(YUZU_HAVE_SECURITY_FRAMEWORK)

static_assert(kKeychainReadPermBit == kSecReadPermStatus);

/// kSecMatchLimit as a number, `cap + 1`: a list longer than `cap` is seen to be cut, and the OS never builds an array
/// of a whole keychain. False: the number could not be made.
static bool set_match_limit(CFMutableDictionaryRef query, std::size_t cap) {
    const long long limit = static_cast<long long>(cap) + 1;
    ScopedCFRef<CFNumberRef> number(CFNumberCreate(nullptr, kCFNumberLongLongType, &limit));
    if (!number)
        return false;
    CFDictionarySetValue(query, kSecMatchLimit, number.get()); // the dictionary holds its own reference
    return true;
}

/**
 * test_keychain_read.cpp's injected-read seam cannot exercise this function
 * directly (it needs a real keychain), so the mechanism's equivalence to the
 * `security find-certificate -a -p` subprocess it replaces was established
 * empirically instead, and the check is REPRODUCIBLE rather than anecdotal:
 * enumerate each keychain through this query and compare the resulting
 * uppercase SHA-1 thumbprint SET to the set obtained by piping
 * `security find-certificate -a -p <keychain>` through
 * `openssl x509 -noout -fingerprint -sha1` per PEM block. Measured
 * 2026-08-17 on macOS 26.5.2 arm64 (certificates_plugin.cpp:783-789, prior to
 * the move): System.keychain 3/3 and SystemRootCertificates.keychain 158/158
 * thumbprints, both sets IDENTICAL. Re-run that comparison, not a re-read of
 * this comment, when changing the query below.
 *
 * SecKeychainOpen/SecItemCopyMatching are synchronous CoreFoundation/Security
 * calls with no deadline or cancellation primitive of their own; the timeout
 * is enforced by detail::bounded_keychain_call (keychain_read.hpp) waiting on
 * a detached thread, never by this function itself.
 *
 * Every CoreFoundation object here is ScopedCFRef-owned (scoped_cfref.hpp) --
 * that header's reset()/same-identity contract governs everything below.
 * Every value handed to a ScopedCFRef below is a fresh Create/Copy-rule +1
 * reference; `CFArrayGetValueAtIndex` results are borrowed (Get-rule)
 * references owned by the array and are never ScopedCFRef-wrapped
 * themselves, only passed to SecCertificateCopyData (which DOES return an
 * owned +1 CFDataRef, and IS wrapped).
 *
 * SecKeychainOpen is deprecated (macOS 10.10+) but remains the API this
 * seam is built against and is fully functional on every supported host;
 * the pragma below silences just that one, already-triaged warning.
 */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
KeychainReadResult secitem_keychain_read(const std::string& keychain_path) {
    KeychainReadResult out;
    out.status = KeychainReadStatus::OpenFailed;

    SecKeychainRef raw_keychain = nullptr;
    OSStatus open_status = SecKeychainOpen(keychain_path.c_str(), &raw_keychain);
    if (open_status != errSecSuccess || !raw_keychain) {
        out.detail = "SecKeychainOpen failed (" + std::to_string(open_status) + ")";
        return out;
    }
    ScopedCFRef<SecKeychainRef> keychain(raw_keychain);

    // SecKeychainOpen DOES NOT VALIDATE THE PATH -- it returns errSecSuccess
    // and a live SecKeychainRef for a path that does not exist, and for a
    // file that is not a keychain at all. SecItemCopyMatching over such a
    // reference then returns errSecItemNotFound, which is indistinguishable
    // from a genuinely empty keychain -- so without this check a missing,
    // deleted or corrupt System.keychain would be reported as "read fine,
    // zero certificates" rather than as a read failure, silently dropping
    // the entire trust store from a certificate inventory.
    //
    // SecKeychainGetStatus is the cheap discriminator (measured on macOS
    // 26.5.2, arm64): errSecSuccess for a real keychain,
    // errSecNoSuchKeychain (-25294) for a non-existent path,
    // errSecInvalidKeychain (-25295) for an existing non-keychain file.
    SecKeychainStatus keychain_status = 0;
    OSStatus status_rc = SecKeychainGetStatus(keychain.get(), &keychain_status);
    if (status_rc != errSecSuccess) {
        out.detail = "SecKeychainGetStatus failed (" + std::to_string(status_rc) + ")";
        return out;
    }
    bool readable = keychain_status_readable(static_cast<std::uint32_t>(keychain_status));

    const void* keychain_values[] = {keychain.get()};
    ScopedCFRef<CFArrayRef> search_list(
        CFArrayCreate(nullptr, keychain_values, 1, &kCFTypeArrayCallBacks));
    if (!search_list) {
        out.detail = "CFArrayCreate failed";
        return out;
    }

    ScopedCFRef<CFMutableDictionaryRef> query(CFDictionaryCreateMutable(
        nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    if (!query) {
        out.detail = "CFDictionaryCreateMutable failed";
        return out;
    }
    CFDictionarySetValue(query.get(), kSecClass, kSecClassCertificate);
    CFDictionarySetValue(query.get(), kSecMatchSearchList, search_list.get());
    if (!set_match_limit(query.get(), kMaxKeychainReadCerts)) {
        out.detail = "CFNumberCreate failed";
        return out;
    }
    CFDictionarySetValue(query.get(), kSecReturnRef, kCFBooleanTrue);

    CFTypeRef raw_result = nullptr;
    OSStatus status = SecItemCopyMatching(query.get(), &raw_result);
    if (status == errSecItemNotFound) {
        // #2318a: an empty query is ambiguous on its own -- the keychain's
        // own readable-permission bit is what disambiguates a genuinely
        // empty, readable keychain from one this process cannot read.
        out.status = classify_empty_query(readable);
        return out;
    }
    if (status != errSecSuccess || !raw_result) {
        out.detail = "SecItemCopyMatching failed (" + std::to_string(status) + ")";
        return out;
    }
    ScopedCFRef<CFTypeRef> result(raw_result);

    // A numeric kSecMatchLimit above one documents a CFArrayRef result; defensively also
    // accept a bare (non-array) single-item result, in case a future SDK's
    // behaviour for a one-item match ever differs from what this header was
    // verified against.
    std::vector<CFTypeRef> items;
    if (CFGetTypeID(result.get()) == CFArrayGetTypeID()) {
        auto array = static_cast<CFArrayRef>(const_cast<void*>(result.get()));
        CFIndex count = CFArrayGetCount(array);
        for (CFIndex i = 0; i < count; ++i)
            items.push_back(CFArrayGetValueAtIndex(array, i));
    } else {
        items.push_back(result.get());
    }

    std::size_t converted = 0;
    std::size_t attempted = 0;
    for (CFTypeRef item : items) {
        if (attempted >= kMaxKeychainReadCerts)
            break;
        ++attempted;
        auto cert_ref = static_cast<SecCertificateRef>(const_cast<void*>(item));
        ScopedCFRef<CFDataRef> der(SecCertificateCopyData(cert_ref));
        if (!der)
            continue; // conversion failure -- result is no longer exhaustive
        const auto* bytes = CFDataGetBytePtr(der.get());
        auto len = CFDataGetLength(der.get());
        if (!bytes || len <= 0)
            continue;
        out.certs_der.emplace_back(bytes, bytes + static_cast<std::size_t>(len));
        ++converted;
    }
    out.status = fold_read_cap(items.size(), converted, kMaxKeychainReadCerts);
    return out;
}
#pragma clang diagnostic pop

// SecKeychainGetStatus bits measured on macOS 26.6.2 (arm64), unprivileged
// user session (not root -- production runs as the root LaunchDaemon, but
// SecKeychainGetStatus reads the keychain's own ACL/lock state, not the
// caller's identity, so the bits are session-relative rather than
// privilege-relative and this measurement is representative):
//   System.keychain              -> rc=0  bits=0x2 (readable=yes writable=no)
//   SystemRootCertificates.keychain -> rc=0 bits=0x2 (readable=yes writable=no)
//   login.keychain-db (own)      -> rc=0  bits=0x7 (readable=yes writable=yes)
//   fresh empty keychain, unlocked (`security create-keychain`) -> rc=0 bits=0x7
//   fresh empty keychain, LOCKED                                -> rc=0 bits=0x2
//     (readable bit STAYS SET while locked -- kSecReadPermStatus tracks the
//     keychain's ACL, not its current unlock state)
//   a copy of System.keychain, chmod 000 -> SecKeychainOpen still succeeds
//     (it does not validate the path, see above), but SecKeychainGetStatus
//     itself FAILS: rc=-61, bits=0x0 -- this is the OpenFailed branch, not
//     the readable-bit fold; a file-permission failure and a locked-but-
//     accessible keychain are distinguishable failure MODES, not points on
//     the same bit.
//
// The #2318a question this exists to answer -- "can a LOCKED keychain be
// misread as a genuinely EMPTY one" -- was tested directly through
// read_keychain_bounded (not just the raw bits) against a real locked
// keychain: a freshly-created, then-locked, EMPTY keychain reads back
// {Completed, certs=0} (correctly empty), and the SAME keychain populated
// with one self-signed certificate BEFORE locking reads back
// {Completed, certs=1} even while locked. Both results are correct, and for
// the same underlying reason: SecItemCopyMatching(kSecClassCertificate, ...)
// does not require the keychain to be unlocked, because a certificate is
// public, non-secret material (unlike a generic/internet password or a
// private key, which DO require an unlock) -- so lock state genuinely
// cannot hide a certificate from this specific query shape. The original
// #2318 "locked keychain read as absent" defect lived in a different code
// path (the `security find-certificate` CLI wrapper around the login
// keychain, since retired by #3406's argv-ization plus this seam's own
// console-owner recheck, B3) and does not reproduce here, empirically, on
// the class of item this seam reads.

#else // !(defined(__APPLE__) && defined(YUZU_HAVE_SECURITY_FRAMEWORK))

KeychainReadResult secitem_keychain_read(const std::string&) {
    // No Security framework on this build. The only consumer is macOS-only;
    // this exists so the TU compiles in the shared agent-core build.
    KeychainReadResult out;
    out.status = KeychainReadStatus::OpenFailed;
    out.detail = "Security framework unavailable in this build";
    return out;
}

#endif

// ---- the reads of the certificates plugin's discover action (ADR-3010) ----------------------------------
// One exported function each, on detail::bounded_single_flight through bounded_run::run_bounded_read, with its
// own never-destroyed slot: a hung read pins one worker of its own kind and never takes a slot of another
// read or of the shared bounded_call ceiling.

namespace {

SingleFlightSlot& g_keychain_page_slot = bounded_run::new_slot();
SingleFlightSlot& g_keychain_list_slot = bounded_run::new_slot();
SingleFlightSlot& g_trust_settings_slot = bounded_run::new_slot();

#if defined(__APPLE__) && defined(YUZU_HAVE_SECURITY_FRAMEWORK)

[[nodiscard]] std::string sha256_of(const unsigned char* data, std::size_t len) {
    return yuzu::shared::sha256_hex(std::string_view(reinterpret_cast<const char*>(data), len));
}

/// The text of a CFString, whole, or over the field bound (refused whole, never cut inside a character, with its UTF-8
/// length). The length is asked of CoreFoundation with no buffer, so the size a hostile string asks for is never built.
[[nodiscard]] detail::FieldText cfstring_text(CFTypeRef value) {
    detail::FieldText out;
    if (value == nullptr || CFGetTypeID(value) != CFStringGetTypeID())
        return out;
    const auto str = static_cast<CFStringRef>(value);
    const CFIndex length = CFStringGetLength(str);
    if (length <= 0)
        return out;
    CFIndex octets = 0;
    if (CFStringGetBytes(str, CFRangeMake(0, length), kCFStringEncodingUTF8, 0, false, nullptr, 0, &octets) != length)
        return out; // not every character has a UTF-8 form: no text
    out.length = static_cast<std::uint64_t>(octets);
    if (!detail::fits_field_bound(out.length)) {
        out.state = detail::FieldText::State::over_bound;
        return out;
    }
    out.text.resize(static_cast<std::size_t>(octets));
    CFIndex used = 0;
    if (CFStringGetBytes(str, CFRangeMake(0, length), kCFStringEncodingUTF8, 0, false,
                         reinterpret_cast<UInt8*>(out.text.data()), octets, &used) != length || used != octets) {
        out.text.clear();
        out.length = 0;
        return out;
    }
    out.state = detail::FieldText::State::whole;
    return out;
}

[[nodiscard]] std::optional<std::int64_t> cfdate_epoch(CFTypeRef value) {
    if (value == nullptr || CFGetTypeID(value) != CFDateGetTypeID())
        return std::nullopt;
    return static_cast<std::int64_t>(CFDateGetAbsoluteTime(static_cast<CFDateRef>(value)) +
                                     kCFAbsoluteTimeIntervalSince1970);
}

[[nodiscard]] std::string cfdata_hex(CFTypeRef value) {
    if (value == nullptr || CFGetTypeID(value) != CFDataGetTypeID())
        return {};
    static constexpr char kDigits[] = "0123456789abcdef";
    const auto data = static_cast<CFDataRef>(value);
    const UInt8* p = CFDataGetBytePtr(data);
    std::string out;
    for (CFIndex i = 0; i < CFDataGetLength(data); ++i) {
        out += kDigits[p[i] >> 4];
        out += kDigits[p[i] & 0xF];
    }
    return out;
}

[[nodiscard]] std::optional<std::int64_t> cfnumber_i64(CFTypeRef value) {
    std::int64_t v = 0;
    if (value == nullptr || CFGetTypeID(value) != CFNumberGetTypeID() ||
        !CFNumberGetValue(static_cast<CFNumberRef>(value), kCFNumberSInt64Type, &v))
        return std::nullopt;
    return v;
}

/// The items of a SecItemCopyMatching result: an array, or (defensively) one item.
[[nodiscard]] std::vector<CFTypeRef> result_items(CFTypeRef result) {
    std::vector<CFTypeRef> items;
    if (CFGetTypeID(result) == CFArrayGetTypeID()) {
        const auto array = static_cast<CFArrayRef>(result);
        for (CFIndex i = 0; i < CFArrayGetCount(array); ++i)
            items.push_back(CFArrayGetValueAtIndex(array, i));
    } else {
        items.push_back(result);
    }
    return items;
}

/// A certificate's encoded bytes as the CFData that holds them (one copy, made by Security.framework). The
/// object is hashed and measured in place; a std::vector is built only for an object within the bound, so an
/// over-bound object is never copied a second time.
[[nodiscard]] ScopedCFRef<CFDataRef> certificate_data(CFTypeRef ref) {
    ScopedCFRef<CFDataRef> data(SecCertificateCopyData(static_cast<SecCertificateRef>(const_cast<void*>(ref))));
    if (!data || CFDataGetLength(data.get()) <= 0)
        return ScopedCFRef<CFDataRef>();
    return data;
}

[[nodiscard]] std::size_t data_size(const ScopedCFRef<CFDataRef>& data) {
    return data ? static_cast<std::size_t>(CFDataGetLength(data.get())) : 0;
}

[[nodiscard]] std::string data_sha256(const ScopedCFRef<CFDataRef>& data) {
    return sha256_of(CFDataGetBytePtr(data.get()), data_size(data));
}

/// The bytes of a copy, in place; nullopt for a copy that failed or answered nothing.
[[nodiscard]] std::optional<std::span<const unsigned char>> data_bytes(const ScopedCFRef<CFDataRef>& data) {
    if (!data)
        return std::nullopt;
    return std::span<const unsigned char>(CFDataGetBytePtr(data.get()), data_size(data));
}

/// The item a selected certificate becomes from its second copy; false when the copy failed (see take_certificate_copy).
template <class Item>
[[nodiscard]] bool take_second_copy(Item& item, CFTypeRef cert, std::uint32_t dup_index, const std::string& piece_id,
                                    std::size_t piece_offset) {
    const auto der = certificate_data(cert);
    const auto bytes = data_bytes(der);
    return detail::take_certificate_copy(item, bytes, bytes ? sha256_of(bytes->data(), bytes->size()) : std::string{}, dup_index,
                                         piece_id, piece_offset);
}

/// The public key hashes of the private keys in `keychain`, and how the list answered: read whole, cut at the page bound
/// (the first kMaxKeychainPageCerts are kept), or not read. Attributes only: kSecReturnAttributes on kSecClassKey,
/// never a reference or data, so no key is read.
struct KeyHashes {
    std::set<std::string> hashes;
    detail::KeyListAnswer answer = detail::KeyListAnswer::failed;
};

[[nodiscard]] KeyHashes private_key_hashes(SecKeychainRef keychain) {
    KeyHashes out;
    const void* values[] = {keychain};
    ScopedCFRef<CFArrayRef> list(CFArrayCreate(nullptr, values, 1, &kCFTypeArrayCallBacks));
    ScopedCFRef<CFMutableDictionaryRef> query(CFDictionaryCreateMutable(
        nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    if (!list || !query)
        return out;
    CFDictionarySetValue(query.get(), kSecClass, kSecClassKey);
    CFDictionarySetValue(query.get(), kSecAttrKeyClass, kSecAttrKeyClassPrivate);
    CFDictionarySetValue(query.get(), kSecMatchSearchList, list.get());
    if (!set_match_limit(query.get(), kMaxKeychainPageCerts))
        return out;
    CFDictionarySetValue(query.get(), kSecReturnAttributes, kCFBooleanTrue);
    CFTypeRef raw = nullptr;
    const OSStatus rc = SecItemCopyMatching(query.get(), &raw);
    if (rc == errSecItemNotFound) {
        out.answer = detail::KeyListAnswer::whole;
        return out;
    }
    if (rc != errSecSuccess || raw == nullptr)
        return out;
    ScopedCFRef<CFTypeRef> result(raw);
    std::vector<CFTypeRef> items = result_items(result.get());
    const detail::ListCut keys = detail::cut_list(items.size(), kMaxKeychainPageCerts);
    out.answer = keys.cut ? detail::KeyListAnswer::cut : detail::KeyListAnswer::whole;
    items.resize(keys.used);
    for (CFTypeRef item : items)
        if (CFGetTypeID(item) == CFDictionaryGetTypeID())
            if (auto h = cfdata_hex(CFDictionaryGetValue(static_cast<CFDictionaryRef>(item), kSecAttrApplicationLabel));
                !h.empty())
                out.hashes.insert(std::move(h));
    return out;
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

KeychainPage keychain_page_raw(const std::string& keychain_path, const std::string& floor_id, std::size_t max_items,
                               std::size_t max_bytes, const std::string& piece_id, std::size_t piece_offset) {
    KeychainPage page;
    page.status = BoundedStatus::Completed;
    page.keychain = KeychainReadStatus::OpenFailed;

    // a read raises no dialog: nothing here can answer one. The setting is process-wide.
    OSStatus rc = SecKeychainSetUserInteractionAllowed(false);
    if (rc != errSecSuccess) {
        page.detail = "SecKeychainSetUserInteractionAllowed failed (" + std::to_string(rc) + ")";
        return page;
    }
    SecKeychainRef raw_keychain = nullptr;
    rc = SecKeychainOpen(keychain_path.c_str(), &raw_keychain);
    if (rc != errSecSuccess || !raw_keychain) {
        page.detail = "SecKeychainOpen failed (" + std::to_string(rc) + ")";
        return page;
    }
    ScopedCFRef<SecKeychainRef> keychain(raw_keychain);
    // SecKeychainOpen does not validate the path (see secitem_keychain_read): the status call does.
    SecKeychainStatus kstatus = 0;
    rc = SecKeychainGetStatus(keychain.get(), &kstatus);
    if (rc != errSecSuccess) {
        page.detail = "SecKeychainGetStatus failed (" + std::to_string(rc) + ")";
        return page;
    }
    const bool readable = keychain_status_readable(static_cast<std::uint32_t>(kstatus));

    const void* keychain_values[] = {keychain.get()};
    ScopedCFRef<CFArrayRef> search_list(CFArrayCreate(nullptr, keychain_values, 1, &kCFTypeArrayCallBacks));
    ScopedCFRef<CFMutableDictionaryRef> query(CFDictionaryCreateMutable(
        nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    if (!search_list || !query) {
        page.detail = "CoreFoundation allocation failed";
        return page;
    }
    CFDictionarySetValue(query.get(), kSecClass, kSecClassCertificate);
    CFDictionarySetValue(query.get(), kSecMatchSearchList, search_list.get());
    if (!set_match_limit(query.get(), kMaxKeychainPageCerts)) {
        page.detail = "CoreFoundation allocation failed";
        return page;
    }
    CFDictionarySetValue(query.get(), kSecReturnRef, kCFBooleanTrue);
    CFDictionarySetValue(query.get(), kSecReturnAttributes, kCFBooleanTrue);
    CFTypeRef raw_result = nullptr;
    rc = SecItemCopyMatching(query.get(), &raw_result);
    if (rc == errSecItemNotFound) {
        page.keychain = classify_empty_query(readable);
        return page;
    }
    if (rc != errSecSuccess || !raw_result) {
        page.detail = "SecItemCopyMatching failed (" + std::to_string(rc) + ")";
        return page;
    }
    ScopedCFRef<CFTypeRef> result(raw_result);
    page.keychain = KeychainReadStatus::Completed;

    // the one result array is a snapshot: ids first, in bounded memory, then the page's items
    std::vector<CFTypeRef> items = result_items(result.get());
    const detail::ListCut listed = detail::cut_list(items.size(), kMaxKeychainPageCerts);
    page.capped = listed.cut;
    items.resize(listed.used);
    const auto cert_of = [](CFTypeRef item) -> CFTypeRef {
        if (CFGetTypeID(item) == CFDictionaryGetTypeID())
            return CFDictionaryGetValue(static_cast<CFDictionaryRef>(item), kSecValueRef);
        return item;
    };
    std::vector<detail::PageCandidate> candidates;
    for (std::size_t i = 0; i < items.size(); ++i) {
        const CFTypeRef cert = cert_of(items[i]);
        if (cert == nullptr)
            continue;
        const auto der = certificate_data(cert);
        if (!der)
            continue;
        candidates.push_back({data_sha256(der), data_size(der), i});
    }
    const detail::PagePlan plan = detail::plan_page(std::move(candidates), floor_id, max_items, max_bytes, piece_id, piece_offset);
    page.more = plan.more;
    if (plan.selected.empty())
        return page;

    const KeyHashes key_hashes = private_key_hashes(keychain.get());
    detail::PageTally tally(max_bytes);
    for (std::size_t n = 0; n < plan.selected.size(); ++n) {
        if (plan.dup[n] == 0)
            tally.next_run(page.items.size());
        const CFTypeRef item = items[plan.selected[n]];
        const CFTypeRef cert = cert_of(item);
        KeychainItem out;
        if (!take_second_copy(out, cert, plan.dup[n], piece_id, piece_offset)) {
            page.changed = true; // never a row under the hash of no bytes: the page says it moved under the read
            continue;
        }
        if (CFGetTypeID(item) == CFDictionaryGetTypeID()) {
            const auto dict = static_cast<CFDictionaryRef>(item);
            detail::FieldText label = cfstring_text(CFDictionaryGetValue(dict, kSecAttrLabel));
            out.label_length = label.length;
            out.label_over_bound = label.state == detail::FieldText::State::over_bound;
            out.label = std::move(label.text);
            out.created = cfdate_epoch(CFDictionaryGetValue(dict, kSecAttrCreationDate));
            out.modified = cfdate_epoch(CFDictionaryGetValue(dict, kSecAttrModificationDate));
            const std::string public_hash = cfdata_hex(CFDictionaryGetValue(dict, kSecAttrPublicKeyHash));
            out.key_association = detail::key_association_of(key_hashes.answer, !public_hash.empty(),
                                                             key_hashes.hashes.contains(public_hash));
        }
        if (!tally.add(detail::keychain_item_bytes(out))) { // the page does not hold this run with its values: it ends before it
            page.items.erase(page.items.begin() + static_cast<std::ptrdiff_t>(tally.run_from()), page.items.end());
            page.more = true;
            break;
        }
        page.items.push_back(std::move(out));
    }
    return page;
}

KeychainList keychain_list_raw() {
    KeychainList out;
    out.status = BoundedStatus::Completed;
    for (const SecPreferencesDomain domain : {kSecPreferencesDomainSystem, kSecPreferencesDomainCommon}) {
        CFArrayRef raw = nullptr;
        const OSStatus rc = SecKeychainCopyDomainSearchList(domain, &raw);
        if (rc != errSecSuccess || raw == nullptr) {
            if (out.os_status == 0)
                out.os_status = rc;
            continue;
        }
        ScopedCFRef<CFArrayRef> list(raw);
        for (CFIndex i = 0; i < CFArrayGetCount(list.get()); ++i) {
            const auto keychain = static_cast<SecKeychainRef>(const_cast<void*>(CFArrayGetValueAtIndex(list.get(), i)));
            char path[PATH_MAX] = {};
            UInt32 length = sizeof path;
            if (SecKeychainGetPath(keychain, &length, path) != errSecSuccess || length == 0 || length >= sizeof path)
                continue;
            std::string p(path, length);
            if (std::ranges::find(out.paths, p) != out.paths.end())
                continue;
            if (out.paths.size() >= kMaxKeychainListPaths) {
                out.truncated = true;
                return out;
            }
            out.paths.push_back(std::move(p));
        }
    }
    return out;
}

/// One trust-settings constraint dictionary as (key, value) texts, by the SDK's own key names.
/// A policy string or OID over the field bound sets `cut`: that constraint is not whole.
[[nodiscard]] std::vector<std::pair<std::string, std::string>> constraint_pairs(CFDictionaryRef dict, bool& cut) {
    std::vector<std::pair<std::string, std::string>> kv;
    const auto number = [&](CFStringRef key, const char* name) {
        if (const auto v = cfnumber_i64(CFDictionaryGetValue(dict, key)))
            kv.emplace_back(name, std::to_string(*v));
    };
    number(kSecTrustSettingsResult, "result");
    number(kSecTrustSettingsKeyUsage, "key_usage");
    number(kSecTrustSettingsAllowedError, "allowed_error");
    cut = detail::add_constraint_text(kv, "policy_string", cfstring_text(CFDictionaryGetValue(dict, kSecTrustSettingsPolicyString))) || cut;
    if (CFDictionaryGetValue(dict, kSecTrustSettingsApplication) != nullptr)
        kv.emplace_back("application", "present");
    if (const void* policy = CFDictionaryGetValue(dict, kSecTrustSettingsPolicy)) {
        ScopedCFRef<CFDictionaryRef> props(SecPolicyCopyProperties(static_cast<SecPolicyRef>(const_cast<void*>(policy))));
        if (props)
            cut = detail::add_constraint_text(kv, "policy", cfstring_text(CFDictionaryGetValue(props.get(), kSecPolicyOid))) || cut;
    }
    return kv;
}

TrustSettingsRead trust_settings_raw(TrustDomain domain, const std::string& floor_id, std::size_t max_items,
                                     std::size_t max_bytes, const std::string& piece_id, std::size_t piece_offset) {
    TrustSettingsRead out;
    out.status = BoundedStatus::Completed;
    const SecTrustSettingsDomain sdomain =
        domain == TrustDomain::System ? kSecTrustSettingsDomainSystem : kSecTrustSettingsDomainAdmin;
    CFArrayRef raw = nullptr;
    const OSStatus rc = SecTrustSettingsCopyCertificates(sdomain, &raw);
    if (rc == errSecNoTrustSettings)
        return out; // no certificate carries settings in this domain: a complete, empty answer
    if (rc != errSecSuccess || raw == nullptr) {
        out.os_status = rc;
        out.detail = "SecTrustSettingsCopyCertificates failed (" + std::to_string(rc) + ")";
        return out;
    }
    ScopedCFRef<CFArrayRef> certs(raw);
    const detail::ListCut listed = detail::cut_list(static_cast<std::size_t>(CFArrayGetCount(certs.get())), kMaxKeychainPageCerts);
    out.capped = listed.cut;
    const CFIndex count = static_cast<CFIndex>(listed.used);
    std::vector<detail::PageCandidate> candidates;
    for (CFIndex i = 0; i < count; ++i) {
        const auto der = certificate_data(CFArrayGetValueAtIndex(certs.get(), i));
        if (der)
            candidates.push_back({data_sha256(der), data_size(der), static_cast<std::size_t>(i)});
    }
    const detail::PagePlan plan = detail::plan_page(std::move(candidates), floor_id, max_items, max_bytes, piece_id, piece_offset);
    out.more = plan.more;
    detail::PageTally tally(max_bytes);
    for (std::size_t n = 0; n < plan.selected.size(); ++n) {
        if (plan.dup[n] == 0)
            tally.next_run(out.items.size());
        const CFTypeRef cert = CFArrayGetValueAtIndex(certs.get(), static_cast<CFIndex>(plan.selected[n]));
        TrustSettingsItem item;
        if (!take_second_copy(item, cert, plan.dup[n], piece_id, piece_offset)) {
            out.changed = true; // never a row under the hash of no bytes: the page says it moved under the read
            continue;
        }
        CFArrayRef raw_settings = nullptr;
        const OSStatus src = SecTrustSettingsCopyTrustSettings(static_cast<SecCertificateRef>(const_cast<void*>(cert)),
                                                               sdomain, &raw_settings);
        if (src != errSecSuccess || raw_settings == nullptr) {
            item.settings_unreadable = true;
        } else {
            ScopedCFRef<CFArrayRef> settings(raw_settings);
            std::vector<std::vector<std::pair<std::string, std::string>>> dictionaries;
            for (CFIndex k = 0; k < CFArrayGetCount(settings.get()); ++k) {
                const CFTypeRef d = CFArrayGetValueAtIndex(settings.get(), k);
                if (CFGetTypeID(d) == CFDictionaryGetTypeID())
                    dictionaries.push_back(constraint_pairs(static_cast<CFDictionaryRef>(d), item.constraint_over_bound));
            }
            item.constraints = detail::flatten_trust_settings(dictionaries, &item.constraint_over_bound);
        }
        if (!tally.add(detail::trust_item_bytes(item))) { // the page does not hold this run with its values: it ends before it
            out.items.erase(out.items.begin() + static_cast<std::ptrdiff_t>(tally.run_from()), out.items.end());
            out.more = true;
            break;
        }
        out.items.push_back(std::move(item));
    }
    return out;
}

#pragma clang diagnostic pop

#else // no Security framework: the reads exist, and say so

KeychainPage keychain_page_raw(const std::string&, const std::string&, std::size_t, std::size_t, const std::string&,
                               std::size_t) {
    KeychainPage page;
    page.status = BoundedStatus::Completed;
    page.keychain = KeychainReadStatus::OpenFailed;
    page.detail = "Security framework unavailable in this build";
    return page;
}

KeychainList keychain_list_raw() {
    KeychainList out;
    out.status = BoundedStatus::Completed;
    out.os_status = -1;
    return out;
}

TrustSettingsRead trust_settings_raw(TrustDomain, const std::string&, std::size_t, std::size_t, const std::string&,
                                     std::size_t) {
    TrustSettingsRead out;
    out.status = BoundedStatus::Completed;
    out.os_status = -1;
    out.detail = "Security framework unavailable in this build";
    return out;
}

#endif

} // namespace

// The shared status-mapping logic is detail::bounded_keychain_call
// (keychain_read.hpp, header-only). Both callers below instantiate it with a
// TU-local lambda, so every byte the detached thread runs -- the lambda, its
// invoker, its destructor -- is still agent-core text; only the lambdas are
// TU-local, the template itself is instantiated here.

KeychainReadResult read_keychain_bounded(const std::string& keychain_path,
                                         std::chrono::milliseconds timeout) {
    // No std::function anywhere on this path: the callable is a lambda whose
    // closure type is defined HERE, so its invoker/destructor are emitted
    // here too. See the header's note on why a default argument on the
    // _for_test overload would be unsafe.
    return detail::bounded_keychain_call(timeout, [keychain_path]() -> KeychainReadResult {
        return secitem_keychain_read(keychain_path);
    });
}

KeychainReadResult read_keychain_bounded_for_test(const std::string& keychain_path,
                                                   std::chrono::milliseconds timeout,
                                                   const KeychainReadFn& read) {
    // Test-only overload. The injected std::function is COPIED into a lambda
    // defined in this TU; a test's own target type is instantiated in the
    // test binary, which is never dlclose()'d, so this path carries no
    // unload risk.
    return detail::bounded_keychain_call(timeout, [read, keychain_path]() -> KeychainReadResult {
        return read(keychain_path);
    });
}

// The driver is instantiated here so every byte a detached thread runs is agent-core text.

KeychainPage read_keychain_page_bounded(const std::string& keychain_path, const std::string& floor_id,
                                        std::size_t max_items, std::size_t max_bytes, const std::string& piece_id,
                                        std::size_t piece_offset, std::chrono::milliseconds deadline) {
    // The worker owns copies of the request: it can outlive this call.
    return bounded_run::run_bounded_read<KeychainPage>(
        g_keychain_page_slot, deadline, "keychain_page",
        [path = keychain_path, floor = floor_id, max_items, max_bytes, id = piece_id, piece_offset] {
            return keychain_page_raw(path, floor, max_items, max_bytes, id, piece_offset);
        });
}

KeychainList read_keychain_search_list_bounded(std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<KeychainList>(g_keychain_list_slot, deadline, "keychain_search_list",
                                                       [] { return keychain_list_raw(); });
}

TrustSettingsRead read_trust_settings_page_bounded(TrustDomain domain, const std::string& floor_id,
                                                   std::size_t max_items, std::size_t max_bytes,
                                                   const std::string& piece_id, std::size_t piece_offset,
                                                   std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<TrustSettingsRead>(
        g_trust_settings_slot, deadline, "trust_settings_page",
        [domain, floor = floor_id, max_items, max_bytes, id = piece_id, piece_offset] {
            return trust_settings_raw(domain, floor, max_items, max_bytes, id, piece_offset);
        });
}

KeychainPage read_keychain_page_bounded_for_test(std::chrono::milliseconds deadline,
                                                 const std::function<KeychainPage()>& reader) {
    return bounded_run::run_bounded_read<KeychainPage>(g_keychain_page_slot, deadline, "keychain_page", reader);
}

KeychainList read_keychain_search_list_bounded_for_test(std::chrono::milliseconds deadline,
                                                        const std::function<KeychainList()>& reader) {
    return bounded_run::run_bounded_read<KeychainList>(g_keychain_list_slot, deadline, "keychain_search_list", reader);
}

TrustSettingsRead read_trust_settings_page_bounded_for_test(std::chrono::milliseconds deadline,
                                                            const std::function<TrustSettingsRead()>& reader) {
    return bounded_run::run_bounded_read<TrustSettingsRead>(g_trust_settings_slot, deadline, "trust_settings_page",
                                                            reader);
}

} // namespace yuzu::agent
