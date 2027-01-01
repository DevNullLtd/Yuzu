// certificates_scan.hpp -- the pure decisions of the certificates `scan` action (ADR-3010): which files are
// candidates, how a candidate's first bytes are sniffed, the work budget that stands in front of every key
// derivation, and the one parser that reads a candidate by its magic. No OS call, no file, no process: the shells
// (certificates_scan_{linux,macos,win}.cpp) build the plan of likely locations and hand each root to the shared
// file source (certificates_discover.hpp, file_reader) with the rules below.
//
// CANDIDATES (no file is opened unless its name passes `candidate`). Tier 1 is read in full by name: the
// extensions in kTier1Extensions and the names in kTier1Names. Tier 2 is sniffed (the first kSniffBytes) and read in
// full only on a hit: a file with no extension or one of kTier2Extensions. A format that is recognised by name and
// never parsed is reported without a read (`unsupported|format_unsupported`). Every other name is not a candidate and
// is never opened: a file with the extension `.key` and anything unlisted included. A private key file with no
// extension is a tier 2 candidate: its first 64 KiB are sniffed and never parsed, and it is read whole only if its
// first bytes also hold a certificate or PKCS#7 block.
//
// SNIFF. A tier 2 file is a hit when its first bytes hold, at the start of a line, the BEGIN marker of a certificate or
// PKCS#7 PEM block, or one of the binary magics (a JKS or JCEKS header, a SQLite header, a DER SEQUENCE with a valid
// long-form length, the two-byte tag of a card verifiable certificate). A private key block, or a marker inside a line of configuration, is no hit: a file whose only PEM
// is a key is read no further than the sniff (at most its first 64 KiB). A hit is read again from offset 0 through the
// tier 1 path; the sniff bytes are wiped and never reach a parser, so every parse rests on the one read whose integrity
// the file source checks. A tier 2 hit that no reader claims reports nothing: only a tier 1 name, or a keystore name,
// is `unsupported` when unread.
//
// SIGNED FILES. A tier 2 file whose first bytes are a PE or a Mach-O image (the `.exe`, `.dll`, `.sys`, `.ocx`, `.cpl`, `.efi`,
// `.mui` and `.dylib` names) is never read whole: file_reader reads its headers and its signature regions by range and hands
// each region to signature_parser, so the certificates a signed binary carries are reported with the role each has
// (`sign.role`) and the format of the signature (`sign.format`). A `.cat` catalogue is a tier 1 name read whole and given the
// same roles. A signature is read, never verified; an unsigned or ad hoc signed image yields nothing.
//
// JWK AND PROFILE FILES. A JWK or JWKS file (`.jwk`, `.jwks`, `jwks.json`) yields public keys only, each as a `jwk` object
// with the `kid`, `use` and `alg` the file gives it, and the certificate of every `x5c` entry as an `x509` object; a private
// member anywhere refuses the whole file. A configuration or provisioning profile (`.mobileconfig`, `.mobileprovision`,
// `.provisionprofile`) yields its certificate payloads only, after a signed profile is unwrapped, and its own password is
// never read.
//
// THE RELATIVES OF THE CERTIFICATE (a revocation list, a certification request, an attribute certificate, an OCSP
// response, a trust list, a timestamp token, a card verifiable certificate) are read from the files that hold them. Their
// extensions are tier 1 names (kRelativeExtensions), so no tier 2 file is opened for one, and a per-user key directory
// is read by file name only, whatever a file there is called. A PEM file holds them in blocks labelled `X509 CRL`,
// `CERTIFICATE REQUEST`, `NEW CERTIFICATE REQUEST` or `ATTRIBUTE CERTIFICATE` (one object per block, beside the
// certificate blocks, every other label counted and never decoded); a DER file is the first of the six decoders that
// accepts its bytes structurally. A file with one of those extensions that no decoder accepts is `partial` with
// `unreadable_file` (`over_object_bound` when it is over the object bound, a revocation list whose opening reads as one
// excepted: it is delivered in pieces up to sc::kMaxPiecedObjectBytes), never a clean answer.
//
// KEY-DERIVATION WORK is bounded in total, not only per call (the read budget, cert_budget.hpp): the driver checks its
// deadline between two reads and then runs the parser synchronously, so a planted file holding many derivations, each
// within a per-call limit, could hold a worker far past the action's deadline.
#pragma once

#include "certificates_container_layers.hpp"
#include "certificates_discover.hpp"
#include "certificates_keystore_bks.hpp"
#include "certificates_keystore_java.hpp"
#include "certificates_keystore_nss.hpp"
#include "certificates_keystore_pkcs.hpp"
#include "certificates_profiles.hpp"
#include "certificates_ssh_openpgp.hpp"

#include <cert_cms.hpp>
#include <cert_jwk.hpp>
#include <file_search_volume_plan.hpp>

#include <user_profile_model.hpp>

#include <openssl/crypto.h>

#include <algorithm>
#include <charconv>
#include <array>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace yuzu::certificates_scan {

namespace cd = ::yuzu::certificates_discover;
namespace keystore = ::yuzu::certificates_keystore;
namespace ssh = ::yuzu::certificates_ssh_openpgp;
namespace shc = ::yuzu::shared::cert;
namespace cms = ::yuzu::shared::cert::cms;
namespace jwk = ::yuzu::shared::cert::jwk;
namespace profiles = ::yuzu::certificates_profiles;
namespace layers = ::yuzu::certificates_layers;
namespace fsr = ::yuzu::shared::file_search;

// ---- candidates ----

inline constexpr std::array<std::string_view, 31> kTier1Extensions = {
    ".pem", ".crt", ".cer", ".der", ".p7b", ".p7c", ".spc",
    ".p12", ".pfx", ".jks", ".jceks", ".keystore", ".truststore", ".bks", ".ks",
    ".cat", ".jwk", ".jwks", ".mobileconfig", ".mobileprovision", ".provisionprofile",
    ".crl", ".csr", ".req", ".p10", ".stl", ".tsr", ".tst", ".ocsp", ".cvcert", ".cvc",
};
/// The extensions of the relatives of the certificate: the last ten of kTier1Extensions, the files whose content a
/// decoder must accept (see the banner).
inline constexpr std::array<std::string_view, 10> kRelativeExtensions = {
    ".crl", ".csr", ".req", ".p10", ".stl", ".tsr", ".tst", ".ocsp", ".cvcert", ".cvc",
};
static_assert(std::ranges::all_of(kRelativeExtensions,
                                  [](std::string_view e) { return std::ranges::find(kTier1Extensions, e) != kTier1Extensions.end(); }),
              "a relatives extension is a tier 1 name");
inline constexpr std::array<std::string_view, 9> kTier1Names = {
    "cacerts", "jssecacerts", "cert9.db", "authorized_keys", "authorized_keys2", "administrators_authorized_keys",
    "known_hosts", "ssh_known_hosts", "jwks.json",
};
/// The executable images among them (`.exe` to `.dylib`) are read by range, never whole (file_reader).
inline constexpr std::array<std::string_view, 25> kTier2Extensions = {
    ".conf", ".cnf", ".cfg", ".config", ".ini", ".yaml", ".yml", ".json", ".xml", ".properties", ".ovpn", ".txt",
    ".pub", ".gpg", ".pgp", ".asc", ".kbx",
    ".exe", ".dll", ".sys", ".ocx", ".cpl", ".efi", ".mui", ".dylib",
};
/// Never opened in any rule: the name of a keyring that holds secret keys (a `.gpg` file is otherwise a candidate).
inline constexpr std::array<std::string_view, 1> kNeverOpenedNames = {"secring.gpg"};
/// Recognised by name and reported without a read: no reader exists for them (ADR-3010 D10b).
inline constexpr std::array<std::string_view, 4> kUnsupportedExtensions = {".kdb", ".bcfks", ".uber", ".sst"};
inline constexpr std::string_view kUnsupportedName = "cert8.db";

/// The extension of `lower` (its last dot and what follows), empty when it has none; a leading dot alone
/// (`.profile`) is not one.
[[nodiscard]] inline std::string_view extension_of(std::string_view lower) noexcept {
    const std::size_t dot = lower.rfind('.');
    return dot == std::string_view::npos || dot == 0 ? std::string_view{} : lower.substr(dot);
}

/// What the root does with a file named `name`: the whole candidate rule, from the name alone.
[[nodiscard]] inline cd::Admit candidate(const std::string& name) {
    const std::string lower = shc::ascii_lower(name);
    const auto in = [](const auto& table, std::string_view v) { return std::ranges::find(table, v) != table.end(); };
    if (in(kNeverOpenedNames, lower))
        return cd::Admit::skip;
    if (in(kTier1Names, lower))
        return cd::Admit::read;
    if (lower == kUnsupportedName)
        return cd::Admit::unsupported;
    const std::string_view ext = extension_of(lower);
    if (in(kTier1Extensions, ext))
        return cd::Admit::read;
    if (in(kUnsupportedExtensions, ext))
        return cd::Admit::unsupported;
    if (ext.empty() || in(kTier2Extensions, ext))
        return cd::Admit::sniff;
    return cd::Admit::skip;
}

// ---- magic ----

inline constexpr std::string_view kPemMarker = "-----BEGIN ";
/// The PEM labels that make a tier 2 file worth reading: a certificate (the labels scan_pem reads), a PKCS#7 or an
/// OpenPGP public key block (the one armor label this reader decodes, shc::kArmorBegin past the marker). Each
/// is followed by its closing dashes, so `CERTIFICATE REQUEST` and `PRIVATE KEY` are none of them.
inline constexpr std::array<std::string_view, 5> kCertificatePemLabels = {
    "CERTIFICATE-----", "TRUSTED CERTIFICATE-----", "X509 CERTIFICATE-----", "PKCS7-----",
    shc::kArmorBegin.substr(kPemMarker.size())};
/// The property that names the format of the file a certificate came from (a key of cert_rows.hpp's kKeyTable).
inline constexpr std::string_view kContainerFormatKey = "container.format";

/// What the first bytes of a file are. `pe` and `macho` are executable images (cd::binary_format_of), which are read by
/// range and never whole.
enum class Magic { none, pem, der, jks, jceks, sqlite, keybox, openpgp, ssh, pe, macho, cvc };

/// True when `text` holds the BEGIN marker of a certificate or PKCS#7 block at the start of a line (pem_line_start,
/// the rule scan_pem applies), so the PEM readers would find a block to read.
[[nodiscard]] inline bool has_certificate_pem(std::string_view text) noexcept {
    for (std::size_t at = text.find(kPemMarker); at != std::string_view::npos; at = text.find(kPemMarker, at + 1)) {
        if (!shc::pem_line_start(text, at))
            continue;
        const std::string_view label = text.substr(at + kPemMarker.size());
        if (std::ranges::any_of(kCertificatePemLabels, [&](std::string_view l) { return label.starts_with(l); }))
            return true;
    }
    return false;
}

[[nodiscard]] inline Magic sniff_magic(std::string_view b) {
    const auto starts = [&](std::string_view m) { return b.size() >= m.size() && b.substr(0, m.size()) == m; };
    switch (cd::binary_format_of(b)) { // the one classification file_reader asks too
    case cd::BinaryFormat::pe: return Magic::pe;
    case cd::BinaryFormat::macho: return Magic::macho;
    case cd::BinaryFormat::none: break;
    }
    if (shc::keybox_magic(b))
        return Magic::keybox;
    if (starts(keystore::kJksMagic))
        return Magic::jks;
    if (starts(keystore::kJceksMagic))
        return Magic::jceks;
    if (starts(keystore::kSqliteMagic))
        return Magic::sqlite;
    if (shc::openpgp_public_magic(b))
        return Magic::openpgp;
    if (starts("\x7F\x21")) // the application tag 0x7F21 of a card verifiable certificate (BSI TR-03110)
        return Magic::cvc;
    // a SEQUENCE whose length is indefinite (0x80) or in one to four following bytes: a certificate, a PKCS#7 or a PKCS#12
    if (b.size() >= 2 && static_cast<unsigned char>(b[0]) == 0x30 &&
        (static_cast<unsigned char>(b[1]) == 0x80 || (static_cast<unsigned char>(b[1]) >= 0x81 && static_cast<unsigned char>(b[1]) <= 0x84)))
        return Magic::der;
    if (b.find(kPemMarker) != std::string_view::npos)
        return Magic::pem;
    return shc::ssh_key_line_start(b) ? Magic::ssh : Magic::none;
}

/// FileRoot::sniff_hit of the scan roots: a tier 2 file is read in full when its first bytes hold a binary magic, an
/// SSH public key line at the start of a line, or a certificate, PKCS#7 or OpenPGP public key PEM block at the start of
/// a line. A PEM marker of any other label (a private key above all) is no hit, so such a file gets no read beyond the
/// sniff. An executable image is no hit either: it is read by range, never whole. The sniff parses nothing: it looks at
/// the first 64 KiB of a file and decides whether the file is read.
[[nodiscard]] inline bool sniff_hit(std::string_view first_bytes) {
    if (shc::utf16_bom(first_bytes))
        return has_certificate_pem(shc::narrow_utf16(first_bytes).view());
    const Magic m = sniff_magic(first_bytes);
    if (m == Magic::pem)
        return has_certificate_pem(first_bytes);
    return m != Magic::none && m != Magic::pe && m != Magic::macho;
}

// ---- the scan's cursor ----

/// A scan seals its cursor under its own label, so a token of `discover` is refused by `scan` and a token of `scan` by
/// `discover` before any plan is built. The bounds are discover's.
inline constexpr cd::CursorShape kScanCursor{.label = "yuzu.certificates.scan.cursor"};

// ---- the keystore password a scan names ----

/// The request parameter that names the ONE keystore password of a scan: the KEY of a secret the operator configured
/// for this plugin (ADR-3011), never a value.
inline constexpr std::string_view kKeystoreSecretParam = "keystore_secret_ref";

/// Binds the reference NAME into the request's query hash (a cursor issued under another reference, or none, is then
/// `bad_cursor` through the driver's own check) and decides what the readers get: `delivered` when it is a secret,
/// null when no reference was named (nothing changes). A reference the dispatch delivered nothing for (null or empty)
/// is `secret_not_delivered`, which the driver answers as `invalid` before any read: a named password is never
/// silently the default behaviour. The returned pointer is `delivered` itself, never a copy.
[[nodiscard]] inline const char* apply_secret_ref(cd::Request& req, std::string_view ref, const char* delivered) {
    if (ref.empty())
        return nullptr;
    std::string bound(reinterpret_cast<const char*>(req.query_hash.data()), req.query_hash.size());
    bound += "\nkeystore_secret_ref=";
    bound += ref;
    req.query_hash = cd::detail::hash16(bound);
    if (delivered != nullptr && delivered[0] != '\0')
        return delivered;
    if (req.error.empty())
        req.error = "secret_not_delivered";
    return nullptr;
}

// ---- the parser ----

namespace detail {

[[nodiscard]] inline std::span<const unsigned char> as_bytes(std::string_view s) noexcept {
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

/// Sets `container.format` on every object of a parsed file.
inline void set_format(cd::ParsedFile& file, std::string_view format) {
    for (cd::FileObject& o : file.objects)
        o.props.push_back(keystore::text_prop(std::string(kContainerFormatKey), format));
}

/// What a keystore read that stopped early is, as a coverage gap; `foreign` (a certificate of a type other than X.509
/// was skipped) is a gap too, never a clean answer.
inline void gap_of_end(cd::ParsedFile& out, keystore::StoreEnd end, bool foreign) {
    if (foreign)
        cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"});
    switch (end) {
    case keystore::StoreEnd::complete: break;
    case keystore::StoreEnd::truncated: cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "unreadable_file"}); break;
    case keystore::StoreEnd::unsupported_entry: cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"}); break;
    case keystore::StoreEnd::budget: break; // the budget names its own reason: gap_of_budget
    }
}

/// The certificates of a Java keystore's entries as file objects: the alias, the entry type, how the store was
/// opened, and the container's own key answer (the first certificate of a key entry is the one the key belongs to).
[[nodiscard]] inline cd::ParsedFile java_objects(const std::vector<keystore::StoreEntry>& entries, keystore::OpenedWith opened) {
    cd::ParsedFile out;
    std::size_t position = 0; // among the certificates of the whole keystore, in file order
    for (const keystore::StoreEntry& e : entries) {
        // the row writes an alias at most this long: bound it before it is copied once per certificate of the entry
        const std::string_view alias = std::string_view(e.alias).substr(0, ::yuzu::shared::cert::kMaxIdentityFieldBytes);
        for (std::size_t i = 0; i < e.certs.size(); ++i) {
            cd::FileObject o;
            o.der.assign(e.certs[i].der);
            o.offset = e.certs[i].offset;
            o.index = position++;
            o.alias = alias;
            o.key_association = e.key_entry && i == 0 ? "present" : "none";
            o.props.push_back(keystore::text_prop("java.entry_type", e.key_entry ? "key_entry_chain" : "trusted_certificate"));
            o.props.push_back(keystore::text_prop("ks.opened_with", keystore::opened_token(opened)));
            out.objects.push_back(std::move(o));
        }
    }
    return out;
}

/// A refusal of the read budget (any limit, the action's stop, or an allocation failure) as the coverage gap that ends
/// the file's read.
inline void gap_of_budget(cd::ParsedFile& out, const shc::Budget& budget) {
    if (!budget.ok())
        cd::detail::push_unique(out.gaps, cd::budget_gap(budget));
}

/// What a cert9 read that ended early is, as a coverage gap. A stop under a budget that is still ok is the reader's own
/// time limit: a limit, so the file is delivered at once and never read again. A halted budget names itself
/// (gap_of_budget).
inline void gap_of_end(cd::ParsedFile& out, keystore::NssEnd end, bool budget_ok) {
    switch (end) {
    case keystore::NssEnd::complete: break;
    case keystore::NssEnd::unreadable: cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "unreadable_file"}); break;
    case keystore::NssEnd::stopped:
        if (budget_ok)
            cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "resource_exhausted"});
        break;
    case keystore::NssEnd::over_cap: cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "resource_exhausted"}); break;
    }
}

/// The kinds a DER file is tried as, in order, once it is no certificate, PKCS#7 bundle or PKCS#12 store: the first decoder
/// that accepts its bytes structurally names the object. The last two are SignedData (a trust list, a timestamp token).
inline constexpr std::array<shc::Kind, 6> kRelativeKinds = {shc::Kind::crl,           shc::Kind::csr, shc::Kind::attr_cert,
                                                            shc::Kind::ocsp_response, shc::Kind::ctl, shc::Kind::timestamp_token};

/// A trust list or a timestamp token is an object of its file and is charged against the file's cap before it is
/// delivered. Every other kind is admitted as charged: this helper charges only the two signed tokens.
[[nodiscard]] inline bool admit_signed_token(shc::Kind kind, std::size_t octets, shc::Budget& budget) {
    return (kind != shc::Kind::ctl && kind != shc::Kind::timestamp_token) || budget.admit_object(octets);
}

/// The first of `kinds` whose decoder accepts `bytes` (decode_object: `walked_as_object` is the acceptance), or none.
/// The decoders read under the file's `budget`: a refusal of it ends the search, and the caller names it.
[[nodiscard]] inline std::optional<shc::Kind> first_accepting(std::string_view bytes, std::span<const shc::Kind> kinds,
                                                              shc::Budget& budget) {
    for (const shc::Kind kind : kinds) {
        if (!budget.ok())
            break;
        if (ssh::decode_object(kind, as_bytes(bytes), std::nullopt, budget).walked_as_object)
            return kind;
    }
    return std::nullopt;
}

/// The object of a DER file over kMaxObjectBytes that is a revocation list: the object is delivered in pieces when the
/// ruling on its opening admits it (sc::oversize_ruling), and any other file over the bound is no object. No decoder reads
/// a file this large, so its kind is never taken from its name: only a list is offered, and its opening must agree. A
/// request over the bound is never pieced.
[[nodiscard]] inline bool add_oversize_list(std::string_view bytes, std::span<const shc::Kind> kinds, cd::ParsedFile& out) {
    if (std::ranges::find(kinds, shc::Kind::crl) == kinds.end() ||
        shc::oversize_ruling(shc::Kind::crl, as_bytes(bytes.substr(0, shc::kPieceBytes)), bytes.size()) != shc::Oversize::pieces)
        return false;
    out.objects.push_back(ssh::detail::object_of(bytes, shc::Kind::crl, 0, std::nullopt, "der", false));
    return true;
}

/// The objects of the PEM blocks that hold a CRL, a request or an attribute certificate, one per block, in file order,
/// after the certificate blocks of `out`. A block whose body is not base64, or that its decoder does not accept, is a gap
/// and no object. Every other label is counted by the framing and never decoded. The decoded bodies are wiped on every
/// exit; each object holds its own copy of its body (object_of), which the driver wipes when it is done with the item.
/// The framing spends the file's budget: a refusal keeps the blocks framed before it and is a gap with the budget's reason.
/// Each framed block is decoded by the one decoder of its label, none of which reads the budget, so a refusal in the
/// framing drops no block it admitted.
inline void add_pem_relatives(std::string_view text, cd::ParsedFile& out, shc::Budget& budget) {
    const shc::PemScan scan = shc::scan_pem_relatives(text, budget); // each decoded body is a SecretBytes: wiped when the scan ends
    for (const shc::PemBlock& block : scan.blocks) {
        const shc::Kind kind = *shc::relative_pem_kind(block.label); // scan_pem_relatives frames no other label
        if (block.oversize && kind == shc::Kind::crl) { // never held whole: delivered in pieces when its decoded opening reads as a list
            cd::FileObject o;
            o.kind = kind;
            o.offset = block.offset;
            o.over_bound = block.oversize;
            o.props.push_back(keystore::text_prop(std::string(kContainerFormatKey), "pem"));
            out.objects.push_back(std::move(o));
            continue;
        }
        if (!block.der ||
            !ssh::decode_object(kind, as_bytes(block.der->view()), std::nullopt, budget).walked_as_object) {
            cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "unreadable_file"});
            continue;
        }
        out.objects.push_back(ssh::detail::object_of(block.der->view(), kind, block.offset, std::nullopt, "pem", false));
    }
    gap_of_budget(out, budget);
}

[[nodiscard]] inline bool has_relative_extension(const std::string& name) {
    return std::ranges::find(kRelativeExtensions, extension_of(shc::ascii_lower(name))) != kRelativeExtensions.end();
}

[[nodiscard]] inline bool has_keystore_extension(const std::string& name) {
    const std::string lower = shc::ascii_lower(name);
    const std::string_view ext = extension_of(lower);
    return ext == ".bks" || ext == ".keystore" || ext == ".truststore" || ext == ".ks" || lower == "cacerts" ||
           lower == "jssecacerts";
}

// ---- the certificates of a signature ----

inline constexpr std::string_view kSignRoleKey = "sign.role";
inline constexpr std::string_view kSignFormatKey = "sign.format";

[[nodiscard]] inline std::string_view role_token(cms::Role role) noexcept {
    switch (role) {
    case cms::Role::signer: return "signer";
    case cms::Role::chain: return "chain";
    case cms::Role::timestamp_signer: return "timestamp_signer";
    case cms::Role::timestamp_chain: return "timestamp_chain";
    }
    std::unreachable(); // every enumerator returns above
}

[[nodiscard]] inline std::string_view bytes_view(const std::vector<unsigned char>& v) noexcept {
    return {reinterpret_cast<const char*>(v.data()), v.size()};
}

[[nodiscard]] inline std::string_view bytes_view(std::span<const unsigned char> v) noexcept {
    return {reinterpret_cast<const char*>(v.data()), v.size()};
}

/// A PE certificate-table entry is aligned to eight bytes, and an entry whose dwLength includes that alignment hands the
/// reader 1 to 7 zero bytes after its ContentInfo. The strict readers refuse a byte after the ContentInfo, so the PE blob
/// is narrowed to the length of its ContentInfo when what follows is 1 to 7 zero bytes and nothing else: a longer tail or
/// a byte that is not zero is left in place and read as the fault it is. A view of the same buffer: nothing is copied.
[[nodiscard]] inline std::string_view without_pe_padding(std::string_view blob, shc::Budget& budget) noexcept {
    constexpr std::size_t kMaxPad = 7;
    const auto length = cms::content_info_length(as_bytes(blob), budget);
    if (!length || *length >= blob.size() || blob.size() - *length > kMaxPad)
        return blob;
    const std::string_view tail = blob.substr(*length);
    if (tail.find_first_not_of('\0') != std::string_view::npos)
        return blob;
    return blob.substr(0, *length);
}

/// The certificates of one CMS SignedData and what each is for, from two inputs that are both always read. The outer set
/// of the PKCS#7 reader (parse_pkcs7_der, which enumerates only the outer SignedData's certificate set) comes first, in its
/// order; then every certificate cms::signer_roles returns whose bytes are not already an object (a certificate carried only
/// inside a timestamp token or a nested signature), in its order. `sign.role` comes from the walker's entry with equal bytes
/// (a certificate it did not return has none) and `sign.format` is `format` (`authenticode`, `macho` or `catalogue`). Offsets
/// are the blob's own (0): the reader adds the blob's place in the file, so one certificate held by two signatures of a file is
/// two occurrences. ONE BUDGET, EACH CERTIFICATE ADMITTED ONCE: the walker admits every certificate it takes on `budget`, the
/// outer set first; the outer set is then listed with the bytes of those admissions (parse_pkcs7_der's `admitted`), and a
/// certificate of it the walker did not take (one of indefinite length, or a refusal of the budget) is admitted there. The
/// cap is therefore the budget's `resource_exhausted`, and no certificate stands in the output that the budget did not admit.
/// Completeness: a walk that ended at the depth or signer-info bound is `partial|walk_budget`, one that met a malformed part
/// `partial|format_unsupported`, and the certificates found are reported in both; a walk the budget ended (its cap on
/// certificates or on nested reads, the action's stop, or an allocation failure) is `partial` with the budget's reason and
/// reports what it found; a blob neither input reads is `partial|unreadable_file`. The SignedData is read and never verified.
[[nodiscard]] inline cd::ParsedFile signed_data_objects(std::string_view blob, std::string_view format, shc::Budget& budget) {
    cd::ParsedFile out;
    const cms::Roles roles = cms::signer_roles(as_bytes(blob), budget);
    std::unordered_multiset<std::string_view> admitted;
    for (const auto der : roles.admitted)
        admitted.insert(bytes_view(der));
    std::optional<cd::ParsedFile> outer = keystore::parse_pkcs7_der(blob, 0, budget, 0, std::move(admitted));
    if (!outer && roles.certs.empty() && roles.stop == cms::Stop::malformed) {
        cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "unreadable_file"});
        return out;
    }
    if (outer)
        out = std::move(*outer);
    // room for every object first: the views below point into the objects' own buffers and stay valid while none is moved
    out.objects.reserve(out.objects.size() + roles.certs.size());
    std::unordered_map<std::string_view, cms::Role> role_of;
    for (const cms::RoledCert& rc : roles.certs)
        role_of.emplace(bytes_view(rc.der), rc.role);
    std::unordered_set<std::string_view> held;
    for (cd::FileObject& o : out.objects) {
        held.insert(bytes_view(o.der.view()));
        if (const auto it = role_of.find(bytes_view(o.der.view())); it != role_of.end())
            o.props.push_back(keystore::text_prop(std::string(kSignRoleKey), role_token(it->second)));
    }
    for (const cms::RoledCert& rc : roles.certs) {
        if (held.contains(bytes_view(rc.der)))
            continue;
        cd::FileObject o;
        o.der.assign(rc.der);
        o.offset = 0;
        o.props.push_back(keystore::text_prop(std::string(kSignRoleKey), role_token(rc.role)));
        out.objects.push_back(std::move(o));
    }
    std::size_t index = 0;
    for (cd::FileObject& o : out.objects) {
        o.index = index++;
        o.props.push_back(keystore::text_prop(std::string(kSignFormatKey), format));
    }
    gap_of_budget(out, budget);
    switch (roles.stop) {
    case cms::Stop::none:
    case cms::Stop::budget: break; // the budget's own gap is above
    case cms::Stop::depth:
    case cms::Stop::count: cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "walk_budget"}); break;
    case cms::Stop::malformed: cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"}); break;
    case cms::Stop::failed: break; // an allocation failure: the budget holds it as resource_exhausted
    }
    return out;
}

/// A `.cat` catalogue: a PKCS#7 SignedData, so every certificate it carries with its role, and `container.format` `pkcs7`.
[[nodiscard]] inline cd::ParsedFile parse_catalogue(std::string_view bytes, shc::Budget& budget) {
    cd::ParsedFile out = signed_data_objects(bytes, "catalogue", budget);
    set_format(out, "pkcs7");
    return out;
}

// ---- JWK and JWKS files ----

inline constexpr std::string_view kJwkKidKey = "jwk.kid";
inline constexpr std::string_view kJwkUseKey = "jwk.use";
inline constexpr std::string_view kJwkAlgKey = "jwk.alg";

[[nodiscard]] inline bool is_jwk_name(const std::string& lower) {
    const std::string_view ext = extension_of(lower);
    return ext == ".jwk" || ext == ".jwks" || lower == "jwks.json";
}

/// A JWK or JWKS file: each public key as a `jwk` object (its id is the digest of the key's RFC 7638 thumbprint input) with
/// the `kid`, `use` and `alg` its own entry gives as properties of the occurrence, then the certificate of every `x5c` entry
/// of every key as an `x509` object. The key's position in the file is its index, so two entries with one thumbprint are two
/// occurrences, and a certificate held by two keys is two as well. A private member anywhere refuses the whole file
/// (`partial|format_unsupported`, no object); a file that is not a JWK or a JWKS is `unsupported|format_unsupported`; a
/// file in which an entry or an `x5c` entry did not read (jwk::JwkFile::dropped) is `partial|format_unsupported` with the keys
/// and certificates that did. The canonical bytes and the certificates are derived from the text, so no object has an
/// offset in the file. The cap on objects is the file's budget: past it the file is `partial` with the budget's reason,
/// and a budget that ended the scan for a private member gives no object (the check was not finished).
[[nodiscard]] inline cd::ParsedFile parse_jwk_text(std::string_view bytes, shc::Budget& budget) {
    cd::ParsedFile out;
    const jwk::JwkFile file = jwk::parse_jwk_file(bytes, budget);
    if (file.private_seen) {
        cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"});
        return out;
    }
    if (file.stopped && !file.ok) {
        cd::detail::push_unique(out.gaps, cd::budget_gap(budget));
        return out;
    }
    if (!file.ok) {
        cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"});
        return out;
    }
    if (file.dropped)
        cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"});
    if (file.stopped) // the walk ended after the check for a private member: what was admitted is delivered
        cd::detail::push_unique(out.gaps, cd::budget_gap(budget));
    std::size_t index = 0;
    for (const jwk::JwkKey& key : file.keys) {
        if (key.canonical.empty()) // an entry whose key was left out: only its certificates follow
            continue;
        cd::FileObject o;
        cd::assign_der(o, key.canonical);
        o.kind = shc::Kind::jwk;
        o.offset.reset();
        o.index = index++;
        std::uint64_t kept = 0; // bytes of the long values of this key kept so far
        const auto add = [&o, &kept](std::string_view name, std::string_view value, std::size_t over) {
            if (over != 0) // over the ceiling: the row says so and carries no byte (ADR-3010 D7)
                o.props.push_back({std::string(name), shc::FieldType::text, {}, over, true});
            else if (!value.empty())
                o.props.push_back(shc::fitted_prop(std::string(name), shc::FieldType::text, value, kept));
        };
        add(kJwkKidKey, key.kid, key.kid_over);
        add(kJwkUseKey, key.use, key.use_over);
        add(kJwkAlgKey, key.alg, key.alg_over);
        out.objects.push_back(std::move(o));
    }
    for (const jwk::JwkKey& key : file.keys) {
        for (const yuzu::shared::SecretBytes& der : key.x5c) {
            cd::FileObject o;
            cd::assign_der(o, der.view());
            o.offset.reset();
            o.index = index++;
            out.objects.push_back(std::move(o));
        }
    }
    return out;
}

// ---- configuration and provisioning profiles ----

inline constexpr std::string_view kProfileKindKey = "profile.kind";
inline constexpr std::string_view kProfilePayloadKey = "profile.payload";

[[nodiscard]] inline bool is_profile_name(const std::string& lower) {
    const std::string_view ext = extension_of(lower);
    return ext == ".mobileconfig" || ext == ".mobileprovision" || ext == ".provisionprofile";
}

[[nodiscard]] inline std::string_view payload_token(profiles::Payload p) noexcept {
    switch (p) {
    case profiles::Payload::root: return "root";
    case profiles::Payload::pkcs1: return "pkcs1";
    case profiles::Payload::pem: return "pem";
    case profiles::Payload::pkcs12: return "pkcs12";
    case profiles::Payload::developer: return "developer";
    }
    std::unreachable(); // every enumerator returns above
}

/// A configuration or provisioning profile: only its certificate payloads leave it (certificates_profiles.hpp), each with
/// `profile.kind` and `profile.payload`. A signed profile (a CMS SignedData) is unwrapped to its property list first; a
/// SignedData that cms::read_signed_data does not read (a segmented eContent included) is `partial|format_unsupported` for
/// the file, never a silent miss, and so is a binary property list and a payload list that is not an array. A root, pkcs1, pem or
/// developer payload is read by the certificate parser. A pkcs12 payload is read with NO delivered password (the profile's
/// own password is never read, so a locked one is `keystore_locked`). A payload is a certificate to this reader, never a
/// place: no object has an offset. The unwrapped plist, every payload buffer and `scratch` are wiping buffers.
[[nodiscard]] inline cd::ParsedFile parse_profile_file(const std::string& name, std::string_view bytes, shc::Budget& budget,
                                                      yuzu::shared::SecretBytes& scratch) {
    cd::ParsedFile out;
    yuzu::shared::SecretBytes unwrapped; // the property list of a signed profile
    std::string_view plist = bytes;
    if (!bytes.empty() && static_cast<unsigned char>(bytes[0]) == 0x30) { // a DER SEQUENCE: the SignedData of a signed profile
        const auto signed_data = cms::read_signed_data(as_bytes(bytes), budget);
        if (!signed_data) {
            // a read the budget refused is the budget's reason; a SignedData that does not read is format_unsupported
            cd::detail::push_unique(out.gaps, budget.ok() ? cd::SourceStatus{cd::CoverageState::partial, "format_unsupported"}
                                                          : cd::budget_gap(budget));
            return out;
        }
        unwrapped.assign(std::string_view(reinterpret_cast<const char*>(signed_data->econtent.data()), signed_data->econtent.size()));
        plist = unwrapped.view();
    }
    profiles::Profile profile = profiles::parse_profile(plist, budget);
    const auto read_stop = budget.stopped(); // a payload cut here is the budget's; a later pkcs12 payload may stop it too
    if (profile.over_bound) { // a bound reached (ADR-3010 D10b): partial, never unsupported
        cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"});
        return out;
    }
    if (profile.binary_plist || profile.kind.empty()) {
        cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"});
        return out;
    }
    std::size_t index = 0;
    for (profiles::ProfileCert& payload : profile.certs) {
        cd::ParsedFile part;
        if (payload.payload == profiles::Payload::pkcs12) {
            auto p12 = keystore::parse_pkcs12(payload.bytes.view(), budget, scratch, nullptr);
            if (p12)
                part = std::move(*p12);
            else
                cd::detail::push_unique(part.gaps, {cd::CoverageState::partial, "format_unsupported"});
        } else {
            part = cd::parse_cert_file(name, payload.bytes.view(), budget);
            if (part.objects.empty() && part.gaps.empty()) // a payload that is no certificate is no silent miss
                cd::detail::push_unique(part.gaps, {cd::CoverageState::partial, "format_unsupported"});
        }
        for (cd::FileObject& o : part.objects) { // the payloads were admitted to the budget as they were taken
            o.offset.reset();
            o.index = index++;
            o.props.push_back(keystore::text_prop(std::string(kProfileKindKey), profile.kind));
            o.props.push_back(keystore::text_prop(std::string(kProfilePayloadKey), payload_token(payload.payload)));
            out.objects.push_back(std::move(o));
        }
        for (cd::SourceStatus& g : part.gaps)
            cd::detail::push_unique(out.gaps, std::move(g));
    }
    if (!profile.ok) // a bound or a payload that did not read, or the budget that ended the read
        cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, read_stop == shc::BudgetStop::none ? cd::Reason{"format_unsupported"}
                                                                                          : cd::reason_of(read_stop)});
    return out;
}

} // namespace detail

/// A candidate read in full, by its magic: PEM (certificate blocks, and PKCS#7 blocks), a DER certificate, a DER
/// PKCS#7 or PKCS#12, a JKS or JCEKS file, or (by name, as it has no magic) a BKS file. Every other format, and a
/// file that is none of these, is `unsupported|format_unsupported`, never a silent clean answer. One call reads one
/// file: `budget` is that file's read budget. `scratch` holds a decrypted PKCS#12 safe, in a wiping buffer.
/// `operator_password` is the one keystore password the action
/// delivered (null when none was named, and for a per-user root): a pointer for this call only, handed to the three keystore readers and kept
/// by nothing.
[[nodiscard]] inline cd::ParsedFile parse_scan_file(const std::string& name, std::string_view bytes, shc::Budget& budget,
                                                    yuzu::shared::SecretBytes& scratch, const char* operator_password) {
    cd::ParsedFile out;
    // A tier 2 file is read only because its first bytes looked like something; when no reader claims it, it says
    // nothing (a binary file that merely starts with a SEQUENCE is not a finding). A tier 1 name is a promise of a
    // certificate file or keystore, so an unread one is `unsupported`.
    const bool tier2 = candidate(name) == cd::Admit::sniff;
    // A file named for a relative of the certificate that no decoder accepts is a file that could not be read as what its
    // name says, not a format this build lacks.
    const bool relative_name = detail::has_relative_extension(name);
    const auto unsupported = [&] {
        if (relative_name)
            cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, bytes.size() > shc::kMaxObjectBytes ? cd::Reason{"over_object_bound"} : cd::Reason{"unreadable_file"}});
        else if (!tier2)
            cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"});
    };
    // the names of a catalogue, a JWK file and a profile are read by their own reader, whatever the first bytes are
    {
        const std::string lower = shc::ascii_lower(name);
        if (extension_of(lower) == ".cat")
            return detail::parse_catalogue(bytes, budget);
        if (detail::is_jwk_name(lower))
            return detail::parse_jwk_text(bytes, budget);
        if (detail::is_profile_name(lower))
            return detail::parse_profile_file(name, bytes, budget, scratch);
    }
    // PEM text saved as UTF-16 is narrowed into a wiping buffer and read as the PEM file it is. Its offsets are mapped
    // back to the file's; an object over the bound is not delivered in pieces, which are cut from the file's own bytes
    if (shc::utf16_bom(bytes)) {
        const yuzu::shared::SecretBytes text = shc::narrow_utf16(bytes);
        if (text.view().find(kPemMarker) != std::string_view::npos) {
            out = parse_scan_file(name, text.view(), budget, scratch, operator_password);
            if (std::erase_if(out.objects, [](const cd::FileObject& o) { return o.over_bound.has_value(); }) != 0)
                cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "resource_exhausted"});
            for (cd::FileObject& o : out.objects)
                if (o.offset)
                    o.offset = 2 + 2 * *o.offset;
            return out;
        }
    }

    // the DER of a relative that no decoder before it claimed: the object of the first of `kinds` whose decoder accepts
    // the bytes, or of `sniffed`, a kind the caller's own sniff established
    const auto relative_der = [&](std::span<const shc::Kind> kinds, std::optional<shc::Kind> sniffed = std::nullopt) {
        if (bytes.size() > shc::kMaxObjectBytes) // no decoder reads it
            return detail::add_oversize_list(bytes, kinds, out);
        auto kind = detail::first_accepting(bytes, kinds, budget);
        if (!kind)
            kind = sniffed;
        if (kind && !detail::admit_signed_token(*kind, bytes.size(), budget))
            detail::gap_of_budget(out, budget);
        else if (kind)
            out.objects.push_back(ssh::detail::object_of(bytes, *kind, 0, std::nullopt, "der", false));
        return kind.has_value();
    };
    // a name the SSH grammars own is read by its grammar, never guessed from the bytes
    if (const auto grammar = ssh::ssh_grammar_of(shc::ascii_lower(name)); grammar && *grammar != shc::SshGrammar::bare_keys)
        return ssh::parse_key_file(name, bytes, ssh::KeyFormat::ssh, false, budget);
    switch (sniff_magic(bytes)) {
    case Magic::keybox:
        return ssh::parse_key_file(name, bytes, ssh::KeyFormat::keybox, false, budget);
    case Magic::openpgp:
        return ssh::parse_key_file(name, bytes, ssh::KeyFormat::openpgp, false, budget);
    case Magic::ssh:
        return ssh::parse_key_file(name, bytes, ssh::KeyFormat::ssh, false, budget);
    case Magic::pem: {
        out = cd::parse_cert_file(name, bytes, budget);
        detail::set_format(out, "pem");
        cd::ParsedFile p7 = keystore::parse_pkcs7_pem(bytes, budget);
        detail::set_format(p7, "pkcs7");
        for (cd::FileObject& o : p7.objects)
            out.objects.push_back(std::move(o));
        for (cd::SourceStatus& g : p7.gaps)
            cd::detail::push_unique(out.gaps, std::move(g));
        // an armored OpenPGP public key block in the same file (the only armor label read)
        if (bytes.find(shc::kArmorBegin) != std::string::npos) {
            cd::ParsedFile pgp = ssh::parse_key_file(name, bytes, ssh::KeyFormat::openpgp, false, budget);
            for (cd::FileObject& o : pgp.objects)
                out.objects.push_back(std::move(o));
            for (cd::SourceStatus& g : pgp.gaps)
                cd::detail::push_unique(out.gaps, std::move(g));
        }
        detail::add_pem_relatives(bytes, out, budget);
        if (relative_name && out.objects.empty() && out.gaps.empty())
            unsupported(); // no block of the file is an object of its kind
        return out;
    }
    case Magic::cvc: {
        if (shc::Kind kind = shc::Kind::cvc; detail::first_accepting(bytes, std::span<const shc::Kind>(&kind, 1), budget)) {
            out.objects.push_back(ssh::detail::object_of(bytes, kind, 0, std::nullopt, "der", false));
            return out;
        }
        if (!budget.ok()) { // the decode was refused, not declined
            detail::gap_of_budget(out, budget);
            return out;
        }
        unsupported();
        return out;
    }
    case Magic::der: {
        out = cd::parse_cert_file(name, bytes, budget);
        if (!out.objects.empty()) {
            detail::set_format(out, "der");
            return out;
        }
        // a SignedData that carries a trust list or a timestamp token is that object too. Sniffed first: only a token of
        // the wanted type has its certificates admitted by the sniff, and the PKCS#7 reader lists those without a second
        // charge
        const std::size_t before = budget.objects();
        const auto signed_kind =
            detail::first_accepting(bytes, std::span<const shc::Kind>(detail::kRelativeKinds).last(2), budget);
        if (auto p7 = keystore::parse_pkcs7_der(bytes, 0, budget, budget.objects() - before)) {
            detail::set_format(*p7, "pkcs7");
            if (signed_kind && detail::admit_signed_token(*signed_kind, bytes.size(), budget)) // the token first
                p7->objects.insert(p7->objects.begin(), ssh::detail::object_of(bytes, *signed_kind, 0, std::nullopt, "pkcs7", false));
            detail::gap_of_budget(*p7, budget);
            return std::move(*p7);
        }
        if (auto p12 = keystore::parse_pkcs12(bytes, budget, scratch, operator_password)) {
            detail::set_format(*p12, "pkcs12");
            return std::move(*p12);
        }
        // the two signed kinds were sniffed above
        if (relative_der(std::span<const shc::Kind>(detail::kRelativeKinds).first(4), signed_kind))
            return out;
        if (!budget.ok()) { // the decode was refused, not declined
            detail::gap_of_budget(out, budget);
            return out;
        }
        unsupported();
        return out;
    }
    case Magic::jks:
    case Magic::jceks: {
        const auto store = keystore::read_java_store(detail::as_bytes(bytes), budget);
        if (!store) {
            unsupported();
            return out;
        }
        out = detail::java_objects(store->entries, keystore::verify_java_integrity(budget, *store, operator_password));
        detail::set_format(out, store->jceks ? "jceks" : "jks");
        detail::gap_of_end(out, store->end, store->tally.foreign);
        detail::gap_of_budget(out, budget);
        return out;
    }
    case Magic::sqlite: {
        const auto nss = keystore::read_cert9(bytes, budget);
        if (!nss) {
            unsupported();
            return out;
        }
        if (tier2 && nss->end == keystore::NssEnd::unreadable && nss->certs.empty())
            return out; // a SQLite file with no nssPublic table: some other program's database
        std::size_t row = 0; // the certificate rows of the database, in the order they were read
        for (const keystore::NssCert& c : nss->certs) {
            cd::FileObject o;
            cd::assign_der(o, c.der);
            o.offset.reset(); // a row of a database image has no offset in the file
            o.index = row++;
            o.alias = c.nickname;
            if (!c.trust.empty())
                o.props.push_back(keystore::text_prop("nss.trust", c.trust));
            out.objects.push_back(std::move(o));
        }
        detail::set_format(out, "cert9");
        if (nss->wal_mode) // pages still in the write-ahead log are not in the image
            cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"});
        detail::gap_of_end(out, nss->end, budget.ok());
        detail::gap_of_budget(out, budget);
        return out;
    }
    case Magic::pe:
    case Magic::macho: // an image is read by range (file_reader); a tier 1 name that holds one is no certificate file
        unsupported();
        return out;
    case Magic::none: break;
    }
    if (detail::has_keystore_extension(name)) {
        if (const auto store = keystore::read_bks_store(detail::as_bytes(bytes), budget)) {
            const keystore::OpenedWith opened = keystore::verify_bks_integrity(budget, *store, operator_password);
            out = detail::java_objects(store->entries, opened);
            detail::set_format(out, "bks");
            detail::gap_of_end(out, store->end, store->tally.foreign);
            detail::gap_of_budget(out, budget);
            return out;
        }
    }
    // a file read by its name holds a relative whose DER has a short-form length (a status-only OCSP response is five
    // bytes): the sniff never admits that framing, so no magic names it
    if (!tier2 && relative_der(detail::kRelativeKinds))
        return out;
    unsupported();
    return out;
}

/// The FileParser of a scan root: each file is parsed under the read budget the slice driver built for it. The closure
/// holds `operator_password` for as long as the plan lives, which is the execute call that read it.
[[nodiscard]] inline cd::FileParser scan_parser(const char* operator_password) {
    return [operator_password](const std::string& name, std::string_view bytes, shc::Budget& budget) {
        yuzu::shared::SecretBytes scratch;
        return parse_scan_file(name, bytes, budget, scratch, operator_password);
    };
}

/// The FileRoot::parse_signature of a scan root and of a walk unit: the certificates of one signature blob of a PE or
/// Mach-O image, each with its role and `authenticode` or `macho` as the format. A PE blob is read without the zero
/// padding of its table entry (detail::without_pe_padding); a Mach-O blob is read as it is. Nothing is verified.
[[nodiscard]] inline cd::SignatureParser signature_parser() {
    return [](const std::string&, cd::BinaryFormat format, std::string_view blob, shc::Budget& budget) {
        if (format == cd::BinaryFormat::pe)
            return detail::signed_data_objects(detail::without_pe_padding(blob, budget), "authenticode", budget);
        return detail::signed_data_objects(blob, "macho", budget);
    };
}

// ---- the location tables ----
//
// Where `scan` looks. Each root is one walk of one directory tree to a fixed depth, and a root that is not there is a
// complete coverage row with reason `absent`. The tables are plain data so every OS's table is checked on every OS;
// the shells (certificates_scan_{linux,macos,win}.cpp) only resolve what the OS has to resolve (the mount table, the
// known folders, the local users) and hand the roots to scan_source.

/// Whether `X:/...` names an absolute path on this host. On a POSIX host it is a relative one.
#ifdef _WIN32
inline constexpr bool kDriveRoots = true;
#else
inline constexpr bool kDriveRoots = false;
#endif

/// One directory tree to walk: an absolute path in the walker's form (`/` separated, `X:/...` on Windows) and how
/// many directory levels below it are walked.
struct ScanRoot {
    std::string path;
    std::size_t depth = 0;
    std::string user{}; ///< the local account a per-user root belongs to (Linux), which the rows say; empty for any other root
    /// A directory read by name only (ssh.hpp's key directories): the rule that opens a file, empty for the general
    /// candidate rule, which also selects the key-file parser; `key_sibling` asks for the presence answer of a `.pub`
    /// file; `owner` is the account whose files are accepted besides root's (ADR-0070 D8: owner and one link).
    std::function<cd::Admit(const std::string&)> admit{};
    bool key_sibling = false;
    std::optional<std::uint64_t> owner{};
    /// Whether the path may be a drive form (`X:/...`): true for a Windows root, and on a Windows host for any.
    bool drive_path = kDriveRoots;
};

struct RootSpec {
    std::string_view path;
    std::size_t depth;
};

/// A root is absolute on the platform it belongs to (`drive_paths`: a drive form is absolute there), has no NUL, and
/// no `.`, `..` or empty component (a trailing slash included): a table never holds one and a root spelled that way is
/// never opened (scan_source).
[[nodiscard]] inline bool valid_root(std::string_view p, bool drive_paths = kDriveRoots) noexcept {
    const bool drive = drive_paths && p.size() >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && p[2] == '/';
    if (p.empty() || p.find('\0') != std::string_view::npos || p.size() > cd::kMaxPositionBytes || !(p[0] == '/' || drive))
        return false;
    if (p.size() > 1 && p.back() == '/') // a trailing slash is an empty component: `/a/b/` is not a root
        return false;
    std::string_view rest = drive ? p.substr(3) : p.substr(1);
    if (rest.empty())
        return p.size() == 1; // "/" and nothing shorter than a drive root
    while (!rest.empty()) {
        const std::size_t slash = rest.find('/');
        const std::string_view part = rest.substr(0, slash);
        if (part.empty() || part == "." || part == "..")
            return false;
        rest = slash == std::string_view::npos ? std::string_view{} : rest.substr(slash + 1);
    }
    return true;
}

inline constexpr std::array<RootSpec, 7> kLinuxRoots = {{
    {"/etc", 4},
    {"/etc/pki/ca-trust/extracted/java", 1},
    {"/opt", 4},
    {"/srv", 4},
    {"/usr/local/etc", 3},
    {"/usr/lib/jvm", 4},
    {"/usr/java", 4},
}};
/// Below each local user's home (Linux only: ADR-3010 D10a leaves the per-user profiles of Windows and macOS unread).
inline constexpr std::array<RootSpec, 4> kLinuxUserRoots = {{
    {".pki/nssdb", 1},
    {".mozilla/firefox", 2},
    {"snap/firefox/common/.mozilla/firefox", 2},
    {".thunderbird", 2},
}};
inline constexpr std::array<RootSpec, 5> kMacosRoots = {{
    {"/private/etc", 4},
    {"/opt", 4},
    {"/usr/local/etc", 3},
    {"/Library/Java/JavaVirtualMachines", 6},
    {"/Library/Application Support", 3},
}};
/// Below `Program Files` and `Program Files (x86)`.
inline constexpr std::array<RootSpec, 8> kWindowsProgramFilesRoots = {{
    {"Java", 4},
    {"Eclipse Adoptium", 4},
    {"Amazon Corretto", 4},
    {"Zulu", 4},
    {"OpenJDK", 4},
    {"Apache Software Foundation", 4},
    {"OpenVPN/config", 2},
    {"PostgreSQL", 3},
}};
/// Below the system drive's root.
inline constexpr std::array<RootSpec, 3> kWindowsSystemDriveRoots = {{
    {"nginx/conf", 2},
    {"Apache24/conf", 3},
    {"xampp/apache/conf", 3},
}};
/// Below each local user's home (Linux only): the SSH and GnuPG directories, read by name only (never a private key
/// file) and only for a file that root or the home's own account owns, with one link. A separate table so the browser and NSS table
/// above keeps its two-member entries. These two names are the one spelling of the directories: linux_roots builds the
/// dedicated roots from them, and outermost_key_dir finds them below every other root.
inline constexpr std::array<RootSpec, 2> kLinuxUserKeyRoots = {{
    {".ssh", 1},
    {".gnupg", 1},
}};

static_assert(kLinuxUserKeyRoots.size() == 2, "scan_dir_rule holds one DirRule per entry, in this order: .ssh, .gnupg");

/// Where the OUTERMOST key directory of a path ends: `rule` indexes kLinuxUserKeyRoots and `path.substr(0, end)` is the key
/// directory itself. The components are compared in ASCII lower case.
struct KeyDirAt {
    std::size_t rule;
    std::size_t end;
};
[[nodiscard]] inline std::optional<KeyDirAt> outermost_key_dir(std::string_view path) {
    for (std::size_t at = 0; at <= path.size();) {
        const std::size_t slash = path.find('/', at);
        const std::size_t end = slash == std::string_view::npos ? path.size() : slash;
        const std::string component = shc::ascii_lower(std::string(path.substr(at, end - at)));
        for (std::size_t i = 0; i < kLinuxUserKeyRoots.size(); ++i)
            if (component == kLinuxUserKeyRoots[i].path)
                return KeyDirAt{i, end};
        at = end + 1;
    }
    return std::nullopt;
}

/// The most local users whose homes are scanned; the rest are a `walk_budget` gap.
inline constexpr std::size_t kMaxScanUsers = 64;

/// The roots a Windows plan holds, from the known folders the shell resolved (in the walker's form, nothing from an
/// environment variable). A folder that did not resolve contributes nothing; the shell says so. No path is ever
/// built under the users directory: the per-user profiles are `not_attempted|user_dir_unmeasured` (ADR-3010 D10a).
[[nodiscard]] inline std::vector<ScanRoot> windows_roots(const std::optional<std::string>& program_data,
                                                         const std::optional<std::string>& program_files,
                                                         const std::optional<std::string>& program_files_x86,
                                                         const std::optional<std::string>& system_drive) {
    std::vector<ScanRoot> out;
    if (program_data)
        out.push_back({*program_data, 4});
    for (const auto* base : {&program_files, &program_files_x86})
        if (*base)
            for (const RootSpec& r : kWindowsProgramFilesRoots)
                out.push_back({**base + "/" + std::string(r.path), r.depth});
    if (system_drive)
        for (const RootSpec& r : kWindowsSystemDriveRoots)
            out.push_back({*system_drive + "/" + std::string(r.path), r.depth});
    for (ScanRoot& r : out)
        r.drive_path = true; // Windows roots, whatever host builds the plan
    return out;
}

/// A local account that has a home to read, as /etc/passwd names it.
struct LocalUser {
    std::string name;
    std::string home;
    std::uint64_t uid = 0; ///< the uid of the first /etc/passwd line that names this home
};

/// The Linux roots: the fixed table, then each given user's browser and NSS profile directories and the user's `.ssh`
/// and `.gnupg`, which carry the user's name so a row says whose they are. The key directories carry the account's uid:
/// a file there is parsed only when root or that account owns it and it has one link (ADR-0070 D8). The browser and NSS
/// roots carry no owner.
[[nodiscard]] inline std::vector<ScanRoot> linux_roots(const std::vector<LocalUser>& users) {
    std::vector<ScanRoot> out;
    for (const RootSpec& r : kLinuxRoots)
        out.push_back({std::string(r.path), r.depth});
    for (const LocalUser& u : users) {
        for (const RootSpec& r : kLinuxUserRoots)
            out.push_back({u.home + "/" + std::string(r.path), r.depth, u.name});
        out.push_back({.path = u.home + "/" + std::string(kLinuxUserKeyRoots[0].path),
                       .depth = kLinuxUserKeyRoots[0].depth,
                       .user = u.name,
                       .admit = ssh::ssh_user_dir_admit,
                       .key_sibling = true,
                       .owner = u.uid});
        out.push_back({.path = u.home + "/" + std::string(kLinuxUserKeyRoots[1].path),
                       .depth = kLinuxUserKeyRoots[1].depth,
                       .user = u.name,
                       .admit = ssh::gnupg_dir_admit,
                       .owner = u.uid});
    }
    return out;
}

/// One /etc/passwd line, split ONCE for both readers of the file (local_user_homes, the accounts the plan scans, and
/// linux_accounts, the accounts the classifier knows): `parsed` is false for a line of fewer than seven fields or a uid that
/// is no number (at most ten digits). `home` has ONE trailing `/` stripped and is empty for an account with no home (an empty
/// field, `/` and `/nonexistent`).
struct PasswdLine {
    bool parsed = false;
    std::string_view name{};
    std::uint64_t uid = 0;
    std::string_view home{};
};

[[nodiscard]] inline PasswdLine parse_passwd_line(std::string_view line) {
    std::array<std::string_view, 7> f{};
    std::size_t n = 0;
    while (n < f.size()) {
        const std::size_t colon = line.find(':');
        f[n++] = line.substr(0, colon);
        if (colon == std::string_view::npos)
            break;
        line = line.substr(colon + 1);
    }
    PasswdLine out;
    if (n < 7 || f[2].empty() || f[2].size() > 10)
        return out;
    const auto [end, ec] = std::from_chars(f[2].data(), f[2].data() + f[2].size(), out.uid);
    if (ec != std::errc{} || end != f[2].data() + f[2].size())
        return out;
    out.parsed = true;
    out.name = f[0];
    std::string_view home = f[5];
    if (home.size() > 1 && home.back() == '/')
        home.remove_suffix(1);
    if (!home.empty() && home != "/" && home != "/nonexistent")
        out.home = home;
    return out;
}

/// The local users of an /etc/passwd text: uid 0 and every uid from 1000, each home once. A home is stripped of ONE
/// trailing `/`; `/`, `//` (stripped to `/`), `/nonexistent` and an empty home are accounts with no home and stay
/// silent; any other home that is not a valid root (relative, a `.` or `..` component, an empty component inside the
/// path such as `/a//b`) is counted in `dropped`, so the shell can say a user was left out. At most `max_users` users;
/// past it `truncated` is set and the rest are not read. Pure: the shell reads the file (a size-capped no-follow read
/// with no deadline of its own, ADR-3008 D7: this host has no enumeration call that avoids a name-service lookup).
struct LocalUsers {
    std::vector<LocalUser> users;
    bool truncated = false;
    std::size_t dropped = 0; ///< eligible accounts whose home path could not be used
};

[[nodiscard]] inline LocalUsers local_user_homes(std::string_view passwd, std::size_t max_users = kMaxScanUsers) {
    LocalUsers out;
    while (!passwd.empty()) {
        const std::size_t eol = passwd.find('\n');
        const std::string_view line = passwd.substr(0, eol);
        passwd = eol == std::string_view::npos ? std::string_view{} : passwd.substr(eol + 1);
        const PasswdLine acct = parse_passwd_line(line);
        if (!acct.parsed || (acct.uid != 0 && acct.uid < 1000) || acct.home.empty())
            continue; // an unreadable line, a system account, or an account with no home
        if (acct.name.empty()) {
            ++out.dropped; // no name: its roots could not say they are a user's, so the delivered password would reach them
            continue;
        }
        if (!valid_root(acct.home)) {
            ++out.dropped;
            continue;
        }
        if (std::ranges::any_of(out.users, [&](const LocalUser& u) { return u.home == acct.home; }))
            continue;
        if (out.users.size() >= max_users) {
            out.truncated = true;
            break;
        }
        out.users.push_back({std::string(acct.name), std::string(acct.home), acct.uid});
    }
    return out;
}

// ---- who can write where: the one classifier (ADR-3010 D10c) ----
//
// One question decides the keystore password, the parser, the owner rule and the user-directory prune of every file the scan
// and the walk read: WHO CAN WRITE THE DIRECTORY the file is in. A directory below an account's home is that account's;
// a `.ssh` or `.gnupg` directory is read by name under the owner rule; anything else is the machine's, and only a machine
// directory is handed the delivered password. The answer is by the directory, never by the table a root came from.

/// What a directory is. `key`: the outermost component of its path is a `.ssh` or `.gnupg`. `user`: it is, or lies below,
/// the home of a local account. `machine`: everything else, and only when the accounts of the device are known whole.
enum class DirClass { machine, user, key };

/// The accounts of this device as the OS's own list says, the one input of classify_dir that is not a path. Linux: every
/// /etc/passwd account's home, a service account's included, and the accounts whose roots the plan reads. Windows: the
/// profile directories of the ProfileList (labels, `/D:/Profiles/alice`). macOS: nothing; a home is a path rule.
struct Accounts {
    fsr::Os os = fsr::Os::linux_os;
    /// False when the list could not be had whole (an unreadable, truncated or partly unparsed passwd): no directory is
    /// machine, so the delivered password reaches none.
    bool complete = true;
    std::set<std::string, std::less<>> homes{};  ///< Linux: absolute, normalised, never `/`
    std::vector<std::string> profile_roots{};    ///< Windows: the labels of the profile directories
    std::vector<LocalUser> scanned{};            ///< Linux: the accounts the plan reads: each has a dedicated root per key directory
};

/// A macOS path below a volume mounted at `/Volumes/<name>`, spelled as that volume spells it (its own root is `/`):
/// `/Volumes/X/Users/jsmith` is `/Users/jsmith`. The path itself when it is not below such a volume, or is the volume's
/// own root.
[[nodiscard]] constexpr std::string_view without_volume(std::string_view path) noexcept {
    constexpr std::string_view kVolumes = "/Volumes/";
    if (!path.starts_with(kVolumes))
        return path;
    const std::size_t slash = path.find('/', kVolumes.size());
    return slash == std::string_view::npos || slash == kVolumes.size() ? path : path.substr(slash);
}

struct DirVerdict {
    DirClass cls = DirClass::machine;
    std::optional<std::size_t> key_rule{}; ///< key: the index into kLinuxUserKeyRoots of the outermost key directory
    std::string_view key_root{};           ///< key: that directory's path, a view into the classified path
    /// key: the index into Accounts::scanned of the account whose dedicated root reads this directory, when the outermost
    /// key directory is that account's own `.ssh` or `.gnupg`. No other root reads it.
    std::optional<std::size_t> account{};
    /// The delivered keystore password is tried in a machine directory and nowhere else.
    [[nodiscard]] bool password() const noexcept { return cls == DirClass::machine; }
};

/// A path in a user profile directory of Windows or macOS (never Linux: a Linux home is read, so it is the accounts list that
/// names one). macOS: the path rule (`/Users/<name>`, `/private/var/root`), applied to the path and to the path below its
/// `/Volumes/<name>` volume, so a home on a mounted volume counts (`/Volumes/X/Users/alice`; the volume itself and
/// `/Volumes/X/Users/Shared` do not). Windows: the walker's path `D:/Profiles/alice` is the label `/D:/Profiles/alice`, compared
/// with the `/<volume>/Users/<name>` rule and with the profile directories the ProfileList named (`profile_roots`, as labels).
/// The ONE rule behind the classifier's user class and the walk's user-directory prune.
[[nodiscard]] inline bool in_user_profile(std::string_view dir, fsr::Os os, std::span<const std::string> profile_roots) {
    switch (os) {
    case fsr::Os::linux_os: return false;
    case fsr::Os::macos: return fsr::is_user_profile_path(dir, os) || fsr::is_user_profile_path(without_volume(dir), os);
    case fsr::Os::windows: {
        const std::string label = "/" + std::string(dir);
        return fsr::is_user_profile_path(label, os) || fsr::under_user_root(label, profile_roots);
    }
    }
    return false;
}

/// Whether `dir` is, or lies below, a user's home under the rule of `accounts.os`. Linux: below the home of any account the
/// list names. macOS and Windows: in_user_profile.
[[nodiscard]] inline bool in_home(std::string_view dir, const Accounts& accounts) {
    if (accounts.os != fsr::Os::linux_os)
        return in_user_profile(dir, accounts.os, accounts.profile_roots);
    for (std::size_t at = dir.find('/', 1); at != std::string_view::npos; at = dir.find('/', at + 1))
        if (accounts.homes.contains(dir.substr(0, at)))
            return true;
    return accounts.homes.contains(dir);
}

/// The one classifier. `dir` is absolute, in the walker's form. A user directory of Windows or macOS is never entered, so
/// nothing below one is a key directory there: user first. On Linux a home is read, and a key directory in it is read by
/// name under its owner rule: key first.
[[nodiscard]] inline DirVerdict classify_dir(std::string_view dir, const Accounts& accounts) {
    DirVerdict v;
    const bool home = in_home(dir, accounts);
    if (home && accounts.os != fsr::Os::linux_os) {
        v.cls = DirClass::user;
        return v;
    }
    if (const auto key = outermost_key_dir(dir)) {
        v.cls = DirClass::key;
        v.key_rule = key->rule;
        v.key_root = dir.substr(0, key->end);
        const std::string_view name = kLinuxUserKeyRoots[key->rule].path;
        for (std::size_t i = 0; i < accounts.scanned.size() && !v.account; ++i) {
            const LocalUser& u = accounts.scanned[i];
            if (v.key_root.size() == u.home.size() + 1 + name.size() && v.key_root.starts_with(u.home) &&
                v.key_root[u.home.size()] == '/' && v.key_root.substr(u.home.size() + 1) == name)
                v.account = i;
        }
        return v;
    }
    // an incomplete list cannot say a directory is the machine's: it is read, but never with the password
    v.cls = home || !accounts.complete ? DirClass::user : DirClass::machine;
    return v;
}

/// The Linux accounts of an /etc/passwd text, every one whatever its uid (a service account's home is its own: #9756):
/// each home once, `/`, `/nonexistent` and an empty home left out as no home. A line that cannot be read (fewer than seven
/// fields, a uid that is no number) or a home that is no valid root leaves the list incomplete; so does a passwd that could
/// not be read (`nullopt`). `scanned` are the accounts the plan reads (local_user_homes).
[[nodiscard]] inline Accounts linux_accounts(const std::optional<std::string>& passwd, std::vector<LocalUser> scanned) {
    Accounts out;
    out.scanned = std::move(scanned);
    if (!passwd) {
        out.complete = false;
        return out;
    }
    std::string_view rest = *passwd;
    while (!rest.empty()) {
        const std::size_t eol = rest.find('\n');
        const std::string_view line = rest.substr(0, eol);
        rest = eol == std::string_view::npos ? std::string_view{} : rest.substr(eol + 1);
        if (line.empty())
            continue;
        const PasswdLine acct = parse_passwd_line(line);
        if (!acct.parsed || (!acct.home.empty() && !valid_root(acct.home)))
            out.complete = false;
        else if (!acct.home.empty())
            out.homes.emplace(acct.home);
    }
    return out;
}

/// The source kind of every scan source.
inline const std::string kScanKind(cd::kScanSourceKinds[0]);

/// The one row that says the per-user profile directories of Windows and macOS are not read (ADR-3010 D10a: nothing measured
/// them under antivirus, cloud placeholders and consent prompts). Both shells add exactly this source, so the status
/// they report is one definition, pinned by a test.
[[nodiscard]] inline cd::Source user_profiles_source() {
    return cd::status_source("scan:user_profiles", kScanKind, {cd::CoverageState::not_attempted, "user_dir_unmeasured"});
}

/// `leg` with `retype` applied to every listing it gives (a directory and its entries): the way a walk keeps out of a
/// directory is to type its entry `other`, which the walker completes by name with no visit, no listing and no gap.
[[nodiscard]] inline cd::FileLeg
retyped_listings(cd::FileLeg leg, std::function<void(const std::string& dir, std::vector<cd::fsw::DirEntry>&)> retype) {
    if (leg.fs.list)
        leg.fs.list = [inner = std::move(leg.fs.list), retype](const std::string& dir, std::size_t cap) {
            cd::fsw::ListResult r = inner(dir, cap);
            retype(dir, r.entries);
            return r;
        };
    if (leg.fs.list_page)
        leg.fs.list_page = [inner = std::move(leg.fs.list_page), retype](const std::string& dir, const cd::fsw::ListFloor& floor,
                                                                        std::size_t cap, const std::function<bool()>& stop) {
            cd::fsw::ListResult r = inner(dir, floor, cap, stop);
            retype(dir, r.entries);
            return r;
        };
    return leg;
}

/// FileRoot::dir_rule of a scan root and of a walk unit: the verdict of classify_dir for the directory, turned into what
/// the file source does there, in ONE place for candidate selection, the parser, the delivered password, the owner and
/// link rule and the skip.
///  - key: a dedicated root reads only a directory of its own account's key directory (`account` is that account and the
///    key directory is the root); every other directory of a dedicated root is skipped. A general root skips a key
///    directory a dedicated root reads (so a file is read by one source, in either nesting) and reads any other key
///    directory by file name under the owner of its containing directory (ADR-3010 D4).
///  - user: read with no password on Linux (a home is read: ADR-3010 D10a); never entered on Windows and macOS.
///  - machine: a dedicated root reads nothing here; a general root reads by the candidate rule, with the delivered password
///    when there is one (`operator_password`; none for a container layer and for the walk).
/// `accounts` null: an account list that is not known, so no directory is machine and the delivered password reaches none
/// (the seam fails closed by default). Without a password the rule is the same either way.
[[nodiscard]] inline std::function<const cd::DirRule*(std::string_view)>
scan_dir_rule(const ScanRoot& root, const char* operator_password, std::shared_ptr<const Accounts> accounts) {
    if (!accounts)
        accounts = std::make_shared<const Accounts>(Accounts{.complete = false});
    cd::DirRule with_password;
    if (operator_password != nullptr)
        with_password.parse = scan_parser(operator_password);
    return [path = root.path, dedicated = static_cast<bool>(root.admit), accounts = std::move(accounts), skip = cd::DirRule{.skip = true},
            with_password = std::move(with_password), password = operator_password != nullptr,
            keys = std::array<cd::DirRule, 2>{{{false, ssh::ssh_user_dir_admit, ssh::key_dir_parser(), ssh::ssh_key_sibling, true},
                                               {false, ssh::gnupg_dir_admit, ssh::key_dir_parser(), {}, true}}}](
               std::string_view dir) -> const cd::DirRule* {
        const DirVerdict v = classify_dir(dir, *accounts);
        switch (v.cls) {
        case DirClass::key:
            if (dedicated)
                return v.account && v.key_root == path ? nullptr : &skip;
            return v.account ? &skip : &keys[*v.key_rule];
        case DirClass::user: return dedicated || accounts->os != fsr::Os::linux_os ? &skip : nullptr;
        case DirClass::machine: return dedicated ? &skip : password ? &with_password : nullptr;
        }
        return &skip;
    };
}

/// The file source of one root: the shared file source with the scan's candidate rule, sniff, parser and the #9364
/// control, under the id `scan:<path>`. The parser holds no password: only a directory the classifier calls machine is
/// handed the delivered one (scan_dir_rule). A dedicated root (an `admit` rule: a per-user `.ssh` or `.gnupg`) reads its
/// key files by name. The root's path must be valid (valid_root): the callers check it.
[[nodiscard]] inline cd::FileRoot scan_file_root(const ScanRoot& root, const cd::FileLeg& leg, const char* operator_password,
                                                 std::shared_ptr<const Accounts> accounts = nullptr,
                                                 std::shared_ptr<const std::vector<cd::ReadRoot>> read_roots = nullptr) {
    cd::FileRoot fr;
    fr.id = "scan:" + root.path;
    fr.kind = std::string(cd::kScanSourceKinds[0]);
    fr.root = root.path;
    fr.store_id = root.path;
    fr.parse = root.admit ? ssh::key_dir_parser() : scan_parser(nullptr);
    fr.depth = root.depth;
    fr.user = root.user;
    fr.admit = root.admit ? root.admit : std::function<cd::Admit(const std::string&)>(candidate);
    fr.dir_rule = scan_dir_rule(root, operator_password, std::move(accounts));
    fr.owner = root.owner;
    if (root.key_sibling)
        fr.key_sibling = ssh::ssh_key_sibling;
    fr.sniff_hit = sniff_hit;
    fr.parse_signature = signature_parser();
    fr.verify_multi_chunk = true;
    fr.read_roots = std::move(read_roots);
    fr.judge_key_names = static_cast<bool>(root.admit); // a dedicated root: a key file it cannot open is a gap, not no key
    fr.reader = cd::Reader::scan; // every scan root reads by the scan's rules, a dedicated key root included
    return fr;
}

/// The source of one root: a walk over scan_file_root. A root that is not a valid root (a `..` component, a relative
/// path) opens nothing: it is a failed source, never a walk of wherever it resolves.
[[nodiscard]] inline cd::Source scan_source(const ScanRoot& root, const cd::FileLeg& leg, const char* operator_password,
                                            std::shared_ptr<const Accounts> accounts = nullptr,
                                            std::shared_ptr<std::vector<cd::ReadRoot>> read_roots = nullptr) {
    const std::string id = "scan:" + root.path;
    if (!valid_root(root.path, root.drive_path))
        return cd::failed_source(id, kScanKind);
    // a user directory of Windows or macOS is never entered, whatever root reaches it (ADR-3010 D10a): not as a child of a
    // root, and not as the root itself
    cd::FileLeg walked = leg;
    if (accounts && accounts->os != fsr::Os::linux_os) {
        if (classify_dir(root.path, *accounts).cls == DirClass::user)
            return cd::status_source(id, kScanKind, {cd::CoverageState::not_attempted, "user_dir_unmeasured"});
        walked = retyped_listings(std::move(walked), [accounts](const std::string& dir, std::vector<cd::fsw::DirEntry>& entries) {
            for (cd::fsw::DirEntry& e : entries)
                if (e.type == cd::fsw::DirEntry::Type::dir && !e.gap &&
                    classify_dir(cd::fsw::walk_detail::join(dir, e.name), *accounts).cls == DirClass::user)
                    e.type = cd::fsw::DirEntry::Type::other;
        });
    }
    cd::FileRoot fr = scan_file_root(root, walked, operator_password, std::move(accounts), read_roots);
    if (read_roots) // a root that is walked is a root a link of the plan may be read in
        read_roots->push_back(cd::read_root_of(fr));
    cd::Source s;
    s.id = id;
    s.kind = fr.kind;
    s.read = cd::file_reader(std::move(fr), walked);
    return s;
}

// ---- container layers (ADR-3010 container source) ----
//
// The plan holds exactly two sources for the container stores of a Linux host, whatever the stores hold: a cursor names
// its source by id, so a source per layer would read as a source that left the plan (`plan_changed`) whenever a
// container started or stopped between two slices. Each source resolves its store (resolve_layers, which uses only the
// store's own metadata files, never a runtime socket) once per slice and then reads the layers it names, in key order,
// each as a walk of its root under the machine roots' candidate, sniff and key-directory rules and a parser with NO
// delivered secret: a layer's files belong to whoever built the image, so a keystore password the operator delivered for
// the host is never tried on one.

/// The walk depth below a layer's root.
inline constexpr std::size_t kLayerDepth = 6;
/// The time one resolve of a store may take on the leg's clock. A resolve cut by it delivers nothing and moves nowhere,
/// so the engine ends the source `partial` with `no_progress`; one cut by the action's stop is retried by the next slice.
inline constexpr std::chrono::seconds kLayerResolveBudget{10};

struct LayerStore {
    std::string_view id; ///< the source id: fixed, never derived from what the store holds
    std::string_view root;
    layers::StoreKind kind;
};

inline constexpr std::array<LayerStore, 2> kLayerStores = {{
    {"scan:container_layers:docker_overlay2", "/var/lib/docker", layers::StoreKind::docker_overlay2},
    {"scan:container_layers:containers_storage", "/var/lib/containers/storage", layers::StoreKind::containers_storage},
}};

/// The one row that says the container stores of Windows and macOS are not read.
[[nodiscard]] inline cd::Source container_layers_unsupported_source() {
    return cd::status_source("scan:container_layers", kScanKind, {cd::CoverageState::unsupported, "not_supported_here"});
}

/// The boundary of resolve_layers over the leg: every byte comes from the leg's bounded content read and every listing
/// from its listing, and the owner and link count handed back are those of the read or listing that delivered the data,
/// never of a separate lookup by path. `stop` is asked before every call by the header and between the chunks of a read.
/// A read of `cap` bytes asks for one more: a file longer than its cap is delivered as `over` with no byte of it.
/// Every chunk call opens the file again by path, so only the bytes of one call rest on one handle (ADR-3010 D10f): a
/// file assembled from more than one chunk call is read a second time and compared byte for byte, in the order
/// file_reader classifies its own second read (the first read before the second, the second before the compare), and a
/// difference is `changed`: nothing of the file is delivered. The second read is asked for one byte past the first, and
/// is made only when both fit in `room`; when they do not, the file is `over`. `read_bytes` is every byte a chunk call
/// delivered, a read that then failed included, plus the size asked by a chunk call that failed `changed`, `io`,
/// `busy` or `unanswered` (it may have read bytes it did not hand back).
[[nodiscard]] inline layers::StoreFs layer_store_fs(const cd::FileLeg& leg, std::function<bool()> stop) {
    layers::StoreFs fs;
    fs.stop = stop;
    fs.read_small = [leg, stop = std::move(stop)](std::string_view path, std::size_t cap, std::size_t room) {
        layers::ReadSmall out;
        const std::string file(path);
        std::size_t chunk_calls = 0; // chunk calls that delivered bytes
        const auto read_whole = [&](std::size_t max_bytes) {
            cd::rd::ReadBudget budget;
            budget.max_bytes = max_bytes;
            budget.chunk_bytes = cd::kFileChunkBytes;
            budget.deadline = leg.fs.now() + cd::kFileReadDeadline;
            return cd::rd::read_bounded(
                [&](std::uint64_t offset, std::size_t n) {
                    cd::rd::Chunk c = leg.read_chunk(file, offset, n);
                    if (c.status == cd::rd::ReadStatus::ok && !c.bytes.empty())
                        ++chunk_calls;
                    // counted here: a failed read hands back none of its bytes. A chunk call that itself failed in a
                    // way the OS may already have read (`changed`, `io`, `busy`, `unanswered`) delivers none, so it is charged
                    // the size it asked for (ADR-3010 D10a: each byte read is charged).
                    const bool may_have_read = c.status == cd::rd::ReadStatus::changed ||
                                               c.status == cd::rd::ReadStatus::io ||
                                               c.status == cd::rd::ReadStatus::busy ||
                                               c.status == cd::rd::ReadStatus::unanswered;
                    out.read_bytes += may_have_read ? (std::max)(n, c.bytes.size()) : c.bytes.size();
                    return c;
                },
                0, budget, leg.fs.now, stop);
        };
        cd::rd::ReadResult read = read_whole(cap + 1); // one byte past the cap says the file is over it
        switch (read.stop) {
        case cd::rd::ReadStop::complete:
        case cd::rd::ReadStop::budget_bytes: break;
        case cd::rd::ReadStop::failed:
            if (stop && stop()) { // a read the stop cut after the pace answers `busy`: a cut, never a verdict on the file
                out.state = layers::ReadState::stopped;
                return out;
            }
            out.state = read.status == cd::rd::ReadStatus::not_found           ? layers::ReadState::absent
                        : read.status == cd::rd::ReadStatus::permission_denied ? layers::ReadState::permission_denied
                                                                                : layers::ReadState::failed;
            return out;
        case cd::rd::ReadStop::stopped:
        case cd::rd::ReadStop::budget_time: out.state = layers::ReadState::stopped; return out; // cut: the header ends the resolve
        }
        out.state = layers::ReadState::ok;
        if (read.bytes.size() > cap) { // over: the bytes stay in `read`, whose destructor zeroes the block; none is delivered or compared
            out.over = true;
            return out;
        }
        if (chunk_calls > 1) {
            if (out.read_bytes > room || read.bytes.size() + 1 > room - out.read_bytes) {
                out.over = true; // the second read does not fit in what the store has left: the file is not used
                return out;
            }
            chunk_calls = 0;
            cd::rd::ReadResult again = read_whole(read.bytes.size() + 1); // a byte more than the first is a change
            // The second read is classified BEFORE its content is compared: one that failed (a file gone, or not a
            // regular file when read again, is a change) or was cut is that, never a content change.
            switch (again.stop) {
            case cd::rd::ReadStop::complete:
            case cd::rd::ReadStop::budget_bytes: break;
            case cd::rd::ReadStop::failed:
                if (stop && stop()) {
                    out.state = layers::ReadState::stopped;
                    return out;
                }
                out.state = again.status == cd::rd::ReadStatus::permission_denied ? layers::ReadState::permission_denied
                            : (again.status == cd::rd::ReadStatus::not_found || again.status == cd::rd::ReadStatus::link ||
                               again.status == cd::rd::ReadStatus::not_regular || again.status == cd::rd::ReadStatus::changed)
                                ? layers::ReadState::changed
                                : layers::ReadState::failed;
                return out;
            case cd::rd::ReadStop::stopped:
            case cd::rd::ReadStop::budget_time: out.state = layers::ReadState::stopped; return out;
            }
            if (again.stop != read.stop || again.bytes != read.bytes) { // both buffers are in memory: compared as they are
                out.state = layers::ReadState::changed;
                return out;
            }
        }
        out.bytes = std::move(read.bytes);
        if (read.stamp) {
            out.owner = read.stamp->owner;
            out.links = read.stamp->links;
        }
        return out;
    };
    fs.list_dir = [leg](std::string_view path, std::size_t cap) {
        layers::ListDir out;
        const std::string dir(path);
        const cd::fsw::ListResult listed = leg.fs.list(dir, cap);
        if (listed.error) {
            // a missing directory is `absent`: the listing has no cause for it, so the root check says what it is
            out.state = listed.cause == cd::fsw::ListError::permission_denied              ? layers::ReadState::permission_denied
                        : leg.root_state(dir) == cd::fsw::RootState::not_found ? layers::ReadState::absent
                                                                                : layers::ReadState::failed;
            return out;
        }
        out.state = layers::ReadState::ok;
        out.names.reserve(listed.entries.size());
        for (const cd::fsw::DirEntry& entry : listed.entries)
            out.names.push_back(entry.name);
        out.owner = listed.owner;
        out.truncated = listed.truncated;
        return out;
    };
    return fs;
}

namespace detail {

/// What one store source holds between its reads within one slice.
struct LayerRun {
    std::optional<layers::Layers> answer; ///< resolved on the first read that was not cut
    bool gaps_given = false;
};

/// A position inside a store source: the layer's key and, after a `|`, the position inside that layer's own walk.
[[nodiscard]] inline std::string layer_position(std::string_view key, std::string_view inner) {
    std::string out(key);
    if (!inner.empty()) {
        out += '|';
        out += inner;
    }
    return out;
}

inline void add_layer_props(cd::Item& item, const layers::LayerRoot& layer) {
    const auto add = [&](std::string_view key, std::string_view value, shc::FieldType type = shc::FieldType::text) {
        if (!value.empty())
            item.occ.props.push_back({std::string(key), type, std::string(value), value.size(), false});
    };
    add("image.store", layer.store);
    add("image.id", layer.image_id);
    add("image.name", layer.image_name);
    if (layer.image_refs != 0)
        add("image.refs", std::to_string(layer.image_refs), shc::FieldType::integer);
    add("image.layer", layer.layer);
    add("image.container", layer.container);
    const std::string_view path = item.occ.store_or_path;
    if (path.size() > layer.path.size() && path.starts_with(layer.path) && path[layer.path.size()] == '/')
        add("image.path", path.substr(layer.path.size()));
}

/// One read of a store source. `position` is empty at the start of the store, else a layer's key and the position
/// inside that layer (layer_position).
[[nodiscard]] inline cd::Chunk read_layer_store(LayerRun& run, const LayerStore& store, const cd::FileLeg& leg,
                                                const std::string& position, std::size_t max_items, std::size_t max_bytes) {
    cd::Chunk chunk;
    if (!run.answer) {
        // the resolve's stop: the action's own, or the resolve's time budget on the leg's clock; `stopped` says which
        const auto cut_at = leg.fs.now() + kLayerResolveBudget;
        const auto stopped = std::make_shared<bool>(false);
        layers::Layers resolved = layers::resolve_layers(
            layer_store_fs(leg,
                           [leg, cut_at, stopped] {
                               if (leg.stop && leg.stop())
                                   *stopped = true;
                               return *stopped || leg.fs.now() >= cut_at;
                           }),
            store.root, store.kind);
        if (resolved.interrupted || *stopped) { // a cut resolve is never used in part: the next read resolves again
            chunk.finished = false;
            chunk.end_position = position;
            chunk.interrupted = *stopped; // the budget alone is a read that moves nowhere, which the engine bounds
            return chunk;
        }
        run.answer = std::move(resolved);
    }
    const layers::Layers& answer = *run.answer;
    if (answer.state == "inaccessible") {
        chunk.ok = false;
        chunk.failure = cd::status_of(answer.state, answer.reason);
        return chunk;
    }
    if (answer.state == "complete" && answer.reason == "absent") {
        chunk.complete_reason = "absent";
        return chunk;
    }
    if (!run.gaps_given) { // the store's own gaps, once per slice
        run.gaps_given = true;
        if (answer.state == "partial") {
            chunk.gaps.push_back(cd::status_of(answer.state, answer.reason));
            for (const auto& [state, reason] : answer.more)
                chunk.gaps.push_back(cd::status_of(state, reason));
        }
    }
    // the first layer whose key is not below the position: a layer that is gone starts the next one from its beginning,
    // and a layer that appeared below the position is not read by this run
    const std::string key = position.substr(0, position.find('|'));
    const auto at = position.empty() ? answer.roots.begin()
                                     : std::ranges::lower_bound(answer.roots, key, {}, &layers::LayerRoot::key);
    if (at == answer.roots.end())
        return chunk;
    const layers::LayerRoot& layer = *at;
    const std::string inner = at->key == key && position.size() > key.size() ? position.substr(key.size() + 1) : std::string{};
    cd::FileRoot fr = scan_file_root({layer.path, kLayerDepth}, leg, nullptr);
    fr.id = std::string(store.id);
    fr.links_are_gaps = true; // a link in a layer is never read: it is a gap, so a layer with one does not read complete
    cd::Chunk read = cd::file_reader(std::move(fr), leg)(inner, max_items, max_bytes);
    if (!read.ok) { // that layer gave no answer: a gap on the store, and the read goes on with the next layer
        chunk.gaps.push_back({cd::CoverageState::partial, read.failure.reason});
    } else {
        chunk.charged = read.charged; // the layer's read spent a try: the driver may take it back
        for (cd::SourceStatus& gap : read.gaps)
            chunk.gaps.push_back(std::move(gap));
        if (!read.unanswered.empty()) { // the content reader did not answer: the store's read is asked again at that layer
            chunk.unanswered = std::move(read.unanswered);
            chunk.finished = false;
            chunk.end_position = layer_position(layer.key, read.end_position);
            return chunk;
        }
        chunk.restarted = read.restarted;
        for (cd::Item& item : read.items) {
            add_layer_props(item, layer);
            item.position_before = layer_position(layer.key, item.position_before);
            chunk.items.push_back(std::move(item));
        }
        if (read.interrupted || !read.finished) {
            chunk.interrupted = read.interrupted;
            chunk.finished = false;
            chunk.end_position = layer_position(layer.key, read.end_position);
            return chunk;
        }
    }
    const auto next = std::next(at);
    chunk.finished = next == answer.roots.end();
    if (!chunk.finished)
        chunk.end_position = next->key;
    return chunk;
}

} // namespace detail

/// The source of one container store. The store is resolved on the first read of a slice and held for the rest of it.
[[nodiscard]] inline cd::Source container_layer_source(const LayerStore& store, const cd::FileLeg& leg) {
    cd::Source s;
    s.id = std::string(store.id);
    s.kind = std::string(cd::kScanSourceKinds[0]);
    s.read = [store, leg, run = std::make_shared<detail::LayerRun>()](const std::string& position, std::size_t max_items,
                                                                        std::size_t max_bytes) {
        return detail::read_layer_store(*run, store, leg, position, max_items, max_bytes);
    };
    return s;
}

// ---- Windows: the drives and the profile list, judged whole ----

/// Win32 codes of the profile list walk (the shell static_asserts them against the SDK values).
inline constexpr long kErrorSuccess = 0;
inline constexpr long kErrorNoMoreItems = 259;

enum class DriveClass { fixed, not_fixed, unknown };
struct WinDrive {
    char letter = 'C'; ///< upper case, 'A' to 'Z': judge_profile_list compares it with the upper-cased letter of a profile path
    DriveClass cls = DriveClass::unknown;
    /// The volume (`\\?\Volume{guid}\`) whose mount points hold this letter's root, as the bounded volume listing named it;
    /// empty when no listed volume names the letter, or when the listing did not answer (WindowsFacts::volumes_cause).
    std::string volume{};
};

/// The letter of the unit that walks drive `d`: the first fixed letter of `d`'s volume (the walk's one unit per volume), or
/// NUL when `d` is not a fixed drive or no listed volume names it.
[[nodiscard]] inline char unit_letter_of(std::span<const WinDrive> drives, const WinDrive& d) {
    if (d.cls != DriveClass::fixed || d.volume.empty())
        return '\0';
    for (const WinDrive& other : drives)
        if (other.cls == DriveClass::fixed && other.volume == d.volume)
            return other.letter;
    return '\0';
}

/// One volume of the bounded volume-names listing: its name and its mount points, UTF-8 (`C:\`, `D:\data\`).
struct VolumeMounts {
    std::string name;
    std::vector<std::string> mount_points;
};

/// The volume whose mount points hold the root of drive `letter` (`X:\`, either case of the letter), or empty when none
/// does or when more than one volume claims it. A mount point inside a volume (`D:\data\`) is a folder, not the letter's root.
[[nodiscard]] inline std::string volume_of_letter(char letter, std::span<const VolumeMounts> volumes) {
    const auto upper = [](char c) { return c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c; };
    const std::string root = {upper(letter), ':', '\\'};
    std::string found;
    for (const VolumeMounts& v : volumes)
        for (const std::string& mount : v.mount_points) {
            if (mount.size() != root.size() || std::string{upper(mount[0]), mount[1], mount[2]} != root)
                continue;
            if (!found.empty() && found != v.name)
                return {};
            found = v.name;
        }
    return found;
}

/// What the shell found when it opened one profile's directory without following a reparse point and listed nothing.
enum class ProfileRoot { ok, absent, link, unknown };

struct ProfileFact {
    std::string sid;
    std::string path;      ///< ProfileImagePath, expanded; empty when the value is absent
    bool unreadable = false;
    ProfileRoot root = ProfileRoot::unknown;
};

/// The ProfileList read as the shell made it, copied whole with no filter: the registry codes (win_profiles.hpp,
/// ProfileListEnumeration), the cap and truncated flags, the count of failed SID-key or ProfileImagePath reads, and
/// every record.
struct ProfileListFacts {
    /// The cause token of a bounded read that gave no answer (`bounded_gap`); empty for an answered one. A list with a
    /// cause is failed, and the coverage names the cause, not the registry.
    std::string cause;
    long root_rc = kErrorSuccess;
    long last_rc = kErrorNoMoreItems;
    long probe_rc = kErrorNoMoreItems;
    bool at_cap = false;
    bool truncated = false;
    std::size_t record_failures = 0;
    std::vector<ProfileFact> records;
};

/// `C:\Users\jsmith` as the label `/C:/Users/jsmith`, the spelling the walker gives the same directory. nullopt for a path
/// with no drive letter or no component, and for one with an empty, `.` or `..` component (`C:\Users\\jsmith`,
/// `C:\Users\.\jsmith`): such a label is not the walker's, so the profile it names would be walked while a note says it is
/// not. A trailing separator is trimmed.
[[nodiscard]] inline std::optional<std::string> profile_label(std::string_view path) {
    std::string label = "/";
    for (const char c : path)
        label += c == '\\' ? '/' : c;
    while (label.size() > 1 && label.back() == '/')
        label.pop_back();
    const bool drive = label.size() >= 5 && ((label[1] >= 'A' && label[1] <= 'Z') || (label[1] >= 'a' && label[1] <= 'z')) &&
                       label[2] == ':' && label[3] == '/';
    if (!drive)
        return std::nullopt;
    for (std::size_t at = 4; at <= label.size();) { // the components below the drive: each one a name
        const std::size_t end = (std::min)(label.find('/', at), label.size());
        const std::string_view part = std::string_view(label).substr(at, end - at);
        if (part.empty() || part == "." || part == "..")
            return std::nullopt;
        at = end + 1;
    }
    return label;
}

/// One ProfileList judged whole, as the walk's drive plan (windows_volumes) and the scan plan both judge it: the ONE
/// function that decides whether the profile directories are known. The list is judged BEFORE any record is dropped: a list
/// that could not be read in full, or one whose profile directory is, or is reached through, a link or a mount point (its
/// label does not name where it is, so another root would walk it), is not whole. The records on a drive that is not a fixed
/// drive of `drives` are not part of the judgement (no root of the plan reaches them). A profile directory is spelled onto
/// the unit letter of its volume, whichever letter of the volume its path names, so one volume reached by two letters has one
/// spelling of each directory. A profile on a fixed letter that no listed volume names, and a volume listing that did not
/// answer (`volumes_cause`), make the list not whole: no unit can say which letter holds the directory.
enum class ProfileListState { whole, failed, linked, cut };

struct ProfileJudgement {
    ProfileListState state = ProfileListState::whole;
    /// whole: the labels of the profile directories on a fixed drive (`/D:/Profiles/alice`), one the shell found absent
    /// included: the list names it, so a directory made there before a walk reaches it is a user directory
    std::vector<std::string> roots;
    /// ProfileListFacts::cause of a failed list, carried to its coverage.
    std::string cause;
    /// The coverage of a list that is not whole (the same wording on every use), nothing for a whole one.
    [[nodiscard]] std::optional<cd::SourceStatus> status() const {
        switch (state) {
        case ProfileListState::whole: return std::nullopt;
        case ProfileListState::failed: return cd::SourceStatus{cd::CoverageState::inaccessible, cause.empty() ? cd::Reason{"read_failed"} : cd::reason_of(cause)};
        case ProfileListState::linked: return cd::SourceStatus{cd::CoverageState::not_attempted, "root_is_link"};
        case ProfileListState::cut: return cd::SourceStatus{cd::CoverageState::partial, "walk_budget"};
        }
        return cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"};
    }
};

[[nodiscard]] inline ProfileJudgement judge_profile_list(std::span<const WinDrive> drives, const ProfileListFacts& facts,
                                                         std::string_view volumes_cause = {}) {
    bool failed = !facts.cause.empty() || !volumes_cause.empty() || facts.root_rc != kErrorSuccess || facts.record_failures != 0 ||
                  (!facts.at_cap && facts.last_rc != kErrorNoMoreItems) ||
                  (facts.at_cap && facts.probe_rc != kErrorNoMoreItems && facts.probe_rc != kErrorSuccess) ||
                  std::ranges::any_of(facts.records, [](const ProfileFact& r) { return r.unreadable; });
    const bool cut = facts.truncated || (facts.at_cap && facts.probe_rc == kErrorSuccess);
    bool linked = false;
    ProfileJudgement out;
    out.cause = facts.cause.empty() ? std::string(volumes_cause) : facts.cause;
    for (const ProfileFact& rec : facts.records) {
        if (yuzu::profiles::is_system_sid(rec.sid) || rec.path.empty())
            continue; // a `.bak` entry is not dropped: its folder can hold a user's data
        const auto label = profile_label(rec.path);
        if (!label) {
            failed = true;
            continue;
        }
        const char letter = static_cast<char>(std::toupper(static_cast<unsigned char>((*label)[1])));
        const auto drive = std::ranges::find_if(drives, [&](const WinDrive& d) { return d.cls == DriveClass::fixed && d.letter == letter; });
        if (drive == drives.end())
            continue; // no root of this plan reaches it
        const char unit = unit_letter_of(drives, *drive);
        if (unit == '\0') { // a fixed letter no volume names: which unit walks this directory is unknown
            failed = true;
            continue;
        }
        std::string spelled = *label;
        spelled[1] = unit;
        switch (rec.root) {
        case ProfileRoot::ok:
        case ProfileRoot::absent: out.roots.push_back(std::move(spelled)); break; // an absent directory can appear before a walk reaches it
        case ProfileRoot::link: linked = true; break;
        case ProfileRoot::unknown: failed = true; break;
        }
    }
    out.state = failed ? ProfileListState::failed : linked ? ProfileListState::linked : cut ? ProfileListState::cut : ProfileListState::whole;
    if (out.state != ProfileListState::whole)
        out.roots.clear();
    return out;
}

/// The drives and the ProfileList of a Windows device as the ONE shell function (read_windows_facts) reads them: the walk's
/// drive plan (windows_volumes) and the scan plan judge the same facts, through judge_profile_list.
struct WindowsFacts {
    std::vector<WinDrive> drives;
    ProfileListFacts profiles;
    /// Why the volume listing gave no answer: the cause token of a bounded call that did not complete (`bounded_gap`), or
    /// `read_failed` for a listing that did not end whole. Empty: the listing answered and each drive's `volume` is as it
    /// named it.
    std::string volumes_cause;
};

/// Where a plan gets the Windows facts when it is built inside a walk: the snapshot the walk already read, so one slice reads
/// the ProfileList once. Empty: the shell reads them itself. Returning nothing: the facts could not be had.
using WindowsFactsFn = std::function<std::optional<WindowsFacts>()>;

/// What the shell of an OS read for a scan plan, and nothing it decided: every decision (which roots, which are refused,
/// which accounts, the delivered password) is `scan_plan`'s (ADR-3010 D10a). A field another OS reads stays empty.
struct ScanInputs {
    fsr::Os os = fsr::Os::linux_os;
    /// Builds the plan's leg from the network mount points the plan found (a leg that reads no mount list ignores them). It
    /// may name the shell's own context: `scan_plan` calls it while the shell's call is still running, and the leg it
    /// returns is what the sources keep.
    std::function<cd::FileLeg(std::vector<std::string>)> make_leg;
    /// Linux: /etc/passwd as text, `nullopt` for a read that failed.
    std::optional<std::string> passwd;
    /// Linux: why a passwd read that did not answer did not (a bounded call's cause token); empty for every other failure.
    std::string passwd_cause;
    /// Linux and macOS: the network mount points the OS reports (on Linux the strict reading), `nullopt` for a table
    /// that could not be had in full or, on Linux, has a row the parser cannot take.
    std::optional<std::vector<std::string>> network_mounts;
    /// Windows: the known folders, each `nullopt` for a lookup that failed.
    std::optional<std::string> program_data;
    std::optional<std::string> program_files;
    std::optional<std::string> program_files_x86;
    std::optional<std::string> system_drive;
    /// Windows: the drives and the ProfileList. The plan requires them: without them no root is walked.
    std::optional<WindowsFacts> windows;
};

/// The sources of `roots` over `leg`, appended to `plan`: the ONE place the delivered password reaches a source. A `refusal`
/// (the mount table could not be had in full, or the profile list is not whole) walks no root and reports each with that state
/// and reason, never as "no network mounts" or "no profiles".
inline void push_root_sources(std::vector<cd::Source>& plan, const std::vector<ScanRoot>& roots,
                              const std::optional<cd::SourceStatus>& refusal, const cd::FileLeg& leg, const char* operator_password,
                              const std::shared_ptr<const Accounts>& accounts) {
    auto read_roots = std::make_shared<std::vector<cd::ReadRoot>>(); // each walked root adds itself: a link is read in a root of its kind and reader that reads its target
    for (const ScanRoot& root : roots)
        plan.push_back(refusal ? cd::status_source("scan:" + root.path, kScanKind, *refusal)
                               : scan_source(root, leg, operator_password, accounts, read_roots));
}

/// The Linux plan over the network mounts and the passwd its shell read, each `nullopt` for a read that failed (ADR-3010
/// D10a). Platform-neutral: the shell owns every OS read and `make_leg` builds the leg from the network mounts. A mount
/// table that cannot be had in full, or has a row the parser cannot take (`nullopt`), refuses every root and both
/// container stores (`inaccessible` / `read_failed`) rather than read as "no network mounts"; a passwd that cannot be
/// read is one failed `scan:users` source, `inaccessible` with the cause of a read that did not answer (`passwd_cause`,
/// when it is a coverage reason) and `read_failed` otherwise.
[[nodiscard]] inline std::vector<cd::Source>
linux_scan_plan(const std::optional<std::vector<std::string>>& network_mounts, const std::optional<std::string>& passwd,
                const std::function<cd::FileLeg(std::vector<std::string>)>& make_leg, const char* operator_password,
                std::string_view passwd_cause = {}) {
    std::vector<cd::Source> plan;

    const bool table_ok = network_mounts.has_value();
    const cd::FileLeg leg = make_leg(table_ok ? *network_mounts : std::vector<std::string>{});

    // The local users (uid 0 and from 1000, at most kMaxScanUsers), and the accounts every root is classified against: every
    // passwd account, a service account's home included. A passwd that is not whole makes no directory machine, so the delivered
    // password reaches none: the `scan:users` row says so. A file that cannot be read is one failed source; past the limit, for
    // a home whose path cannot be used, or for a line that cannot be read, the rest is a gap on a source of its own.
    const LocalUsers users = passwd ? local_user_homes(*passwd) : LocalUsers{};
    const auto accounts = std::make_shared<const Accounts>(linux_accounts(passwd, users.users));
    std::optional<cd::Source> users_gap;
    if (!passwd)
        users_gap = cd::status_source("scan:users", kScanKind, {cd::CoverageState::inaccessible, passwd_cause.empty() ? cd::Reason{"read_failed"}
                                                                                                                          : cd::reason_of(passwd_cause)});
    else if (users.truncated || users.dropped != 0 || !accounts->complete)
        users_gap = cd::status_source("scan:users", kScanKind, {cd::CoverageState::partial, "walk_budget"}, /*finished_gap=*/true);
    push_root_sources(plan, linux_roots(users.users), table_ok ? std::nullopt : std::optional<cd::SourceStatus>(cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"}),
                      leg, operator_password, accounts);
    // The two container stores, always: their ids do not depend on what a store holds (a cursor names the plan), and the
    // stores' own metadata is read under the leg's mount rule like every other root.
    for (const LayerStore& store : kLayerStores)
        plan.push_back(table_ok ? container_layer_source(store, leg)
                                : cd::failed_source(std::string(store.id), kScanKind));
    if (users_gap)
        plan.push_back(std::move(*users_gap));
    return plan;
}

/// The macOS plan over the network mount points its shell read (`nullopt`: the table could not be read, which refuses every
/// root). The per-user profile directories are not read (ADR-3010 D10a): one coverage row, and so are the container stores.
[[nodiscard]] inline std::vector<cd::Source>
macos_scan_plan(const std::optional<std::vector<std::string>>& network_mounts,
                const std::function<cd::FileLeg(std::vector<std::string>)>& make_leg, const char* operator_password) {
    std::vector<cd::Source> plan;
    const bool table_ok = network_mounts.has_value();
    const cd::FileLeg leg = make_leg(table_ok ? *network_mounts : std::vector<std::string>{});
    const auto accounts = std::make_shared<Accounts>(); // a macOS home is a path rule: no account list
    accounts->os = fsr::Os::macos;
    std::vector<ScanRoot> roots;
    for (const RootSpec& spec : kMacosRoots)
        roots.push_back({std::string(spec.path), spec.depth});
    push_root_sources(plan, roots, table_ok ? std::nullopt : std::optional<cd::SourceStatus>(cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"}),
                      leg, operator_password, accounts);
    plan.push_back(container_layers_unsupported_source());
    plan.push_back(user_profiles_source());
    return plan;
}

/// The Windows plan over the known folders and the drives and ProfileList its shell read. A lookup that failed walks nothing
/// and says so, once, never as "no certificates there". The per-user profile directories are not read (ADR-3010 D10a): a
/// profile directory is user class wherever the ProfileList keeps it, and is not entered. The list is judged whole before
/// any root is walked (judge_profile_list, the walk's judgement): a list that is not whole, or facts that were not read,
/// walk no root, and each root reports the state and reason the walk reports for that list.
[[nodiscard]] inline std::vector<cd::Source>
windows_scan_plan(const ScanInputs& in, const std::function<cd::FileLeg(std::vector<std::string>)>& make_leg, const char* operator_password) {
    std::vector<cd::Source> plan;
    const cd::FileLeg leg = make_leg({});
    const auto accounts = std::make_shared<Accounts>();
    accounts->os = fsr::Os::windows;
    std::optional<cd::SourceStatus> refusal = cd::SourceStatus{cd::CoverageState::inaccessible, "read_failed"}; // no facts: no root is walked
    if (in.windows && !in.windows->drives.empty()) { // no drive letter is a drive list that could not be read
        ProfileJudgement judged = judge_profile_list(in.windows->drives, in.windows->profiles, in.windows->volumes_cause);
        refusal = judged.status();
        accounts->profile_roots = std::move(judged.roots);
    }
    push_root_sources(plan, windows_roots(in.program_data, in.program_files, in.program_files_x86, in.system_drive), refusal, leg,
                      operator_password, accounts);
    if (!in.program_data || !in.program_files || !in.program_files_x86 || !in.system_drive)
        plan.push_back(cd::failed_source("scan:known_folders", kScanKind));
    plan.push_back(container_layers_unsupported_source());
    plan.push_back(user_profiles_source());
    return plan;
}

/// The sources of a scan, in plan order, from what the shell of this OS read. The ONE function that decides the plan, and
/// the one that hands `operator_password` (the delivered keystore password, or null) on: a shell returns inputs only.
[[nodiscard]] inline std::vector<cd::Source> scan_plan(const ScanInputs& in, const char* operator_password) {
    switch (in.os) {
    case fsr::Os::macos: return macos_scan_plan(in.network_mounts, in.make_leg, operator_password);
    case fsr::Os::windows: return windows_scan_plan(in, in.make_leg, operator_password);
    case fsr::Os::linux_os: break;
    }
    return linux_scan_plan(in.network_mounts, in.passwd, in.make_leg, operator_password, in.passwd_cause);
}

/// The drives and the ProfileList of this device, read once: the ONE Windows shell function the walk (read_walk_volumes) and the
/// scan (read_scan_inputs) both call. Copies the facts over whole and filters nothing. Defined by the Windows shell only.
[[nodiscard]] WindowsFacts read_windows_facts();

/// What the shell compiled for this OS reads for a scan plan: names and listings only, plus the /etc/passwd read on Linux
/// (the bounded content read, size-capped) and the known-folder lookups and the Windows facts on Windows (the facts through
/// the bounded profile read; the lookups have no deadline of their own, ADR-3008 D7). Defined by certificates_scan_{linux,macos,win}.cpp. It decides nothing. `facts` is the snapshot of a walk that
/// already read the Windows facts (see WindowsFactsFn); only the Windows shell asks it.
[[nodiscard]] ScanInputs read_scan_inputs(const cd::PlatformCtx& ctx, const WindowsFactsFn& facts);

/// The sources of this OS, in plan order.
[[nodiscard]] inline std::vector<cd::Source> build_scan_plan(const cd::PlatformCtx& ctx, const char* operator_password,
                                                             const WindowsFactsFn& facts = {}) {
    return scan_plan(read_scan_inputs(ctx, facts), operator_password);
}

} // namespace yuzu::certificates_scan
