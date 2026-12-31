/**
 * cert_rows.hpp -- the rows of a certificate discovery answer, the budgets they are written under, and the
 * key table every field and property key comes from.
 *
 * ROW SHAPES. Pipe-delimited, one row a line, the row kind first; every value goes through
 * yuzu::shared::row_field (a pipe, CR, LF and a trailing backslash cannot add a column or a row), after
 * every other C0 control octet and DEL is shown as a space (the exact bytes are in the `bytes` rows). `id`
 * is the object id (the SHA-256 of its exact bytes).
 *
 *   cert|id|kind|decode|subject|issuer|not_before|not_after|key_alg|key_bits|sig_alg|notes
 *   ext|id|order|oid|critical|decode|len|value-or-dash|offset
 *   name|id|subject-or-issuer|rdn|attr|oid|string_type|value|off|len
 *   san|id|subject-or-issuer|index|type|value|off|len
 *   field|id|key|type|value|off|len
 *   occ|id|occ_id|source_kind|source_id|store_id|store_or_path|user|container|alias|ordinal|offset
 *   prop|id|occ_id|key|type|value|len
 *   propbytes|id|occ_id|key|offset|total|base64
 *   bytes|id|offset|total|base64
 *   coverage|source_id|source_kind|state|reasons|objects=n
 *   gap|source_id|reason|at
 *   cursor|token
 *   discover|status|reason|seq=n|q=8hex|as_of=..|coverage=complete-or-partial|gaps=n|not_attempted=n
 *
 * VALUE REPRESENTATION. Two cases, never mixed. (1) A value read from the object's own bytes (ext, field,
 * name, san): `off|len` name the span of its encoded value in the object, `-|-` for a computed value; a
 * value over kInlineValueBytes (4096) is written `-` and its span is then mandatory, so the `bytes` rows
 * over that range are the value (a value over the bound with no span is written `-` with the note
 * `value_unlocated` on the cert row, never silently). An over-bound DN in the cert row is `-`; its span is
 * on the `field` rows x509.subject_name and x509.issuer_name. An object with no `bytes` rows (a certificate
 * request, see ROW GENERATION) has no range for a span to name: such a value is written `-` and the cert row
 * carries `value_unlocated`, for a name or a san value as for a field. (2) External metadata that is not in the
 * object (every `prop`: store properties, labels, trust settings, file times) is ALWAYS inline: text as text,
 * bytes as lowercase hex, `len` the raw length. A property is inline up to kMaxPropBytes (64 KiB raw). A longer one
 * is read whole while the long properties of its occurrence total at most kMaxPiecedPropBytes (4 MiB): its prop row
 * has the value `-` and its real `len`, and `propbytes` rows follow, each the raw value's next 48 KiB as base64 with
 * its `offset` and the value's `total` (the key names the property: text and bytes alike are written as the raw
 * octets). Past that ceiling it is a prop row with value `-` and its real `len`, followed by the prop row
 * `note` = `prop_over_bound:<key>`.
 *
 * ROW GENERATION. `for_each_row` produces one object occurrence's row group ONE ROW AT A TIME, in a fixed
 * order: occ, prop*, then, when the identity rows are asked for, cert, field*, name*, san*, ext*, bytes*. The
 * group is never held as text: each row is built when it is its turn and handed to the caller, which writes
 * it or stops. The row index counts from the occ row, so `first_row` names the same row whether or not the
 * identity rows follow. A row before `first_row` is not built at all. An object of kind `csr` is written with
 * no `bytes` rows: a PKCS#10 request can hold its challenge password in clear text, and its signature covers
 * the attributes, so no part of its bytes is written; every other row of its group is written as for any
 * kind, and every other kind keeps its `bytes` rows. The id of a request is the SHA-256 of the whole request,
 * attributes included.
 *
 * BUDGETS. A slice is kSliceBytes; the agent flushes output at 64 KiB (agent.cpp, kOutputFlushThreshold)
 * and the server stores up to 256 rows per instruction and agent (response_store.hpp,
 * --response-max-rows-per-agent), each stored row one flushed frame, so a slice is at most about 130
 * frames; no row, one line, comes near the 2 MiB output line clamp (command_frames.hpp). The largest row
 * is a 64 KiB property in hex or with every byte escaped (kMaxRowBytes, 192 KiB); kTailReserve covers the
 * cursor row and the trailer only (each source reserves kCoverageRowBytes for its coverage row when it is
 * entered). `static_assert(kMaxRowBytes + kTailReserve <= kSliceBytes)` is the floor behind a fresh slice
 * always writing at least one row, so the pending row of a cursor strictly rises; the operative margin
 * (kSliceBytes less kMaxRowBytes and kTailReserve, about 6.8 MiB) also covers the one coverage row a source
 * reserves and the extra byte a row is charged for its newline.
 */
#pragma once

#include <base64.hpp>
#include <cert_coverage.hpp>
#include <cert_object.hpp>
#include <row_field.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace yuzu::shared::cert {

// ---- named budgets ----

/// A value over this many bytes (as written, before escaping) is carried by its span, not inline.
inline constexpr std::size_t kInlineValueBytes = 4096;
/// The most one property is read at: 64 KiB raw.
inline constexpr std::size_t kMaxPropBytes = 64u * 1024;
/// The most the properties of one occurrence that are over kMaxPropBytes hold in all: 4 MiB, the worst case of 64
/// properties of 64 KiB the readers keep. Past it a long property is `prop_over_bound`.
inline constexpr std::size_t kMaxPiecedPropBytes = 4u * 1024 * 1024;
/// The most one object is held in memory to hash and decode.
inline constexpr std::size_t kMaxObjectBytes = 4u * 1024 * 1024;
/// The raw bytes of one `bytes` row: 48 KiB, 64 KiB as base64.
inline constexpr std::size_t kBytesChunkRaw = 48u * 1024;
/// The bytes of one piece of an object over kMaxObjectBytes: 85 rows of kBytesChunkRaw (4,080 KiB), so every `bytes` row of
/// a piece is full and a piece is never over the object bound.
inline constexpr std::size_t kPieceBytes = 85 * kBytesChunkRaw;
/// The most one object delivered in pieces is: 16 MiB, the window the file source reads a file through. Over it a store
/// object is `over_object_bound` and a file is `walk_budget`.
inline constexpr std::size_t kMaxPiecedObjectBytes = 16u * 1024 * 1024;
/// The whole answer of one slice.
inline constexpr std::size_t kSliceBytes = 8u * 1024 * 1024;
/// Reserved for the cursor row and the trailer.
inline constexpr std::size_t kTailReserve = 1u * 1024 * 1024;
/// The most bytes one row can take, newline excluded.
inline constexpr std::size_t kMaxRowBytes = 192u * 1024;
/// The room each source reserves for its coverage row.
inline constexpr std::size_t kCoverageRowBytes = 2048;
/// A place column (source id, store id, path, user, container, alias) is written at most this long.
inline constexpr std::size_t kMaxIdentityFieldBytes = 4096;
/// A source id in a coverage row is written at most this long.
inline constexpr std::size_t kMaxCoverageIdBytes = 256;
/// The place a gap row names (the path of a file, directory or link the source could not read) is written at most this long.
inline constexpr std::size_t kMaxGapAtBytes = 1024;
/// The most gap rows one source writes in one slice; the coverage row's counts are the authority for what went unnamed.
inline constexpr std::size_t kMaxGapRowsPerSource = 32;
/// A field or property key; the key table's own keys and the dynamic ones are all shorter.
inline constexpr std::size_t kMaxKeyBytes = 96;

// every byte of a text value can double when escaped; a hex value doubles by definition
inline constexpr std::size_t kEscape = 2;
inline constexpr std::size_t kIdBytes = 64, kOccIdBytes = 32, kNumberBytes = 24, kToken = 64;
inline constexpr std::size_t kOccRowMax = kIdBytes + kOccIdBytes + 6 * kEscape * kMaxIdentityFieldBytes + 4 * kToken + 4 * kNumberBytes;
inline constexpr std::size_t kPropRowMax = kIdBytes + kOccIdBytes + kEscape * kMaxKeyBytes + kEscape * kMaxPropBytes + 3 * kNumberBytes + 2 * kToken;
inline constexpr std::size_t kCertRowMax = kIdBytes + 2 * kEscape * kInlineValueBytes + 6 * 2 * kToken + 2 * kEscape * 1024 + kToken + kNumberBytes;
inline constexpr std::size_t kFieldRowMax = kIdBytes + kEscape * kMaxKeyBytes + kEscape * kInlineValueBytes + 2 * kNumberBytes + 2 * kToken;
inline constexpr std::size_t kNameRowMax = kIdBytes + kEscape * kInlineValueBytes + 2 * kEscape * kToken + 4 * kNumberBytes + 2 * kToken;
inline constexpr std::size_t kExtRowMax = kIdBytes + der::kMaxOidChars + kInlineValueBytes + 3 * kNumberBytes + 2 * kToken;
inline constexpr std::size_t kBytesRowMax = kIdBytes + 2 * kNumberBytes + (kBytesChunkRaw / 3 + 1) * 4 + 16;
inline constexpr std::size_t kPropBytesRowMax = kIdBytes + kOccIdBytes + kEscape * kMaxKeyBytes + 2 * kNumberBytes + (kBytesChunkRaw / 3 + 1) * 4 + 16;
inline constexpr std::size_t kLargestRow = (std::max)({kOccRowMax, kPropRowMax, kCertRowMax, kFieldRowMax,
                                                       kNameRowMax, kExtRowMax, kBytesRowMax, kPropBytesRowMax});
static_assert(kLargestRow <= kMaxRowBytes, "every row a group can produce must fit kMaxRowBytes");
static_assert(kMaxRowBytes + kTailReserve <= kSliceBytes,
              "a fresh slice must always have room for one row after the tail reserve");
static_assert(2 * kInlineValueBytes + 4096 <= kMaxRowBytes, "an inline value escaped fits a row");
static_assert(kBytesChunkRaw % 3 == 0, "a chunk of 48 KiB encodes with no padding but the last");
static_assert(kPieceBytes % kBytesChunkRaw == 0 && kPieceBytes <= kMaxObjectBytes,
              "a piece is whole `bytes` rows and holds no more than an object within the bound");
static_assert(kMaxPiecedObjectBytes > kMaxObjectBytes && kMaxPiecedObjectBytes / kPieceBytes + 1 <= 5,
              "an object in pieces is at most five pieces");

// ---- the key table ----

/// Where a key's value is read from when a predicate is evaluated.
enum class KeyWhere : std::uint8_t {
    field,      // a `field` row of the object
    prop,       // a `prop` row of the occurrence
    occ_column, // a column of the occ row
    object,     // a column of the object itself
};

struct KeyInfo {
    std::string_view key;
    FieldType type;
    KeyWhere where;
    std::string_view what;
};

/// Every field, property and filter key by its exact spelling. The README table is generated from this
/// array and a test pins that every key in it is matched by a predicate. Keys that carry a dynamic part are
/// listed by prefix in kDynamicKeyPrefixes.
inline constexpr KeyInfo kKeyTable[] = {
    // ---- core ----
    {"x509.version", FieldType::integer, KeyWhere::field, "certificate version, 1 to 3"},
    {"x509.serial", FieldType::text, KeyWhere::field, "serial, uppercase hex with no leading zeros"},
    {"x509.serial.raw", FieldType::bytes, KeyWhere::field, "serial, the INTEGER's content octets"},
    {"x509.tbs_sig_alg", FieldType::oid, KeyWhere::field, "signature algorithm inside tbsCertificate"},
    {"x509.tbs_sig_alg.params", FieldType::bytes, KeyWhere::field, "its parameters, whole encoding"},
    {"x509.tbs_sig_alg.pss.hash", FieldType::oid, KeyWhere::field, "RSASSA-PSS hash algorithm (inner)"},
    {"x509.tbs_sig_alg.pss.mgf", FieldType::oid, KeyWhere::field, "RSASSA-PSS mask generation function (inner)"},
    {"x509.tbs_sig_alg.pss.mgf_hash", FieldType::oid, KeyWhere::field, "RSASSA-PSS mask function hash (inner)"},
    {"x509.tbs_sig_alg.pss.salt_length", FieldType::integer, KeyWhere::field, "RSASSA-PSS salt length (inner)"},
    {"x509.tbs_sig_alg.pss.trailer", FieldType::integer, KeyWhere::field, "RSASSA-PSS trailer field (inner)"},
    {"x509.sig_alg", FieldType::oid, KeyWhere::field, "signature algorithm of the certificate"},
    {"x509.sig_alg.name", FieldType::text, KeyWhere::field, "its name, or the dotted OID when unnamed"},
    {"x509.sig_alg.params", FieldType::bytes, KeyWhere::field, "its parameters, whole encoding"},
    {"x509.sig_alg.pss.hash", FieldType::oid, KeyWhere::field, "RSASSA-PSS hash algorithm"},
    {"x509.sig_alg.pss.mgf", FieldType::oid, KeyWhere::field, "RSASSA-PSS mask generation function"},
    {"x509.sig_alg.pss.mgf_hash", FieldType::oid, KeyWhere::field, "RSASSA-PSS mask function hash"},
    {"x509.sig_alg.pss.salt_length", FieldType::integer, KeyWhere::field, "RSASSA-PSS salt length"},
    {"x509.sig_alg.pss.trailer", FieldType::integer, KeyWhere::field, "RSASSA-PSS trailer field"},
    {"x509.signature", FieldType::bytes, KeyWhere::field, "signature value"},
    {"x509.not_before", FieldType::time, KeyWhere::field, "start of validity (RFC 3339, or text `unknown`)"},
    {"x509.not_before.encoding", FieldType::text, KeyWhere::field, "utctime or generalizedtime"},
    {"x509.not_before.raw", FieldType::text, KeyWhere::field, "the time as encoded"},
    {"x509.not_after", FieldType::time, KeyWhere::field, "end of validity (RFC 3339, or text `unknown`)"},
    {"x509.not_after.encoding", FieldType::text, KeyWhere::field, "utctime or generalizedtime"},
    {"x509.not_after.raw", FieldType::text, KeyWhere::field, "the time as encoded"},
    {"x509.issuer_uid", FieldType::bytes, KeyWhere::field, "issuer unique ID"},
    {"x509.subject_uid", FieldType::bytes, KeyWhere::field, "subject unique ID"},
    // ---- names ----
    {"x509.issuer_name", FieldType::text, KeyWhere::field, "issuer DN, RFC 4514"},
    {"x509.subject_name", FieldType::text, KeyWhere::field, "subject DN, RFC 4514"},
    {"x509.issuer_hash", FieldType::text, KeyWhere::field, "OpenSSL issuer name hash, 8 hex digits"},
    {"x509.subject_hash", FieldType::text, KeyWhere::field, "OpenSSL subject name hash, 8 hex digits"},
    // ---- key ----
    {"x509.key.alg", FieldType::text, KeyWhere::field, "public key algorithm name, or the dotted OID"},
    {"x509.key.alg_oid", FieldType::oid, KeyWhere::field, "public key algorithm OID"},
    {"x509.key.params", FieldType::bytes, KeyWhere::field, "algorithm parameters, whole encoding"},
    {"x509.key.public", FieldType::bytes, KeyWhere::field, "the subjectPublicKey bits"},
    {"x509.key.bits", FieldType::integer, KeyWhere::field, "key size: RSA modulus bits, EC group order bits, by algorithm for the rest"},
    {"x509.key.rsa.modulus", FieldType::bytes, KeyWhere::field, "RSA modulus"},
    {"x509.key.rsa.exponent", FieldType::integer, KeyWhere::field, "RSA public exponent (bytes when it does not fit 63 bits)"},
    {"x509.key.ec.curve_oid", FieldType::oid, KeyWhere::field, "EC named curve OID"},
    {"x509.key.ec.curve", FieldType::text, KeyWhere::field, "EC named curve name"},
    {"x509.key.ec.explicit", FieldType::boolean, KeyWhere::field, "EC parameters written explicitly, not as a named curve"},
    {"x509.key.ec.point", FieldType::bytes, KeyWhere::field, "EC public point"},
    {"x509.key.pss.hash", FieldType::oid, KeyWhere::field, "RSA-PSS key restriction: hash"},
    {"x509.key.pss.mgf", FieldType::oid, KeyWhere::field, "RSA-PSS key restriction: mask function"},
    {"x509.key.pss.mgf_hash", FieldType::oid, KeyWhere::field, "RSA-PSS key restriction: mask function hash"},
    {"x509.key.pss.salt_length", FieldType::integer, KeyWhere::field, "RSA-PSS key restriction: salt length"},
    {"x509.key.pss.trailer", FieldType::integer, KeyWhere::field, "RSA-PSS key restriction: trailer field"},
    // ---- fingerprints and derived ----
    {"x509.sha256", FieldType::text, KeyWhere::field, "SHA-256 of the object, the id"},
    {"x509.sha1", FieldType::text, KeyWhere::field, "SHA-1 of the object"},
    {"x509.md5", FieldType::text, KeyWhere::field, "MD5 of the object (absent under a FIPS provider)"},
    {"x509.tbs_sha256", FieldType::text, KeyWhere::field, "SHA-256 over tbsCertificate"},
    {"x509.spki_sha256", FieldType::text, KeyWhere::field, "SHA-256 over the SubjectPublicKeyInfo"},
    {"x509.validity_days", FieldType::integer, KeyWhere::field, "whole days from not_before to not_after (text `unknown`)"},
    {"x509.self_signed", FieldType::boolean, KeyWhere::field, "issuer and subject are the same name"},
    {"x509.age_days", FieldType::integer, KeyWhere::field, "whole days since not_before, as_of given"},
    {"x509.expires_in_days", FieldType::integer, KeyWhere::field, "whole days until not_after, as_of given (negative once expired)"},
    // ---- alternative names ----
    {"x509.san", FieldType::text, KeyWhere::field, "subject alternative name, any type"},
    {"x509.ian", FieldType::text, KeyWhere::field, "issuer alternative name, any type"},
    // ---- extensions ----
    {"x509.ext.basic_constraints.ca", FieldType::boolean, KeyWhere::field, "basic constraints cA"},
    {"x509.ext.basic_constraints.path_len", FieldType::integer, KeyWhere::field, "basic constraints path length"},
    {"x509.ext.key_usage", FieldType::text, KeyWhere::field, "a key usage bit that is set"},
    {"x509.ext.eku", FieldType::oid, KeyWhere::field, "an extended key usage"},
    {"x509.ext.ski", FieldType::bytes, KeyWhere::field, "subject key identifier"},
    {"x509.ext.aki.key_id", FieldType::bytes, KeyWhere::field, "authority key identifier: key id"},
    {"x509.ext.aki.issuer", FieldType::text, KeyWhere::field, "authority key identifier: issuer name"},
    {"x509.ext.aki.serial", FieldType::text, KeyWhere::field, "authority key identifier: serial"},
    {"x509.ext.cdp.name", FieldType::text, KeyWhere::field, "CRL distribution point name"},
    {"x509.ext.cdp.relative_name", FieldType::text, KeyWhere::field, "CRL distribution point relative name"},
    {"x509.ext.cdp.reasons", FieldType::bytes, KeyWhere::field, "CRL distribution point reasons"},
    {"x509.ext.cdp.crl_issuer", FieldType::text, KeyWhere::field, "CRL issuer"},
    {"x509.ext.freshest_crl.name", FieldType::text, KeyWhere::field, "freshest CRL distribution point name"},
    {"x509.ext.freshest_crl.relative_name", FieldType::text, KeyWhere::field, "freshest CRL relative name"},
    {"x509.ext.freshest_crl.reasons", FieldType::bytes, KeyWhere::field, "freshest CRL reasons"},
    {"x509.ext.freshest_crl.crl_issuer", FieldType::text, KeyWhere::field, "freshest CRL issuer"},
    {"x509.ext.aia.ocsp", FieldType::text, KeyWhere::field, "authority information access: OCSP"},
    {"x509.ext.aia.ca_issuers", FieldType::text, KeyWhere::field, "authority information access: CA issuers"},
    {"x509.ext.sia.ca_repository", FieldType::text, KeyWhere::field, "subject information access: CA repository"},
    {"x509.ext.sia.time_stamping", FieldType::text, KeyWhere::field, "subject information access: time stamping"},
    {"x509.ext.policy", FieldType::oid, KeyWhere::field, "a certificate policy"},
    {"x509.ext.policy.cps", FieldType::text, KeyWhere::field, "policy qualifier: CPS URI"},
    {"x509.ext.policy.notice_org", FieldType::text, KeyWhere::field, "policy qualifier: notice organization"},
    {"x509.ext.policy.notice_text", FieldType::text, KeyWhere::field, "policy qualifier: notice text"},
    {"x509.ext.policy.qualifier", FieldType::oid, KeyWhere::field, "a policy qualifier this reader has no decoder for"},
    {"x509.ext.policy_mapping.issuer_domain", FieldType::oid, KeyWhere::field, "policy mapping: issuer domain"},
    {"x509.ext.policy_mapping.subject_domain", FieldType::oid, KeyWhere::field, "policy mapping: subject domain"},
    {"x509.ext.policy_constraints.require_explicit", FieldType::integer, KeyWhere::field, "policy constraints: require explicit policy"},
    {"x509.ext.policy_constraints.inhibit_mapping", FieldType::integer, KeyWhere::field, "policy constraints: inhibit mapping"},
    {"x509.ext.inhibit_any_policy", FieldType::integer, KeyWhere::field, "inhibit anyPolicy"},
    {"x509.ext.name_constraints.permitted", FieldType::text, KeyWhere::field, "name constraints: a permitted subtree"},
    {"x509.ext.name_constraints.excluded", FieldType::text, KeyWhere::field, "name constraints: an excluded subtree"},
    {"x509.ext.pkup.not_before", FieldType::time, KeyWhere::field, "private key usage period: start"},
    {"x509.ext.pkup.not_after", FieldType::time, KeyWhere::field, "private key usage period: end"},
    {"x509.ext.tls_feature", FieldType::integer, KeyWhere::field, "a TLS feature"},
    {"x509.ext.subject_dir_attr", FieldType::text, KeyWhere::field, "a subject directory attribute: oid=value"},
    {"x509.ext.qc.statement", FieldType::oid, KeyWhere::field, "a QC statement"},
    {"x509.ext.qc.type", FieldType::oid, KeyWhere::field, "a QC type"},
    {"x509.ext.qc.pds_url", FieldType::text, KeyWhere::field, "a QC PDS location URL"},
    {"x509.ext.qc.pds_language", FieldType::text, KeyWhere::field, "a QC PDS location language"},
    {"x509.ext.qc.retention_years", FieldType::integer, KeyWhere::field, "QC retention period"},
    {"x509.ext.ms_template.name", FieldType::text, KeyWhere::field, "Microsoft certificate template name (v1)"},
    {"x509.ext.ms_template.oid", FieldType::oid, KeyWhere::field, "Microsoft certificate template OID (v2)"},
    {"x509.ext.ms_template.major_version", FieldType::integer, KeyWhere::field, "template major version"},
    {"x509.ext.ms_template.minor_version", FieldType::integer, KeyWhere::field, "template minor version"},
    {"x509.ext.ms_app_policy", FieldType::oid, KeyWhere::field, "Microsoft application policy"},
    {"x509.ext.ms_ca_version.cert_index", FieldType::integer, KeyWhere::field, "CA version: certificate index"},
    {"x509.ext.ms_ca_version.key_index", FieldType::integer, KeyWhere::field, "CA version: key index"},
    {"x509.ext.ms_sid", FieldType::text, KeyWhere::field, "Microsoft SID extension"},
    {"x509.ext.netscape.cert_type", FieldType::text, KeyWhere::field, "a Netscape certificate type bit that is set"},
    {"x509.ext.netscape.comment", FieldType::text, KeyWhere::field, "Netscape comment"},
    {"x509.ext.ct_poison", FieldType::boolean, KeyWhere::field, "precertificate poison"},
    {"x509.ext.sct.version", FieldType::integer, KeyWhere::field, "an SCT's version"},
    {"x509.ext.sct.log_id", FieldType::bytes, KeyWhere::field, "an SCT's log id"},
    {"x509.ext.sct.timestamp", FieldType::time, KeyWhere::field, "an SCT's timestamp"},
    {"x509.ext.sct.signature_algorithm", FieldType::text, KeyWhere::field, "an SCT's hash and signature algorithm"},
    // ---- SSH certificates and public keys ----
    {"ssh.key.type", FieldType::text, KeyWhere::field, "the blob's leading name, a certificate's own type name included"},
    {"ssh.key.bits", FieldType::integer, KeyWhere::field, "key size in bits (the carried key's, for a certificate)"},
    {"ssh.fingerprint", FieldType::text, KeyWhere::field, "SHA256:<base64>, as ssh-keygen -l prints it (the carried key's, for a certificate)"},
    {"ssh.cert.type", FieldType::text, KeyWhere::field, "certificate type: user or host"},
    {"ssh.cert.serial", FieldType::text, KeyWhere::field, "certificate serial, decimal"},
    {"ssh.cert.key_id", FieldType::text, KeyWhere::field, "certificate key id"},
    {"ssh.principal", FieldType::text, KeyWhere::field, "a certificate principal (a user or host name the certificate is valid for)"},
    {"ssh.cert.valid_after", FieldType::time, KeyWhere::field, "start of validity"},
    {"ssh.cert.valid_before", FieldType::time, KeyWhere::field, "end of validity (absent when forever)"},
    {"ssh.cert.critical_option", FieldType::text, KeyWhere::field, "a critical option NAME (the value is only in the object's bytes)"},
    {"ssh.cert.extension", FieldType::text, KeyWhere::field, "an extension NAME (the value is only in the object's bytes)"},
    {"ssh.cert.ca_key_type", FieldType::text, KeyWhere::field, "the signing key's type name"},
    {"ssh.cert.ca_fingerprint", FieldType::text, KeyWhere::field, "the signing key's fingerprint"},
    {"ssh.cert.sig_alg", FieldType::text, KeyWhere::field, "the certificate signature algorithm"},
    {"ssh.line.option", FieldType::text, KeyWhere::prop, "an authorized_keys option NAME, or the known_hosts marker cert-authority or revoked (never a value)"},
    {"ssh.known_hosts.hashed", FieldType::boolean, KeyWhere::prop, "the known_hosts host field is hashed (the salt and hash are never returned)"},
    {"ssh.known_hosts.host_count", FieldType::integer, KeyWhere::prop, "how many host patterns the known_hosts line names (the names are never returned)"},
    // ---- OpenPGP certificates ----
    {"openpgp.version", FieldType::integer, KeyWhere::field, "OpenPGP key version (4)"},
    {"openpgp.fingerprint", FieldType::text, KeyWhere::field, "key fingerprint, 40 lowercase hex digits"},
    {"openpgp.key_id", FieldType::text, KeyWhere::field, "long key id, the last 16 hex digits of the fingerprint"},
    {"openpgp.created", FieldType::time, KeyWhere::field, "key creation time"},
    {"openpgp.expires", FieldType::time, KeyWhere::field, "key expiry as the self-signature claims it (absent when it never expires)"},
    {"openpgp.key.alg", FieldType::text, KeyWhere::field, "public key algorithm name"},
    {"openpgp.key.bits", FieldType::integer, KeyWhere::field, "key size in bits"},
    {"openpgp.key.curve", FieldType::text, KeyWhere::field, "elliptic curve name, or the OID in hex when unnamed"},
    {"openpgp.user_id", FieldType::text, KeyWhere::field, "a user id (a name and an e-mail address as the key's owner wrote them; a keyring also holds other people's)"},
    {"openpgp.usage", FieldType::text, KeyWhere::field, "a usage the primary key's self-signature claims: certify, sign, encrypt or authenticate"},
    {"openpgp.revoked", FieldType::boolean, KeyWhere::field, "a revocation self-signature of the primary key is present"},
    {"openpgp.claims_verified", FieldType::text, KeyWhere::field, "no: openpgp.revoked, openpgp.expires and the subkeys' are what the signature packets claim, and no signature is verified"},
    {"openpgp.self_sig.hash_alg", FieldType::text, KeyWhere::field, "hash algorithm of the self-signature the expiry and usage come from"},
    {"openpgp.subkey.fingerprint", FieldType::text, KeyWhere::field, "a subkey's fingerprint (each subkey's fields follow it)"},
    {"openpgp.subkey.alg", FieldType::text, KeyWhere::field, "a subkey's algorithm name"},
    {"openpgp.subkey.bits", FieldType::integer, KeyWhere::field, "a subkey's size in bits"},
    {"openpgp.subkey.created", FieldType::time, KeyWhere::field, "a subkey's creation time"},
    {"openpgp.subkey.usage", FieldType::text, KeyWhere::field, "a usage a subkey's binding signature claims"},
    {"openpgp.subkey.expires", FieldType::time, KeyWhere::field, "a subkey's expiry as its binding signature claims it"},
    {"openpgp.subkey.revoked", FieldType::boolean, KeyWhere::field, "a revocation self-signature of the subkey is present"},
    // ---- relatives of the certificate: revocation lists, OCSP responses, requests, attribute certificates, trust lists, timestamp tokens, card certificates ----
    {"crl.number", FieldType::text, KeyWhere::field, "CRL number, uppercase hex with no leading zeros (absent when the list has none)"},
    {"crl.entries", FieldType::integer, KeyWhere::field, "how many revoked entries the list holds (counted, never listed)"},
    {"crl.delta", FieldType::boolean, KeyWhere::field, "true on a delta CRL (present only then)"},
    {"crl.aki", FieldType::bytes, KeyWhere::field, "the list's authority key identifier"},
    {"ocsp.status", FieldType::text, KeyWhere::field, "OCSP response status: successful, malformed_request, internal_error, try_later, sig_required or unauthorized"},
    {"ocsp.responder", FieldType::text, KeyWhere::field, "the responder's name, or the hex of its key hash when the response names it by key"},
    {"ocsp.responses", FieldType::integer, KeyWhere::field, "how many single responses a successful response holds"},
    {"ocsp.good", FieldType::integer, KeyWhere::field, "how many of them say good"},
    {"ocsp.revoked", FieldType::integer, KeyWhere::field, "how many of them say revoked"},
    {"ocsp.unknown", FieldType::integer, KeyWhere::field, "how many of them say unknown"},
    {"ocsp.certs", FieldType::integer, KeyWhere::field, "how many certificates the response carries (counted, not delivered)"},
    {"csr.version", FieldType::integer, KeyWhere::field, "PKCS#10 request version number (1)"},
    {"csr.attributes", FieldType::integer, KeyWhere::field, "how many attributes the request holds (only the extensionRequest attribute is entered)"},
    {"ac.serial", FieldType::text, KeyWhere::field, "attribute certificate serial, uppercase hex with no leading zeros"},
    {"ac.holder", FieldType::text, KeyWhere::field, "a holder of the attribute certificate: a base certificate's issuer name, then ;serial= and its serial in hex, or the first name of an entity name"},
    {"ac.attributes", FieldType::integer, KeyWhere::field, "how many attributes the attribute certificate holds (their values are never read)"},
    {"ctl.usage", FieldType::text, KeyWhere::field, "the subject usage OIDs of a certificate trust list, comma-joined"},
    {"ctl.sequence", FieldType::text, KeyWhere::field, "the sequence number of a certificate trust list, hex"},
    {"ctl.entries", FieldType::integer, KeyWhere::field, "how many trusted subjects the trust list holds (counted, never listed)"},
    {"tst.policy", FieldType::oid, KeyWhere::field, "the policy of a timestamp token"},
    {"tst.serial", FieldType::text, KeyWhere::field, "the serial number of a timestamp token, hex"},
    {"tst.hash_alg", FieldType::text, KeyWhere::field, "the hash algorithm of a timestamp token's message imprint"},
    {"tst.tsa", FieldType::text, KeyWhere::field, "the name of the time-stamping authority, when the token names one"},
    {"cvc.profile", FieldType::integer, KeyWhere::field, "the profile identifier of a card verifiable certificate"},
    {"cvc.role", FieldType::oid, KeyWhere::field, "the OID of the holder's authorisation template in a card verifiable certificate"},
    {"efi.variable", FieldType::text, KeyWhere::prop, "the firmware variable a certificate was read from: PK, KEK, db, dbx, MokListRT or MokListXRT"},
    {"efi.owner", FieldType::text, KeyWhere::prop, "the owner GUID of the signature entry a firmware certificate was read from"},
    // ---- occurrence properties ----
    {"occ.added", FieldType::time, KeyWhere::prop, "when the store recorded the certificate (store-added time)"},
    {"occ.modified", FieldType::time, KeyWhere::prop, "when the store last changed the entry"},
    {"file.birth", FieldType::time, KeyWhere::prop, "file birth time"},
    {"file.modified", FieldType::time, KeyWhere::prop, "file modification time"},
    {"file.changed", FieldType::time, KeyWhere::prop, "file change time"},
    {"container.format", FieldType::text, KeyWhere::prop, "format of the file a scanned certificate came from: pem, der, pkcs7, pkcs12, jks, jceks, bks, cert9, ssh_authorized_keys, ssh_known_hosts, ssh_public_key, openpgp or gnupg_keybox"},
    {"ks.opened_with", FieldType::text, KeyWhere::prop, "how a keystore was opened or verified: operator_password (the secret the scan names by reference), no_password, empty_password, default_password or not_verified (never the password)"},
    // ---- carried certificates: JWK keys, the signature a certificate came from, profiles and container layers ----
    {"jwk.kty", FieldType::text, KeyWhere::field, "JWK key type: RSA, EC or OKP"},
    {"jwk.crv", FieldType::text, KeyWhere::field, "JWK curve of an EC or OKP key"},
    {"jwk.kid", FieldType::text, KeyWhere::prop, "the key id a JWK file gives the key (printable ASCII)"},
    {"jwk.use", FieldType::text, KeyWhere::prop, "the use a JWK file gives the key, such as sig or enc (printable ASCII)"},
    {"jwk.alg", FieldType::text, KeyWhere::prop, "the algorithm a JWK file gives the key (printable ASCII)"},
    {"sign.role", FieldType::text, KeyWhere::prop, "what a certificate is for in the signature that carries it: signer, chain, timestamp_signer or timestamp_chain"},
    {"sign.format", FieldType::text, KeyWhere::prop, "the kind of signature that carries a certificate: authenticode (a PE image), macho (a Mach-O code signature) or catalogue (a .cat file)"},
    {"profile.kind", FieldType::text, KeyWhere::prop, "the profile a certificate payload came from: configuration or provisioning"},
    {"profile.payload", FieldType::text, KeyWhere::prop, "the payload type of a profile certificate: root, pkcs1, pem, pkcs12 or developer"},
    {"image.store", FieldType::text, KeyWhere::prop, "the container store a layer belongs to: docker_overlay2 or containers_storage"},
    {"image.id", FieldType::text, KeyWhere::prop, "the id of an image whose layer holds the file (64 lowercase hex digits)"},
    {"image.name", FieldType::text, KeyWhere::prop, "the first tag that reaches the layer, absent for an untagged image"},
    {"image.refs", FieldType::integer, KeyWhere::prop, "how many tags reach the layer"},
    {"image.layer", FieldType::text, KeyWhere::prop, "the layer: its diff id (Docker) or layer id (containers storage), 64 lowercase hex digits"},
    {"image.container", FieldType::text, KeyWhere::prop, "the container id, when the layer is that container's writable layer"},
    {"image.path", FieldType::text, KeyWhere::prop, "the path of the file below the layer's root, starting with /"},
    {"java.entry_type", FieldType::text, KeyWhere::prop, "Java keystore entry: trusted_certificate or key_entry_chain (the key itself is never parsed)"},
    {"p12.friendly_name", FieldType::text, KeyWhere::prop, "PKCS#12 friendly name of the certificate's bag"},
    {"p12.local_key_id", FieldType::bytes, KeyWhere::prop, "PKCS#12 local key id of the certificate's bag"},
    {"nss.trust", FieldType::text, KeyWhere::prop, "NSS trust flags of a cert9 certificate: ssl, email and object signing (for example CT,C,C), or unread when the database read ended before its trust row"},
    {"key.association", FieldType::text, KeyWhere::prop, "present, none or unknown: the key associated with the certificate, never parsed or returned"},
    {"key.provider", FieldType::text, KeyWhere::prop, "the key provider's raw name"},
    {"key.exportable", FieldType::text, KeyWhere::prop, "always unknown"},
    {"key.note", FieldType::text, KeyWhere::prop, "key_may_since_have_been_deleted, on every key answer"},
    {"win.friendly_name", FieldType::text, KeyWhere::prop, "Windows friendly name"},
    {"win.description", FieldType::text, KeyWhere::prop, "Windows description"},
    {"win.archived", FieldType::boolean, KeyWhere::prop, "Windows archived flag"},
    {"win.eku_prop", FieldType::bytes, KeyWhere::prop, "Windows enhanced key usage property"},
    {"win.key_identifier", FieldType::bytes, KeyWhere::prop, "Windows key identifier property"},
    {"win.auto_enroll", FieldType::bytes, KeyWhere::prop, "Windows auto-enrollment property"},
    {"win.key_prov.provider", FieldType::text, KeyWhere::prop, "Windows key provider name"},
    {"win.key_prov.container", FieldType::text, KeyWhere::prop, "Windows key container name"},
    {"win.key_prov.type", FieldType::integer, KeyWhere::prop, "Windows key provider type"},
    {"win.key_prov.key_spec", FieldType::integer, KeyWhere::prop, "Windows key spec"},
    {"mac.label", FieldType::text, KeyWhere::prop, "macOS keychain label"},
    {"mac.trust.system", FieldType::text, KeyWhere::prop, "macOS system-domain trust settings"},
    {"mac.trust.admin", FieldType::text, KeyWhere::prop, "macOS admin-domain trust settings"},
    {"openssl.aux.trust", FieldType::oid, KeyWhere::prop, "OpenSSL trust auxiliary: a trusted purpose"},
    {"openssl.aux.reject", FieldType::oid, KeyWhere::prop, "OpenSSL trust auxiliary: a rejected purpose"},
    {"openssl.aux.alias", FieldType::text, KeyWhere::prop, "OpenSSL trust auxiliary alias"},
    {"p11kit.trusted", FieldType::boolean, KeyWhere::prop, "p11-kit: trusted"},
    {"p11kit.distrusted", FieldType::boolean, KeyWhere::prop, "p11-kit: distrusted"},
    {"p11kit.distrust_after.server", FieldType::time, KeyWhere::prop, "p11-kit: server distrust-after"},
    {"p11kit.distrust_after.email", FieldType::time, KeyWhere::prop, "p11-kit: e-mail distrust-after"},
    {"p11kit.label", FieldType::text, KeyWhere::prop, "p11-kit label"},
    // ---- columns of the occurrence and of the object, filterable like any key ----
    {"occ.source_kind", FieldType::text, KeyWhere::occ_column, "machine, user, service, policy, enterprise, trust, firmware, file or disk"},
    {"occ.source_id", FieldType::text, KeyWhere::occ_column, "the source's id"},
    {"occ.store_id", FieldType::text, KeyWhere::occ_column, "canonical store id"},
    {"occ.store_or_path", FieldType::text, KeyWhere::occ_column, "store name or file path"},
    {"occ.user", FieldType::text, KeyWhere::occ_column, "user of a per-user place"},
    {"occ.container", FieldType::text, KeyWhere::occ_column, "container (service) of a place"},
    {"occ.alias", FieldType::text, KeyWhere::occ_column, "alias in the store"},
    {"kind", FieldType::text, KeyWhere::object, "x509, ssh_cert, ssh_key, openpgp, crl, ctl, csr, attr_cert, ocsp_response, timestamp_token, cvc or jwk"},
};

/// Keys with a part the table cannot spell: a dotted OID or a property id after the prefix.
/// `ext.<oid>` and `ext.<oid>.critical` are the extension records and `name.<subject|issuer>.<oid>` the name
/// attributes, as filter keys over the `ext` and `name` rows.
inline constexpr std::string_view kDynamicKeyPrefixes[] = {
    "x509.ext.aia.", "x509.ext.sia.", "win.prop.", "ext.", "name.",
};

[[nodiscard]] constexpr const KeyInfo* find_key(std::string_view key) noexcept {
    for (const auto& k : kKeyTable)
        if (k.key == key)
            return &k;
    return nullptr;
}

[[nodiscard]] constexpr bool is_dynamic_key(std::string_view key) noexcept {
    for (const auto p : kDynamicKeyPrefixes)
        if (key.starts_with(p))
            return true;
    return false;
}

inline constexpr std::array<std::string_view, 13> kRowKinds = {
    "cert", "ext", "name", "san", "field", "occ", "prop", "propbytes", "bytes", "coverage", "gap", "cursor", "discover"};

// ---- row text ----

/// `s` with the letters A to Z in lower case and every other byte as it is: ASCII only, whatever the C locale. The one
/// spelling every name and token comparison of the certificate code folds with.
[[nodiscard]] inline std::string ascii_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return out;
}

namespace detail {

/// One value as a column: C0 controls and DEL shown as a space, then the shared row escaping.
inline void put(std::string& row, std::string_view v, std::size_t clamp = 0) {
    row += '|';
    if (clamp != 0 && v.size() > clamp)
        v = v.substr(0, clamp);
    std::string tmp(v);
    for (char& c : tmp)
        if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f)
            c = ' ';
    row += yuzu::shared::row_field(tmp);
}

inline void put_raw(std::string& row, std::string_view token) {
    row += '|';
    row += token;
}

inline void put_num(std::string& row, std::uint64_t n) {
    row += '|';
    row += std::to_string(n);
}

inline void put_span(std::string& row, const std::optional<Span>& s) {
    if (s) {
        put_num(row, s->off);
        put_num(row, s->len);
    } else {
        put_raw(row, "-");
        put_raw(row, "-");
    }
}

[[nodiscard]] inline std::string join_notes(const std::vector<std::string>& notes, bool unlocated) {
    std::string out;
    for (const auto& n : notes) {
        if (!out.empty())
            out += ',';
        out += n;
    }
    if (unlocated && std::ranges::find(notes, "value_unlocated") == notes.end()) {
        if (!out.empty())
            out += ',';
        out += "value_unlocated";
    }
    return out.empty() ? "-" : out;
}

/// An inline value, or `-` when it is over the bound.
inline void put_inline(std::string& row, std::string_view v) {
    if (v.size() > kInlineValueBytes)
        put_raw(row, "-");
    else
        put(row, v);
}

} // namespace detail

/// The coverage row of one source: `coverage|source_id|source_kind|state|reasons|<unit>=n`. `reasons` is the tally's
/// column (`-`, or up to eight distinct reasons with their counts, then `more_reasons`). `unit` names what the count
/// counts: `objects` for discover, `rows` for the protocol report.
[[nodiscard]] inline std::string coverage_row(std::string_view source_id, std::string_view source_kind,
                                              std::string_view state, std::string_view reasons, std::uint64_t objects,
                                              std::string_view unit = "objects") {
    std::string row = "coverage";
    detail::put(row, source_id, kMaxCoverageIdBytes);
    detail::put(row, source_kind, kToken);
    detail::put(row, state, kToken);
    detail::put(row, reasons.empty() ? "-" : reasons, kMaxReasonsListBytes);
    detail::put(row, unit, kToken);
    row += "=" + std::to_string(objects);
    return row;
}
// the widest coverage row (every column escaped to twice its bytes) fits the room each source reserves for it
static_assert(8 + 6 + kEscape * (kMaxCoverageIdBytes + 3 * kToken + kMaxReasonsListBytes) + kNumberBytes <=
                  kCoverageRowBytes,
              "a coverage row fits kCoverageRowBytes");

/// One place a source could not read: `gap|source_id|reason|at`. `at` is the path of the unread file, directory or
/// link, clamped to kMaxGapAtBytes. It is written only for a gap that names a place, never logged.
[[nodiscard]] inline std::string gap_row(std::string_view source_id, std::string_view reason, std::string_view at) {
    std::string row = "gap";
    detail::put(row, source_id, kMaxCoverageIdBytes);
    detail::put(row, reason, kToken);
    detail::put(row, at, kMaxGapAtBytes);
    return row;
}
static_assert(3 + 3 + kEscape * (kMaxCoverageIdBytes + kToken + kMaxGapAtBytes) <= kMaxRowBytes, "a gap row fits a row");

[[nodiscard]] inline std::string cursor_row(std::string_view token) {
    std::string row = "cursor";
    detail::put_raw(row, token);
    return row;
}

/// What a trailer says about the whole call so far: whether the plan is finished, and how many of its sources ended
/// with a gap (`partial` or `inaccessible`) and how many were never attempted. A source is counted once, however many
/// slices it spans.
struct TrailerCounts {
    bool finished = false;
    std::uint32_t gaps = 0;
    std::uint32_t not_attempted = 0;
    /// `coverage=complete` is the one verdict this rule gives: the plan is finished and no source ended with a gap or
    /// was left unattempted.
    [[nodiscard]] constexpr bool complete() const noexcept { return finished && gaps == 0 && not_attempted == 0; }
};

/// The one trailer of every action: `<kind>|status|reason|seq=n|q=8hex|as_of=..|coverage=complete-or-partial|gaps=n|
/// not_attempted=n`. `kind` is `discover` for discover, scan and walk and `protocols` for protocols; `as_of` is `-`
/// for an action that has none.
[[nodiscard]] inline std::string trailer_row(std::string_view kind, std::string_view status, std::string_view reason,
                                             std::uint64_t seq, std::string_view query8, std::optional<std::int64_t> as_of,
                                             const TrailerCounts& counts) {
    std::string row(kind);
    detail::put(row, status, kToken);
    detail::put(row, reason.empty() ? "-" : reason, kToken);
    row += "|seq=" + std::to_string(seq);
    row += "|q=" + std::string(query8.substr(0, 8));
    row += "|as_of=" + (as_of ? der::rfc3339_from_epoch(*as_of) : std::string("-"));
    row += counts.complete() ? "|coverage=complete" : "|coverage=partial";
    row += "|gaps=" + std::to_string(counts.gaps);
    row += "|not_attempted=" + std::to_string(counts.not_attempted);
    return row;
}

// ---- a property over kMaxPropBytes ----

/// What a reader does with a property of a given length.
enum class PropFit : std::uint8_t {
    inline_value, ///< at most kMaxPropBytes: the value is in its prop row
    pieces,       ///< over it and within the occurrence's ceiling: read whole, written as `propbytes` rows
    over_bound,   ///< past the ceiling: not read, `prop_over_bound`
};

/// The one rule on a property of `len` bytes, when the properties of the occurrence that are over kMaxPropBytes and were
/// kept hold `kept` bytes already. Every reader asks it before it copies the value and adds `len` to `kept` when the answer
/// is `pieces`.
[[nodiscard]] constexpr PropFit prop_fit(std::uint64_t len, std::uint64_t kept) noexcept {
    if (len <= kMaxPropBytes)
        return PropFit::inline_value;
    return kept <= kMaxPiecedPropBytes && len <= kMaxPiecedPropBytes - kept ? PropFit::pieces : PropFit::over_bound;
}

/// The prop a reader keeps for a property whose whole value is `raw` (a text property's UTF-8 text, a bytes property's
/// octets), under prop_fit and the `kept` bytes of long values the occurrence holds so far: inline (bytes as lowercase hex)
/// up to kMaxPropBytes; over it `pieced` with the raw octets in `value` and `kept` raised by their length; past the
/// occurrence's ceiling `over_bound` with the real length and no value. Every reader that holds a whole value builds its
/// prop here, so the one rule is stated once.
[[nodiscard]] inline Prop fitted_prop(std::string key, FieldType type, std::string_view raw, std::uint64_t& kept) {
    switch (prop_fit(raw.size(), kept)) {
    case PropFit::inline_value: {
        const std::span<const unsigned char> octets(reinterpret_cast<const unsigned char*>(raw.data()), raw.size());
        return {std::move(key), type, type == FieldType::bytes ? der::hex(octets) : std::string(raw), raw.size(), false, false};
    }
    case PropFit::pieces:
        kept += raw.size();
        return {std::move(key), type, std::string(raw), raw.size(), true, true};
    case PropFit::over_bound: break;
    }
    return {std::move(key), type, {}, raw.size(), true, false};
}

// ---- an object over kMaxObjectBytes ----

/// What a source may do with an object over kMaxObjectBytes, ruled before a byte of it leaves the device.
enum class Oversize : std::uint8_t {
    pieces,     ///< delivered in pieces of kPieceBytes
    over_bound, ///< not delivered: the object bound stands for it (`over_object_bound`, `walk_budget` for a file)
    refused,    ///< it is not what it was offered as (a key, a foreign DER): no row, no byte, `unreadable_file`
};

/// The one ruling on an object over kMaxObjectBytes. `head` is the object's first bytes (its first piece) and `total` its
/// whole length. An object over kMaxPiecedObjectBytes, one within kMaxObjectBytes (it is not pieced) and every kind but a
/// certificate and a revocation list is `over_bound`: a request never has bytes written, at any size. A certificate or
/// a list is `pieces` when its opening reads as one (x509_head_admits, crl_head_admits) and `refused` when it does not.
/// A kind is never taken from a name or a label alone: the caller offers the kind it expects and the opening must agree.
[[nodiscard]] inline Oversize oversize_ruling(Kind kind, std::span<const unsigned char> head, std::uint64_t total) {
    if (total <= kMaxObjectBytes || total > kMaxPiecedObjectBytes)
        return Oversize::over_bound;
    const auto size = static_cast<std::size_t>(total);
    switch (kind) {
    case Kind::x509: return x509_head_admits(head, size) ? Oversize::pieces : Oversize::refused;
    case Kind::crl: return crl_head_admits(head, size) ? Oversize::pieces : Oversize::refused;
    default: return Oversize::over_bound;
    }
}

/// The part of an object one group delivers when the object is over kMaxObjectBytes: `bytes` are `size` bytes that start at
/// `offset` of an object of `total` bytes (a piece, `offset` a multiple of kPieceBytes).
struct Window {
    std::uint64_t offset = 0;
    std::uint64_t total = 0;
};

/// Writes one occurrence's row group, one row at a time, in the fixed order (see the banner). `fn` is called
/// as `fn(index, row)` with the row text (no newline) and returns false to stop; for_each_row returns false
/// when it was stopped, true when the whole group was written. A row whose index is below `first_row` is not
/// built. `bytes` are the object's exact bytes, written as `bytes` rows unless the object was skipped or is a
/// certificate request (kind csr): a request holds its challenge password in clear text and its signature covers
/// it, so it gets no `bytes` row, and a field, name or san value of it over kInlineValueBytes is written `-` with
/// the cert row's note `value_unlocated` (no range of bytes is delivered for a span to name).
/// `window`: `bytes` are one piece of an object over kMaxObjectBytes. The piece at offset 0 writes the group as for any
/// object, its `bytes` rows written although the object is not decoded (decode `skipped`); a later piece writes `bytes` rows
/// only (none without `with_identity_rows`, as the first piece's), their offsets absolute and their total the object's, and
/// the row index counts from its first row. Without `with_identity_rows`, the case of another place of an object whose
/// pieces were all written in the slice, the piece at offset 0 writes the `occ` and `prop` rows only and a later piece none.
/// A request (kind csr) gets no `bytes` row in any window.
template <class Fn>
bool for_each_row(const ObjectRecord& rec, std::span<const unsigned char> bytes, const Occurrence& occ,
                  bool with_identity_rows, std::size_t first_row, Fn&& fn, const std::optional<Window>& window = std::nullopt) {
    std::size_t index = 0;
    const std::string occ_hash = occ_id(rec.id, occ);
    const auto emit = [&](auto&& build) -> bool {
        const std::size_t i = index++;
        if (i < first_row)
            return true;
        const std::string row = build();
        return static_cast<bool>(fn(i, std::string_view(row)));
    };

    const bool withhold_bytes = rec.kind == Kind::csr; // see the banner: ROW GENERATION
    // The `bytes` rows of the group: none for an object that was skipped (unless `bytes` are a piece of it) or a request.
    const auto write_bytes = [&]() -> bool {
        if ((rec.decode == DecodeStatus::skipped && !window) || withhold_bytes)
            return true;
        const std::uint64_t base = window ? window->offset : 0;
        const std::uint64_t total = window ? window->total : bytes.size();
        for (std::size_t off = 0; off < bytes.size(); off += kBytesChunkRaw) {
            if (!emit([&] {
                    const std::size_t n = (std::min)(kBytesChunkRaw, bytes.size() - off);
                    std::string row = "bytes";
                    detail::put_raw(row, rec.id);
                    detail::put_num(row, base + off);
                    detail::put_num(row, total);
                    detail::put_raw(row,
                                    base64_encode(std::string_view(reinterpret_cast<const char*>(bytes.data()) + off, n)));
                    return row;
                }))
                return false;
        }
        return true;
    };
    if (window && window->offset != 0) // a later piece: its `bytes` rows and nothing else, none for a lean occurrence
        return with_identity_rows ? write_bytes() : true;

    if (!emit([&] {
            std::string row = "occ";
            detail::put_raw(row, rec.id);
            detail::put_raw(row, occ_hash);
            detail::put(row, occ.source_kind, kToken);
            detail::put(row, occ.source_id, kMaxIdentityFieldBytes);
            detail::put(row, occ.store_id, kMaxIdentityFieldBytes);
            detail::put(row, occ.store_or_path, kMaxIdentityFieldBytes);
            detail::put(row, occ.user, kMaxIdentityFieldBytes);
            detail::put(row, occ.container, kMaxIdentityFieldBytes);
            detail::put(row, occ.alias, kMaxIdentityFieldBytes);
            detail::put_num(row, occ.ordinal);
            if (occ.offset)
                detail::put_num(row, *occ.offset);
            else
                detail::put_raw(row, "-");
            return row;
        }))
        return false;

    for (const Prop& p : occ.props) {
        if (!emit([&] {
                std::string row = "prop";
                detail::put_raw(row, rec.id);
                detail::put_raw(row, occ_hash);
                detail::put(row, p.key, kMaxKeyBytes);
                detail::put_raw(row, field_type_name(p.type));
                if (p.over_bound)
                    detail::put_raw(row, "-");
                else
                    detail::put(row, p.value);
                detail::put_num(row, p.len);
                return row;
            }))
            return false;
        if (p.pieced) // the raw value, next to its prop row
            for (std::size_t off = 0; off < p.value.size(); off += kBytesChunkRaw)
                if (!emit([&] {
                        std::string row = "propbytes";
                        detail::put_raw(row, rec.id);
                        detail::put_raw(row, occ_hash);
                        detail::put(row, p.key, kMaxKeyBytes);
                        detail::put_num(row, off);
                        detail::put_num(row, p.value.size());
                        detail::put_raw(row, base64_encode(std::string_view(p.value).substr(off, kBytesChunkRaw)));
                        return row;
                    }))
                    return false;
        if (p.over_bound && !p.pieced &&
            !emit([&] {
                std::string row = "prop";
                detail::put_raw(row, rec.id);
                detail::put_raw(row, occ_hash);
                detail::put_raw(row, "note");
                detail::put_raw(row, "text");
                const std::string note = "prop_over_bound:" + p.key.substr(0, kMaxKeyBytes);
                detail::put(row, note);
                detail::put_num(row, note.size());
                return row;
            }))
            return false;
    }
    if (!with_identity_rows)
        return true;

    const auto over_bound = [](const std::string& v) { return v.size() > kInlineValueBytes; };
    bool unlocated = false;
    for (const Field& f : rec.fields)
        if (over_bound(f.value) && (!f.span || withhold_bytes))
            unlocated = true;
    if (withhold_bytes)
        unlocated = unlocated || std::ranges::any_of(rec.names, [&](const NameAttr& n) { return over_bound(n.value); }) ||
                    std::ranges::any_of(rec.sans, [&](const San& s) { return over_bound(s.value); });

    if (!emit([&] {
            std::string row = "cert";
            detail::put_raw(row, rec.id);
            detail::put_raw(row, kind_name(rec.kind));
            detail::put_raw(row, decode_status_name(rec.decode));
            detail::put_inline(row, rec.subject.empty() ? std::string_view("-") : std::string_view(rec.subject));
            detail::put_inline(row, rec.issuer.empty() ? std::string_view("-") : std::string_view(rec.issuer));
            detail::put(row, rec.not_before.empty() ? "-" : rec.not_before, kToken);
            detail::put(row, rec.not_after.empty() ? "-" : rec.not_after, kToken);
            detail::put(row, rec.key_alg.empty() ? "-" : rec.key_alg, kToken);
            if (rec.key_bits)
                detail::put_num(row, *rec.key_bits);
            else
                detail::put_raw(row, "-");
            detail::put(row, rec.sig_alg.empty() ? "-" : rec.sig_alg, kToken);
            detail::put(row, detail::join_notes(rec.notes, unlocated), 1024);
            return row;
        }))
        return false;

    for (const Field& f : rec.fields) {
        if (!emit([&] {
                std::string row = "field";
                detail::put_raw(row, rec.id);
                detail::put(row, f.key, kMaxKeyBytes);
                detail::put_raw(row, field_type_name(f.type));
                detail::put_inline(row, f.value);
                detail::put_span(row, f.span);
                return row;
            }))
            return false;
    }
    for (const NameAttr& n : rec.names) {
        if (!emit([&] {
                std::string row = "name";
                detail::put_raw(row, rec.id);
                detail::put(row, n.which, kToken);
                detail::put_num(row, n.rdn);
                detail::put_num(row, n.attr);
                detail::put(row, n.oid, der::kMaxOidChars);
                detail::put(row, n.string_type, kToken);
                detail::put_inline(row, n.value);
                detail::put_span(row, n.span);
                return row;
            }))
            return false;
    }
    for (const San& s : rec.sans) {
        if (!emit([&] {
                std::string row = "san";
                detail::put_raw(row, rec.id);
                detail::put(row, s.which, kToken);
                detail::put_num(row, s.index);
                detail::put(row, s.type, kToken);
                detail::put_inline(row, s.value);
                detail::put_span(row, s.span);
                return row;
            }))
            return false;
    }
    for (const ExtRecord& e : rec.exts) {
        if (!emit([&] {
                std::string row = "ext";
                detail::put_raw(row, rec.id);
                detail::put_num(row, e.order);
                detail::put(row, e.oid, der::kMaxOidChars);
                detail::put_raw(row, e.critical ? "true" : "false");
                detail::put_raw(row, decode_status_name(e.decode));
                detail::put_num(row, e.value.len);
                if (e.value.len * 2 <= kInlineValueBytes && e.value.off + e.value.len <= bytes.size())
                    detail::put_raw(row, der::hex(bytes.subspan(e.value.off, e.value.len)));
                else
                    detail::put_raw(row, "-");
                detail::put_num(row, e.value.off);
                return row;
            }))
            return false;
    }
    return write_bytes();
}

} // namespace yuzu::shared::cert
