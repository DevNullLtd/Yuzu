// cert_budget_shims.hpp -- test-only forms of the certificate parsers that build their own read budget.
//
// The production parsers take the `Budget&` the slice driver built for the file (cert_budget.hpp). A test that parses
// one buffer, with no driver in the way, gets the same budget here: the production limits, no clock and an optional stop.
// Production text never includes this header.
#pragma once

#include "certificates_scan.hpp"

#include <cert_budget.hpp>
#include <cert_cms.hpp>
#include <cert_efi_siglist.hpp>
#include <cert_jwk.hpp>
#include <cert_keybox.hpp>
#include <cert_openpgp.hpp>
#include <cert_signed_relatives.hpp>
#include <cert_ssh.hpp>

#include <cstddef>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace yuzu::certificates_scan {

/// One file with a fresh production budget that asks `stop` before every derivation.
[[nodiscard]] inline certificates_discover::ParsedFile parse_scan_file(const std::string& name, std::string_view bytes,
                                                                       const std::function<bool()>& stop = {},
                                                                       const char* operator_password = nullptr) {
    auto budget = ::yuzu::shared::cert::production_budget({}, stop);
    yuzu::shared::SecretBytes scratch;
    return parse_scan_file(name, bytes, budget, scratch, operator_password);
}

} // namespace yuzu::certificates_scan

namespace yuzu::shared::cert::cms {

/// The roles of one SignedData under a fresh production budget.
[[nodiscard]] inline Roles signer_roles(std::span<const unsigned char> der) {
    Budget budget = production_budget({}, {});
    return signer_roles(der, budget);
}

[[nodiscard]] inline std::optional<std::size_t> content_info_length(std::span<const unsigned char> der) noexcept {
    Budget budget = production_budget({}, {});
    return content_info_length(der, budget);
}

/// One signed object that is its own container (a signed relative), read under a fresh production budget.
[[nodiscard]] inline std::optional<SignedData> read_signed_data(std::span<const unsigned char> der) {
    Budget budget = production_budget({}, {});
    return read_signed_data(der, budget);
}

} // namespace yuzu::shared::cert::cms

namespace yuzu::shared::cert::efi {

/// The signature lists of one variable under a fresh production budget.
[[nodiscard]] inline SigLists parse_signature_lists(std::span<const unsigned char> data) {
    Budget budget = production_budget({}, {});
    return parse_signature_lists(data, budget);
}

} // namespace yuzu::shared::cert::efi

namespace yuzu::shared::cert {

/// A trust list or a timestamp token under a fresh production budget.
[[nodiscard]] inline ObjectRecord decode_ctl(std::span<const unsigned char> der) {
    Budget budget = production_budget({}, {});
    return decode_ctl(der, budget);
}

[[nodiscard]] inline ObjectRecord decode_timestamp_token(std::span<const unsigned char> der) {
    Budget budget = production_budget({}, {});
    return decode_timestamp_token(der, budget);
}

/// A reader whose cap on certificates or objects is `max`: a budget with that object limit and the production limits
/// for everything else. The pure readers take the budget the slice driver builds; these forms let a test name the cap.
[[nodiscard]] inline Budget budget_with_cap(std::size_t max) {
    return Budget(BudgetLimits{.objects = max}, {}, std::nullopt, {});
}

[[nodiscard]] inline bool dearmor_public_blocks(std::string_view text, SecretBytes& out, std::vector<ArmorBlock>& blocks) {
    Budget budget = production_budget({}, {});
    return dearmor_public_blocks(text, out, blocks, budget);
}

[[nodiscard]] inline OpenPgpFraming frame_openpgp_stream(std::span<const unsigned char> in) {
    Budget budget = production_budget({}, {});
    return frame_openpgp_stream(in, budget);
}

[[nodiscard]] inline OpenPgpSplit split_openpgp_keyring(std::span<const unsigned char> in, std::size_t max_certs) {
    Budget budget = budget_with_cap(max_certs);
    return split_openpgp_keyring(in, budget);
}

[[nodiscard]] inline KeyboxFraming frame_keybox(std::span<const unsigned char> in, std::size_t max_blobs) {
    Budget budget = production_budget({}, {});
    return frame_keybox(in, max_blobs, budget);
}

[[nodiscard]] inline KeyboxSplit split_keybox(std::span<const unsigned char> in, std::size_t max_certs) {
    Budget budget = budget_with_cap(max_certs);
    return split_keybox(in, budget);
}

[[nodiscard]] inline SshTextParse parse_ssh_text(std::string_view text, SshGrammar grammar, std::size_t max_objects) {
    Budget budget = budget_with_cap(max_objects);
    return parse_ssh_text(text, grammar, budget);
}

/// The PEM framing under a fresh production budget.
[[nodiscard]] inline PemScan scan_pem(std::string_view text) {
    Budget budget = production_budget({}, {});
    return scan_pem(text, budget);
}

[[nodiscard]] inline PemScan scan_pem_relatives(std::string_view text) {
    Budget budget = production_budget({}, {});
    return scan_pem_relatives(text, budget);
}

} // namespace yuzu::shared::cert

namespace yuzu::certificates_ssh_openpgp {

/// A key file under a fresh production budget.
[[nodiscard]] inline certificates_discover::ParsedFile parse_key_file(const std::string& name, std::string_view bytes,
                                                                      KeyFormat format, bool by_name) {
    auto budget = ::yuzu::shared::cert::production_budget({}, {});
    return parse_key_file(name, bytes, format, by_name, budget);
}

[[nodiscard]] inline certificates_discover::ParsedFile parse_openpgp_file(std::string_view bytes, bool by_name,
                                                                          ::yuzu::shared::SecretBytes& scratch) {
    auto budget = ::yuzu::shared::cert::production_budget({}, {});
    return parse_openpgp_file(bytes, by_name, scratch, budget);
}

} // namespace yuzu::certificates_ssh_openpgp

namespace yuzu::shared::cert::jwk {

/// One JWK or JWKS file under a fresh production budget.
[[nodiscard]] inline JwkFile parse_jwk_file(std::string_view text) {
    Budget budget = production_budget({}, {});
    return parse_jwk_file(text, budget);
}

} // namespace yuzu::shared::cert::jwk

namespace yuzu::certificates_profiles {

/// One property list under a fresh production budget.
[[nodiscard]] inline Profile parse_profile(std::string_view bytes) {
    auto budget = ::yuzu::shared::cert::production_budget({}, {});
    return parse_profile(bytes, budget);
}

} // namespace yuzu::certificates_profiles

namespace yuzu::certificates_keystore {

/// A JKS or JCEKS file whose cap on certificates is `max_certs`.
[[nodiscard]] inline std::optional<JavaStore> read_java_store(std::span<const unsigned char> bytes, std::size_t max_certs) {
    auto budget = ::yuzu::shared::cert::budget_with_cap(max_certs);
    return read_java_store(bytes, budget);
}

/// A BKS file whose cap on certificates is `max_certs`.
[[nodiscard]] inline std::optional<BksStore> read_bks_store(std::span<const unsigned char> bytes, std::size_t max_certs) {
    auto budget = ::yuzu::shared::cert::budget_with_cap(max_certs);
    return read_bks_store(bytes, budget);
}

/// A cert9 image whose cap on certificates is `max_certs`, and whose read the action's `stop` can end.
[[nodiscard]] inline std::optional<NssRead> read_cert9(std::string_view bytes, std::size_t max_certs,
                                                       const std::function<bool()>& stop = {}) {
    ::yuzu::shared::cert::Budget budget(::yuzu::shared::cert::BudgetLimits{.objects = max_certs}, {}, std::nullopt, stop);
    return read_cert9(bytes, budget);
}

} // namespace yuzu::certificates_keystore

namespace yuzu::certificates_discover {

/// One trust file under a fresh production budget.
[[nodiscard]] inline ParsedFile parse_cert_file(const std::string& name, std::string_view bytes, bool p11kit_only = false) {
    auto budget = ::yuzu::shared::cert::production_budget({}, {});
    return parse_cert_file(name, bytes, budget, p11kit_only);
}

} // namespace yuzu::certificates_discover

namespace yuzu::certificates_p11kit {

/// One p11-kit file under a fresh production budget.
[[nodiscard]] inline Parsed parse(std::string_view text) {
    auto budget = ::yuzu::shared::cert::production_budget({}, {});
    return parse(text, budget);
}

} // namespace yuzu::certificates_p11kit

namespace yuzu::certificates_keystore {

/// A PKCS#7 under a fresh production budget.
[[nodiscard]] inline std::optional<certificates_discover::ParsedFile> parse_pkcs7_der(std::string_view bytes,
                                                                                      std::uint64_t offset = 0) {
    auto budget = ::yuzu::shared::cert::production_budget({}, {});
    return parse_pkcs7_der(bytes, offset, budget);
}

[[nodiscard]] inline certificates_discover::ParsedFile parse_pkcs7_pem(std::string_view text) {
    auto budget = ::yuzu::shared::cert::production_budget({}, {});
    return parse_pkcs7_pem(text, budget);
}

} // namespace yuzu::certificates_keystore
