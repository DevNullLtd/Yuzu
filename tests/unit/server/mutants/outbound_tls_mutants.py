#!/usr/bin/env python3
"""Mutation suite for the TLS settings of an outbound connection: the module (outbound_tls.cpp),
its use by the transport (outbound_transport.cpp), and the client certificate: the strict read of
a key file (key_provider.cpp) and the identity built from it (outbound_client_identity.cpp).

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The four sources and the unit tests of the module, of the transport (with the fake
vendor fixture), of the client identity and of the strict key read are compiled with the compile commands of an existing build directory, the runner's
own main, and linked against that build's libraries; only those objects come from the copy. The
real files are only ever read: their SHA-256 is checked before and after the run. Only the cases
tagged [outbound_tls], [outbound_tls_transport], [outbound_client_certificate],
[outbound_client_identity] and [key_provider][strict] are run.

A mutant marked GAP has no test case that fails for it yet; it reports SURVIVED until the case is
written.

  * The unmodified copy (baseline) must pass, run at least one case and skip none. The one
    exception: the case tagged [root_only] (the owner rules of the strict key read, which need
    root to change an owner) is left out when this script is not run as root, and the output says
    so. Run as root it is included and must pass.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.
  * No test of these units needs Postgres.

A few rules are held twice (the strict reader refuses a second begin marker inside a block, and
the library refuses it too; the system store is switched off and the library does not load it
beside a custom bundle); no mutant is written for the second copy, because no test can tell it
from the first.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_tls_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                               [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test.
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is written or changed, before a final run.
  --check-anchors   no build: apply every patch of every mutant to the real file in memory (an
                    anchor that is not found exactly once is an ERROR). Needs no --build.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
SRC = "server/core/src"
SOURCES = tuple(f"{SRC}/{n}.cpp" for n in ("outbound_tls", "outbound_transport",
                                           "outbound_client_identity", "key_provider"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "fake_vendor/fake_vendor", "test_outbound_tls", "test_outbound_transport",
    "test_outbound_client_identity", "test_key_provider"))
# The one case that needs root to change an owner is tagged [root_only] and skips itself when the
# suite does not run as root. A skip fails the baseline, so that case alone is left out of the
# run when this script is not run as root (the run then says so); every other skip still fails it.
ROOT_ONLY_LEFT_OUT = os.geteuid() != 0
CASES = ("[outbound_tls],[outbound_tls_transport],[outbound_client_certificate],"
         "[outbound_client_identity],[key_provider][strict]" +
         ("~[root_only]" if ROOT_ONLY_LEFT_OUT else ""))

# name, file under server/core/src, [(old, new)]. Every anchor must occur exactly once.
MUTANTS = [
    # ── outbound_tls.cpp ────────────────────────────────────────────────────
    ("01-size-bound-removed", "outbound_tls.cpp", [
        ("    if (pem.size() > rules.max_bytes)\n        return std::unexpected(rules.too_large);\n",
         "")]),
    ("02-certificate-cap-off-by-one", "outbound_tls.cpp", [
        ("if (entries.size() == rules.max_certificates)", "if (entries.size() == rules.max_certificates + 1)")]),
    ("03-authority-check-removed", "outbound_tls.cpp", [
        ("if (require_authority && X509_check_ca(cert.get()) == 0)", "if (false)")]),
    ("04-trailing-der-bytes-allowed", "outbound_tls.cpp", [
        ("if (!cert || cursor != pem.data + pem.len)", "if (!cert)")]),
    ("05-text-before-a-block-allowed", "outbound_tls.cpp", [
        ("if (!pem.substr(pos).starts_with(kBegin))", "if (false)")]),
    ("06-digest-over-the-text-not-the-der", "outbound_tls.cpp", [
        ("    const auto digest =\n        sha256_bytes(std::string_view(reinterpret_cast<const char*>(der.data()), der.size()));",
         "    const auto digest = sha256_bytes(block);")]),
    ("07-expiry-off-by-a-second", "outbound_tls.cpp", [
        ("static_cast<std::int64_t>(days) * kSecondsPerDay + seconds;",
         "static_cast<std::int64_t>(days) * kSecondsPerDay + seconds + 1;")]),
    ("08-pins-not-sorted", "outbound_tls.cpp", [
        ("    std::ranges::sort(pins);\n", "")]),
    ("09-duplicate-pin-allowed", "outbound_tls.cpp", [
        ("if (std::ranges::adjacent_find(pins) != pins.end())", "if (false)")]),
    ("10-pin-unused-bits-ignored", "outbound_tls.cpp", [
        ("return (base64_value(text[kSpkiPinChars - 2]) & 0x03) == 0;", "return true;")]),
    ("11-pin-alphabet-url-safe", "outbound_tls.cpp", [
        ('"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";',
         '"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";')]),
    ("12-pin-count-cap-off-by-one", "outbound_tls.cpp", [
        ("if (pins.size() > kMaxSpkiPins)", "if (pins.size() >= kMaxSpkiPins)")]),
    ("13-floor-in-the-digest", "outbound_tls.cpp", [
        ("    append_field(input, settings.ca_pem);\n",
         "    append_field(input, settings.ca_pem);\n    append_field(input, name(settings.min_version));\n")]),
    ("14-digest-without-lengths", "outbound_tls.cpp", [
        ("    out += std::to_string(field.size());\n    out += ':';\n", "")]),
    ("15-digest-ignores-the-pins", "outbound_tls.cpp", [
        ("    for (const auto& pin : settings.spki_pins)\n        append_field(input, pin);\n", "")]),
    ("16-any-pin-list-matches", "outbound_tls.cpp", [
        ("return std::ranges::find(pins, seen) != pins.end();", "return true;")]),
    ("17-only-the-first-pin-is-tried", "outbound_tls.cpp", [
        ("return std::ranges::find(pins, seen) != pins.end();", "return pins.front() == seen;")]),
    ("18-error-queue-left-alone", "outbound_tls.cpp", [
        ("    ~ErrorQueueGuard() { ERR_clear_error(); }", "    ~ErrorQueueGuard() {}")]),
    ("19-validate-accepts-a-non-canonical-bundle", "outbound_tls.cpp", [
        ("        if (*bundle != settings.ca_pem)\n            return TlsFault::NotCanonical;\n", "")]),
    ("20-validate-accepts-unsorted-pins", "outbound_tls.cpp", [
        ("        if (*pins != settings.spki_pins)\n            return TlsFault::NotCanonical;\n", "")]),
    ("21-validate-accepts-all-defaults", "outbound_tls.cpp", [
        ("    if (!settings.narrows_trust() && !settings.has_client_certificate() &&\n        settings.min_version == TlsFloor::Tls12)\n        return TlsFault::Empty;\n",
         "")]),
    ("22-validate-accepts-a-floor-outside-the-two", "outbound_tls.cpp", [
        ("    if (settings.min_version != TlsFloor::Tls12 && settings.min_version != TlsFloor::Tls13)\n        return TlsFault::NotCanonical;\n",
         "")]),
    ("23-password-callback-answers-empty", "outbound_tls.cpp", [
        ("int refuse_password(char* /*buf*/, int /*size*/, int /*rwflag*/, void* /*userdata*/) {\n    return -1;",
         "int refuse_password(char* /*buf*/, int /*size*/, int /*rwflag*/, void* /*userdata*/) {\n    return 0;")]),
    ("24-canonical-size-not-checked", "outbound_tls.cpp", [
        ("    if (out.size() > rules.max_bytes)\n        return std::unexpected(rules.too_large);\n",
         "")]),
    ("25-canonical-size-limit-is-exclusive", "outbound_tls.cpp", [
        ("    if (out.size() > rules.max_bytes)\n        return std::unexpected(rules.too_large);\n",
         "    if (out.size() >= rules.max_bytes)\n        return std::unexpected(rules.too_large);\n")]),
    ("26-expired-authority-refused", "outbound_tls.cpp", [
        ("    if (require_authority && X509_check_ca(cert.get()) == 0)\n        return std::unexpected(TlsFault::CaNotAuthority);\n",
         "    if (require_authority && X509_check_ca(cert.get()) == 0)\n        return std::unexpected(TlsFault::CaNotAuthority);\n"
         "    if (X509_cmp_current_time(X509_get0_notAfter(cert.get())) < 0)\n        return std::unexpected(TlsFault::CaNotCertificates);\n")]),
    ("27-authority-not-yet-valid-refused", "outbound_tls.cpp", [
        ("    if (require_authority && X509_check_ca(cert.get()) == 0)\n        return std::unexpected(TlsFault::CaNotAuthority);\n",
         "    if (require_authority && X509_check_ca(cert.get()) == 0)\n        return std::unexpected(TlsFault::CaNotAuthority);\n"
         "    if (X509_cmp_current_time(X509_get0_notBefore(cert.get())) > 0)\n        return std::unexpected(TlsFault::CaNotCertificates);\n")]),
    ("41-digest-ignores-the-bundle", "outbound_tls.cpp", [
        ("    append_field(input, settings.ca_pem);\n", "")]),
    ("42-peer-key-read-from-the-whole-certificate", "outbound_tls.cpp", [
        ("        const int der_size = i2d_X509_PUBKEY(key, nullptr);\n        if (der_size <= 0)\n            return false;\n        std::vector<unsigned char> der(static_cast<std::size_t>(der_size));\n        unsigned char* der_end = der.data();\n        if (i2d_X509_PUBKEY(key, &der_end) != der_size)",
         "        const int der_size = i2d_X509(cert.get(), nullptr);\n        if (der_size <= 0)\n            return false;\n        std::vector<unsigned char> der(static_cast<std::size_t>(der_size));\n        unsigned char* der_end = der.data();\n        if (i2d_X509(cert.get(), &der_end) != der_size)")]),
    ("43-peer-key-read-from-the-last-certificate-of-the-chain", "outbound_tls.cpp", [
        ("        const X509Ptr cert{SSL_get1_peer_certificate(session)};\n",
         "        const auto* chain = SSL_get_peer_cert_chain(session);\n"
         "        const X509Ptr cert{chain == nullptr || sk_X509_num(chain) < 1\n"
         "                               ? nullptr\n"
         "                               : X509_dup(sk_X509_value(chain, sk_X509_num(chain) - 1))};\n")]),
    # ── outbound_transport.cpp ──────────────────────────────────────────────
    ("30-pin-match-accepts-the-certificate", "outbound_transport.cpp", [
        ("return httplib::SSLVerifierResponse::NoDecisionMade;",
         "return httplib::SSLVerifierResponse::CertificateAccepted;")]),
    ("31-pin-answers-swapped", "outbound_transport.cpp", [
        ("return httplib::SSLVerifierResponse::NoDecisionMade;",
         "return httplib::SSLVerifierResponse::CertificateRejected;"),
        ("                return httplib::SSLVerifierResponse::CertificateRejected;\n            });",
         "                return httplib::SSLVerifierResponse::NoDecisionMade;\n            });")]),
    ("32-pin-mismatch-makes-no-decision", "outbound_transport.cpp", [
        ("                return httplib::SSLVerifierResponse::CertificateRejected;\n            });",
         "                return httplib::SSLVerifierResponse::NoDecisionMade;\n            });")]),
    ("33-pin-verifier-set-without-pins", "outbound_transport.cpp", [
        ("        if (!tls.spki_pins.empty()) {", "        if (true) {")]),
    ("34-process-wide-ca-kept-beside-the-bundle", "outbound_transport.cpp", [
        ("if (!own_ca && !cfg.ca_cert_path.empty())", "if (!cfg.ca_cert_path.empty())")]),
    ("35-floor-not-applied", "outbound_transport.cpp", [
        ("if (!version || !httplib::tls::set_min_version(ctx, *version))", "if (!version)")]),
    ("36-floor-13-is-12", "outbound_transport.cpp", [
        ("        return httplib::tls::Version::TLS1_3;", "        return httplib::tls::Version::TLS1_2;")]),
    ("37-bundle-load-not-read-back", "outbound_transport.cpp", [
        ("            if (!store_holds_exactly(ctx, tls.ca_pem))\n                return false;\n", "")]),
    ("38-settings-failure-ignored", "outbound_transport.cpp", [
        ("    if (tls_applies && !apply_tls(cli, call))\n        return false;\n",
         "    if (tls_applies)\n        (void)apply_tls(cli, call);\n")]),
    ("39-settings-failure-reads-as-a-refused-handshake", "outbound_transport.cpp", [
        ('        spdlog::warn("OutboundTransport: send to {}: the TLS trust settings could not be applied",\n'
         '                     url_log_host(call.request.url));\n'
         '        out.core = core_of(OutcomeReason::LocalResourceUnavailable);',
         '        spdlog::warn("OutboundTransport: send to {}: the TLS trust settings could not be applied",\n'
         '                     url_log_host(call.request.url));\n'
         '        out.core = core_of(OutcomeReason::PreWriteError);')]),
    ("40-settings-applied-to-a-plain-address", "outbound_transport.cpp", [
        ('const bool tls_applies = call.target.scheme == "https" && call.request.tls.has_value();',
         "const bool tls_applies = call.request.tls.has_value();")]),
    ("44-system-trust-store-kept-beside-the-bundle", "outbound_transport.cpp", [
        ("            cli.enable_system_ca(false);\n", "            cli.enable_system_ca(true);\n")]),
    ("45-system-trust-store-off-without-a-bundle", "outbound_transport.cpp", [
        ("        if (!tls.ca_pem.empty()) {\n            cli.enable_system_ca(false);\n",
         "        cli.enable_system_ca(false);\n        if (!tls.ca_pem.empty()) {\n")]),

    # ── the client chain and the key name (outbound_tls.cpp, outbound_tls.hpp). Each comment names
    # the test case of test_outbound_tls.cpp that kills the mutant. ---
    # "outbound_tls: what a client chain must be", section "ours, then its intermediates..." (a leaf that is
    # not an authority is accepted)
    ("46-client-chain-needs-an-authority-first", "outbound_tls.cpp", [
        ("    false,\n    TlsFault::ClientChainTooLarge,", "    true,\n    TlsFault::ClientChainTooLarge,")]),
    # "what a client chain must be", section "four certificates are allowed and a fifth is not"
    ("140-client-chain-certificate-limit-is-five", "outbound_tls.cpp", [
        ("    kMaxClientChainBytes,\n    kMaxClientChainCertificates,\n    false,",
         "    kMaxClientChainBytes,\n    kMaxClientChainCertificates + 1,\n    false,")]),
    # same case, section "the text is bounded before it is read, and so is its canonical form" (the
    # byte limit of the client rules)
    ("141-client-chain-byte-limit-is-doubled", "outbound_tls.cpp", [
        ("    kMaxClientChainBytes,\n    kMaxClientChainCertificates,\n    false,",
         "    kMaxClientChainBytes * 2,\n    kMaxClientChainCertificates,\n    false,")]),
    # "what a client chain must be", section "only certificates" (a block that is not a certificate
    # is read under the client code, not the bundle's)
    ("142-client-chain-not-certificates-reads-as-a-bundle-fault", "outbound_tls.cpp", [
        ("    TlsFault::ClientChainTooLarge,\n    TlsFault::ClientChainNotCertificates,",
         "    TlsFault::ClientChainTooLarge,\n    TlsFault::CaNotCertificates,")]),
    # "what a client chain must be", section "a later certificate must be an authority that signed
    # the one before" (an issuer that is not an authority)
    ("47-chain-order-ignores-the-authority-rule", "outbound_tls.cpp", [
        ("        if (X509_check_ca(issuer) == 0 || X509_check_issued(issuer, subject) != X509_V_OK ||\n",
         "        if (X509_check_issued(issuer, subject) != X509_V_OK ||\n")]),
    # same section (named as the issuer, its key did not sign)
    ("48-chain-order-ignores-the-signature", "outbound_tls.cpp", [
        ("            issuer_key == nullptr || X509_verify(subject, issuer_key) != 1)\n",
         "            issuer_key == nullptr)\n")]),
    # "our certificate must be allowed for client use...", sections "extended key usage" and "key usage"
    ("50-client-use-not-checked", "outbound_tls.cpp", [
        ("        X509_check_purpose(leaf, X509_PURPOSE_SSL_CLIENT, 0) != 1)\n        return TlsFault::ClientCertificateUnusable;",
         "        false)\n        return TlsFault::ClientCertificateUnusable;")]),
    # same case, section "RSA under 2048 bits is weak"
    ("51-weak-rsa-accepted", "outbound_tls.cpp", [
        ("        return EVP_PKEY_get_bits(key) >= 2048;", "        return true;")]),
    # same case, section "the supported curves and Ed25519" (P-224)
    ("52-any-curve-accepted", "outbound_tls.cpp", [
        ('        return curve == "prime256v1" || curve == "secp384r1" || curve == "secp521r1";',
         "        return true;")]),
    # "the leaf is judged before the order of the rest" (a weak or server-only leaf with an out of
    # order second certificate)
    ("53-leaf-judged-after-the-order", "outbound_tls.cpp", [
        ("    X509* leaf = chain.front().cert.get();\n    const EVP_PKEY* key = X509_get0_pubkey(leaf);\n"
         "    if (key == nullptr || !is_supported_key(key) ||\n"
         "        X509_check_purpose(leaf, X509_PURPOSE_SSL_CLIENT, 0) != 1)\n"
         "        return TlsFault::ClientCertificateUnusable;\n",
         "    X509* leaf = chain.front().cert.get();\n    const EVP_PKEY* key = X509_get0_pubkey(leaf);\n"),
        ("            return TlsFault::ClientChainOrder;\n    }\n    int bits = 0;",
         "            return TlsFault::ClientChainOrder;\n    }\n"
         "    if (key == nullptr || !is_supported_key(key) ||\n"
         "        X509_check_purpose(leaf, X509_PURPOSE_SSL_CLIENT, 0) != 1)\n"
         "        return TlsFault::ClientCertificateUnusable;\n    int bits = 0;")]),
    # "outbound_tls: a client key name"
    ("54-key-name-accepts-a-slash", "outbound_tls.cpp", [
        ("c == '_' || c == '-';\n    });", "c == '_' || c == '-' || c == '/';\n    });")]),
    ("55-key-name-accepts-a-dot", "outbound_tls.cpp", [
        ("c == '_' || c == '-';\n    });", "c == '_' || c == '-' || c == '.';\n    });")]),
    ("56-key-name-accepts-capitals", "outbound_tls.cpp", [
        ("        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')",
         "        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')")]),
    ("57-key-name-may-start-with-a-dash-or-underscore", "outbound_tls.cpp", [
        ("name.size() > kMaxClientKeyNameChars || name.front() == '_' ||\n        name.front() == '-')",
         "name.size() > kMaxClientKeyNameChars)")]),
    # "validate_tls judges the client members", section "both members or neither"
    ("58-validate-accepts-half-a-pair", "outbound_tls.cpp", [
        ("        if (settings.client_cert_pem.empty() || settings.client_key.empty())\n"
         "            return TlsFault::ClientPairIncomplete;\n", "")]),
    # same case, section "the chain must be canonical"
    ("59-validate-accepts-a-non-canonical-client-chain", "outbound_tls.cpp", [
        ("        if (*chain != settings.client_cert_pem)\n            return TlsFault::NotCanonical;\n", "")]),
    # same case, section "the key name"
    ("60-validate-ignores-the-key-name", "outbound_tls.cpp", [
        ("        if (!is_client_key_name(settings.client_key))\n            return TlsFault::ClientKeyName;\n", "")]),
    # "validate_tls accepts a client certificate and its key name alone"
    ("61-client-members-alone-read-as-empty", "outbound_tls.cpp", [
        ("    if (!settings.narrows_trust() && !settings.has_client_certificate() &&\n        settings.min_version == TlsFloor::Tls12)",
         "    if (!settings.narrows_trust() && settings.min_version == TlsFloor::Tls12)")]),
    # "the client members take no part in the trust rules"
    ("62-digest-takes-the-client-members", "outbound_tls.cpp", [
        ("    for (const auto& pin : settings.spki_pins)\n        append_field(input, pin);\n",
         "    for (const auto& pin : settings.spki_pins)\n        append_field(input, pin);\n"
         "    append_field(input, settings.client_cert_pem);\n    append_field(input, settings.client_key);\n")]),
    ("63-client-certificate-narrows-trust", "outbound_tls.hpp", [
        ("        return !ca_pem.empty() || !spki_pins.empty();",
         "        return !ca_pem.empty() || !spki_pins.empty() || has_client_certificate();")]),
    # same case ("client_settings("x", "").has_client_certificate()")
    ("64-client-certificate-needs-both-members", "outbound_tls.hpp", [
        ("        return !client_cert_pem.empty() || !client_key.empty();",
         "        return !client_cert_pem.empty() && !client_key.empty();")]),
    # "outbound_tls: validate_stored_tls reads a client chain by its form": a stored chain that the
    # write policy refuses is read, and a write is judged by the policy
    ("143-stored-check-judges-the-chain-policy", "outbound_tls.cpp", [
        ("    return check_tls(settings, false);", "    return check_tls(settings, true);")]),
    ("144-write-check-skips-the-chain-policy", "outbound_tls.cpp", [
        ("    return check_tls(settings, true);", "    return check_tls(settings, false);")]),
    # same case, section "every other rule refuses in both"
    ("145-stored-check-skips-the-chain-form", "outbound_tls.cpp", [
        ("        const auto chain = client_chain_text(settings.client_cert_pem, judge_policy);\n"
         "        if (!chain)\n            return chain.error();\n"
         "        if (*chain != settings.client_cert_pem)\n            return TlsFault::NotCanonical;\n",
         "        const auto chain = client_chain_text(settings.client_cert_pem, judge_policy);\n"
         "        if (!judge_policy) {\n        } else if (!chain)\n            return chain.error();\n"
         "        else if (*chain != settings.client_cert_pem)\n            return TlsFault::NotCanonical;\n")]),
    # "outbound_tls: a certificate that is not self-signed needs a signature of 112 security bits or
    # more", sections "our certificate signed with SHA-1..." and "an intermediate signed with SHA-1"
    ("146-signature-strength-not-judged", "outbound_tls.cpp", [
        ("            (X509_get_signature_info(x.get(), nullptr, nullptr, &bits, nullptr) != 1 || bits < 112))",
         "            false)")]),
    # same case, the threshold (a SHA-1 signature has 63 bits)
    ("147-signature-threshold-lowered", "outbound_tls.cpp", [
        ("&bits, nullptr) != 1 || bits < 112))", "&bits, nullptr) != 1 || bits < 60))")]),
    # same case, section "a self-signed root at the end is not judged by its own signature"
    ("148-self-signed-exemption-removed", "outbound_tls.cpp", [
        ("        if (X509_self_signed(x.get(), 1) != 1 &&\n", "        if (true &&\n")]),
    # same case, the forged self-signed certificate (the issuer name alone is no proof)
    ("149-self-signed-by-name-only", "outbound_tls.cpp", [
        ("X509_self_signed(x.get(), 1) != 1", "X509_self_signed(x.get(), 0) != 1")]),
    # "outbound_tls: describe_client_certificate", section "the first certificate"
    ("65-describe-reads-the-last-certificate", "outbound_tls.cpp", [
        ("    const auto& leaf = entries->front();", "    const auto& leaf = entries->back();")]),
    # ── outbound_transport.cpp: our certificate on the connection. Killers in test_outbound_transport.cpp ---
    # "a certificate named without an identity, or an identity without one named..."
    ("66-missing-identity-sent-without-it", "outbound_transport.cpp", [
        ('        (target->scheme == "https" &&\n         !client_identity_present(request.tls, request.client_identity))) {',
         "        false) {")]),
    # "the vendor sees our certificate and its intermediate..."
    ("67-identity-not-applied", "outbound_transport.cpp", [
        ("        if (call.request.client_identity &&\n"
         "            !apply_client_identity(static_cast<ssl_ctx_st*>(ctx), *call.request.client_identity))\n"
         "            return false;\n", "")]),
    # "a request whose identity cannot be put on the connection is not sent..."
    ("68-identity-failure-ignored", "outbound_transport.cpp", [
        ("        if (call.request.client_identity &&\n"
         "            !apply_client_identity(static_cast<ssl_ctx_st*>(ctx), *call.request.client_identity))\n"
         "            return false;\n",
         "        if (call.request.client_identity)\n"
         "            (void)apply_client_identity(static_cast<ssl_ctx_st*>(ctx), *call.request.client_identity);\n")]),
    # ── key_provider.cpp: load_key_strict. Killers in test_key_provider.cpp ---
    # "refuses a name that is not one file name"
    ("69-strict-name-not-checked", "key_provider.cpp", [
        ("    if (!is_safe_key_id(key_id))\n        return std::unexpected(StrictKeyFault::BadName);\n", "")]),
    # "refuses a link, however it points", section "the folder is a link"
    ("70-strict-follows-a-folder-link", "key_provider.cpp", [
        ("O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)}", "O_RDONLY | O_DIRECTORY | O_CLOEXEC)}")]),
    # same case, sections "a symbolic link to a good file" and "a dangling symbolic link"
    ("71-strict-follows-a-file-link", "key_provider.cpp", [
        ("O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)}", "O_RDONLY | O_NONBLOCK | O_CLOEXEC)}")]),
    # "refuses a folder that others can write to"
    ("72-strict-folder-write-bits-not-checked", "key_provider.cpp", [
        ("(folder.st_uid != self && folder.st_uid != 0) || (folder.st_mode & (S_IWGRP | S_IWOTH)) != 0)",
         "(folder.st_uid != self && folder.st_uid != 0))")]),
    # "judge_key_folder: owner and the write bits of group and others"
    ("150-strict-folder-owner-not-checked", "key_provider.cpp", [
        ("(folder.st_uid != self && folder.st_uid != 0) || (folder.st_mode & (S_IWGRP | S_IWOTH)) != 0)",
         "(folder.st_mode & (S_IWGRP | S_IWOTH)) != 0)")]),
    ("151-strict-folder-of-root-refused", "key_provider.cpp", [
        ("(folder.st_uid != self && folder.st_uid != 0) ||", "(folder.st_uid != self) ||")]),
    # Not mutated, because no test can kill them: the check that the signature, not the issuer
    # name, decides a chain's order (the name check refuses nothing the signature check does not),
    # and the use of the read outcomes inside load_key_strict (a file that grows, shrinks or fails
    # to read between the judgement and the read cannot be made deterministically; read_key_bytes
    # and the judgements are tested alone, and mutants 150 to 156 cover them).
    # "refuses a file that others can reach"
    ("75-strict-file-group-other-bits-not-checked", "key_provider.cpp", [
        (" || (file.st_mode & (S_IRWXG | S_IRWXO)) != 0)", ")")]),
    # "refuses a link, however it points", section "a second hard link to the file"
    ("76-strict-hard-link-count-not-checked", "key_provider.cpp", [
        ("    if (file.st_nlink != 1)\n        return StrictKeyFault::Unsafe;\n", "")]),
    # "judge_key_file: type, owner, mode, links and size", section "one hard link: none is a read
    # failure, more is unsafe"
    ("152-strict-unlinked-file-read-as-unsafe", "key_provider.cpp", [
        ("    if (file.st_nlink == 0)\n        return StrictKeyFault::ReadFailed;\n", "")]),
    # same case, sections "a file of another user is refused, root's included"
    ("153-strict-file-owner-not-checked", "key_provider.cpp", [
        (" || file.st_uid != self ||", " ||")]),
    ("154-strict-file-of-root-accepted", "key_provider.cpp", [
        (" || file.st_uid != self ||", " || (file.st_uid != self && file.st_uid != 0) ||")]),
    # "refuses what is not a regular file, and does not wait"
    ("77-strict-regular-file-not-checked", "key_provider.cpp", [
        ("    if (!S_ISREG(file.st_mode) || file.st_uid != self ||", "    if (file.st_uid != self ||")]),
    # "refuses a size outside 1 byte to 1 MiB" and "reads a private file...", section "one byte
    # and exactly 1 MiB"
    ("78-strict-size-limit-not-checked", "key_provider.cpp", [
        ("    if (file.st_size > static_cast<off_t>(kMaxKeyPemSize))\n        return StrictKeyFault::TooLarge;\n",
         "")]),
    ("79-strict-empty-file-read", "key_provider.cpp", [
        ("    if (file.st_size <= 0)\n        return StrictKeyFault::ReadFailed;\n", "")]),
    # "read_key_bytes fills the buffer, and tells the end of the file from an error", section "a read
    # error is a failure, not an end of the file"
    ("155-strict-read-error-read-as-the-end-of-the-file", "key_provider.cpp", [
        ("        if (r < 0) {\n            out.failed = true;\n            break;\n        }\n        if (r == 0)\n            break;\n",
         "        if (r <= 0)\n            break;\n")]),
    # same case, section "a read that a signal interrupts is tried again"
    ("156-strict-interrupted-read-given-up", "key_provider.cpp", [
        ("        if (r < 0 && errno == EINTR)\n            continue;\n        if (r < 0) {\n            out.failed = true;",
         "        if (r < 0) {\n            out.failed = true;")]),
    # ── outbound_client_identity.cpp. Killers in test_outbound_client_identity.cpp ---
    # "a key that is not usable with the certificate", section "encrypted under an EMPTY password"
    ("81-identity-password-callback-answers-empty", "outbound_client_identity.cpp", [
        ("int refuse_password(char* /*buf*/, int /*size*/, int /*rwflag*/, void* /*userdata*/) {\n    return -1;",
         "int refuse_password(char* /*buf*/, int /*size*/, int /*rwflag*/, void* /*userdata*/) {\n    return 0;")]),
    # "a key that is not usable with the certificate", section "the key of another certificate"
    ("82-identity-key-not-matched-to-the-certificate", "outbound_client_identity.cpp", [
        ('    if (EVP_PKEY_eq(X509_get0_pubkey(state->leaf.get()), state->key.get()) != 1)\n        return refuse(key_name, "mismatch");\n',
         "")]),
    # same case, section "a key of another type" (EVP_PKEY_eq answers -1 for another type)
    ("83-identity-key-of-another-type-accepted", "outbound_client_identity.cpp", [
        ("if (EVP_PKEY_eq(X509_get0_pubkey(state->leaf.get()), state->key.get()) != 1)",
         "if (EVP_PKEY_eq(X509_get0_pubkey(state->leaf.get()), state->key.get()) == 0)")]),
    # "the clock decides, and before the file is opened", section "an expired certificate is
    # reported even when the key file is missing or unsafe"
    ("84-identity-expiry-judged-after-the-file-is-opened", "outbound_client_identity.cpp", [
        ('    if (now < info->not_before || now > info->not_after)\n        return refuse(key_name, "expired", ClientIdentityFault::CertificateExpired);\n\n', "\n"),
        ("        if (!bytes)\n            return refuse(key_name, bytes.error());\n",
         "        if (!bytes)\n            return refuse(key_name, bytes.error());\n"
         '    if (now < info->not_before || now > info->not_after)\n        return refuse(key_name, "expired", ClientIdentityFault::CertificateExpired);\n')]),
    # same case, section "a second outside it, either side"
    ("85-identity-expiry-not-checked", "outbound_client_identity.cpp", [
        ("    if (now < info->not_before || now > info->not_after)\n", "    if (false)\n")]),
    ("86-identity-not-yet-valid-ignored", "outbound_client_identity.cpp", [
        ("    if (now < info->not_before || now > info->not_after)\n", "    if (now > info->not_after)\n")]),
    # "a key file that cannot be used holds the send", section "a chain out of order, or not in
    # canonical form"
    ("87-identity-non-canonical-chain-accepted", "outbound_client_identity.cpp", [
        ("|| !canonical || *canonical != settings.client_cert_pem || !info)", "|| !canonical || !info)")]),
    # "a name that is not a key name is not logged"
    ("88-identity-logs-a-name-that-is-not-a-key-name", "outbound_client_identity.cpp", [
        ("    const std::string_view key_name = is_client_key_name(settings.client_key)\n"
         "                                      ? std::string_view(settings.client_key)\n"
         '                                      : std::string_view("<invalid>");\n'
         '    const auto canonical',
         "    const std::string_view key_name = std::string_view(settings.client_key);\n"
         '    const auto canonical'),
        ('key_name == "<invalid>" || !canonical', "!is_client_key_name(settings.client_key) || !canonical")]),
    # "the certificate, its chain and its key go on a context", "a single certificate and a chain of three"
    ("89-identity-intermediates-not-kept", "outbound_client_identity.cpp", [
        ("        state->intermediates.push_back(std::move(chain[i]));", "        (void)chain[i];")]),
    ("90-identity-intermediates-not-put-on-the-context", "outbound_client_identity.cpp", [
        ("        for (const auto& cert : st.intermediates) {\n"
         "            if (SSL_CTX_add1_chain_cert(ctx, cert.get()) != 1)\n"
         "                return false;\n        }\n", "")]),
    # "apply_client_identity says false when a step fails", section "a second identity replaces the first,
    # chain and all"
    ("91-identity-old-chain-kept-on-the-context", "outbound_client_identity.cpp", [
        ("        if (SSL_CTX_use_certificate(ctx, st.leaf.get()) != 1 ||\n            SSL_CTX_clear_chain_certs(ctx) != 1)\n",
         "        if (SSL_CTX_use_certificate(ctx, st.leaf.get()) != 1)\n")]),
    # "outbound_client_identity: client_identity_present"
    ("92-present-lets-an-identity-go-without-a-named-certificate", "outbound_client_identity.cpp", [
        ("return (tls.has_value() && tls->has_client_certificate()) == (identity != nullptr);",
         "return (tls.has_value() && tls->has_client_certificate()) <= (identity != nullptr);")]),
    ("93-present-lets-a-named-certificate-go-without-an-identity", "outbound_client_identity.cpp", [
        ("return (tls.has_value() && tls->has_client_certificate()) == (identity != nullptr);",
         "return (tls.has_value() && tls->has_client_certificate()) >= (identity != nullptr);")]),
    # "the error queue is clear after every way out"
    ("94-identity-error-queue-left-alone", "outbound_client_identity.cpp", [
        ("    ~ErrorQueueGuard() { ERR_clear_error(); }", "    ~ErrorQueueGuard() {}")]),
    # "a read that does not return is refused at its bound, and takes the slot until it does". A
    # reader that is let go after twenty bounds stands behind each of these, so a mutant that waits
    # too long ends in a failed check and not in a hang.
    ("160-identity-read-deadline-stretched", "outbound_client_identity.cpp", [
        ("    const auto deadline = std::chrono::steady_clock::now() + bound_;\n",
         "    const auto deadline = std::chrono::steady_clock::now() + bound_ * 30;\n")]),
    ("161-identity-read-waited-for-without-a-bound", "outbound_client_identity.cpp", [
        ("    if (state->cv.wait_until(lk, deadline, [&state] { return state->done; })) {\n",
         "    state->cv.wait(lk, [&state] { return state->done; });\n    if (true) {\n")]),
    # same case: the second load, while the first read is stuck. Not mutated: the worker's own
    # copy of the reader (the ownership test needs an address sanitizer to see a use after free
    # without crashing) and the generation of a stuck mark (it needs a read that returns in the
    # instant its caller gives up).
    ("162-identity-stuck-slot-waits-for-the-deadline", "outbound_client_identity.cpp", [
        ("[this] { return slot_->stuck || !slot_->busy; }", "[this] { return !slot_->busy; }")]),
    ("163-identity-slot-never-marked-stuck", "outbound_client_identity.cpp", [
        ("            slot_->stuck = true;\n", "            (void)generation;\n")]),
    ("164-identity-stuck-slot-not-refused", "outbound_client_identity.cpp", [
        ("            if (!free_or_stuck || slot_->stuck)\n", "            if (!free_or_stuck)\n")]),
    # same case: after the reader returns, the next load succeeds
    ("165-identity-slot-not-given-back-by-the-worker", "outbound_client_identity.cpp", [
        ("                slot_->busy = false;\n", "")]),
    # "loads that overlap and are healthy all succeed, one read at a time"
    ("166-identity-two-reads-at-once", "outbound_client_identity.cpp", [
        ("[this] { return slot_->stuck || !slot_->busy; }", "[this] { return true; }")]),
    # "a reader that throws or answers a fault is a refused load"
    ("168-identity-reader-exception-read-as-an-empty-key", "outbound_client_identity.cpp", [
        ("                } catch (...) {\n                    got = std::unexpected(StrictKeyFault::ReadFailed);\n                }\n",
         "                } catch (...) {\n                    got = SecureBuffer{};\n                }\n")]),
    # "a read that does not return is refused at its bound, and takes the slot until it does"
    ("171-identity-worker-does-not-hold-the-slot", "outbound_client_identity.cpp", [
        (", key = std::string(name), slot = std::move(*hold)] {\n", ", key = std::string(name)] {\n")]),
    # "loads that overlap and are healthy all succeed, one read at a time"
    ("172-identity-freed-slot-not-announced", "outbound_client_identity.cpp", [
        ("                slot_->cv.notify_all();\n", "")]),
    # "a pair the TLS library will not use is refused as unusable"
    ("169-identity-unusable-pair-accepted", "outbound_client_identity.cpp", [
        ('    if (!scratch || !apply_client_identity(scratch.get(), *identity))\n        return refuse(key_name, "unusable");\n',
         "")]),
    ("170-identity-unusable-judged-without-a-scratch-context", "outbound_client_identity.cpp", [
        ("    if (!scratch || !apply_client_identity(scratch.get(), *identity))\n",
         "    if (!scratch)\n")]),
]


def hashes():
    files = sorted((REPO / SRC).glob("outbound_*")) + sorted((REPO / SRC).glob("key_provider.*"))
    files += [REPO / t for t in TESTS]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def patch(text, patches, name):
    for old, new in patches:
        if text.count(old) != 1:
            raise ValueError(f"{name}: anchor found {text.count(old)} times: {old[:60]!r}")
        text = text.replace(old, new)
    return text


class Build:
    """The compile and link commands of an existing build directory, retargeted to a copy."""

    def __init__(self, build):
        self.dir = build.resolve()
        db = json.loads((self.dir / "compile_commands.json").read_text())
        root = None
        self.commands = {}
        for entry in db:
            path = Path(os.path.normpath(os.path.join(entry["directory"], entry["file"])))
            if path.name == "server.cpp" and path.parent.name == "src":
                root = path.parents[3]
        if root is None:
            raise RuntimeError("server.cpp is not in compile_commands.json")
        self.root = root
        for entry in db:
            path = Path(os.path.normpath(os.path.join(entry["directory"], entry["file"])))
            if path.is_relative_to(root):
                self.commands.setdefault(path.relative_to(root).as_posix(), entry)
        lines = (self.dir / "build.ninja").read_text().split("\n")
        start = next(i for i, ln in enumerate(lines) if ln.startswith("build tests/yuzu_server_tests:"))
        args = next(ln for ln in lines[start + 1:] if ln.lstrip().startswith("LINK_ARGS"))
        self.link_args = shlex.split(args.split("=", 1)[1])

    def compile(self, rel, tree, out):
        entry = self.commands[rel]
        args = shlex.split(entry["command"])
        if Path(args[0]).name == "ccache":
            args = args[1:]
        cmd, skip = [], False
        for a in args:
            if skip:
                skip = False
            elif a in ("-o", "-MF", "-MQ", "-MT"):
                skip = True
            elif a in ("-c", "-MD", "-MMD", entry["file"]):
                continue
            else:
                # include paths of the copied directories point at the copy
                for d in (SRC, "tests/unit"):
                    a = re.sub(rf"^(-I|-iquote|-isystem)?(\.\./)+{d}(?=$|/)",
                               lambda m: (m.group(1) or "") + str(tree / d), a)
                cmd.append(a)
        cmd += ["-g0", "-c", str(tree / rel), "-o", str(out)]
        done = subprocess.run(cmd, cwd=entry["directory"], capture_output=True, text=True,
                              timeout=1800)
        if done.returncode != 0:
            raise RuntimeError(f"compile of {rel} failed:\n{done.stderr[:3000]}")

    def link(self, objects, out):
        cmd = ["c++", "-o", str(out), *map(str, objects), *self.link_args]
        done = subprocess.run(cmd, cwd=self.dir, capture_output=True, text=True, timeout=1800)
        if done.returncode != 0:
            raise RuntimeError(f"link failed:\n{done.stderr[:3000]}")


def build_and_run(build, args, work, name, target, patches, cache):
    """(case count, failed count, skipped count) of the patched copy; raises otherwise. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach."""
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit",
                    ignore=shutil.ignore_patterns("*.cpp"))
    for rel in TESTS:
        shutil.copy(REPO / rel, tree / rel)
    if target:
        path = tree / SRC / target
        path.write_text(patch(path.read_text(), patches, name))
    objects, todo = [], []
    for rel in SOURCES + TESTS:
        reuse = rel in cache and (target is None or (target.endswith(".cpp")
                                                     and Path(rel).name != target))
        out = cache[rel] if reuse else tree / (Path(rel).stem + ".o")
        objects.append(out)
        if not reuse:
            todo.append((rel, out))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for f in [pool.submit(build.compile, rel, tree, out) for rel, out in todo]:
            f.result()
    if target is None:
        cache.update(dict(zip(SOURCES + TESTS, objects)))
    exe = tree / "t"
    build.link(objects, exe)
    run = subprocess.run([str(exe), CASES], capture_output=True, text=True, timeout=900)
    out = run.stdout + run.stderr
    ok = re.search(r"^All tests passed \(\d+ assertions? in (\d+) test cases?\)", out, re.M)
    if ok and run.returncode == 0:
        return int(ok.group(1)), 0, 0
    bad = re.search(r"^test cases:\s+(\d+) \|.*$", out, re.M)
    if bad and run.returncode >= 0:
        line = bad.group(0)
        failed = re.search(r"(\d+) failed", line)
        skipped = re.search(r"(\d+) skipped", line)
        return (int(bad.group(1)), int(failed.group(1)) if failed else 0,
                int(skipped.group(1)) if skipped else 0)
    raise RuntimeError(f"{name}: no usable test summary (rc {run.returncode}):\n{out[-2000:]}")


def check_anchors(selected):
    """Resolve every patch against the real file with no build. True when every anchor is found
    exactly once and every patch changes its file."""
    ok = True
    for name, target, patches in selected:
        try:
            before = (REPO / SRC / target).read_text(encoding="utf-8")
            if patch(before, patches, name) == before:
                raise ValueError(f"{name}: the patch of {target} changed nothing")
            print(f"{name}: anchors ok ({target})")
        except ValueError as e:
            ok = False
            print(f"{name}: ERROR: {e}")
    print("ANCHORS OK" if ok else "FAILED")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    ap.add_argument("--baseline-only", action="store_true",
                    help="build and run the unmodified copy only, then stop")
    ap.add_argument("--check-anchors", action="store_true",
                    help="resolve every patch on the real files; no build")
    args = ap.parse_args()
    if args.check_anchors:
        return 0 if check_anchors([m for m in MUTANTS if args.only in m[0]]) else 1
    if args.build is None:
        ap.error("--build is required (except with --check-anchors)")
    before = hashes()
    selected = [m for m in MUTANTS if args.only in m[0]]
    if not selected:
        print("no mutant matches --only")
        return 2
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True,
                           text=True).stdout.strip()
    lines = [f"commit {commit}" + (" (tree NOT clean)" if dirty else " (clean tree)")]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    build = Build(args.build)
    ok = True
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work, cache = Path(td), {}
        cases, failed, skipped = build_and_run(build, args, work, "baseline", None, [], cache)
        note(f"baseline: {cases} cases, {failed} failed, {skipped} skipped")
        if ROOT_ONLY_LEFT_OUT:
            note("not run as root: the [root_only] case (owner rules of the strict key read) is "
                 "left out of the baseline and of every mutant run")
        if failed or skipped or not cases:
            ok = False
        elif args.baseline_only:
            pass
        else:
            for name, target, patches in selected:
                try:
                    n, f, _ = build_and_run(build, args, work, name, target, patches, cache)
                    verdict = (f"KILLED (run, {f} cases failed)" if n == cases and f
                               else f"SURVIVED ({n} cases, {f} failed)")
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
    if hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    scope = ("BASELINE ONLY" if args.baseline_only
             else "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED")
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
