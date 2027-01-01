#!/usr/bin/env python3
"""Mutation suite for the outbound connection store and its rules (PR 1.3).

It also covers the next credential (stage, promote, discard, open_next): the numbers the store
compares and returns, the check that the current credential opens for the row's destination before
a stage, and the column the binding mismatch names; the isolation level of a write; the checks
an update makes before it seals; the lock waits of the id sequence, pause, resume and delete; and
the rules that compare the client secret with the scope and bound the labels of a host.
It also covers the TLS trust settings: the rules that refuse them, the settings of a token
endpoint, the fingerprint, the `connection_tls` table (its CHECKs, its probe, the read that returns
its texts on the first row of a connection, the canonical form a row must have), the digest of the
CA bundle and the pins in the sealed plaintext (layouts 3 and 4), and the rule that a change of the
CA bundle or the pins needs the credential again and a change of the floor does not.

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The sources under test and the connection, store, destination guard, definition,
renderer and injection test files are compiled with the compile commands of an existing build
directory, the runner's own main, and linked against that build's libraries; only those objects
come from the copy. The real files are only ever read: their SHA-256 is checked before and after.
The wiring mutants are judged by the seam gate's check 14 on the patched server.cpp text, not by
a build.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.

The store cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set
(docs/postgres-store-playbook.md step 7).

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_connection_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                      [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test.
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is written or changed, before a final run.
  --check-anchors   no build and no database: resolve every patch of every mutant against the real
                    files (an anchor that is not found exactly once is an ERROR). Needs no --build.
"""
import argparse
import concurrent.futures
import hashlib
import importlib.util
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
SOURCES = tuple(f"{SRC}/{n}.cpp" for n in (
    "outbound_connection", "outbound_connection_store", "outbound_request_definition",
    "outbound_render", "outbound_pack", "outbound_tls"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "test_outbound_connection", "test_outbound_connection_store", "test_outbound_destination_guard",
    "test_outbound_definition_validate", "test_outbound_render", "test_outbound_injection"))

# name, file, [(old, new)]
MUTANTS = [
    ("01-scheme-not-sealed", "outbound_connection_store.cpp", [
        ("bytes_of(name(spec.auth))", 'bytes_of("")')]),
    ("02-public-tier-loosened", "outbound_destination_guard.hpp", [
        ("return oidc::egress::decision(c, /*allow_private=*/false) == oidc::egress::Verdict::Allow",
         "return oidc::egress::decision(c, /*allow_private=*/true) == oidc::egress::Verdict::Allow"),
        ("if (!legacy_ok || !public_ok || !never_ok)",
         "if (static_cast<void>(public_ok), !legacy_ok || !never_ok)")]),
    ("03-clash-check-removed", "outbound_connection.cpp", [
        ("if (keyed && definition_sends_header(*def, spec.api_key_header))",
         "if (false && keyed && definition_sends_header(*def, spec.api_key_header))")]),
    ("04-api-key-rule-widened-to-definitions", "outbound_request_definition.cpp", [
        ("        if (header_reserved(h.name))\n",
         "        if (header_reserved(h.name) && !connection_header_allowed(h.name))\n")]),
    ("05-destination-change-rule-removed", "outbound_connection_store.cpp", [
        ("if (keep && (moved || resend || !flag_at(old, 0, 6))) {",
         "if (static_cast<void>(moved), static_cast<void>(resend), keep && !flag_at(old, 0, 6)) {")]),
    ("06-literal-host-check-removed", "outbound_connection.cpp", [
        ("return judged->allowed ? std::nullopt : std::optional{Error::DestinationRefused};",
         "return std::nullopt;")]),
    ("07-numeric-spelling-check-removed", "outbound_connection.cpp", [
        ("if (::yuzu::server::detail::resolver_reads_as_numeric_host(host))",
         "if (false && ::yuzu::server::detail::resolver_reads_as_numeric_host(host))")]),
    ("08-host-not-sealed", "outbound_connection_store.cpp", [
        ("fields{bytes_of(spec.host),", 'fields{bytes_of(""),')]),
    ("09-connection-cap-removed", "outbound_connection_store.cpp", [
        ("if (static_cast<std::size_t>(int_at(count, 0, 0)) >= kMaxConnections) {",
         "if (false) {")]),
    ("10-secret-byte-rule-removed", "outbound_connection.cpp", [
        ("} else if (!user.empty() || !visible_ascii_secret(secret)) {",
         "} else if (!user.empty()) {")]),
    ("12-revision-check-removed", "outbound_connection_store.cpp", [
        ("if (int_at(old, 0, 7) != revision) {", "if (static_cast<void>(revision), false) {")]),
    ("13-header-value-cap-removed", "outbound_connection.cpp", [
        ("header_value_bytes(scheme, user.size(), secret.size()) > kMaxHeaderValueBytes)",
         "(static_cast<void>(&header_value_bytes), false))")]),
    # The size each scheme works out before it builds a value (the injector's own test file).
    ("14-injector-basic-value-cap-removed", "outbound_credential_injection.hpp", [
        ("        return user_bytes < kMaxBasicJoinedBytes &&\n"
         "               secret_bytes <= kMaxBasicJoinedBytes - 1 - user_bytes;",
         "        return true;")]),
    ("14b-injector-bearer-value-cap-removed", "outbound_credential_injection.hpp", [
        ("        return secret_bytes <= kMaxHeaderValueBytes - kBearerPrefixBytes;",
         "        return true;")]),
    ("14c-injector-api-key-value-cap-removed", "outbound_credential_injection.hpp", [
        ("        return secret_bytes <= kMaxHeaderValueBytes;", "        return true;")]),
    ("14d-injector-basic-cap-ignores-the-user", "outbound_credential_injection.hpp", [
        ("        return user_bytes < kMaxBasicJoinedBytes &&\n"
         "               secret_bytes <= kMaxBasicJoinedBytes - 1 - user_bytes;",
         "        return secret_bytes <= kMaxBasicJoinedBytes - 1;")]),
    ("14e-injector-basic-cap-sum-wraps", "outbound_credential_injection.hpp", [
        ("        return user_bytes < kMaxBasicJoinedBytes &&\n"
         "               secret_bytes <= kMaxBasicJoinedBytes - 1 - user_bytes;",
         "        return user_bytes + 1 + secret_bytes <= kMaxBasicJoinedBytes;")]),
    ("14f-injector-bearer-cap-sum-wraps", "outbound_credential_injection.hpp", [
        ("        return secret_bytes <= kMaxHeaderValueBytes - kBearerPrefixBytes;",
         "        return secret_bytes + kBearerPrefixBytes <= kMaxHeaderValueBytes;")]),
    ("15-kek-lock-not-taken", "outbound_connection_store.cpp", [
        ("::yuzu::server::detail::kek_op_try_shared_xact_lock_sql();", '"SELECT true";')]),
    ("16-lock-answer-ignored", "outbound_connection_store.cpp", [
        ("if (PQntuples(lock.get()) != 1 || !flag_at(lock, 0, 0)) {",
         "if (PQntuples(lock.get()) != 1) {")]),
    ("17-idle-bound-removed", "outbound_connection_store.cpp", [
        ("std::to_string(kIdleInWriteTimeout.count())",
         'std::string{"0"}')]),
    ("18-schema-probe-removed", "outbound_connection_store.cpp", [
        ("if (!schema_readable(lease.get()))", "if (false && !schema_readable(lease.get()))")]),
    ("19-lock-wait-bound-removed", "outbound_connection_store.cpp", [
        ("std::to_string(kLockWaitInWriteTimeout.count())", 'std::string{"600000"}')]),
    ("20-lock-wait-answered-as-db-error", "outbound_connection_store.cpp", [
        ("return state != nullptr && kLockNotAvailable == state;", "return false;")]),
    ("21-looser-setting-kept", "outbound_connection_store.cpp", [
        ("(CASE WHEN s.cur > 0 AND s.cur < s.cap THEN s.cur ELSE s.cap ",
         "(CASE WHEN s.cur > 0 THEN s.cur ELSE s.cap ")]),
    ("22-lock-wait-not-mapped-in-statement-helper", "outbound_connection_store.cpp", [
        ("    if (lock_wait_expired(res)) {\n        spdlog::warn(\"outbound_connection_store: connection {}: gave up",
         "    if (false && lock_wait_expired(res)) {\n        spdlog::warn(\"outbound_connection_store: connection {}: gave up")]),
    ("24-statement-bound-removed", "outbound_connection_store.cpp", [
        ("std::to_string(kStatementInWriteTimeout.count())", 'std::string{"0"}')]),
    ("23-stricter-lock-timeout-replaced", "outbound_connection_store.cpp", [
        ("(CASE WHEN s.cur > 0 AND s.cur < s.cap THEN s.cur ELSE s.cap ",
         "(CASE WHEN s.name <> 'lock_timeout' AND s.cur > 0 AND s.cur < s.cap THEN s.cur ELSE s.cap ")]),
    ("25-quota-group-check-removed", "outbound_connection.cpp", [
        ("if (!spec.quota_group.empty() && !is_identifier(spec.quota_group))",
         "if (false && !spec.quota_group.empty() && !is_identifier(spec.quota_group))")]),
    ("26-quota-group-not-stored-on-create", "outbound_connection_store.cpp", [
        ("spec.api_key_header, blob, spec.quota_group});", "spec.api_key_header, blob, \"\"});")]),
    ("27-quota-group-not-stored-on-update", "outbound_connection_store.cpp", [
        ('keep ? "t" : "f", blob,\n                spec.quota_group});',
         'keep ? "t" : "f", blob,\n                std::string{}});')]),
    ("28-quota-group-not-read", "outbound_connection_store.cpp", [
        ("c.spec.quota_group = text_at(res, row, 13);", "c.spec.quota_group.clear();")]),
    ("29-quota-group-column-unchecked", "outbound_connection_store.cpp", [
        ('"  CHECK (quota_group ~ \'^([a-z][a-z0-9_]{0,63})?$\');"}', '";"}')]),
    ("30-quota-group-column-not-probed", "outbound_connection_store.cpp", [
        ('"credential, paused, revision, created_at, updated_at, quota_group"}',
         '"credential, paused, revision, created_at, updated_at"}')]),
    ("31-token-host-not-sealed", "outbound_connection_store.cpp", [
        ("bytes_of(spec.oauth.token_host),", 'bytes_of(""),')]),
    ("32-token-port-not-sealed", "outbound_connection_store.cpp", [
        ("bytes_of(token_port),", 'bytes_of(""),')]),
    ("33-token-path-not-sealed", "outbound_connection_store.cpp", [
        ("bytes_of(spec.oauth.token_path)} {", 'bytes_of("")} {')]),
    ("34-oauth-layout-version-not-set", "outbound_connection_store.cpp", [
        ("version = oauth ? kSealVersionOAuth : kSealVersionPlain;",
         "version = oauth ? static_cast<std::uint8_t>(kSealVersionOAuth - 1) : kSealVersionPlain;")]),
    ("35-token-host-move-rule-removed", "outbound_connection_store.cpp", [
        ("moved = text_at(endpoint, 0, 0) != spec.oauth.token_host ||", "moved = false ||")]),
    ("36-token-port-move-rule-removed", "outbound_connection_store.cpp", [
        ("int_at(endpoint, 0, 1) != spec.oauth.token_port ||", "false ||")]),
    ("37-token-path-move-rule-removed", "outbound_connection_store.cpp", [
        ("text_at(endpoint, 0, 2) != spec.oauth.token_path;", "false;")]),
    ("38-form-to-basic-rule-removed", "outbound_connection_store.cpp", [
        ("resend = spec.oauth.client_auth == OAuthClientAuth::Basic &&", "resend = false &&")]),
    ("39-endpoint-row-consistency-removed", "outbound_connection_store.cpp", [
        ("if (has_oauth != (*auth == AuthScheme::OAuth2ClientCredentials)) {", "if (false) {")]),
    ("40-endpoint-row-not-written-on-create", "outbound_connection_store.cpp", [
        ("insert_oauth(conn, id, spec.oauth); !inserted) {\n"
         "                fault = inserted.error();\n                return false;\n            }\n        }\n"
         "        if (spec.tls) {",
         "std::expected<void, Error>{}; !inserted) {\n"
         "                fault = inserted.error();\n                return false;\n            }\n        }\n"
         "        if (spec.tls) {")]),
    ("41-endpoint-row-not-written-on-update", "outbound_connection_store.cpp", [
        ("insert_oauth(conn, id, spec.oauth); !inserted) {\n"
         "                fault = inserted.error();\n                return false;\n            }\n        }\n"
         "        const pg::PgResult trust_dropped =",
         "std::expected<void, Error>{}; !inserted) {\n"
         "                fault = inserted.error();\n                return false;\n            }\n        }\n"
         "        const pg::PgResult trust_dropped =")]),
    ("42-old-endpoint-row-kept-on-update", "outbound_connection_store.cpp", [
        ('"WHERE connection_id = $1::bigint",\n                            '
         'std::vector<std::string>{std::to_string(id)});\n        if (dropped.status()',
         '"WHERE connection_id = $1::bigint AND false",\n                            '
         'std::vector<std::string>{std::to_string(id)});\n        if (dropped.status()')]),
    ("43-endpoint-column-not-probed", "outbound_connection_store.cpp", [
        ('token_path, client_auth, "\n                             "scope, extra"},',
         'token_path, "\n                             "scope, extra"},')]),
    ("44-token-host-check-removed", "outbound_connection.cpp", [
        ("if (auto fault = check_host(oauth.token_host))",
         "if (auto fault = (static_cast<void>(check_host(oauth.token_host)), "
         "std::optional<Error>{}))")]),
    ("45-reserved-field-names-allowed", "outbound_connection.cpp", [
        ("if (std::ranges::find(kReservedFieldNames, folded_view) != std::end(kReservedFieldNames))",
         "if (static_cast<void>(&kReservedFieldNames), false)")]),
    ("46-credential-word-names-allowed", "outbound_connection.cpp", [
        ("return folded_view.find(word) != std::string_view::npos;",
         "return static_cast<void>(word), false;")]),
    ("47-scope-quote-rule-removed", "outbound_connection.cpp", [
        ("} else if (c >= 0x21 && c <= 0x7E && c != '\"' && c != '\\\\') {",
         "} else if (c >= 0x21 && c <= 0x7E) {")]),
    ("48-duplicate-extra-field-allowed", "outbound_connection.cpp", [
        ("!seen.insert(lower_ascii(field.name)).second)", "false)")]),
    ("49-extra-field-cap-removed", "outbound_connection.cpp", [
        ("oauth.extra.size() > kMaxOAuthExtraFields", "false")]),
    ("50-token-path-not-canonical", "outbound_connection.cpp", [
        ("join_and_canonicalise(path, {}).has_value();", "true;")]),
    ("51-basic-unreserved-rule-removed", "outbound_connection.cpp", [
        ("(!all_unreserved(user) || !all_unreserved(secret) ||",
         "(static_cast<void>(&all_unreserved), false ||")]),
    ("52-secret-echo-check-removed", "outbound_connection.cpp", [
        ("if (field.value.find(secret_text) != std::string::npos)",
         "if (static_cast<void>(secret_text), false)")]),
    ("53-settings-on-other-scheme-allowed", "outbound_connection.cpp", [
        ("} else if (spec.oauth != OAuthSettings{}) {", "} else if (false) {")]),
    ("54-fingerprint-ignores-revision", "outbound_connection.cpp", [
        ("append_field(out, std::to_string(connection.revision));",
         "static_cast<void>(connection.revision);")]),
    ("55-fingerprint-ignores-token-host", "outbound_connection.cpp", [
        ("append_field(out, spec.oauth.token_host);", "static_cast<void>(spec.oauth.token_host);")]),
    ("56-extra-fields-not-escaped", "outbound_connection.cpp", [
        ("if (is_unreserved(c)) {\n                out.push_back(ch);",
         "if (true) {\n                out.push_back(ch);")]),
    ("57-oauth-injects-no-header", "outbound_credential_injection.hpp", [
        ('    case AuthScheme::OAuth2ClientCredentials:\n        name = "Authorization";',
         '    case AuthScheme::OAuth2ClientCredentials:\n        name = "";')]),
    ("58-oauth-header-name-not-refused", "outbound_render.cpp", [
        ("Check check_auth(const RequestDefinition& def, const AuthInjection& auth, "
         "const KeyUse& key) {\n    switch (auth.scheme) {",
         "Check check_auth(const RequestDefinition& def, const AuthInjection& auth, "
         "const KeyUse& key) {\n    if (auth.scheme == AuthScheme::OAuth2ClientCredentials)\n"
         "        return std::nullopt;\n    switch (auth.scheme) {")]),
    # --- the next credential: stage, promote, discard. Each comment names the test case of
    # test_outbound_connection_store.cpp that kills the mutant. ---
    # Seals: the column of the sealed identity.
    # "stage seals the next credential for the row and disturbs no send"
    ("59-seal-ignores-the-column", "outbound_connection_store.cpp", [
        ("auto blob = codec.encrypt(secret_id(id, column), plain.span());",
         "auto blob = codec.encrypt(secret_id(id), plain.span());")]),
    # "promote makes the staged credential the current one, exactly"
    ("60-promote-opens-the-staged-blob-as-the-credential-column", "outbound_connection_store.cpp", [
        ("codec_.decrypt(secret_id(id, kNextSecretColumn), *blob);",
         "codec_.decrypt(secret_id(id, kSecretColumn), *blob);")]),
    # "promote makes the staged credential the current one, exactly" (open_credential after it)
    ("61-promote-seals-for-the-next-column-again", "outbound_connection_store.cpp", [
        ("codec_.encrypt(secret_id(id, kSecretColumn), opened);",
         "codec_.encrypt(secret_id(id, kNextSecretColumn), opened);")]),
    # Numbers compared inside the promote transaction.
    # "a promote loses to a write that commits while it waits for the row" (section: an update)
    ("62-promote-revision-not-compared-in-the-transaction", "outbound_connection_store.cpp", [
        ("        // staged value was read, and what was opened is not what the row holds.\n"
         "        if (int_at(row, 0, 0) != revision || int_at(row, 0, 1) != next_revision) {",
         "        // staged value was read, and what was opened is not what the row holds.\n"
         "        if (static_cast<void>(revision), int_at(row, 0, 1) != next_revision) {")]),
    # same case (sections: a stage; a discard and a stage)
    ("63-promote-next-revision-not-compared-in-the-transaction", "outbound_connection_store.cpp", [
        ("        // staged value was read, and what was opened is not what the row holds.\n"
         "        if (int_at(row, 0, 0) != revision || int_at(row, 0, 1) != next_revision) {",
         "        // staged value was read, and what was opened is not what the row holds.\n"
         "        if (static_cast<void>(next_revision), int_at(row, 0, 0) != revision) {")]),
    # "stage, promote and discard act only on the numbers the caller read": promote(id, 1, 2) with
    # nothing staged must answer Changed, not NextMissing
    ("64-promote-next-revision-not-compared-before-opening", "outbound_connection_store.cpp", [
        ("if (int_at(res, 0, 2) != revision || int_at(res, 0, 3) != next_revision)",
         "if (static_cast<void>(next_revision), int_at(res, 0, 2) != revision)")]),
    # The row lock of promote: without it the write waits but the numbers were read before.
    # "a promote loses to a write that commits while it waits for the row"
    ("65-promote-row-not-locked", "outbound_connection_store.cpp", [
        ('"SELECT revision, next_revision, next_staged_at IS NOT NULL "\n'
         '            "FROM outbound_connection_store.connection WHERE id = $1::bigint FOR UPDATE",',
         '"SELECT revision, next_revision, next_staged_at IS NOT NULL "\n'
         '            "FROM outbound_connection_store.connection WHERE id = $1::bigint",')]),
    # Discard: the number it compares, the nothing-staged answer, the number it moves.
    # "stage, promote and discard act only on the numbers the caller read": discard(id, 1) with
    # next_revision 2
    ("66-discard-next-revision-not-compared", "outbound_connection_store.cpp", [
        ("if (int_at(row, 0, 0) != next_revision) {",
         "if (static_cast<void>(next_revision), false) {")]),
    # "a missing connection, nothing staged and a connection without authentication"
    ("67-discard-of-nothing-staged-succeeds", "outbound_connection_store.cpp", [
        ("        if (!flag_at(row, 0, 1)) {\n            fault = Error::NextMissing;",
         "        if (false) {\n            fault = Error::NextMissing;")]),
    # "stage, promote and discard act only on the numbers the caller read" (next_revision == 3
    # after the discard)
    ("68-discard-does-not-move-next-revision", "outbound_connection_store.cpp", [
        ('"next_staged_at = NULL, next_revision = next_revision + 1 WHERE id = $1::bigint "',
         '"next_staged_at = NULL WHERE id = $1::bigint "')]),
    # "stage and promote are refused during a KEK operation, discard is not"
    ("69-discard-takes-the-kek-lock", "outbound_connection_store.cpp", [
        ("        const pg::PgResult row = pg::exec_params(\n            conn,\n"
         '            "SELECT next_revision, next_staged_at IS NOT NULL "',
         "        if (const auto locked = take_kek_lock(conn, id); !locked) {\n"
         "            fault = locked.error();\n            return false;\n        }\n"
         "        const pg::PgResult row = pg::exec_params(\n            conn,\n"
         '            "SELECT next_revision, next_staged_at IS NOT NULL "')]),
    # Stage: the credential check, the KEK lock, what the write moves.
    # "a missing connection, nothing staged and a connection without authentication"
    ("70-stage-credential-not-validated", "outbound_connection_store.cpp", [
        ("if (const auto fault = validate_credential(stored->spec, credential))",
         "if (const auto fault = std::optional<Error>{})")]),
    # "stage and promote are refused during a KEK operation, discard is not" and
    # "a KEK operation is answered busy while a credential is staged or promoted"
    ("71-stage-does-not-take-the-kek-lock", "outbound_connection_store.cpp", [
        ("seal_under_kek_lock(conn, codec_, id, kNextSecretColumn, stored->spec, credential);",
         "[&]() -> std::expected<std::string, Error> {\n"
         "                const auto raw =\n"
         "                    seal(codec_, id, kNextSecretColumn, stored->spec, credential);\n"
         "                if (!raw)\n                    return std::unexpected(Error::StoreUnavailable);\n"
         "                return to_hex(*raw);\n            }();")]),
    # same two cases
    ("72-promote-does-not-take-the-kek-lock", "outbound_connection_store.cpp", [
        ("        if (const auto locked = take_kek_lock(conn, id); !locked) {\n"
         "            fault = locked.error();\n            return false;\n        }\n"
         "        const auto sealed = codec_.encrypt(",
         "        if (const std::expected<void, Error> locked{}; !locked) {\n"
         "            fault = locked.error();\n            return false;\n        }\n"
         "        const auto sealed = codec_.encrypt(")]),
    # "stage seals the next credential for the row and disturbs no send" (revision unchanged)
    ("73-stage-moves-the-revision", "outbound_connection_store.cpp", [
        ('"next_staged_at = (EXTRACT(EPOCH FROM now()))::bigint, "\n'
         '            "next_revision = next_revision + 1 WHERE',
         '"next_staged_at = (EXTRACT(EPOCH FROM now()))::bigint, "\n'
         '            "revision = revision + 1, next_revision = next_revision + 1 WHERE')]),
    # same case (next_revision == before + 1)
    ("74-stage-does-not-move-next-revision", "outbound_connection_store.cpp", [
        ('"next_staged_at = (EXTRACT(EPOCH FROM now()))::bigint, "\n'
         '            "next_revision = next_revision + 1 WHERE',
         '"next_staged_at = (EXTRACT(EPOCH FROM now()))::bigint, "\n'
         '            "next_revision = next_revision WHERE')]),
    # Promote: the checks on the staged value.
    # "promote ... NextMissing": a connection with nothing staged
    ("75-promote-of-nothing-staged-reaches-the-codec", "outbound_connection_store.cpp", [
        ("if (!flag_is_one(res, 0, 4))\n            return std::unexpected(Error::NextMissing);",
         "if (false)\n            return std::unexpected(Error::NextMissing);")]),
    # "a staged credential that cannot be used is NextUnusable and changes nothing" (answer)
    ("76-promote-decrypt-failure-answered-as-unavailable", "outbound_connection_store.cpp", [
        ('return unusable("could not be opened");',
         "return std::unexpected(Error::CredentialUnavailable);")]),
    # same case (sections: an edited host, port, path prefix, scheme and the four plaintexts)
    ("77-promote-binding-mismatch-not-reported", "outbound_connection_store.cpp", [
        ("    if (!parts) {\n        report_binding_mismatch(*stored, kNextSecretColumn);",
         "    if (!parts) {\n        static_cast<void>(stored);")]),
    # same case (answer)
    ("78-promote-binding-mismatch-answered-as-mismatch", "outbound_connection_store.cpp", [
        ("        report_binding_mismatch(*stored, kNextSecretColumn);\n"
         "        return std::unexpected(Error::NextUnusable);",
         "        report_binding_mismatch(*stored, kNextSecretColumn);\n"
         "        return std::unexpected(Error::CredentialMismatch);")]),
    # "a staged credential the row would refuse is NextUnusable"
    ("79-promote-does-not-revalidate-the-credential", "outbound_connection_store.cpp", [
        ('if (validate_credential(stored->spec, staged))\n        return unusable("not valid for the connection");',
         'if (static_cast<void>(staged), false)\n        return unusable("not valid for the connection");')]),
    # "promote opens the staged credential with no connection of the pool held"
    ("80-promote-holds-its-lease-while-the-codec-works", "outbound_connection_store.cpp", [
        ("    std::optional<std::vector<std::uint8_t>> blob;\n    {\n"
         "        auto lease = pool_.try_acquire_for(kReadTimeout);\n"
         "        if (!lease) {\n            count_degrade(metrics_, kReasonPoolTimeout);\n"
         "            return std::unexpected(Error::StoreUnavailable);\n        }\n"
         "        const pg::PgResult res = pg::exec_params(\n            lease.get(),\n"
         "            \"SELECT encode(next_credential, 'hex')",
         "    std::optional<std::vector<std::uint8_t>> blob;\n"
         "    auto lease = pool_.try_acquire_for(kReadTimeout);\n    {\n"
         "        if (!lease) {\n            count_degrade(metrics_, kReasonPoolTimeout);\n"
         "            return std::unexpected(Error::StoreUnavailable);\n        }\n"
         "        const pg::PgResult res = pg::exec_params(\n            lease.get(),\n"
         "            \"SELECT encode(next_credential, 'hex')")]),
    # What the promote write changes.
    # "promote makes the staged credential the current one, exactly"
    ("81-promote-keeps-the-old-credential", "outbound_connection_store.cpp", [
        ('SET credential = decode($2, \'hex\'), "',
         'SET credential = CASE WHEN false THEN decode($2, \'hex\') ELSE credential END, "')]),
    # same case (next_credential and next_staged_at empty after it)
    ("82-promote-leaves-the-staged-value", "outbound_connection_store.cpp", [
        ('"next_credential = NULL, next_staged_at = NULL, next_revision = next_revision + 1, "',
         '"next_revision = next_revision + 1, "')]),
    # same case (next_revision == staged + 1)
    ("83-promote-does-not-move-next-revision", "outbound_connection_store.cpp", [
        ("next_staged_at = NULL, next_revision = next_revision + 1, \"",
         "next_staged_at = NULL, next_revision = next_revision, \"")]),
    # same case (revision == staged + 1; the snapshot read before is held back)
    ("84-promote-does-not-move-the-revision", "outbound_connection_store.cpp", [
        ('next_revision = next_revision + 1, "\n            "revision = revision + 1, updated_at',
         'next_revision = next_revision + 1, "\n            "revision = revision, updated_at')]),
    # Update: keep or drop the staged value, and say so.
    # "an update keeps a staged credential exactly when it keeps the stored one" (every drop)
    ("85-update-always-keeps-the-staged-value", "outbound_connection_store.cpp", [
        ('"next_credential = CASE WHEN $7::boolean THEN next_credential ELSE NULL END, "',
         '"next_credential = next_credential, "'),
        ('"next_staged_at = CASE WHEN $7::boolean THEN next_staged_at ELSE NULL END, "',
         '"next_staged_at = next_staged_at, "')]),
    # same case (the first block: a kept credential keeps the staged blob and its time)
    ("86-update-always-drops-the-staged-value", "outbound_connection_store.cpp", [
        ('"next_credential = CASE WHEN $7::boolean THEN next_credential ELSE NULL END, "',
         '"next_credential = NULL, "'),
        ('"next_staged_at = CASE WHEN $7::boolean THEN next_staged_at ELSE NULL END, "',
         '"next_staged_at = NULL, "')]),
    # same case (next_revision == read + 1 after a drop)
    ("87-update-drop-does-not-move-next-revision", "outbound_connection_store.cpp", [
        ('CASE WHEN $7::boolean OR next_staged_at IS NULL THEN 0 ELSE 1 END, "', '0, "')]),
    # same case (next_revision unchanged by a keeping update)
    ("88-update-keep-moves-next-revision", "outbound_connection_store.cpp", [
        ('CASE WHEN $7::boolean OR next_staged_at IS NULL THEN 0 ELSE 1 END, "',
         'CASE WHEN next_staged_at IS NULL THEN 0 ELSE 1 END, "')]),
    # same case (the last block: an update with nothing staged moves no next_revision)
    ("89-update-moves-next-revision-with-nothing-staged", "outbound_connection_store.cpp", [
        ('CASE WHEN $7::boolean OR next_staged_at IS NULL THEN 0 ELSE 1 END, "',
         'CASE WHEN $7::boolean THEN 0 ELSE 1 END, "')]),
    # same case (an update with nothing staged reports no drop)
    ("90-staged-dropped-reported-for-nothing-staged", "outbound_connection_store.cpp", [
        ("staged_dropped = !keep && flag_at(old, 0, 8);", "staged_dropped = !keep;")]),
    # same case (a keeping update reports no drop)
    ("91-staged-dropped-reported-when-kept", "outbound_connection_store.cpp", [
        ("staged_dropped = !keep && flag_at(old, 0, 8);", "staged_dropped = flag_at(old, 0, 8);")]),
    # same case (every drop is reported)
    ("92-staged-dropped-not-returned", "outbound_connection_store.cpp", [
        ("return UpdateResult{.staged_dropped = staged_dropped};",
         "return UpdateResult{.staged_dropped = false};")]),
    # The second registration with the codec.
    # "a fresh database is migrated" (two registered columns); the KEK cases
    ("93-next-column-not-registered", "outbound_connection_store.cpp", [
        ("for (const char* column : {kSecretColumn, kNextSecretColumn}) {",
         "for (const char* column : {kSecretColumn}) {")]),
    # "a codec that refuses the second column leaves the store closed"
    ("94-registration-refusal-ignored", "outbound_connection_store.cpp", [
        ("                          column);\n            return;\n        }\n    }\n    open_ = true;",
         "                          column);\n        }\n    }\n    open_ = true;")]),
    # The schema probe, one column each.
    # "a migrated database that lost a table or column" (the three sections of the next columns)
    ("95-next-credential-column-not-probed", "outbound_connection_store.cpp", [
        ('"next_credential, next_staged_at, next_revision"', '"next_staged_at, next_revision"')]),
    ("96-next-staged-at-column-not-probed", "outbound_connection_store.cpp", [
        ('"next_credential, next_staged_at, next_revision"', '"next_credential, next_revision"')]),
    ("97-next-revision-column-not-probed", "outbound_connection_store.cpp", [
        ('"next_credential, next_staged_at, next_revision"', '"next_credential, next_staged_at"')]),
    # What a read returns.
    # "stage seals the next credential for the row and disturbs no send"
    ("98-next-staged-at-not-read", "outbound_connection_store.cpp", [
        ("c.next_staged_at = int_at(res, row, 21);", "static_cast<void>(0);")]),
    ("99-next-revision-not-read", "outbound_connection_store.cpp", [
        ("c.next_revision = int_at(res, row, 22);", "c.next_revision = 0;")]),
    # The constraints of the migration.
    # "the next credential columns start empty and are checked"
    ("100-next-pair-check-removed", "outbound_connection_store.cpp", [
        ('"    CHECK ((next_credential IS NULL) = (next_staged_at IS NULL)),"',
         '"    CHECK (true),"')]),
    ("101-next-scheme-check-removed", "outbound_connection_store.cpp", [
        ('"    CHECK (auth_scheme <> \'none\' OR next_credential IS NULL);"', '"    CHECK (true);"')]),
    ("102-next-revision-nullable", "outbound_connection_store.cpp", [
        ('"  ADD COLUMN next_revision   BIGINT NOT NULL DEFAULT 0,"',
         '"  ADD COLUMN next_revision   BIGINT DEFAULT 0,"')]),
    ('103-stage-revision-not-compared-in-the-transaction', 'outbound_connection_store.cpp', [
        ('        // The row may have moved since the read above: the blob was sealed for that one.\n        if (int_at(row, 0, 0) != revision || int_at(row, 0, 1) != next_revision) {',
         '        // The row may have moved since the read above: the blob was sealed for that one.\n        if (static_cast<void>(revision), int_at(row, 0, 1) != next_revision) {')]),
    ('104-stage-next-revision-not-compared-in-the-transaction', 'outbound_connection_store.cpp', [
        ('        // The row may have moved since the read above: the blob was sealed for that one.\n        if (int_at(row, 0, 0) != revision || int_at(row, 0, 1) != next_revision) {',
         '        // The row may have moved since the read above: the blob was sealed for that one.\n        if (static_cast<void>(next_revision), int_at(row, 0, 0) != revision) {')]),
    ('105-stage-row-not-locked', 'outbound_connection_store.cpp', [
        ('"SELECT revision, next_revision FROM outbound_connection_store.connection "\n            "WHERE id = $1::bigint FOR UPDATE",',
         '"SELECT revision, next_revision FROM outbound_connection_store.connection "\n            "WHERE id = $1::bigint",')]),
    ('106-discard-row-not-locked', 'outbound_connection_store.cpp', [
        ('"SELECT next_revision, next_staged_at IS NOT NULL "\n            "FROM outbound_connection_store.connection WHERE id = $1::bigint FOR UPDATE",',
         '"SELECT next_revision, next_staged_at IS NOT NULL "\n            "FROM outbound_connection_store.connection WHERE id = $1::bigint",')]),
    ('107-stage-numbers-not-compared-before-sealing', 'outbound_connection_store.cpp', [
        ('if (stored->revision != revision || stored->next_revision != next_revision)\n        return std::unexpected(Error::Changed);\n    if (const auto fault = validate_credential(stored->spec, credential))',
         'if (false)\n        return std::unexpected(Error::Changed);\n    if (const auto fault = validate_credential(stored->spec, credential))')]),
    ('108-promote-revision-not-compared-before-opening', 'outbound_connection_store.cpp', [
        ('    if (stored->revision != revision)\n        return std::unexpected(Error::Changed);\n\n    // The staged blob with the numbers it was read at',
         '    if (false)\n        return std::unexpected(Error::Changed);\n\n    // The staged blob with the numbers it was read at'),
        ('if (int_at(res, 0, 2) != revision || int_at(res, 0, 3) != next_revision)',
         'if (static_cast<void>(revision), int_at(res, 0, 3) != next_revision)')]),
    # --- the current credential must open for the row's destination before a stage.
    # "a stage is refused when the current credential is not sealed for the row's destination"
    ("109-stage-without-the-current-credential-check", "outbound_connection_store.cpp", [
        ("    if (const auto opened = open_sealed_credential(*stored, false); !opened) {\n"
         "        switch (opened.error()) {",
         "    if (const std::expected<OpenedCredential, Error> opened{std::unexpected(Error::kCount)};\n"
         "        false) {\n        switch (opened.error()) {")]),
    # same case (every section of it)
    ("110-stage-treats-a-binding-mismatch-as-success", "outbound_connection_store.cpp", [
        ("    if (const auto opened = open_sealed_credential(*stored, false); !opened) {\n"
         "        switch (opened.error()) {",
         "    if (const auto opened = open_sealed_credential(*stored, false);\n"
         "        !opened && opened.error() != Error::CredentialMismatch) {\n"
         "        switch (opened.error()) {")]),
    # "a stage still works where the current credential is bound to the row" (the first section
    # of each kind: the current blob is opened with the id of the next column)
    ("111-current-credential-opened-with-the-next-column", "outbound_connection_store.cpp", [
        ("    auto plain = codec_.decrypt(secret_id(stored.id), *blob);",
         "    auto plain = codec_.decrypt(secret_id(stored.id, kNextSecretColumn), *blob);")]),
    # "a stage is refused when the current credential is damaged or missing" (counter stays 0)
    ("112-stage-moves-the-unavailable-counter", "outbound_connection_store.cpp", [
        ("if (count_unavailable && metrics_)", "if (metrics_)")]),
    # "stage, promote and discard return the numbers they committed"
    ("113-returned-numbers-swapped", "outbound_connection_store.cpp", [
        ("numbers = CredentialNumbers{int_at(res, 0, 0), int_at(res, 0, 1)};",
         "numbers = CredentialNumbers{int_at(res, 0, 1), int_at(res, 0, 0)};")]),
    # "a staged credential that cannot be used is NextUnusable and changes nothing": the column
    # of a promote's mismatch is `next_credential`
    ("114-sink-column-fixed-to-the-current-credential", "outbound_connection_store.cpp", [
        ("on_binding_mismatch_(snapshot.id, column);",
         "on_binding_mismatch_(snapshot.id, kSecretColumn);")]),
    # "a credential sealed for another destination is reported once, with the connection id, and
    # counted" and the first case of this block: the column of the current credential
    ("115-current-credential-mismatch-reported-for-the-next-column", "outbound_connection_store.cpp", [
        ("report_binding_mismatch(stored, kSecretColumn);",
         "report_binding_mismatch(stored, kNextSecretColumn);")]),
    # "a stage is refused when the current credential is not sealed for the row's destination"
    ("116-current-unusable-answered-as-unavailable", "outbound_connection_store.cpp", [
        ("        case Error::CredentialMismatch:\n            return std::unexpected(Error::CurrentUnusable);",
         "        case Error::CredentialMismatch:\n            return std::unexpected(Error::CredentialUnavailable);")]),
    # "a stage passes a database fault of its read of the current credential on"
    ("117-stage-check-faults-collapsed-into-current-unusable", "outbound_connection_store.cpp", [
        ("        default:\n            return std::unexpected(opened.error());",
         "        default:\n            return std::unexpected(Error::CurrentUnusable);")]),
    # "a stage still works where the current credential is bound to the row" (a current credential
    # damaged after the stage does not stop the promote)
    ("118-promote-opens-the-current-credential", "outbound_connection_store.cpp", [
        ("    if (stored->revision != revision)\n        return std::unexpected(Error::Changed);\n\n"
         "    // The staged blob with the numbers it was read at",
         "    if (stored->revision != revision)\n        return std::unexpected(Error::Changed);\n"
         "    if (const auto current = open_sealed_credential(*stored, false); !current)\n"
         "        return std::unexpected(Error::NextUnusable);\n\n"
         "    // The staged blob with the numbers it was read at")]),
    # A staged credential is judged by the flag `next_staged_at`, never by the column: each
    # mutant below undoes one place of that rule or of its audit.
    # "a credential is staged when next_staged_at is set, whatever the next_credential column
    # holds" (promote: the emptied column is NextMissing, not NextUnusable)
    ("119-promote-judges-the-staged-value-by-its-column", "outbound_connection_store.cpp", [
        ("if (!flag_is_one(res, 0, 4))\n            return std::unexpected(Error::NextMissing);",
         "if (flag_is_one(res, 0, 1))\n            return std::unexpected(Error::NextMissing);")]),
    # same case (promote: exactly one decrypt-failure event for the staged column)
    ("120-promote-of-an-emptied-column-skips-the-codec", "outbound_connection_store.cpp", [
        ("        if (flag_is_one(res, 0, 1)) {\n            blob.emplace();",
         "        if (flag_is_one(res, 0, 1)) {\n            return std::unexpected(Error::NextUnusable);")]),
    # same case (discard: an emptied column is cleared, not NextMissing)
    ("121-discard-judges-the-staged-value-by-its-column", "outbound_connection_store.cpp", [
        ('"SELECT next_revision, next_staged_at IS NOT NULL "',
         '"SELECT next_revision, next_credential IS NOT NULL "')]),
    # same case (update: a credential sent anew reports the drop)
    ("122-update-reads-the-staged-value-from-its-column", "outbound_connection_store.cpp", [
        ('"credential IS NOT NULL, revision, next_staged_at IS NOT NULL "',
         '"credential IS NOT NULL, revision, next_credential IS NOT NULL "')]),
    # same case (update: next_revision moves with the drop)
    ("123-update-moves-next-revision-by-the-column", "outbound_connection_store.cpp", [
        ('CASE WHEN $7::boolean OR next_staged_at IS NULL THEN 0 ELSE 1 END, "',
         'CASE WHEN $7::boolean OR next_credential IS NULL THEN 0 ELSE 1 END, "')]),
    # --- the scope, the host label, the isolation level, the update's early checks, the lock
    # waits of single statements, and open_next. Each comment names the test case that kills the
    # mutant. ---
    # "connection: the scope may not hold the client secret" (and the store cases of the scope)
    ("124-scope-not-compared-with-the-secret", "outbound_connection.cpp", [
        ("if (spec.oauth.scope.find(secret_text) != std::string::npos ||",
         "if (false ||")]),
    # "connection: the token path may not hold the client secret" (and the token path sections of
    # the store case of the scope)
    ("144-token-path-not-compared-with-the-secret", "outbound_connection.cpp", [
        ("spec.oauth.token_path.find(secret_text) != std::string::npos)", "false)")]),
    # same cases (the 7-byte secret in the scope is refused)
    ("125-secret-echo-threshold-lowered", "outbound_connection.cpp", [
        ("if (secret.size() >= kOAuthSecretEchoMinBytes) {", "if (secret.size() >= 1) {")]),
    # "connection: a host label is at most 63 bytes"
    ("126-host-label-cap-removed", "outbound_connection.cpp", [
        ("if (++label > kMaxDnsLabelBytes)", "if (++label > kMaxHostBytes)")]),
    # same case (a label of 63 bytes is fine)
    ("127-host-label-cap-one-too-low", "outbound_connection.cpp", [
        ("if (++label > kMaxDnsLabelBytes)", "if (++label >= kMaxDnsLabelBytes)")]),
    # same case (a name of many short labels is fine)
    ("128-host-label-count-not-reset-by-a-dot", "outbound_connection.cpp", [
        ("                return false;\n            label = 0;\n        } else if (",
         "                return false;\n            label += 0;\n        } else if (")]),
    # "the connection cap holds when the database starts transactions at REPEATABLE READ" and
    # "an update that waits for its row sees what committed during the wait"
    ("129-isolation-level-not-pinned", "outbound_connection_store.cpp", [
        ('"SET TRANSACTION ISOLATION LEVEL READ COMMITTED"', '"SET TRANSACTION READ WRITE"')]),
    # "an update with a credential answers a missing row, a moved revision and a changed slug
    # before it seals"
    ("130-update-does-not-read-the-row-before-sealing", "outbound_connection_store.cpp", [
        ("    if (credential) {\n        const auto head = read_row_head(pool_, open_, metrics_, id);",
         "    if (false && credential) {\n        const auto head = read_row_head(pool_, open_, metrics_, id);")]),
    ("131-update-early-revision-check-removed", "outbound_connection_store.cpp", [
        ("if (head->revision != revision)", "if (false)")]),
    ("132-update-early-slug-check-removed", "outbound_connection_store.cpp", [
        ("if (head->slug != spec.slug)", "if (false)")]),
    ("133-update-early-read-fault-collapsed", "outbound_connection_store.cpp", [
        ("        if (!head)\n            return std::unexpected(head.error());\n        if (head->revision",
         "        if (!head)\n            return std::unexpected(Error::StoreUnavailable);\n"
         "        if (head->revision")]),
    # "an update with a credential gives back the connection of its early read before the write
    # takes one"
    ("134-update-holds-a-lease-over-the-early-read", "outbound_connection_store.cpp", [
        ("    if (credential) {\n        const auto head = read_row_head(pool_, open_, metrics_, id);",
         "    auto held = pool_.try_acquire_for(kReadTimeout);\n"
         "    if (credential) {\n        const auto head = read_row_head(pool_, open_, metrics_, id);")]),
    # "an update that read the row and waits for it is judged on the row it finds"
    ("135-update-row-gone-under-the-lock-not-answered", "outbound_connection_store.cpp", [
        ("        if (PQntuples(old.get()) == 0) {", "        if (false) {")]),
    ("136-update-slug-not-compared-under-the-lock", "outbound_connection_store.cpp", [
        ("        if (text_at(old, 0, 0) != spec.slug) {", "        if (false) {")]),
    # "a lock wait that runs out on the id sequence, a pause, a resume or a delete is
    # StoreUnavailable"
    ("137-id-allocation-lock-wait-answered-as-db-error", "outbound_connection_store.cpp", [
        ('return std::unexpected(single_statement_fault(res, "id allocation failed"));',
         "return std::unexpected(Error::DbError);")]),
    ("138-single-write-lock-wait-answered-as-db-error", "outbound_connection_store.cpp", [
        ('return std::unexpected(single_statement_fault(res, "write failed"));',
         "return std::unexpected(Error::DbError);")]),
    ("139-single-statement-lock-wait-not-mapped", "outbound_connection_store.cpp", [
        ('    if (lock_wait_expired(res)) {\n        spdlog::warn("outbound_connection_store: a lock wait',
         '    if (false && lock_wait_expired(res)) {\n        spdlog::warn("outbound_connection_store: a lock wait')]),
    # "open_next returns the staged credential and the connection it was checked against"
    ("140-open-next-swaps-the-user-and-the-secret", "outbound_connection_store.cpp", [
        ("OpenedCredential{std::move(staged->plain), staged->user_at, staged->user_size,\n"
         "                                       staged->secret_at, staged->secret_size}};",
         "OpenedCredential{std::move(staged->plain), staged->secret_at, staged->secret_size,\n"
         "                                       staged->user_at, staged->user_size}};")]),
    ("141-open-next-returns-no-connection", "outbound_connection_store.cpp", [
        ("return OpenedNext{std::move(staged->connection),", "return OpenedNext{Connection{},")]),
    # same case (every promote case too: the helper's spans)
    ("142-staged-open-returns-the-user-span-as-the-secret", "outbound_connection_store.cpp", [
        ("parts->user_size,   parts->secret_at,  parts->secret_size};",
         "parts->user_size,   parts->user_at,    parts->user_size};")]),
    # "open_next takes no part in a KEK operation"
    ("143-open-next-takes-the-kek-lock", "outbound_connection_store.cpp", [
        ("    auto staged = open_staged(id, revision, next_revision);\n    if (!staged)\n"
         "        return std::unexpected(staged.error());\n    return OpenedNext{",
         "    auto staged = open_staged(id, revision, next_revision);\n    if (!staged)\n"
         "        return std::unexpected(staged.error());\n"
         "    if (const auto held = in_transaction(pool_, [&](PGconn* conn, Error& fault) {\n"
         "            if (const auto locked = take_kek_lock(conn, id); !locked) {\n"
         "                fault = locked.error();\n                return false;\n            }\n"
         "            return true;\n        });\n        !held)\n"
         "        return std::unexpected(held.error());\n    return OpenedNext{")]),
    # --- the TLS trust settings. Each comment names the test case that kills the mutant. ---
    # "connection: TLS settings that validate_tls refuses are BadTls"
    ("145-tls-settings-not-validated", "outbound_connection.cpp", [
        ("if (spec.tls && (stored ? validate_stored_tls(*spec.tls) : validate_tls(*spec.tls)))",
         "if (false && spec.tls && validate_tls(*spec.tls))")]),
    # "connection: validate_stored_connection reads a client chain by its form and keeps every other
    # rule" (the stored check judges the policy of a write)
    ("199-stored-connection-judged-by-the-write-policy", "outbound_connection.cpp", [
        ("(stored ? validate_stored_tls(*spec.tls) : validate_tls(*spec.tls))",
         "validate_tls(*spec.tls)")]),
    # "connection: a bad client certificate or key name is BadTls" (a write skips the policy)
    ("200-write-connection-skips-the-chain-policy", "outbound_connection.cpp", [
        ("(stored ? validate_stored_tls(*spec.tls) : validate_tls(*spec.tls))",
         "validate_stored_tls(*spec.tls)")]),
    ("146-tls-fault-answered-as-another-error", "outbound_connection.cpp", [
        ("        return Error::BadTls;", "        return Error::BadQuotaGroup;")]),
    # "connection: the token endpoint takes the connection's TLS settings only when it is the
    # connection's own host and port"
    ("147-token-endpoint-takes-every-setting-on-any-host", "outbound_connection.cpp", [
        ("if (spec.oauth.token_host == spec.host && spec.oauth.token_port == spec.port)",
         "if (true)")]),
    ("148-token-endpoint-port-not-compared", "outbound_connection.cpp", [
        ("if (spec.oauth.token_host == spec.host && spec.oauth.token_port == spec.port)",
         "if (spec.oauth.token_host == spec.host)")]),
    ("149-token-endpoint-host-not-compared", "outbound_connection.cpp", [
        ("if (spec.oauth.token_host == spec.host && spec.oauth.token_port == spec.port)",
         "if (spec.oauth.token_port == spec.port)")]),
    ("150-token-endpoint-floor-dropped", "outbound_connection.cpp", [
        ("floor_only.min_version = spec.tls->min_version;", "static_cast<void>(spec.tls);")]),
    ("151-token-endpoint-default-floor-kept-as-settings", "outbound_connection.cpp", [
        ("    if (spec.tls->min_version == TlsFloor::Tls12)\n        return std::nullopt;\n",
         "    if (false)\n        return std::nullopt;\n")]),
    # "connection: the fingerprint changes with every TLS setting"
    ("152-fingerprint-ignores-the-ca-bundle", "outbound_connection.cpp", [
        ("append_field(out, spec.tls->ca_pem);", "static_cast<void>(spec.tls->ca_pem);")]),
    ("153-fingerprint-ignores-the-pins", "outbound_connection.cpp", [
        ("            append_field(out, pin);", "            static_cast<void>(pin);")]),
    ("154-fingerprint-ignores-the-floor", "outbound_connection.cpp", [
        ("append_field(out, name(spec.tls->min_version));",
         "static_cast<void>(spec.tls->min_version);")]),
    # same case, rows "the certificate" and "the certificate removed", and the byte moved between
    # the certificate and the key name
    ("195-fingerprint-ignores-the-client-certificate", "outbound_connection.cpp", [
        ("        append_field(out, spec.tls->client_cert_pem);\n", "")]),
    # same case, rows "the key name" and "the key name removed"
    ("196-fingerprint-ignores-the-client-key-name", "outbound_connection.cpp", [
        ("        append_field(out, spec.tls->client_key);\n", "")]),
    # "connection: the token endpoint takes the connection's TLS settings only when it is the
    # connection's own host and port", section "the client certificate goes to the connection's own
    # host and port only"
    ("197-token-endpoint-floor-keeps-the-client-certificate", "outbound_connection.cpp", [
        ("    floor_only.min_version = spec.tls->min_version;\n    return floor_only;",
         "    floor_only.min_version = spec.tls->min_version;\n"
         "    floor_only.client_cert_pem = spec.tls->client_cert_pem;\n"
         "    floor_only.client_key = spec.tls->client_key;\n    return floor_only;")]),
    # "the TLS settings table has its columns, its CHECKs and its cascade"
    ("155-tls-floor-check-removed", "outbound_connection_store.cpp", [
        ("\"  min_version   TEXT   NOT NULL CHECK (min_version IN ('1.2','1.3')),\"",
         "\"  min_version   TEXT   NOT NULL,\"")]),
    # The check in force is the one migration 6 adds; migration 5's is dropped by migration 6.
    ("156-tls-defaults-check-removed", "outbound_connection_store.cpp", [
        ("\"    CHECK (ca_pem <> '' OR spki_pins <> '' OR min_version <> '1.2'\"\n"
         "            \"           OR client_cert_pem <> '');\"}",
         "\"    CHECK (true);\"}")]),
    ("157-tls-row-not-cascaded", "outbound_connection_store.cpp", [
        ("\"  connection_id BIGINT PRIMARY KEY REFERENCES connection(id) ON DELETE CASCADE,\"",
         "\"  connection_id BIGINT PRIMARY KEY REFERENCES connection(id),\"")]),
    # "a migrated database that lost a table or column leaves the store closed"
    ("158-tls-floor-column-not-probed", "outbound_connection_store.cpp", [
        ('{"connection_tls", "connection_id, ca_pem, spki_pins, min_version, client_cert_pem, "\n'
         '                           "client_key"},',
         '{"connection_tls", "connection_id, ca_pem, spki_pins, client_cert_pem, "\n'
         '                           "client_key"},')]),
    ("159-tls-table-not-probed", "outbound_connection_store.cpp", [
        ('{"connection_tls", "connection_id, ca_pem, spki_pins, min_version, client_cert_pem, "\n'
         '                           "client_key"},',
         '{"connection", "id"},')]),
    # "TLS settings round trip with each scheme" and the cases that write a replace
    ("160-tls-row-not-written-on-create", "outbound_connection_store.cpp", [
        ("insert_tls(conn, id, *spec.tls); !inserted) {\n"
         "                fault = inserted.error();\n                return false;\n            }\n        }\n"
         "        return insert_allowed(conn, id, spec.allowed, fault);\n    });\n    if (!done)",
         "std::expected<void, Error>{}; !inserted) {\n"
         "                fault = inserted.error();\n                return false;\n            }\n        }\n"
         "        return insert_allowed(conn, id, spec.allowed, fault);\n    });\n    if (!done)")]),
    ("161-tls-row-not-written-on-update", "outbound_connection_store.cpp", [
        ("insert_tls(conn, id, *spec.tls); !inserted) {\n"
         "                fault = inserted.error();\n                return false;\n            }\n        }\n"
         "        return insert_allowed(conn, id, spec.allowed, fault);\n    });\n    if (done)",
         "std::expected<void, Error>{}; !inserted) {\n"
         "                fault = inserted.error();\n                return false;\n            }\n        }\n"
         "        return insert_allowed(conn, id, spec.allowed, fault);\n    });\n    if (done)")]),
    ("162-old-tls-row-kept-on-update", "outbound_connection_store.cpp", [
        ('"DELETE FROM outbound_connection_store.connection_tls "\n'
         '                            "WHERE connection_id = $1::bigint",',
         '"DELETE FROM outbound_connection_store.connection_tls "\n'
         '                            "WHERE connection_id = $1::bigint AND false",')]),
    ("163-tls-row-not-read", "outbound_connection_store.cpp", [
        ("if (!tls_at(res, row, 23, c.spec.tls)) {", "if (static_cast<void>(&tls_at), false) {")]),
    ("164-ca-bundle-of-the-first-row-not-returned", "outbound_connection_store.cpp", [
        ('d.definition_id COLLATE \\"C\\") = 1 THEN t.ca_pem END, "',
         'd.definition_id COLLATE \\"C\\") = 2 THEN t.ca_pem END, "')]),
    ("165-pins-joined-with-another-separator", "outbound_connection_store.cpp", [
        ("            out.push_back(',');", "            out.push_back(';');")]),
    # "a TLS row the store did not write is a database error, never a connection without settings"
    ("166-unreadable-tls-row-read-as-no-settings", "outbound_connection_store.cpp", [
        ("if (!tls_at(res, row, 23, c.spec.tls)) {",
         "if (static_cast<void>(tls_at(res, row, 23, c.spec.tls)), false) {")]),
    ("167-tls-ca-bundle-column-not-read", "outbound_connection_store.cpp", [
        ("    read.ca_pem = text_at(res, row, first + 1);\n", "    read.ca_pem.clear();\n")]),
    ("168-tls-pins-column-not-read", "outbound_connection_store.cpp", [
        ("    read.spki_pins = split_pins(text_at(res, row, first + 2));\n",
         "    read.spki_pins.clear();\n")]),
    ("169-tls-floor-name-not-checked", "outbound_connection_store.cpp", [
        ("    if (!floor)\n        return false;\n    TlsSettings read;\n    read.min_version = *floor;",
         "    TlsSettings read;\n    read.min_version = floor.value_or(TlsFloor::Tls13);")]),
    ("170-tls-row-not-validated", "outbound_connection_store.cpp", [
        ("    if (validate_stored_tls(read))\n        return false;\n", "")]),
    # "a stored client chain that the write policy refuses is read, listed and described"
    ("198-tls-row-judged-by-the-write-policy", "outbound_connection_store.cpp", [
        ("    if (validate_stored_tls(read))\n        return false;\n",
         "    if (validate_tls(read))\n        return false;\n")]),
    # "the sealed plaintext binds the digest of a CA bundle and pins, and nothing else of the
    # settings"
    ("171-trust-digest-not-sealed", "outbound_connection_store.cpp", [
        ("fields[count++] = bytes_of(trust_digest);", "static_cast<void>(trust_digest);")]),
    ("172-trust-layout-version-not-set", "outbound_connection_store.cpp", [
        ("version = oauth ? kSealVersionOAuthTrust : kSealVersionPlainTrust;",
         "version = oauth ? kSealVersionOAuth : kSealVersionPlain;")]),
    ("173-trust-digest-never-computed", "outbound_connection_store.cpp", [
        ("    if (!spec.tls || !spec.tls->narrows_trust())\n        return std::string{};",
         "    if (true)\n        return std::string{};")]),
    ("174-floor-alone-sealed-with-a-digest", "outbound_connection_store.cpp", [
        ("    if (!spec.tls || !spec.tls->narrows_trust())\n        return std::string{};",
         "    if (!spec.tls)\n        return std::string{};")]),
    ("175-seal-ignores-the-trust-digest", "outbound_connection_store.cpp", [
        ("        return std::nullopt;\n    }\n    const Binding binding{spec, *digest};",
         "        return std::nullopt;\n    }\n    const Binding binding{spec, std::string_view{}};")]),
    # "a credential does not follow edited trust settings"
    ("176-open-ignores-the-trust-digest", "outbound_connection_store.cpp", [
        ("return std::unexpected(SealFault::DigestUnavailable);\n    const Binding binding{spec, *digest};",
         "return std::unexpected(SealFault::DigestUnavailable);\n"
         "    const Binding binding{spec, std::string_view{}};")]),
    # "a staged credential is sealed for the trust settings and does not follow edited ones"
    ("177-stage-seals-without-the-trust-digest", "outbound_connection_store.cpp", [
        ("seal_under_kek_lock(conn, codec_, id, kNextSecretColumn, stored->spec, credential);",
         "seal_under_kek_lock(conn, codec_, id, kNextSecretColumn,\n"
         "                                [&] {\n                                    auto without = stored->spec;\n"
         "                                    without.tls.reset();\n                                    return without;\n"
         "                                }(),\n                                credential);")]),
    # "a change of the CA bundle or the pins needs the credential again, a change of the floor does
    # not"
    ("178-trust-change-rule-removed", "outbound_connection_store.cpp", [
        ("moved = moved || stored_ca != new_ca || stored_pins != new_pins;",
         "static_cast<void>(stored_ca), static_cast<void>(stored_pins), static_cast<void>(new_ca),\n"
         "                static_cast<void>(new_pins);")]),
    ("179-ca-bundle-change-not-compared", "outbound_connection_store.cpp", [
        ("moved = moved || stored_ca != new_ca || stored_pins != new_pins;",
         "moved = moved || stored_pins != new_pins;")]),
    ("180-pins-change-not-compared", "outbound_connection_store.cpp", [
        ("moved = moved || stored_ca != new_ca || stored_pins != new_pins;",
         "moved = moved || stored_ca != new_ca;")]),
    ("181-stored-trust-row-read-as-empty", "outbound_connection_store.cpp", [
        ("const bool had = PQntuples(trust.get()) == 1;", "const bool had = false;")]),
    ("182-trust-read-only-when-the-host-moved", "outbound_connection_store.cpp", [
        ("        if (keep) {\n            // The CA bundle and the pins decide",
         "        if (keep && moved) {\n            // The CA bundle and the pins decide")]),
    # "an update that waits for its row compares the trust settings of the row it finds"
    # -- our client certificate and the name of its key file in the settings row. Each comment names
    # the test case of test_outbound_connection_store.cpp that kills the mutant.
    # "the TLS settings table has its columns, its CHECKs and its cascade": a client certificate and
    # its key name come together or not at all
    ("184-tls-client-pair-check-removed", "outbound_connection_store.cpp", [
        ('"    CHECK ((client_cert_pem = \'\') = (client_key = \'\')),"',
         '"    CHECK (true),"')]),
    # same case ("The pair alone is settings, at the default floor") and "a database at migration 5
    # keeps its rows and takes client certificates at migration 6"
    ("185-tls-old-defaults-check-kept", "outbound_connection_store.cpp", [
        ('"ALTER TABLE connection_tls"\n            "  DROP CONSTRAINT connection_tls_check,"\n',
         '"ALTER TABLE connection_tls"\n')]),
    # "a migrated database that lost a table or column leaves the store closed", section "a client
    # column of the TLS settings table"
    ("186-tls-client-key-column-not-probed", "outbound_connection_store.cpp", [
        ('"connection_id, ca_pem, spki_pins, min_version, client_cert_pem, "\n'
         '                           "client_key"},',
         '"connection_id, ca_pem, spki_pins, min_version, client_cert_pem"},')]),
    # "TLS settings round trip with each scheme, and a settings row goes with its connection", rows
    # "a client certificate only" and "every member"
    ("187-tls-client-columns-not-written", "outbound_connection_store.cpp", [
        ("std::string{name(tls.min_version)}, tls.client_cert_pem,\n                                 tls.client_key});",
         "std::string{name(tls.min_version)}, std::string{},\n                                 std::string{}});")]),
    ("188-tls-client-certificate-not-read", "outbound_connection_store.cpp", [
        ("    read.client_cert_pem = text_at(res, row, first + 4);\n", "")]),
    # "a read returns the settings of every connection, however many definitions it allows" (the
    # client certificate is on the first row of a connection only)
    ("190-client-certificate-of-the-first-row-not-returned", "outbound_connection_store.cpp", [
        ('d.definition_id COLLATE \\"C\\") = 1 THEN t.client_cert_pem END, "',
         'd.definition_id COLLATE \\"C\\") = 2 THEN t.client_cert_pem END, "')]),
    # "a change of the client certificate or the key keeps the credential and the staged one, and
    # moves the revision"
    ("192-client-certificate-change-needs-the-credential-again", "outbound_connection_store.cpp", [
        ('"SELECT ca_pem, spki_pins FROM outbound_connection_store.connection_tls "',
         '"SELECT ca_pem, spki_pins, client_cert_pem FROM outbound_connection_store.connection_tls "'),
        ("moved = moved || stored_ca != new_ca || stored_pins != new_pins;",
         "moved = moved || stored_ca != new_ca || stored_pins != new_pins ||\n"
         "                    (had ? text_at(trust, 0, 2) : std::string_view{}) !=\n"
         "                        (spec.tls ? std::string_view{spec.tls->client_cert_pem} : std::string_view{});")]),
    ("193-client-key-name-change-needs-the-credential-again", "outbound_connection_store.cpp", [
        ('"SELECT ca_pem, spki_pins FROM outbound_connection_store.connection_tls "',
         '"SELECT ca_pem, spki_pins, client_key FROM outbound_connection_store.connection_tls "'),
        ("moved = moved || stored_ca != new_ca || stored_pins != new_pins;",
         "moved = moved || stored_ca != new_ca || stored_pins != new_pins ||\n"
         "                    (had ? text_at(trust, 0, 2) : std::string_view{}) !=\n"
         "                        (spec.tls ? std::string_view{spec.tls->client_key} : std::string_view{});")]),
    # "a change of the client certificate or the key keeps the credential...": a client certificate
    # alone is a trust narrowing and seals a digest
    ("194-client-certificate-narrows-the-sealed-trust", "outbound_connection_store.cpp", [
        ("    if (!spec.tls || !spec.tls->narrows_trust())\n        return std::string{};",
         "    if (!spec.tls || (!spec.tls->narrows_trust() && !spec.tls->has_client_certificate()))\n"
         "        return std::string{};")]),
    ("183-update-row-not-locked-before-the-trust-compare", "outbound_connection_store.cpp", [
        ('"FROM outbound_connection_store.connection WHERE id = $1::bigint FOR UPDATE",\n'
         "            std::vector<std::string>{std::to_string(id)});\n"
         "        if (old.status() != PGRES_TUPLES_OK)",
         '"FROM outbound_connection_store.connection WHERE id = $1::bigint",\n'
         "            std::vector<std::string>{std::to_string(id)});\n"
         "        if (old.status() != PGRES_TUPLES_OK)")]),
]
WIRING_MUTANTS = [
    ("11-codec-enrolment-removed", "out.push_back(outbound_secret_codec_.get());", ""),
]


def hashes():
    files = [REPO / SRC / "server.cpp"] + sorted((REPO / SRC).glob("outbound_*"))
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
    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=900)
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


def wiring_mutant(name, old, new):
    """True when check 14 passes on the real server.cpp and fails on the patched one."""
    spec = importlib.util.spec_from_file_location("gate", REPO / "tests/test_outbound_seam_lexical.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    text = (REPO / SRC / "server.cpp").read_text(encoding="utf-8")
    return not gate.check14(text) and bool(gate.check14(patch(text, [(old, new)], name)))


def check_anchors(selected, wiring):
    """Resolve every patch against the real files, with no build and no database. True when every
    anchor is found exactly once and every patch changes its file."""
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
    text = (REPO / SRC / "server.cpp").read_text(encoding="utf-8")
    for name, old, new in wiring:
        try:
            if patch(text, [(old, new)], name) == text:
                raise ValueError(f"{name}: the patch of server.cpp changed nothing")
            print(f"{name}: anchors ok (server.cpp)")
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
                    help="resolve every patch on the real files; no build, no database")
    args = ap.parse_args()
    if args.check_anchors:
        return 0 if check_anchors([m for m in MUTANTS if args.only in m[0]],
                                  [m for m in WIRING_MUTANTS if args.only in m[0]]) else 1
    if not args.build:
        ap.error("--build is required (except with --check-anchors)")
    if not os.environ.get("YUZU_TEST_POSTGRES_DSN"):
        print("YUZU_TEST_POSTGRES_DSN is not set: the store mutants would survive by skipping")
        return 2
    before = hashes()
    selected = [m for m in MUTANTS if args.only in m[0]]
    wiring = [m for m in WIRING_MUTANTS if args.only in m[0]]
    if not selected and not wiring:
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
        if failed or skipped or not cases:
            ok = False
        elif args.baseline_only:
            note("BASELINE ONLY")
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
            for name, old, new in wiring:
                killed = wiring_mutant(name, old, new)
                ok = ok and killed
                note(f"{name}: {'KILLED (seam gate check 14)' if killed else 'SURVIVED'}")
    if hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    scope = "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED"
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
