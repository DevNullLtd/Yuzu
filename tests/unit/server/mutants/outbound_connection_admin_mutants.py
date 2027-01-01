#!/usr/bin/env python3
"""Mutation suite for outbound connection administration (PR 1.4).

It also covers the credential routes (stage, promote, discard, test): the numbers each reply and
each success row carry, the `error.reason` token of every refusal, the fixed refusal for a current
credential that cannot be used, the retry time of a refused test in the header and the body, and the
credential word of a delete.

It also covers the TLS trust settings of a connection: the `tls` member of a body (read, canonical,
refused without echo), the 409 `tls_required` of a replace that leaves it out, the views, the MCP
summary and its schema, and the audit words.

It also covers the client certificate of a connection (`tls.client_cert_pem` and `tls.client_key`):
the body, its refusals, the views, the MCP projection, the audit words, and the load of the key
before a create or a replace reaches the host lookup or the store. A mutant marked GAP has no test
case that fails for it yet; it reports SURVIVED until the case is written.

The suite does not compile the OpenAPI document, so the wording of its tls schema is checked by
test_openapi_spec_completeness.cpp only.

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The sources under test and the administration, REST, MCP, step-up, topology floor test
files are compiled with the compile commands of an existing build directory, the runner's own
main, and linked against that build's libraries; only those objects come from the copy. The real
files are only ever read: their SHA-256 is checked before and after.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.

The REST and leak cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set
(docs/postgres-store-playbook.md step 7).

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_connection_admin_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
       outbound_connection_admin_mutants.py --check-anchors [--only SUBSTR]
--build is a configured and built meson directory whose source tree is at the commit under test.
--check-anchors builds nothing and needs no database: it resolves every patch against the real files
and exits 0 only when every anchor is found exactly once and every patch changes its file.
Exit 0 only when the baseline passes and every selected mutant is killed.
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
SOURCES = tuple(f"{SRC}/{n}.cpp" for n in (
    "outbound_connection_admin", "outbound_connection_routes", "mcp_tools_outbound"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "fake_vendor/fake_vendor", "test_outbound_connection_admin", "test_outbound_connection_routes",
    "test_mcp_tools_outbound", "test_step_up_policy", "test_authz_topology_floor"))

# name, file, [(old, new)]
MUTANTS = [
    ("01-attempted-audit-skipped", "audited_write.hpp", [
        ('    if (emit_behavioral_audit(audit_fn, req, res, action, "attempted",',
         '    if (true || emit_behavioral_audit(audit_fn, req, res, action, "attempted",')]),
    ("02-step-up-row-removed", "step_up_policy.hpp", [
        ('    {"DELETE", R"(/api/v1/outbound/connections/([0-9]+))",                       '
         'StepUpClass::kRequired, step_up_detail::kNoReason, '
         '"DELETE /api/v1/outbound/connections/{id}"},\n', "")]),
    ("03-floor-entry-removed", "authz_topology_floor.hpp", [
        ('    {"OutboundConnection", "Read"},\n', "")]),
    ("04-destination-tier-loosened", "outbound_connection_admin.cpp", [
        ("DestinationPolicy::public_only()", "DestinationPolicy::legacy_delivery()")]),
    ("05-path-prefix-in-projection", "outbound_connection_admin.cpp", [
        ('{"origin", "https://" + host_port_of(c.spec)},',
         '{"origin", "https://" + host_port_of(c.spec) + c.spec.path_prefix},')]),
    ("06-body-in-audit-detail", "outbound_connection_routes.cpp", [
        ('"new", detail_text))', '"new", detail_text + req.body))')]),
    ("07-mcp-tier-refusal-removed", "outbound_connection_routes.cpp", [
        ("if (detail::deny_mcp_token_session(", "if (false && detail::deny_mcp_token_session(")]),
    ("08-host-change-not-checked", "outbound_connection_routes.cpp", [
        ("const bool host_moved = body->spec.host != current->spec.host;",
         "const bool host_moved = false && body->spec.host != current->spec.host;")]),
    ("09-create-host-not-checked", "outbound_connection_routes.cpp", [
        ('if (!body || !host_admitted(req, res, kCreate, "new", body->spec))',
         'if (!body || (false && !host_admitted(req, res, kCreate, "new", body->spec)))')]),
    ("10-delete-asks-write", "outbound_connection_routes.cpp", [
        ('constexpr Action kDelete{"outbound.connection.delete", "Delete"};',
         'constexpr Action kDelete{"outbound.connection.delete", "Write"};')]),
    ("11-lost-row-not-reported", "outbound_connection_routes.cpp", [
        ('data["audit_persisted"] = false;', "static_cast<void>(data);")]),
    ("12-unknown-field-accepted", "outbound_connection_admin.cpp", [
        ('            !(replace && key == "revision"))\n'
         '            return refuse("the body holds an unknown field");',
         '            !(replace && key == "revision"))\n            continue;')]),
    ("13-added-and-removed-swapped", "outbound_connection_admin.cpp", [
        ('" added=" + difference(spec.allowed, before->allowed)',
         '" added=" + difference(before->allowed, spec.allowed)')]),
    ("14-quota-group-not-read", "outbound_connection_admin.cpp", [
        ("spec.quota_group = *group;", "static_cast<void>(group);")]),
    ("15-quota-group-key-refused", "outbound_connection_admin.cpp", [
        ('key != "credential" && key != "quota_group" && ', 'key != "credential" && ')]),
    ("16-quota-group-not-in-view", "outbound_connection_admin.cpp", [
        ('              {"quota_group", c.spec.quota_group},\n              {"has_credential"',
         '              {"has_credential"')]),
    ("17-quota-group-not-in-projection", "outbound_connection_admin.cpp", [
        ('                {"quota_group", c.spec.quota_group},\n'
         '                {"tls", tls_projection(c.spec.tls)},',
         '                {"tls", tls_projection(c.spec.tls)},')]),
    ("18-quota-group-not-in-audit-detail", "outbound_connection_admin.cpp", [
        ("audit_token(spec.quota_group)", "std::string{}")]),
    ("19-quota-group-audit-text-unneutralised", "outbound_connection_admin.cpp", [
        ("audit_token(spec.quota_group)", "spec.quota_group")]),
    # The next credential: stage, promote and discard.
    ("20-promote-compares-the-routes-own-read", "outbound_connection_routes.cpp", [
        ("return deps_.store->promote(current->id, parsed->revision, parsed->next_revision);",
         "return deps_.store->promote(current->id, current->revision, current->next_revision);")]),
    ("21-stage-compares-the-routes-own-read", "outbound_connection_routes.cpp", [
        ("return deps_.store->stage(current->id, parsed->revision, parsed->next_revision,",
         "return deps_.store->stage(current->id, current->revision, current->next_revision,")]),
    ("22-discard-compares-the-routes-own-read", "outbound_connection_routes.cpp", [
        ("return deps_.store->discard(current->id, parsed->next_revision);",
         "return deps_.store->discard(current->id, current->next_revision);")]),
    ("23-staged-drop-not-noted", "outbound_connection_routes.cpp", [
        ("done->staged_dropped ?", "false && done->staged_dropped ?")]),
    ("24-promote-step-up-row-removed", "step_up_policy.hpp", [
        ('    {"POST",   R"(/api/v1/outbound/connections/([0-9]+)/credential/promote)",    '
         'StepUpClass::kRequired, step_up_detail::kNoReason, '
         '"POST /api/v1/outbound/connections/{id}/credential/promote"},\n', "")]),
    ("25-next-revision-not-in-view", "outbound_connection_admin.cpp", [
        ('              {"next_revision", c.next_revision},\n', "")]),
    ("26-unusable-staged-credential-is-a-caller-fault", "outbound_connection_admin.cpp", [
        ('"again or discard it",\n                false, false};',
         '"again or discard it",\n                false, true};')]),
    ("27-discard-body-takes-a-revision", "outbound_connection_admin.cpp", [
        ('!(has_revision && key == "revision")', '!(key == "revision")')]),
    ("28-negative-next-revision-accepted", "outbound_connection_admin.cpp", [
        ("    if (v < 0)\n", "    if (v < -1)\n")]),
    ("29-stage-credential-key-refused", "outbound_connection_admin.cpp", [
        ('!(stage && key == "credential")', "false")]),
    # The reply and the rows of a stage, promote and discard, and the token of every refusal.
    # "a stage answers with the numbers it committed, whatever another write does before the
    # connection is read back" (the case that holds a competing write between commit and read)
    ("30-reply-ignores-a-moved-revision", "outbound_connection_routes.cpp", [
        ("now->revision == numbers.revision && ", "")]),
    # same case (another caller stages)
    ("31-reply-ignores-a-moved-next-revision", "outbound_connection_routes.cpp", [
        (" && now->next_revision == numbers.next_revision", "")]),
    # same case (the read back fails: the two numbers in the reply are the committed ones)
    ("32-minimal-reply-swaps-the-numbers", "outbound_connection_routes.cpp", [
        ('{"revision", numbers.revision}, {"next_revision", numbers.next_revision}}',
         '{"revision", numbers.next_revision}, {"next_revision", numbers.revision}}')]),
    # "a credential is staged, replaced, promoted and discarded" (the success rows end with the
    # numbers) and the admin case of the same detail
    ("33-success-row-without-the-numbers", "outbound_connection_routes.cpp", [
        ("ob::credential_success_detail(detail_text, *done)", "detail_text")]),
    ("34-success-detail-swaps-the-numbers", "outbound_connection_admin.cpp", [
        ('" new_next_revision=" + std::to_string(numbers.next_revision)',
         '" new_next_revision=" + std::to_string(numbers.revision)')]),
    # "a stage is judged against the stored scheme": 400 and one denied row, with stale numbers too
    ("35-stage-credential-not-judged-by-the-route", "outbound_connection_routes.cpp", [
        ("if (const auto fault = ob::validate_credential(current->spec, credential)) {",
         "if (const std::optional<ob::ConnectionError> fault = std::nullopt) {")]),
    # error.reason on every refusal (the cases that read it)
    ("36-error-reason-not-set", "outbound_connection_routes.cpp", [
        ("    opts.reason = reason;\n", "")]),
    ("37-refusal-does-not-pass-its-token", "outbound_connection_routes.cpp", [
        ("rest_error(res, status, message, retryable, remediation, reason, retry_after_ms);",
         "rest_error(res, status, message, retryable, remediation, {}, retry_after_ms);")]),
    ("38-credential-body-413-without-reason", "outbound_connection_routes.cpp", [
        ('"request body too large", false, {}, "body_too_large");\n            return;\n'
         '        }\n        // Known residual, as for a create',
         '"request body too large");\n            return;\n'
         '        }\n        // Known residual, as for a create')]),
    ("39-connection-body-413-without-reason", "outbound_connection_routes.cpp", [
        ('"request body too large", false, {}, "body_too_large");\n            return std::nullopt;',
         '"request body too large");\n            return std::nullopt;')]),
    # "refusal_of: an unusable current credential is a fixed 409 that stages nothing"
    ("40-unusable-current-credential-is-a-caller-fault", "outbound_connection_admin.cpp", [
        ('"with its credential",\n                false, false};',
         '"with its credential",\n                false, true};')]),
    ("41-unusable-current-credential-is-retryable", "outbound_connection_admin.cpp", [
        ('"with its credential",\n                false, false};',
         '"with its credential",\n                true, false};')]),
    # The test of a staged credential: its body, its refusals, its answer and its audit rows.
    ("42-test-body-takes-no-revision", "outbound_connection_admin.cpp", [
        ("const bool has_revision = op != CredentialOp::Discard;",
         "const bool has_revision = op == CredentialOp::Promote || op == CredentialOp::Stage;")]),
    ("43-test-body-takes-a-credential", "outbound_connection_admin.cpp", [
        ('!(stage && key == "credential")',
         '!((stage || op == CredentialOp::Test) && key == "credential")')]),
    ("44-unsupported-scheme-is-a-server-fault", "outbound_connection_admin.cpp", [
        ('        return caller(\n            409, "the connection\'s auth_scheme has no token '
         'endpoint to test a credential against");',
         '        return Refusal{409, "the connection\'s auth_scheme has no token endpoint to test a '
         'credential against", {}, false, false};')]),
    ("45-too-soon-is-a-server-fault", "outbound_connection_admin.cpp", [
        ('"wait for the time given, then test again", false, true};',
         '"wait for the time given, then test again", false, false};')]),
    ("46-too-soon-is-status-409", "outbound_connection_admin.cpp", [
        ("        return {429,\n", "        return {409,\n")]),
    ("47-busy-is-a-caller-fault", "outbound_connection_admin.cpp", [
        ("                {},\n                true,\n                false};\n    case E::NotFound:",
         "                {},\n                true,\n                true};\n    case E::NotFound:")]),
    ("48-busy-is-not-retryable", "outbound_connection_admin.cpp", [
        ("                {},\n                true,\n                false};\n    case E::NotFound:",
         "                {},\n                false,\n                false};\n    case E::NotFound:")]),
    ("49-test-detail-names-the-result-twice", "outbound_connection_admin.cpp", [
        ("    out += outcome.status_class;\n    return out;",
         "    out += outcome.result;\n    return out;")]),
    ("50-test-view-swaps-the-numbers", "outbound_connection_admin.cpp", [
        ('{"revision", tested.revision},\n                {"next_revision", tested.next_revision},',
         '{"revision", tested.next_revision},\n                {"next_revision", tested.revision},')]),
    ("51-removed-word-says-kept", "outbound_connection_admin.cpp", [
        ('credential == CredentialChange::Removed ? "removed"',
         'credential == CredentialChange::Removed ? "kept"')]),
    ("52-delete-says-kept", "outbound_connection_routes.cpp", [
        ("current->spec, removal_credential(current->spec));",
         "current->spec, snapshot_credential(current->spec));")]),
    ("53-delete-of-none-says-removed", "outbound_connection_routes.cpp", [
        ("    return spec.auth == ob::AuthScheme::None ? ob::CredentialChange::None\n"
         "                                             : ob::CredentialChange::Removed;",
         "    static_cast<void>(spec);\n    return ob::CredentialChange::Removed;")]),
    ("54-test-asks-read", "outbound_connection_routes.cpp", [
        ('constexpr Action kTest{"outbound.connection.credential.test", "Write"};',
         'constexpr Action kTest{"outbound.connection.credential.test", "Read"};')]),
    ("55-unwired-trial-is-not-a-503", "outbound_connection_routes.cpp", [
        ('                rest_error(res, 503, "service unavailable"); // a wiring fault lasts until a '
         'restart\n                return;\n            }\n            const auto session = '
         'write_gate(req, res, kTest',
         '                rest_error(res, 500, "service unavailable"); // a wiring fault lasts until a '
         'restart\n                return;\n            }\n            const auto session = '
         'write_gate(req, res, kTest')]),
    ("56-test-body-413-without-reason", "outbound_connection_routes.cpp", [
        ('"request body too large", false, {}, "body_too_large");\n            return;\n'
         '        }\n        const auto parsed = ob::parse_credential_body(req.body, '
         'ob::CredentialOp::Test);',
         '"request body too large");\n            return;\n'
         '        }\n        const auto parsed = ob::parse_credential_body(req.body, '
         'ob::CredentialOp::Test);')]),
    ("57-scheme-not-judged", "outbound_connection_routes.cpp", [
        ("if (current->spec.auth != ob::AuthScheme::OAuth2ClientCredentials) {", "if (false) {")]),
    ("58-revision-not-compared", "outbound_connection_routes.cpp", [
        ("if (current->revision != parsed->revision ||\n            current->next_revision != "
         "parsed->next_revision) {",
         "if (current->next_revision != parsed->next_revision) {")]),
    ("59-next-revision-not-compared", "outbound_connection_routes.cpp", [
        ("if (current->revision != parsed->revision ||\n            current->next_revision != "
         "parsed->next_revision) {",
         "if (current->revision != parsed->revision) {")]),
    ("60-nothing-staged-not-judged", "outbound_connection_routes.cpp", [
        ("if (!current->next_staged_at) {", "if (false) {")]),
    ("61-failed-test-audited-as-success", "outbound_connection_routes.cpp", [
        ('outcome->result == "ok" ? "success" : "failure"', '"success"')]),
    ("62-retry-header-not-sent", "outbound_connection_routes.cpp", [
        ('res.set_header("Retry-After", std::to_string((retry_after_ms + 999) / 1000));',
         "static_cast<void>(0);")]),
    ("63-retry-header-rounds-down", "outbound_connection_routes.cpp", [
        ("(retry_after_ms + 999) / 1000", "retry_after_ms / 1000")]),
    ("64-retry-time-ignored", "outbound_connection_routes.cpp", [
        ("    if (retry_after_ms > 0) {\n", "    if (false) {\n")]),
    ("65-denial-time-not-passed", "outbound_connection_routes.cpp", [
        ("denied.retry_after.count());", "0);")]),
    ("66-trial-exception-not-caught", "outbound_connection_routes.cpp", [
        ("} catch (...) {\n            // The place is back",
         "} catch (const std::logic_error&) {\n            // The place is back")]),
    ("67-test-step-up-label-wrong", "outbound_connection_routes.cpp", [
        ('"POST /api/v1/outbound/connections/{id}/credential/test"))',
         '"POST /api/v1/outbound/connections/{id}/credential/promote"))')]),
    ("68-test-step-up-row-removed", "step_up_policy.hpp", [
        ('    {"POST",   R"(/api/v1/outbound/connections/([0-9]+)/credential/test)",       '
         'StepUpClass::kRequired, step_up_detail::kNoReason, '
         '"POST /api/v1/outbound/connections/{id}/credential/test"},\n', "")]),
    ("69-test-reply-without-the-result", "outbound_connection_routes.cpp", [
        ("ob::credential_test_view(current->id, tested, *outcome),", 'json{{"id", current->id}},')]),
    ("70-test-reply-is-not-a-200", "outbound_connection_routes.cpp", [
        ("ob::credential_test_detail(detail_text, *outcome), 200,",
         "ob::credential_test_detail(detail_text, *outcome), 201,")]),
    # Killed by "a credential test without its attempted row makes no call and keeps the place".
    ("71-attempted-row-result-ignored", "outbound_connection_routes.cpp", [
        ("        if (!detail::audit_attempted(deps_.audit_fn, req, res, action.verb, kTargetType, "
         "target,\n                                     detail_text))\n            return;\n"
         "        std::expected<ob::TrialResult, ob::ConnectionError> outcome =",
         "        static_cast<void>(detail::audit_attempted(deps_.audit_fn, req, res, action.verb, "
         "kTargetType,\n                                                  target, detail_text));\n"
         "        std::expected<ob::TrialResult, ob::ConnectionError> outcome =")]),
    # Killed by "a credential test refused before the call sends nothing and says why", section
    # "an unknown or oversized id" (a bad body for an id that does not exist is 400, not 404).
    ("72-connection-read-before-the-body", "outbound_connection_routes.cpp", [
        ("        const auto parsed = ob::parse_credential_body(req.body, ob::CredentialOp::Test);\n"
         "        if (!parsed) {\n"
         "            refuse(req, res, action, target, \"bad_body\", {}, 400, parsed.error().message, "
         "true,\n                   false, {});\n            return;\n        }\n"
         "        const auto current = target_of(req, res, action, raw);\n"
         "        if (!current)\n            return;\n        const std::string& slug = "
         "current->spec.slug;\n        if (current->spec.auth != ob::AuthScheme::OAuth2ClientCredentials) {",
         "        const auto current = target_of(req, res, action, raw);\n"
         "        if (!current)\n            return;\n"
         "        const auto parsed = ob::parse_credential_body(req.body, ob::CredentialOp::Test);\n"
         "        if (!parsed) {\n"
         "            refuse(req, res, action, target, \"bad_body\", {}, 400, parsed.error().message, "
         "true,\n                   false, {});\n            return;\n        }\n"
         "        const std::string& slug = current->spec.slug;\n"
         "        if (current->spec.auth != ob::AuthScheme::OAuth2ClientCredentials) {")]),
    # Killed by "an error of the trial after the attempted row answers as a promote does and
    # keeps the minute", section "the staged credential was gone when it was opened".
    ("73-late-next-missing-answered-as-changed", "outbound_connection_routes.cpp", [
        ("            refuse_error(req, res, action, target, outcome.error(), slug);",
         "            refuse_error(req, res, action, target,\n"
         "                         outcome.error() == ob::ConnectionError::NextMissing\n"
         "                             ? ob::ConnectionError::Changed\n"
         "                             : outcome.error(),\n                         slug);")]),
    # Killed by "a credential test that throws gives a fixed 503 and a failure row" (the hint is
    # a minute: body and Retry-After).
    ("74-test-failed-retry-time-dropped", "outbound_connection_routes.cpp", [
        ('                       "test_failed", kTestFailedRetryMs);', '                       "test_failed");')]),
    ("75-test-failed-retry-time-short", "outbound_connection_routes.cpp", [
        ("constexpr std::int64_t kTestFailedRetryMs =\n"
         "    std::chrono::duration_cast<std::chrono::milliseconds>(ob::kTrialInterval).count();",
         "constexpr std::int64_t kTestFailedRetryMs = 5000;")]),
    # Killed by the same case (one warning line with the connection id).
    ("76-test-failed-not-logged", "outbound_connection_routes.cpp", [
        ("            log_test_failed(current->id);", "            static_cast<void>(current->id);")]),
    # Killed by "a credential test that throws with its failure row lost still answers 503
    # test_failed and says so".
    ("77-test-failed-hides-the-lost-row", "outbound_connection_routes.cpp", [
        ("            (void)detail::emit_behavioral_audit(\n"
         "                deps_.audit_fn, req, res, action.verb, \"failure\", kTargetType, target,\n"
         "                ob::refusal_audit_detail(detail::ensure_correlation_id(res), "
         "\"test_failed\", slug));",
         "            static_cast<void>(deps_.audit_fn(req, action.verb, \"failure\", kTargetType, "
         "target,\n                                             ob::refusal_audit_detail(\n"
         "                detail::ensure_correlation_id(res), \"test_failed\", slug)));")]),
    # The TLS trust settings of a connection.
    ("78-tls-key-refused", "outbound_connection_admin.cpp", [
        ('key != "oauth" && key != "tls" &&', 'key != "oauth" &&')]),
    ("79-tls-not-marked-stated", "outbound_connection_admin.cpp", [
        ("        out.tls_stated = true;\n", "        out.tls_stated = false;\n")]),
    ("80-tls-null-reads-as-defaults", "outbound_connection_admin.cpp", [
        ("    if (value.is_null())\n        return std::optional<TlsSettings>{};",
         "    if (value.is_null())\n        return std::optional<TlsSettings>{TlsSettings{}};")]),
    ("81-ca-bundle-not-canonicalised", "outbound_connection_admin.cpp", [
        ("            settings.ca_pem = std::move(*canonical);", "            settings.ca_pem = *pem;")]),
    ("82-pins-not-canonicalised", "outbound_connection_admin.cpp", [
        ("        settings.spki_pins = std::move(*canonical);",
         "        for (const auto& entry : *it)\n"
         "            settings.spki_pins.push_back(*entry.get_ptr<const std::string*>());\n"
         "        static_cast<void>(canonical);")]),
    ("83-too-many-certificates-text-swapped", "outbound_connection_admin.cpp", [
        ('return "tls.ca_pem is limited to 12 certificates";',
         'return "tls.ca_pem is limited to 24576 bytes";')]),
    ("84-duplicate-pin-text-swapped", "outbound_connection_admin.cpp", [
        ('return "tls.spki_pins names a pin twice";', 'return "tls.spki_pins is limited to 8 entries";')]),
    ("85-not-authority-text-swapped", "outbound_connection_admin.cpp", [
        ('return "tls.ca_pem holds a certificate that is not a certificate authority";',
         'return "tls.ca_pem must hold only PEM certificates";')]),
    ("86-tls-floor-not-judged", "outbound_connection_admin.cpp", [
        ('        if (!floor)\n            return std::unexpected(BodyFault{"tls.min_version must be 1.2 or 1.3"});\n'
         "        settings.min_version = *floor;",
         "        settings.min_version = floor.value_or(TlsFloor::Tls12);")]),
    ("87-tls-pins-must-be-strings-not-judged", "outbound_connection_admin.cpp", [
        ("            if (pin == nullptr)\n                return std::unexpected(BodyFault{kShape});\n"
         "            pins.push_back(*pin);",
         "            if (pin != nullptr)\n                pins.push_back(*pin);")]),
    ("88-tls-required-is-not-a-409", "outbound_connection_admin.cpp", [
        ('return caller(409, "the connection has TLS settings and the body does not state them",',
         'return caller(400, "the connection has TLS settings and the body does not state them",')]),
    ("89-tls-required-says-nothing-to-send", "outbound_connection_admin.cpp", [
        ('                      "send tls with the settings to keep, or null to remove them");',
         "                      {});")]),
    ("90-tls-required-is-a-server-fault", "outbound_connection_admin.cpp", [
        ('        return caller(409, "the connection has TLS settings and the body does not state them",\n'
         '                      "send tls with the settings to keep, or null to remove them");',
         '        return {409, "the connection has TLS settings and the body does not state them",\n'
         '                "send tls with the settings to keep, or null to remove them", false, false};')]),
    ("91-bad-tls-is-a-409", "outbound_connection_admin.cpp", [
        ('return caller(400, "tls settings are not valid: set a CA bundle, a pin, a client "',
         'return caller(409, "tls settings are not valid: set a CA bundle, a pin, a client "')]),
    ("92-view-without-tls", "outbound_connection_admin.cpp", [
        ('    view["tls"] = tls_json(c.spec.tls);\n', "")]),
    ("93-view-without-certificate-entries", "outbound_connection_admin.cpp", [
        ('                {"ca_certificates", std::move(certificates)},\n',
         '                {"ca_certificates", json::array()},\n')]),
    ("94-view-without-pins", "outbound_connection_admin.cpp", [
        ('                {"spki_pins", tls->spki_pins},\n', '                {"spki_pins", json::array()},\n')]),
    ("95-projection-without-tls", "outbound_connection_admin.cpp", [
        ('                {"tls", tls_projection(c.spec.tls)},\n', "")]),
    ("96-projection-shows-the-bundle", "outbound_connection_admin.cpp", [
        ('    return json{{"custom_ca", !tls->ca_pem.empty()},',
         '    return json{{"ca_pem", tls->ca_pem}, {"custom_ca", !tls->ca_pem.empty()},')]),
    ("97-projection-shows-the-pins", "outbound_connection_admin.cpp", [
        ('                {"spki_pins", tls->spki_pins.size()},\n', '                {"spki_pins", tls->spki_pins},\n')]),
    ("98-projection-custom-ca-always-true", "outbound_connection_admin.cpp", [
        ('{"custom_ca", !tls->ca_pem.empty()}', '{"custom_ca", true}')]),
    ("99-audit-without-tls", "outbound_connection_admin.cpp", [
        ('    out += " tls=" + tls_audit_words(spec.tls);\n', "")]),
    ("100-audit-names-every-before", "outbound_connection_admin.cpp", [
        ("    if (before != nullptr && before->tls != spec.tls)", "    if (before != nullptr)")]),
    ("101-audit-never-names-the-before", "outbound_connection_admin.cpp", [
        ("    if (before != nullptr && before->tls != spec.tls)",
         "    if (false && before != nullptr && before->tls != spec.tls)")]),
    ("102-audit-shows-the-whole-digest", "outbound_connection_admin.cpp", [
        ("digest->substr(0, 16)", "*digest")]),
    ("103-audit-miscounts-certificates", "outbound_connection_admin.cpp", [
        ("    const auto certificates = describe_ca_bundle(tls->ca_pem).size();",
         "    const auto certificates = describe_ca_bundle(tls->ca_pem).size() + 1;")]),
    ("104-audit-counts-no-pins", "outbound_connection_admin.cpp", [
        ('",pins:" + std::to_string(tls->spki_pins.size())', '",pins:0"')]),
    ("105-audit-omits-the-floor", "outbound_connection_admin.cpp", [
        ('",min:" + std::string{name(tls->min_version)} +', '",min:1.2" +')]),
    ("106-audit-shows-the-bundle", "outbound_connection_admin.cpp", [
        ('",trust:" + (digest ? digest->substr(0, 16) : std::string{"unknown"});',
         '",trust:" + (digest ? digest->substr(0, 16) : std::string{"unknown"}) + tls->ca_pem;')]),
    # The replace handler: tls_required is decided from the body and the connection read.
    ("107-tls-required-never", "outbound_connection_routes.cpp", [
        ("    return !body.tls_stated && current.spec.tls;",
         "    return false && !body.tls_stated && current.spec.tls;")]),
    ("108-tls-required-without-settings", "outbound_connection_routes.cpp", [
        ("    return !body.tls_stated && current.spec.tls;", "    return !body.tls_stated;")]),
    # A replace that leaves out `tls` and names another revision is `changed` in the route.
    ("109-stale-leave-out-reaches-the-store", "outbound_connection_routes.cpp", [
        ("    return !body.tls_stated && body.revision != current.revision;",
         "    return false && !body.tls_stated && body.revision != current.revision;")]),
    ("110-tls-required-when-stated", "outbound_connection_routes.cpp", [
        ("    return !body.tls_stated && current.spec.tls;", "    return current.spec.tls.has_value();")]),
    ("115-stale-answer-when-tls-is-stated", "outbound_connection_routes.cpp", [
        ("    return !body.tls_stated && body.revision != current.revision;",
         "    return body.revision != current.revision;")]),
    ("116-stale-answer-only-for-a-connection-with-settings", "outbound_connection_routes.cpp", [
        ("    return !body.tls_stated && body.revision != current.revision;",
         "    return !body.tls_stated && current.spec.tls && body.revision != current.revision;")]),
    ("117-stale-answer-is-tls-required", "outbound_connection_routes.cpp", [
        ("                 if (tls_left_out_stale(*body, *current)) {\n"
         "                     refuse_error(req, res, kUpdate, target, ob::ConnectionError::Changed,",
         "                 if (tls_left_out_stale(*body, *current)) {\n"
         "                     refuse_error(req, res, kUpdate, target, ob::ConnectionError::TlsRequired,")]),
    ("118-stale-answer-after-the-attempted-row", "outbound_connection_routes.cpp", [
        ("                 if (tls_left_out_stale(*body, *current)) {\n"
         "                     refuse_error(req, res, kUpdate, target, ob::ConnectionError::Changed,\n"
         "                                  body->spec.slug);\n"
         "                     return;\n"
         "                 }\n", ""),
        ("                 const auto done =\n"
         "                     deps_.store->update(current->id, body->revision, body->spec, credential);",
         "                 if (tls_left_out_stale(*body, *current)) {\n"
         "                     refuse_error(req, res, kUpdate, target, ob::ConnectionError::Changed,\n"
         "                                  body->spec.slug);\n"
         "                     return;\n"
         "                 }\n"
         "                 const auto done =\n"
         "                     deps_.store->update(current->id, body->revision, body->spec, credential);")]),
    ("111-tls-required-answers-changed", "outbound_connection_routes.cpp", [
        ("refuse_error(req, res, kUpdate, target, ob::ConnectionError::TlsRequired,",
         "refuse_error(req, res, kUpdate, target, ob::ConnectionError::Changed,")]),
    ("112-tls-required-after-the-attempted-row", "outbound_connection_routes.cpp", [
        ("                 if (tls_left_out(*body, *current)) {\n"
         "                     refuse_error(req, res, kUpdate, target, ob::ConnectionError::TlsRequired,\n"
         "                                  body->spec.slug);\n"
         "                     return;\n"
         "                 }\n", ""),
        ("                 const auto done =\n"
         "                     deps_.store->update(current->id, body->revision, body->spec, credential);",
         "                 if (tls_left_out(*body, *current)) {\n"
         "                     refuse_error(req, res, kUpdate, target, ob::ConnectionError::TlsRequired,\n"
         "                                  body->spec.slug);\n"
         "                     return;\n"
         "                 }\n"
         "                 const auto done =\n"
         "                     deps_.store->update(current->id, body->revision, body->spec, credential);")]),
    # The read-only `ca_certificates` of a tls object read is refused when it is sent back, and so is
    # the read-only `client_certificate`, each of them alone.
    ("119-tls-accepts-the-read-only-member", "outbound_connection_admin.cpp", [
        ('only_keys(value, {"ca_pem", "spki_pins", "min_version", "client_cert_pem", "client_key"})',
         'only_keys(value, {"ca_pem", "spki_pins", "min_version", "client_cert_pem", "client_key",\n'
         '                          "ca_certificates"})')]),
    ("152-tls-accepts-the-read-only-client-certificate", "outbound_connection_admin.cpp", [
        ('only_keys(value, {"ca_pem", "spki_pins", "min_version", "client_cert_pem", "client_key"})',
         'only_keys(value, {"ca_pem", "spki_pins", "min_version", "client_cert_pem", "client_key",\n'
         '                          "client_certificate"})')]),
    # The MCP schemas: the key is required, so a reply without it does not pass.
    ("113-mcp-get-schema-does-not-require-tls", "mcp_tools_outbound.cpp", [
        ('"quota_group","tls","allowed_definitions"],"additionalProperties":false})j";',
         '"quota_group","allowed_definitions"],"additionalProperties":false})j";')]),
    ("114-mcp-list-schema-does-not-require-tls", "mcp_tools_outbound.cpp", [
        ('"quota_group","tls","allowed_definitions"],"additionalProperties":false}},"total"',
         '"quota_group","allowed_definitions"],"additionalProperties":false}},"total"')]),
    # -- our client certificate (a connection's `tls.client_cert_pem` and `tls.client_key`). Each
    # comment names the test case that kills the mutant (test_outbound_connection_admin.cpp, _routes.cpp
    # and test_mcp_tools_outbound.cpp).
    # "connection body: a client certificate and its key name are read, both or neither"
    ("120-client-chain-not-canonicalised", "outbound_connection_admin.cpp", [
        ("            settings.client_cert_pem = std::move(*canonical);", "            settings.client_cert_pem = *pem;")]),
    # "connection body: a bad client certificate or key name is refused with fixed text", the rows
    # that send one member without the other
    ("121-client-half-a-pair-accepted", "outbound_connection_admin.cpp", [
        ("    if (settings.client_cert_pem.empty() != settings.client_key.empty())\n",
         "    if (false && settings.client_cert_pem.empty() != settings.client_key.empty())\n")]),
    # same case, the rows that name a key that is not a key name
    ("122-client-key-name-not-judged", "outbound_connection_admin.cpp", [
        ("        if (!key->empty() && !is_client_key_name(*key))\n", "        if (false)\n")]),
    # same case, the rows that paste a private key where the certificate goes
    # "client identity faults have fixed text that says which, and names no path"
    ("123-identity-fault-text-swapped", "outbound_connection_admin.cpp", [
        ("    return fault == ClientIdentityFault::CertificateExpired\n", "    return fault != ClientIdentityFault::CertificateExpired\n")]),
    # "refusal_of: the client key errors are named, and each has its answer"
    # "connection_view: the client certificate is shown whole, its key by name only"
    ("124-view-hides-the-client-certificate-facts", "outbound_connection_admin.cpp", [
        ('                {"client_certificate",\n                 client ? json{{"sha256", client->sha256},\n'
         '                               {"not_before", client->not_before},\n'
         '                               {"not_after", client->not_after}}\n'
         '                        : json(nullptr)},\n',
         '                {"client_certificate", json(nullptr)},\n')]),
    # "connection_projection: a client certificate is a flag and an end time only", and "outbound
    # tools: a client certificate is a flag and an end time, never its text or key name"
    ("125-projection-shows-the-client-certificate-text", "outbound_connection_admin.cpp", [
        ('                {"client_certificate", tls->has_client_certificate()},',
         '                {"client_certificate", tls->has_client_certificate()},\n'
         '                {"client_cert_pem", tls->client_cert_pem},')]),
    ("126-projection-shows-the-key-name", "outbound_connection_admin.cpp", [
        ('                {"client_certificate", tls->has_client_certificate()},',
         '                {"client_certificate", tls->has_client_certificate()},\n'
         '                {"client_key", tls->client_key},')]),
    # "audit detail: a client certificate is named by the start of its digest, its key and its end"
    ("127-audit-omits-the-client-certificate", "outbound_connection_admin.cpp", [
        ("    if (tls->has_client_certificate()) {\n        const auto client = client_info(*tls);\n",
         "    if (false) {\n        const auto client = client_info(*tls);\n")]),
    ("128-audit-shows-the-whole-client-digest", "outbound_connection_admin.cpp", [
        ("client->sha256.substr(0, 16)", "client->sha256")]),
    # "connection body: a bad client certificate or key name is refused with fixed text", the rows
    # for a certificate not allowed for client use and for a chain out of order
    ("150-client-unusable-certificate-has-the-generic-text", "outbound_connection_admin.cpp", [
        ('    case TlsFault::ClientCertificateUnusable:\n'
         '        return "tls.client_cert_pem: the first certificate must be allowed for client use and hold "\n'
         '               "an RSA key of 2048 bits or more, an EC key on P-256, P-384 or P-521, or an Ed25519 "\n'
         '               "key; no certificate that is not self-signed may be signed with SHA-1 or MD5";\n',
         '    case TlsFault::ClientCertificateUnusable:\n        break;\n')]),
    ("151-client-chain-order-has-the-generic-text", "outbound_connection_admin.cpp", [
        ('    case TlsFault::ClientChainOrder:\n'
         '        return "tls.client_cert_pem must hold the certificate first, then each certificate "\n'
         '               "authority that issued the one before it";\n',
         '    case TlsFault::ClientChainOrder:\n        break;\n')]),
    # No mutant for the wipe of the parsed client text: no test can see the parsed document.
    # "a client certificate whose key cannot be used is refused before anything is looked up or
    # stored" (create and replace)
    ("130-client-key-not-loaded-on-a-write", "outbound_connection_routes.cpp", [
        ("        if (parsed->spec.tls && parsed->spec.tls->has_client_certificate() &&\n            !client_identity_loads(req, res, action, target, *parsed->spec.tls, parsed->spec.slug))\n            return std::nullopt;\n", "")]),
    # "a client certificate is loaded once, before the host lookup and the store write..."
    ("131-client-key-loaded-after-the-host-lookup", "outbound_connection_routes.cpp", [
        ("        if (parsed->spec.tls && parsed->spec.tls->has_client_certificate() &&\n            !client_identity_loads(req, res, action, target, *parsed->spec.tls, parsed->spec.slug))\n            return std::nullopt;\n", ""),
        ("               refuse_error, succeed, reread](const httplib::Request& req, httplib::Response& res) {\n"
         "                  const auto session = write_gate(req, res, kCreate, \"new\");",
         "               refuse_error, succeed, reread, client_identity_loads](const httplib::Request& req, httplib::Response& res) {\n"
         "                  const auto session = write_gate(req, res, kCreate, \"new\");"),
        ("                  const auto body = read_body(req, res, kCreate, \"new\", ob::BodyMode::Create);\n"
         "                  if (!body || !host_admitted(req, res, kCreate, \"new\", body->spec))\n"
         "                      return;\n",
         "                  const auto body = read_body(req, res, kCreate, \"new\", ob::BodyMode::Create);\n"
         "                  if (!body || !host_admitted(req, res, kCreate, \"new\", body->spec))\n"
         "                      return;\n"
         "                  if (body->spec.tls && body->spec.tls->has_client_certificate() &&\n"
         "                      !client_identity_loads(req, res, kCreate, \"new\", *body->spec.tls, body->spec.slug))\n"
         "                      return;\n")]),
    ("132-client-key-loaded-after-the-store-write", "outbound_connection_routes.cpp", [
        ("        if (parsed->spec.tls && parsed->spec.tls->has_client_certificate() &&\n            !client_identity_loads(req, res, action, target, *parsed->spec.tls, parsed->spec.slug))\n            return std::nullopt;\n", ""),
        ("               refuse_error, succeed, reread](const httplib::Request& req, httplib::Response& res) {\n"
         "                  const auto session = write_gate(req, res, kCreate, \"new\");",
         "               refuse_error, succeed, reread, client_identity_loads](const httplib::Request& req, httplib::Response& res) {\n"
         "                  const auto session = write_gate(req, res, kCreate, \"new\");"),
        ("                  const auto id = std::to_string(*made);\n"
         "                  res.set_header(\"Location\", \"/api/v1/outbound/connections/\" + id);",
         "                  if (body->spec.tls && body->spec.tls->has_client_certificate() &&\n"
         "                      !client_identity_loads(req, res, kCreate, \"new\", *body->spec.tls, body->spec.slug))\n"
         "                      return;\n"
         "                  const auto id = std::to_string(*made);\n"
         "                  res.set_header(\"Location\", \"/api/v1/outbound/connections/\" + id);")]),
    # "a client certificate with no key source is a 503 and stores nothing"
    ("133-client-key-no-source-accepted", "outbound_connection_routes.cpp", [
        ("            if (deps_.client_identities == nullptr) {\n"
         "                refuse(req, res, action, target, \"client_key_source_unavailable\", slug, 503,\n"
         "                       \"client keys are not available on this server\", false, false, {});\n"
         "                return false;\n            }\n",
         "            if (deps_.client_identities == nullptr)\n                return true;\n")]),
    # "a client certificate whose key cannot be used is refused...", row "the certificate has expired"
    ("134-client-key-refusal-always-says-the-key", "outbound_connection_routes.cpp", [
        ("ob::client_identity_fault_text(identity.error()), true, false, {});",
         "ob::client_identity_fault_text(ob::ClientIdentityFault::KeyUnavailable), true, false, {});")]),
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


def check_anchors(selected):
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
    print("ANCHORS OK" if ok else "FAILED")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    ap.add_argument("--check-anchors", action="store_true",
                    help="resolve every patch on the real files; no build, no database")
    args = ap.parse_args()
    if args.check_anchors:
        return 0 if check_anchors([m for m in MUTANTS if args.only in m[0]]) else 1
    if not args.build:
        ap.error("--build is required (except with --check-anchors)")
    if not os.environ.get("YUZU_TEST_POSTGRES_DSN"):
        print("YUZU_TEST_POSTGRES_DSN is not set: the store mutants would survive by skipping")
        return 2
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
        if failed or skipped or not cases:
            ok = False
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
    scope = "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED"
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
