/**
 * test_outbound_replay_preview.cpp -- PR 2.4 (outbound REST engine): the preview of the next send
 * of a request (outbound_replay_preview.hpp) over a fixture catalogue and a fixture connection.
 * No store, no transport, no credential. Each refusal and its order, the credential header with
 * no value, the masking of personal values, and what the preview token does and does not follow.
 */
#include "outbound_replay_preview.hpp"

#include "outbound_pack.hpp"
#include "outbound_render.hpp"
#include "outbound_strict_json.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

using namespace yuzu::server::outbound;
using Refusal = PreviewRefusal;
using json = nlohmann::json;

namespace {

const char* preview_pack_json() {
    return R"json({
  "pack_format": 1, "registry_version": 6, "name": "preview_api", "version": 1,
  "evidence": {"receiver_dedup": {"source": "vendor_documentation",
      "reference": "Example API guide, section 4", "note": "One effect per key for 24 hours."}},
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "records", {"$var": "region"}],
    "headers": [{"name": "X-Note", "value": ["n-", {"$var": "title"}]}],
    "variables": [
      {"name": "region", "type": "string", "data_class": "operational", "max_len": 32},
      {"name": "title", "type": "string", "data_class": "personal", "max_len": 200},
      {"name": "count", "type": "integer", "data_class": "personal", "min": -5, "max": 9},
      {"name": "flag", "type": "boolean", "data_class": "personal"}],
    "body_template": {"title": {"$var": "title"}, "count": {"$var": "count"},
                      "flag": {"$var": "flag"}},
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"},
              {"status_lo": 400, "status_hi": 400, "outcome": "rejected"}],
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}},
   {"id": "create_tight", "effect": "mutation", "method": "post",
    "path_segments": ["api", "tight"],
    "variables": [{"name": "note", "type": "string", "data_class": "personal", "max_len": 5}],
    "body_template": {"note": {"$var": "note"}},
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"}],
    "guarantee": {"class": "none"}},
   {"id": "create_range", "effect": "mutation", "method": "post",
    "path_segments": ["api", "range"],
    "variables": [{"name": "level", "type": "integer", "data_class": "personal",
                   "min": 5, "max": 9}],
    "body_template": {"level": {"$var": "level"}},
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"}],
    "guarantee": {"class": "none"}},
   {"id": "create_probed", "effect": "mutation", "method": "post",
    "path_segments": ["api", "probed"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 64}],
    "body_template": {"ref": {"$wire_key": true}, "title": {"$var": "title"}},
    "guarantee": {"class": "probe_reconcile", "body_pointer": "/ref", "probe": "find_record",
                  "settle_delay_seconds": 30, "on_absent": "hold"}},
   {"id": "find_record", "effect": "read", "method": "get", "path_segments": ["api", "records"],
    "query": [{"name": "filter", "value": {"$key_filter": "ref"}}, {"name": "limit", "value": "2"}],
    "matches": {"result_pointer": "/result", "key_pointer": "/ref", "reference_pointer": "/id"}},
   {"id": "ping", "effect": "read", "method": "get", "path_segments": ["api", "ping"]}]
})json";
}

DefinitionCatalogue make_catalogue() {
    std::vector<Pack> packs;
    auto pack = parse_pack(preview_pack_json());
    if (!pack)
        throw std::runtime_error("fixture pack refused at " + pack.error().where);
    packs.push_back(std::move(*pack));
    return DefinitionCatalogue{std::move(packs)};
}

constexpr const char* kId = "11111111-2222-3333-4444-555555555555";
constexpr const char* kSecretTitle = "SECRET-TITLE-VALUE";
constexpr std::int32_t kGeneration = 3;
constexpr std::int32_t kAttempt = 2;

Connection make_connection(AuthScheme auth = AuthScheme::BearerStatic) {
    Connection c;
    c.id = 7;
    c.revision = 4;
    c.spec.slug = "records";
    c.spec.host = "records.example.com";
    c.spec.path_prefix = "/a/b";
    c.spec.auth = auth;
    if (auth == AuthScheme::ApiKeyHeader)
        c.spec.api_key_header = "X-Api-Key";
    c.spec.allowed = {{"preview_api", "create_record"},
                      {"preview_api", "create_tight"},
                      {"preview_api", "create_range"},
                      {"preview_api", "create_probed"},
                      {"preview_api", "ping"}};
    return c;
}

VariableValues default_values(const std::string& definition) {
    if (definition == "create_record")
        return {{"region", "eu"}, {"title", kSecretTitle}, {"count", "7"}, {"flag", "true"}};
    if (definition == "create_tight")
        return {{"note", "abc"}};
    if (definition == "create_range")
        return {{"level", "7"}};
    if (definition == "create_probed")
        return {{"title", "plain-title"}};
    return {};
}

void put_field(std::string& out, std::string_view field) {
    const auto n = static_cast<std::uint32_t>(field.size());
    for (const int shift : {24, 16, 8, 0})
        out.push_back(static_cast<char>(static_cast<std::uint8_t>(n >> shift)));
    out.append(field);
}

/// The stored form of one string variable, written by hand so that a value the definition's
/// bounds refuse can be stored (canonical_variable_bytes would not make it).
std::string manual_string_variable(std::string_view name, std::string_view value) {
    std::string out;
    put_field(out, name);
    put_field(out, "string");
    put_field(out, value);
    return out;
}

struct Fixture {
    DefinitionCatalogue catalogue = make_catalogue();
    Connection connection = make_connection();
    RequestRecord record;

    explicit Fixture(const std::string& definition = "create_record") {
        set_definition(definition, default_values(definition));
    }

    void set_definition(const std::string& definition, const VariableValues& values) {
        const auto* def = catalogue.find("preview_api", definition);
        const auto* pack = catalogue.find_pack("preview_api");
        record = RequestRecord{};
        record.id = kId;
        record.connection_id = 7;
        record.pack = "preview_api";
        record.pack_version = 1;
        record.pack_digest_hex = to_hex(pack->digest());
        record.definition_id = definition;
        record.submitter = "alice";
        record.payload_digest_hex = std::string(64, 'a');
        record.state = RequestState::Dead;
        record.generation = kGeneration;
        record.attempt_no = kAttempt;
        record.variables = *canonical_variable_bytes(*def, values);
    }

    std::expected<ReplayPreview, PreviewRefusal> preview(bool payload_dropped = false) const {
        return build_preview(PreviewInput{record, &connection, catalogue, payload_dropped});
    }
};

bool mentions(const ReplayPreview& p, std::string_view text) {
    if (p.url.find(text) != std::string::npos || p.body.find(text) != std::string::npos ||
        p.content_type.find(text) != std::string::npos || p.method.find(text) != std::string::npos)
        return true;
    return std::ranges::any_of(p.headers, [&](const PreviewHeader& h) {
        return h.name.find(text) != std::string::npos || h.value.find(text) != std::string::npos;
    });
}

std::size_t credential_headers(const ReplayPreview& p) {
    return static_cast<std::size_t>(
        std::ranges::count_if(p.headers, [](const PreviewHeader& h) { return h.credential; }));
}

std::string token_of(const Fixture& f) {
    return preview_token(f.record, f.connection, f.record.generation + 1);
}

} // namespace

TEST_CASE("preview: refusal names are fixed and kCount is not a refusal", "[outbound_replay]") {
    CHECK(preview_refusal_name(Refusal::PayloadExpired) == "payload_expired");
    CHECK(preview_refusal_name(Refusal::ConnectionRemoved) == "connection_removed");
    CHECK(preview_refusal_name(Refusal::ConnectionPaused) == "connection_paused");
    CHECK(preview_refusal_name(Refusal::DefinitionNotAllowed) == "definition_not_allowed");
    CHECK(preview_refusal_name(Refusal::DefinitionNotShipped) == "definition_not_shipped");
    CHECK(preview_refusal_name(Refusal::PackChanged) == "pack_changed");
    CHECK(preview_refusal_name(Refusal::ConnectionInvalid) == "connection_invalid");
    CHECK(preview_refusal_name(Refusal::RenderFault) == "render_fault");
    CHECK(preview_refusal_name(Refusal::PrepareFailed) == "prepare_failed");
    CHECK(preview_refusal_name(Refusal::kCount) == "unknown");
    CHECK(kPreviewTokenDomain == "yuzu-outbound-preview-v1");
}

TEST_CASE("preview: a dead request previews as the next generation's send", "[outbound_replay]") {
    const Fixture f;
    const auto p = f.preview();
    REQUIRE(p.has_value());
    CHECK(p->request_id == kId);
    CHECK(p->state == RequestState::Dead);
    CHECK(p->next_generation == kGeneration + 1);
    CHECK(p->guarantee == GuaranteeClass::ReceiverDedup);
    CHECK(p->method == "POST");
    CHECK(p->url == "https://" + f.connection.host_port() + "/a/b/api/records/eu");
    CHECK(p->content_type == "application/json");
    CHECK(p->body_shown);
    CHECK_FALSE(p->paused);
    CHECK(p->preview_token == preview_token(f.record, f.connection, kGeneration + 1));

    // The wire key is the one the NEXT generation would send, not the one the last send used.
    const auto next_key = derive_wire_key(kId, kGeneration + 1);
    const auto last_key = derive_wire_key(kId, kGeneration);
    REQUIRE(next_key.has_value());
    REQUIRE(last_key.has_value());
    const auto carrier = std::ranges::find_if(
        p->headers, [](const PreviewHeader& h) { return h.name == "Idempotency-Key"; });
    REQUIRE(carrier != p->headers.end());
    CHECK(carrier->value == *next_key);
    CHECK(carrier->value != *last_key);
    CHECK_FALSE(carrier->credential);
}

TEST_CASE("preview: a class C request shows the next generation's key at the declared body "
          "pointer and carries no key header",
          "[outbound_replay]") {
    for (const auto state : {RequestState::Dead, RequestState::NeedsResolution}) {
        Fixture f{"create_probed"};
        f.record.state = state;
        const auto p = f.preview();
        REQUIRE(p.has_value());
        INFO(state_name(state));
        CHECK(p->guarantee == GuaranteeClass::ProbeReconcile);
        CHECK(p->next_generation == kGeneration + 1);
        CHECK(p->method == "POST");
        CHECK(p->url == "https://" + f.connection.host_port() + "/a/b/api/probed");
        CHECK(p->body_shown);
        CHECK(p->masked.empty());

        const auto next_key = derive_wire_key(kId, kGeneration + 1);
        const auto last_key = derive_wire_key(kId, kGeneration);
        REQUIRE(next_key.has_value());
        REQUIRE(last_key.has_value());
        const auto* def = f.catalogue.find("preview_api", "create_probed");
        REQUIRE(def != nullptr);
        REQUIRE(def->guarantee.has_value());
        REQUIRE(std::holds_alternative<ProbeReconcileDecl>(*def->guarantee));
        const auto& declared = std::get<ProbeReconcileDecl>(*def->guarantee).body_pointer;
        CHECK(declared.text == "/ref");

        const auto body = json::parse(p->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        const auto* at = pointer_get(body, declared.ptr);
        REQUIRE(at != nullptr);
        CHECK(*at == json(*next_key));
        CHECK(*at != json(*last_key));
        CHECK(body.at("title") == "plain-title");

        // The key rides in the body alone: no header carries it.
        for (const auto& h : p->headers) {
            CHECK(h.name != "Idempotency-Key");
            CHECK(h.value.find(*next_key) == std::string::npos);
        }
    }
}

TEST_CASE("preview: a needs_resolution request previews the same way", "[outbound_replay]") {
    Fixture f;
    f.record.state = RequestState::NeedsResolution;
    const auto p = f.preview();
    REQUIRE(p.has_value());
    CHECK(p->state == RequestState::NeedsResolution);
    CHECK(p->next_generation == kGeneration + 1);
}

TEST_CASE("preview: a read without a body shows no body and no personal value",
          "[outbound_replay]") {
    Fixture f{"ping"};
    const auto p = f.preview();
    REQUIRE(p.has_value());
    CHECK(p->method == "GET");
    CHECK(p->url == "https://" + f.connection.host_port() + "/a/b/api/ping");
    CHECK(p->guarantee == GuaranteeClass::None);
    CHECK(p->body.empty());
    CHECK(p->content_type.empty());
    CHECK(p->body_shown);
    CHECK(p->masked.empty());
}

TEST_CASE("preview: each refusal, in the order the sender would give them", "[outbound_replay]") {
    SECTION("the payload is gone, however the caller says so, and it comes first") {
        Fixture f;
        f.record.variables.reset();
        const auto absent = f.preview();
        REQUIRE_FALSE(absent.has_value());
        CHECK(absent.error() == Refusal::PayloadExpired);

        Fixture g;
        const auto flagged = build_preview(PreviewInput{g.record, nullptr, g.catalogue, true});
        REQUIRE_FALSE(flagged.has_value());
        CHECK(flagged.error() == Refusal::PayloadExpired);
    }
    SECTION("the connection was removed") {
        const Fixture f;
        const auto p = build_preview(PreviewInput{f.record, nullptr, f.catalogue, false});
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error() == Refusal::ConnectionRemoved);
    }
    SECTION("a definition the connection does not allow beats every later refusal") {
        Fixture f;
        f.connection.spec.allowed = {{"preview_api", "ping"}};
        f.record.definition_id = "no_such_definition";
        f.record.pack_digest_hex = std::string(64, '0');
        f.connection.spec.port = 0;
        const auto p = f.preview();
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error() == Refusal::DefinitionNotAllowed);
    }
    SECTION("an allowed definition that is not shipped beats a changed pack") {
        Fixture f;
        f.record.definition_id = "no_such_definition";
        f.connection.spec.allowed.push_back({"preview_api", "no_such_definition"});
        f.record.pack_digest_hex = std::string(64, '0');
        const auto p = f.preview();
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error() == Refusal::DefinitionNotShipped);
    }
    SECTION("a pack that is not shipped") {
        Fixture f;
        f.record.pack = "gone_api";
        f.connection.spec.allowed.push_back({"gone_api", "create_record"});
        f.record.definition_id = "create_record";
        const auto p = f.preview();
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error() == Refusal::DefinitionNotShipped);
    }
    SECTION("a changed pack beats an invalid connection") {
        Fixture f;
        f.record.pack_digest_hex = std::string(64, '0');
        f.connection.spec.port = 0;
        const auto p = f.preview();
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error() == Refusal::PackChanged);
    }
    SECTION("an invalid connection beats unreadable variables") {
        Fixture f;
        f.connection.spec.port = 0;
        f.record.variables = "not canonical variables";
        const auto p = f.preview();
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error() == Refusal::ConnectionInvalid);
    }
    SECTION("variables that do not decode") {
        Fixture f;
        f.record.variables = "not canonical variables";
        const auto p = f.preview();
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error() == Refusal::RenderFault);
    }
    SECTION("a stored value the definition's bounds refuse is refused, not masked away") {
        Fixture f{"create_tight"};
        f.record.variables = manual_string_variable("note", "toolong");
        const auto p = f.preview();
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error() == Refusal::RenderFault);
    }
    SECTION("a missing variable") {
        Fixture f;
        f.record.variables = std::string{};
        const auto p = f.preview();
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error() == Refusal::RenderFault);
    }
    SECTION("a generation that cannot be raised") {
        Fixture f;
        f.record.generation = std::numeric_limits<std::int32_t>::max();
        const auto p = f.preview();
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error() == Refusal::RenderFault);
    }
}

TEST_CASE("preview: a stored client chain that the write policy refuses is not a refusal, and "
          "another broken field still is",
          "[outbound_replay]") {
    // A self-signed certificate that is not an authority, twice: canonical form, but the second
    // certificate did not issue the first, which the policy of a write refuses.
    constexpr const char* kCertificate = R"pem(-----BEGIN CERTIFICATE-----
MIIBizCCATCgAwIBAgIUE16I1KMNOlZs7a9ubr3jzdBGcxkwCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQbGVhZi5leGFtcGxlLmNvbTAgFw0yNjEyMzAxNjMzMDhaGA8y
MTI2MTIwNjE2MzMwOFowGzEZMBcGA1UEAwwQbGVhZi5leGFtcGxlLmNvbTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABFGUXhuUtS3KYsn8Hct6mc2T6EUCMOltUuWG
LF0kyo+Z4Tuv2Pn1Ns3b50LRYnEieFTaI0TUbhdB3QDzLT+m0YyjUDBOMB0GA1Ud
DgQWBBRzl/HO7HKcmzPhRTDqNfmvPaOq+TAfBgNVHSMEGDAWgBRzl/HO7HKcmzPh
RTDqNfmvPaOq+TAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAMCA0kAMEYCIQC9Jr7g
ZhtPREiJaFeJWN0f8jZyC1gKz0E3bsT08P2e3AIhALU8c1qr5cH6p57O6LRuvC/1
baC+7wbqc0volgEPcmoC
-----END CERTIFICATE-----
)pem";
    const auto one = canonical_client_chain(kCertificate);
    REQUIRE(one.has_value());
    TlsSettings tls;
    tls.client_cert_pem = *one + *one;
    tls.client_key = "vendor-a";
    REQUIRE(validate_tls(tls) == TlsFault::ClientChainOrder);
    REQUIRE_FALSE(validate_stored_tls(tls).has_value());

    Fixture f;
    f.connection.spec.tls = tls;
    const auto p = f.preview();
    CHECK(p.has_value());

    f.connection.spec.port = 0;
    const auto broken = f.preview();
    REQUIRE_FALSE(broken.has_value());
    CHECK(broken.error() == Refusal::ConnectionInvalid);
}

TEST_CASE("preview: a paused connection is shown, not refused", "[outbound_replay]") {
    Fixture f;
    const auto unpaused = f.preview();
    REQUIRE(unpaused.has_value());
    const std::string unpaused_token = unpaused->preview_token;
    f.connection.paused = true;
    const auto p = f.preview();
    REQUIRE(p.has_value());
    CHECK(p->paused);
    CHECK(p->preview_token == unpaused_token);
}

TEST_CASE("preview: the credential header is listed by name and never has a value",
          "[outbound_replay]") {
    SECTION("a bearer credential travels in Authorization") {
        const Fixture f;
        const auto p = f.preview();
        REQUIRE(p.has_value());
        REQUIRE_FALSE(p->headers.empty());
        CHECK(credential_headers(*p) == 1);
        CHECK(p->headers.back().name == "Authorization");
        CHECK(p->headers.back().value == "[credential]");
        CHECK(p->headers.back().credential);
    }
    SECTION("a key header travels in the connection's own header") {
        Fixture f;
        f.connection = make_connection(AuthScheme::ApiKeyHeader);
        const auto p = f.preview();
        REQUIRE(p.has_value());
        CHECK(credential_headers(*p) == 1);
        CHECK(p->headers.back().name == "X-Api-Key");
        CHECK(p->headers.back().value == "[credential]");
    }
    SECTION("a connection with no credential lists none") {
        Fixture f;
        f.connection = make_connection(AuthScheme::None);
        const auto p = f.preview();
        REQUIRE(p.has_value());
        CHECK(credential_headers(*p) == 0);
        CHECK_FALSE(mentions(*p, "[credential]"));
        CHECK_FALSE(mentions(*p, "Authorization"));
    }
    SECTION("only the credential header is marked") {
        const Fixture f;
        const auto p = f.preview();
        REQUIRE(p.has_value());
        for (std::size_t i = 0; i + 1 < p->headers.size(); ++i)
            CHECK_FALSE(p->headers[i].credential);
    }
}

TEST_CASE("preview: personal values are masked by their type", "[outbound_replay]") {
    const Fixture f;
    const auto p = f.preview();
    REQUIRE(p.has_value());

    // A string, an integer and a boolean, each replaced; the operational value stays.
    CHECK(p->body == R"({"count":0,"flag":false,"title":"[personal]"})");
    const auto note =
        std::ranges::find_if(p->headers, [](const PreviewHeader& h) { return h.name == "X-Note"; });
    REQUIRE(note != p->headers.end());
    CHECK(note->value == "n-[personal]");
    CHECK(p->url.ends_with("/api/records/eu"));
    CHECK(p->masked == std::vector<std::string>{"title", "count", "flag"});
    CHECK(p->body_shown);

    // None of the stored personal values reaches any field of the preview.
    CHECK_FALSE(mentions(*p, kSecretTitle));
    CHECK_FALSE(mentions(*p, "\"count\":7"));
    CHECK_FALSE(mentions(*p, "true"));
}

TEST_CASE("preview: a stand-in the variable's bound refuses hides the body and the path",
          "[outbound_replay]") {
    SECTION("a string bound under the stand-in's length") {
        Fixture f{"create_tight"};
        const auto p = f.preview();
        REQUIRE(p.has_value());
        CHECK_FALSE(p->body_shown);
        CHECK(p->body.empty());
        CHECK(p->content_type.empty());
        CHECK(p->method == "POST");
        CHECK(p->url == "https://" + f.connection.host_port());
        CHECK(p->masked == std::vector<std::string>{"note"});
        CHECK(p->next_generation == kGeneration + 1);
        CHECK_FALSE(p->preview_token.empty());
        CHECK_FALSE(mentions(*p, "abc"));
        CHECK_FALSE(mentions(*p, "/api/tight"));
        // The credential row comes from the connection alone, so it is still listed.
        REQUIRE(p->headers.size() == 1);
        CHECK(p->headers.front().credential);
    }
    SECTION("an integer range that excludes the stand-in") {
        Fixture f{"create_range"};
        const auto p = f.preview();
        REQUIRE(p.has_value());
        CHECK_FALSE(p->body_shown);
        CHECK(p->body.empty());
        CHECK(p->url == "https://" + f.connection.host_port());
        CHECK(p->masked == std::vector<std::string>{"level"});
        CHECK_FALSE(mentions(*p, "7"));
    }
}

TEST_CASE("preview token: 32 lower-case hex characters, fixed by its inputs", "[outbound_replay]") {
    const Fixture f;
    const std::string token = token_of(f);
    REQUIRE(token.size() == 32);
    CHECK(std::ranges::all_of(
        token, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }));
    CHECK(token == token_of(f));
}

TEST_CASE("preview token: changes with each input it names", "[outbound_replay]") {
    const Fixture base;
    const std::string token = token_of(base);

    SECTION("the connection's revision") {
        Fixture f;
        f.connection.revision += 1;
        CHECK(token_of(f) != token);
    }
    SECTION("the connection's id") {
        Fixture f;
        f.connection.id += 1;
        CHECK(token_of(f) != token);
    }
    SECTION("the pack digest") {
        Fixture f;
        f.record.pack_digest_hex = std::string(64, '0');
        CHECK(token_of(f) != token);
    }
    SECTION("the payload digest") {
        Fixture f;
        f.record.payload_digest_hex = std::string(64, 'b');
        CHECK(token_of(f) != token);
    }
    SECTION("the generation the next send would carry") {
        const Fixture f;
        CHECK(preview_token(f.record, f.connection, kGeneration + 2) != token);
    }
    SECTION("the attempt number") {
        Fixture f;
        f.record.attempt_no += 1;
        CHECK(token_of(f) != token);
    }
    SECTION("the request id") {
        Fixture f;
        f.record.id = "11111111-2222-3333-4444-555555555556";
        CHECK(token_of(f) != token);
    }
    SECTION("a boundary moved between two fields") {
        Fixture f;
        f.record.id = "ab";
        f.record.payload_digest_hex = "c";
        Fixture g;
        g.record.id = "a";
        g.record.payload_digest_hex = "bc";
        CHECK(token_of(f) != token_of(g));
    }
}

TEST_CASE("preview token: ignores everything it does not name", "[outbound_replay]") {
    const Fixture base;
    const std::string token = token_of(base);

    Fixture f;
    f.record.state = RequestState::NeedsResolution;
    f.record.submitter = "bob";
    f.record.variables = manual_string_variable("note", "other");
    f.record.updated_at_ms = 12345;
    f.record.outcome_reason = "rejected_by_vendor";
    f.record.generation = kGeneration; // the token takes the next generation as its own argument
    f.connection.paused = true;
    f.connection.spec.host = "other.example.com";
    f.connection.updated_at = 99;
    CHECK(token_of(f) == token);
}

TEST_CASE("preview token: the preview carries the token for the connection and row it read",
          "[outbound_replay]") {
    Fixture f;
    f.connection.revision = 11;
    const auto p = f.preview();
    REQUIRE(p.has_value());
    CHECK(p->preview_token == preview_token(f.record, f.connection, kGeneration + 1));
    f.connection.revision = 12;
    const auto later = f.preview();
    REQUIRE(later.has_value());
    CHECK(later->preview_token != p->preview_token);
}
