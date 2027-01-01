#include "outbound_replay_preview.hpp"

#include <limits>
#include <optional>
#include <utility>

#include "outbound_pack.hpp"
#include "outbound_prepare.hpp"
#include "outbound_render.hpp"
#include "outbound_request_definition.hpp"

namespace yuzu::server::outbound {

namespace {

// What a personal variable is shown as. Each is a value of its own type: it is run through the same
// bound checks as the stored value, so a variable whose bounds refuse it makes the display render
// fail (see the file comment in the header).
constexpr std::string_view kStandInString = "[personal]";
constexpr std::string_view kStandInInteger = "0";
constexpr std::string_view kStandInBoolean = "false";

constexpr std::string_view kCredentialPlaceholder = "[credential]";

[[nodiscard]] std::string_view stand_in(VariableType type) noexcept {
    switch (type) {
    case VariableType::Integer:
        return kStandInInteger;
    case VariableType::Boolean:
        return kStandInBoolean;
    case VariableType::String:
    case VariableType::kCount:
        break;
    }
    return kStandInString;
}

/// The name of the header that would carry the credential, or empty for a connection with no
/// credential. Mirrors outbound_credential_injection.hpp: Authorization for every scheme but
/// ApiKeyHeader, which uses the connection's own header name.
[[nodiscard]] std::string credential_header_name(const ConnectionSpec& spec) {
    switch (spec.auth) {
    case AuthScheme::Basic:
    case AuthScheme::BearerStatic:
    case AuthScheme::OAuth2ClientCredentials:
        return "Authorization";
    case AuthScheme::ApiKeyHeader:
        return spec.api_key_header;
    case AuthScheme::None:
    case AuthScheme::kCount:
        break;
    }
    return {};
}

/// Does the stored request render and prepare the way the sender would? Only the verdict and the
/// method leave this function: the rendered bytes hold the personal values and are dropped here.
[[nodiscard]] std::expected<std::string, PreviewRefusal>
prove_renders(const RequestDefinition& definition, const Connection& connection,
              const RenderInput& input) {
    auto rendered = render(definition, input);
    if (!rendered)
        return std::unexpected(PreviewRefusal::RenderFault);
    auto made = to_prepared_request(std::move(*rendered), "https", connection.host_port(),
                                    connection.destination_policy());
    if (!made)
        return std::unexpected(PreviewRefusal::PrepareFailed);
    return std::move(made->request.method);
}

} // namespace

std::string preview_token(const RequestRecord& record, const Connection& connection,
                          std::int32_t next_generation) {
    const std::string attempt = std::to_string(record.attempt_no);
    const std::string generation = std::to_string(next_generation);
    const std::string connection_id = std::to_string(connection.id);
    const std::string revision = std::to_string(connection.revision);
    const auto digest =
        digest_fields({kPreviewTokenDomain, record.id, attempt, generation,
                       record.payload_digest_hex, record.pack_digest_hex, connection_id, revision});
    if (!digest)
        return {};
    return to_hex(*digest).substr(0, kPreviewTokenBytes);
}

std::expected<ReplayPreview, PreviewRefusal> build_preview(const PreviewInput& in) {
    const RequestRecord& rec = in.record;
    using Refusal = PreviewRefusal;

    // The sender's steps, in its order, except the payload check, which the sender has no step for:
    // it comes first because without variables nothing else can be shown.
    if (in.payload_dropped || !rec.variables.has_value())
        return std::unexpected(Refusal::PayloadExpired);
    if (in.connection == nullptr)
        return std::unexpected(Refusal::ConnectionRemoved);
    const Connection& snapshot = *in.connection;
    // A paused connection is not a refusal: the request would wait. It is reported on the preview.
    if (!snapshot.allows(rec.pack, rec.definition_id))
        return std::unexpected(Refusal::DefinitionNotAllowed);
    const RequestDefinition* definition = in.catalogue.find(rec.pack, rec.definition_id);
    const Pack* pack = in.catalogue.find_pack(rec.pack);
    if (definition == nullptr || pack == nullptr)
        return std::unexpected(Refusal::DefinitionNotShipped);
    if (to_hex(pack->digest()) != rec.pack_digest_hex)
        return std::unexpected(Refusal::PackChanged);

    // Only this request's definition is kept in the list checked, as the sender does, and a client
    // chain is read by its form, as the sender does.
    ConnectionSpec checked = snapshot.spec;
    checked.allowed = {DefinitionRef{rec.pack, rec.definition_id}};
    if (validate_stored_connection(checked, in.catalogue))
        return std::unexpected(Refusal::ConnectionInvalid);

    const auto values = decode_canonical_variables(*rec.variables);
    if (!values)
        return std::unexpected(Refusal::RenderFault);
    // The next send carries the next generation, so its wire key differs from the last one's. The
    // sender has no step for a generation that cannot be raised and answers a failed wire key
    // digest as an internal error; the preview has no name for either and refuses both as a render
    // fault.
    if (rec.generation == std::numeric_limits<std::int32_t>::max())
        return std::unexpected(Refusal::RenderFault);
    const std::int32_t next_generation = rec.generation + 1;
    const auto wire_key = derive_wire_key(rec.id, next_generation);
    if (!wire_key)
        return std::unexpected(Refusal::RenderFault);

    const AuthInjection auth{snapshot.spec.auth, snapshot.spec.api_key_header};
    const RenderInput proof_input{snapshot.spec.path_prefix, auth, *values, *wire_key, rec.id};
    auto proven = prove_renders(*definition, snapshot, proof_input);
    if (!proven)
        return std::unexpected(proven.error());

    ReplayPreview out;
    out.request_id = rec.id;
    out.state = rec.state;
    out.next_generation = next_generation;
    out.guarantee =
        definition->guarantee ? guarantee_class(*definition->guarantee) : GuaranteeClass::None;
    out.method = std::move(*proven);
    out.paused = snapshot.paused;
    out.preview_token = preview_token(rec, snapshot, next_generation);
    if (out.preview_token.empty())
        return std::unexpected(Refusal::RenderFault);

    // The request that is shown: every personal variable replaced by a stand-in of its type.
    VariableValues shown = *values;
    for (const VariableSpec& spec : definition->variables) {
        if (spec.data_class != DataClass::Personal)
            continue;
        const auto it = shown.find(spec.name);
        if (it == shown.end())
            continue;
        it->second = std::string{stand_in(spec.type)};
        out.masked.push_back(spec.name);
    }

    out.url = "https://" + snapshot.host_port();
    const RenderInput shown_input{snapshot.spec.path_prefix, auth, shown, *wire_key, rec.id};
    if (auto rendered = render(*definition, shown_input)) {
        if (auto made = to_prepared_request(std::move(*rendered), "https", snapshot.host_port(),
                                            snapshot.destination_policy())) {
            PreparedRequest& request = made->request;
            out.url = std::move(request.url);
            out.content_type = std::move(request.content_type);
            out.body = std::move(request.body);
            out.headers.reserve(request.headers.size() + 1);
            for (auto& [header_name, header_value] : request.headers)
                out.headers.push_back(
                    PreviewHeader{std::move(header_name), std::move(header_value), false});
        } else {
            out.body_shown = false;
        }
    } else {
        // The stand-in was refused by the variable's own bounds. Nothing but the method and the
        // host is shown: the path, the headers and the body all come from this render.
        out.body_shown = false;
    }

    // The credential is listed by name, from the connection alone; its value is never read.
    if (std::string header = credential_header_name(snapshot.spec); !header.empty())
        out.headers.push_back(
            PreviewHeader{std::move(header), std::string{kCredentialPlaceholder}, true});
    return out;
}

} // namespace yuzu::server::outbound
