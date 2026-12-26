#include "outbound_submit_ticket.hpp"

#include <array>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

#include "outbound_submit_common.hpp"

namespace yuzu::server::outbound {
namespace {

using Json = nlohmann::json;

constexpr std::array<std::string_view, 8> kArgumentKeys = {
    "connection_id", "pack",         "definition_id", "variables",
    "caller_key",    "ordering_key", "ttl_seconds",   "approval_id"};

[[nodiscard]] bool known_key(std::string_view key) {
    for (const auto k : kArgumentKeys)
        if (k == key)
            return true;
    return false;
}

[[nodiscard]] std::unexpected<ArgumentFault> fault(std::string_view reason,
                                                   std::string_view message) {
    return std::unexpected(ArgumentFault{reason, message});
}

/// `s` for display: control bytes and bytes outside ASCII become '_', so the text is one line of
/// valid UTF-8 whatever was typed; cut at `clip` bytes with "..." appended.
[[nodiscard]] std::string fold_for_subject(std::string_view s, std::size_t clip) {
    std::string out;
    const bool cut = s.size() > clip;
    const std::size_t n = cut ? clip : s.size();
    out.reserve(n + 3);
    for (std::size_t i = 0; i < n; ++i) {
        const auto c = static_cast<unsigned char>(s[i]);
        out += (c < 0x20 || c >= 0x7f) ? '_' : static_cast<char>(c);
    }
    if (cut)
        out += "...";
    return out;
}

[[nodiscard]] GateRefusal refusal_for(RequestError error) {
    const SubmitRefusal r = submit_refusal_of(error);
    GateRefusal g;
    g.code = r.caller_fault ? GateCode::InvalidParams : GateCode::Internal;
    g.reason = std::string{r.reason};
    g.message = std::string{r.message};
    g.remediation = std::string{r.remediation};
    g.retry_after_ms = r.retry_after_seconds > 0 ? retry_after_ms_of(r.retry_after_seconds) : -1;
    g.caller_fault = r.caller_fault;
    return g;
}

[[nodiscard]] GateRefusal refusal_for(const ArgumentFault& f) {
    GateRefusal g;
    g.code = GateCode::InvalidParams;
    g.reason = std::string{f.reason};
    g.message = std::string{f.message};
    g.remediation = "correct the arguments to match this tool's input schema and call again; no "
                    "approval was created or consumed";
    g.caller_fault = true;
    return g;
}

} // namespace

std::expected<SubmitArguments, ArgumentFault> parse_submit_arguments(const Json& arguments) {
    if (!arguments.is_object())
        return fault("bad_arguments", "the arguments must be an object");
    for (const auto& [key, value] : arguments.items()) {
        (void)value;
        if (!known_key(key))
            return fault("bad_arguments", "an argument is not one this tool takes");
    }

    SubmitArguments out;

    const auto cid = arguments.find("connection_id");
    if (cid == arguments.end() || !cid->is_number_integer())
        return fault("bad_arguments", "connection_id must be a positive integer");
    if (cid->is_number_unsigned()) {
        const auto v = cid->get<std::uint64_t>();
        if (v < 1 || v > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
            return fault("bad_arguments", "connection_id must be a positive integer");
        out.connection_id = static_cast<std::int64_t>(v);
    } else {
        const auto v = cid->get<std::int64_t>();
        if (v < 1)
            return fault("bad_arguments", "connection_id must be a positive integer");
        out.connection_id = v;
    }

    for (const char* name : {"pack", "definition_id"}) {
        const auto it = arguments.find(name);
        if (it == arguments.end() || !it->is_string())
            return fault("bad_arguments", "pack and definition_id must be strings");
        const auto& text = it->get_ref<const std::string&>();
        if (text.empty() || text.size() > kMcpMaxIdBytes)
            return fault("bad_arguments", "pack and definition_id must be 1 to 128 bytes");
        (std::string_view{name} == "pack" ? out.pack : out.definition_id) = text;
    }

    const auto vars = arguments.find("variables");
    if (vars == arguments.end() || !vars->is_object())
        return fault("bad_variables", "variables must be an object of strings");
    if (vars->size() > kMcpMaxVariables)
        return fault("bad_variables", "more variables than a request may carry");
    for (const auto& [name, value] : vars->items()) {
        if (name.empty() || name.size() > kMcpMaxIdBytes)
            return fault("bad_variables", "a variable name must be 1 to 128 bytes");
        if (!value.is_string())
            return fault("bad_variables", "every variable value must be a string");
        const auto& text = value.get_ref<const std::string&>();
        if (text.size() > kMcpMaxVariableValueBytes)
            return fault("bad_variables", "a variable value is over 4096 bytes");
        out.variables.emplace(name, text);
    }

    const auto key = arguments.find("caller_key");
    if (key == arguments.end() || !key->is_string())
        return fault("bad_caller_key", "caller_key is required and must be a string");
    out.caller_key = key->get<std::string>();
    if (!valid_caller_key(out.caller_key))
        return fault("bad_caller_key",
                     "caller_key must be 1 to 128 characters of letters, digits and . _ : -");

    const auto ordering = arguments.find("ordering_key");
    if (ordering != arguments.end()) {
        if (!ordering->is_string())
            return fault("bad_ordering_key", "ordering_key must be a string");
        out.ordering_key = ordering->get<std::string>();
        if (!valid_ordering_key(*out.ordering_key))
            return fault("bad_ordering_key",
                         "ordering_key must be 1 to 128 characters of letters, digits and . _ : -");
    }

    const auto ttl = arguments.find("ttl_seconds");
    if (ttl != arguments.end()) {
        if (!ttl->is_number_integer())
            return fault("bad_ttl", "ttl_seconds must be an integer");
        std::int64_t seconds = 0;
        if (ttl->is_number_unsigned()) {
            const auto wide = ttl->get<std::uint64_t>();
            seconds = wide > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())
                          ? std::numeric_limits<std::int64_t>::max()
                          : static_cast<std::int64_t>(wide);
        } else {
            seconds = ttl->get<std::int64_t>();
        }
        if (seconds < 1)
            return fault("bad_ttl", "ttl_seconds must be at least 1");
        if (seconds > kMcpMaxTtl.count())
            return fault("bad_ttl", "ttl_seconds is above the 24 hour maximum");
        out.ttl = std::chrono::seconds{seconds};
    }

    const auto approval = arguments.find("approval_id");
    if (approval != arguments.end()) {
        if (!approval->is_string() || approval->get_ref<const std::string&>().size() > 128)
            return fault("bad_arguments", "approval_id must be a string of at most 128 bytes");
        out.approval_id = approval->get<std::string>();
    }
    return out;
}

std::chrono::seconds requested_ttl(const SubmitArguments& args) noexcept {
    return args.ttl.value_or(kMcpMaxTtl);
}

std::optional<std::chrono::seconds> remaining_ttl(std::chrono::seconds requested,
                                                  std::chrono::seconds ticket_age) noexcept {
    const auto age = ticket_age < std::chrono::seconds{0} ? std::chrono::seconds{0} : ticket_age;
    const auto left = requested - age;
    if (left < std::chrono::seconds{1})
        return std::nullopt;
    return left;
}

SubmitRequest make_submit_request(const SubmitArguments& args, std::string_view principal,
                                  std::string_view correlation_id, std::string_view token_id,
                                  std::chrono::seconds ttl) {
    SubmitRequest request;
    request.submitter = std::string{principal};
    request.audit_principal = std::string{principal};
    request.correlation_id = std::string{correlation_id};
    request.connection_id = args.connection_id;
    request.pack = args.pack;
    request.definition_id = args.definition_id;
    request.variables = args.variables;
    request.caller_key = args.caller_key;
    request.ordering_key = args.ordering_key;
    request.ttl = ttl;
    request.surface = SubmitSurface::Mcp;
    if (!token_id.empty())
        request.token_id = std::string{token_id.substr(0, kMaxTokenIdBytes)};
    request.approval_id = args.approval_id;
    return request;
}

std::optional<std::string> build_ticket_subject(const SubmitArguments& args,
                                                const Sha256Digest& payload_digest) {
    const std::string payload_hex = to_hex(payload_digest);
    const std::string ttl_text = std::to_string(requested_ttl(args).count());
    // The payload digest already covers an ordering key; it is also bound here, so the binding does
    // not depend on the digest the caller passed in. Without a key the fields are the same as ever.
    std::vector<std::string_view> binding_fields{kSubjectHeader, payload_hex,
                                                 std::string_view{args.caller_key}, ttl_text};
    if (args.ordering_key) {
        binding_fields.emplace_back("ordering_key");
        binding_fields.emplace_back(*args.ordering_key);
    }
    const auto binding = digest_fields(binding_fields);
    if (!binding)
        return std::nullopt;

    std::string out;
    out += kSubjectHeader;
    out += "\nconnection_id: " + std::to_string(args.connection_id);
    out += "\npack: " + fold_for_subject(args.pack, kSubjectNameClip);
    out += "\ndefinition_id: " + fold_for_subject(args.definition_id, kSubjectNameClip);
    out += "\nttl_seconds: " + ttl_text + " (counted from the creation of this approval)";
    out += "\ncaller_key: present";
    if (args.ordering_key)
        out += "\nordering_key: present";
    out += "\nvariables: " + std::to_string(args.variables.size());
    for (const auto& [name, value] : args.variables)
        out += "\n  " + fold_for_subject(name, kSubjectNameClip) + ": " +
               std::to_string(value.size()) + " bytes";
    out += "\npayload_digest: " + payload_hex;
    out += "\nbinding: " + to_hex(*binding);
    return out;
}

std::optional<std::string> build_operator_ticket_subject(std::string_view tool_name,
                                                         const Json& arguments) {
    if (!arguments.is_object())
        return std::nullopt;
    // A field of the wrong type is bound by its JSON text and shown as "invalid"; the handler
    // refuses such a call after the ticket, as it does for any other malformed argument.
    const auto text_of = [&](const char* key) -> std::optional<std::string> {
        const auto it = arguments.find(key);
        if (it == arguments.end())
            return std::nullopt;
        return it->is_string() ? it->get<std::string>() : it->dump();
    };
    const auto string_typed = [&](const char* key) {
        const auto it = arguments.find(key);
        return it != arguments.end() && it->is_string();
    };
    const auto id = text_of("id");
    const auto action = text_of("action");
    const auto attempt = text_of("expected_attempt_no");
    const auto confirm = text_of("confirm_duplicate_risk");
    const auto note = text_of("note");
    const auto ref = text_of("external_ref");
    const auto token = text_of("preview_token");

    // Each optional field enters the digest as a presence flag and its exact bytes.
    const auto flag = [](const std::optional<std::string>& v) {
        return std::string_view{v ? "1" : "0"};
    };
    const auto bytes = [](const std::optional<std::string>& v) {
        return v ? std::string_view{*v} : std::string_view{};
    };
    std::vector<std::string_view> binding_fields{kOperatorSubjectHeader,
                                                 tool_name,
                                                 flag(id),
                                                 bytes(id),
                                                 flag(action),
                                                 bytes(action),
                                                 flag(attempt),
                                                 bytes(attempt),
                                                 flag(confirm),
                                                 bytes(confirm),
                                                 flag(note),
                                                 bytes(note),
                                                 flag(ref),
                                                 bytes(ref)};
    // A call with no preview token adds no token field to the binding and no `preview_token` line
    // to the subject.
    if (token) {
        binding_fields.emplace_back("preview_token");
        binding_fields.emplace_back(*token);
    }
    const auto binding = digest_fields(binding_fields);
    if (!binding)
        return std::nullopt;

    const auto shown = [&](const std::optional<std::string>& v, const char* key) {
        if (!v)
            return std::string{"absent"};
        return string_typed(key) ? fold_for_subject(*v, kSubjectNameClip) : std::string{"invalid"};
    };
    const auto length_of = [&](const std::optional<std::string>& v, const char* key) {
        if (!v)
            return std::string{"absent"};
        if (!string_typed(key))
            return std::string{"invalid"};
        return "present, " + std::to_string(v->size()) + " bytes";
    };

    std::string out;
    out += kOperatorSubjectHeader;
    out += "\ntool: " + std::string{tool_name};
    out += "\nid: " + shown(id, "id");
    out += "\naction: " + (tool_name == "cancel_outbound_request"    ? std::string{"cancel"}
                           : tool_name == "replay_outbound_request"  ? std::string{"replay"}
                           : tool_name == "preview_outbound_request" ? std::string{"preview"}
                                                                     : shown(action, "action"));
    out += "\nexpected_attempt_no: " + (attempt ? fold_for_subject(*attempt, 16) : "absent");
    out += "\nconfirm_duplicate_risk: " + (confirm ? fold_for_subject(*confirm, 8) : "absent");
    out += "\nnote: " + length_of(note, "note");
    out += "\nexternal_ref: " + length_of(ref, "external_ref");
    if (token)
        out += std::string{"\npreview_token: "} +
               (string_typed("preview_token") ? "present" : "invalid");
    out += "\nbinding: " + to_hex(*binding);
    return out;
}

GateResult evaluate_submit_gate(const Json& arguments, std::string_view principal,
                                const OutboundRequestPorts& ports) noexcept {
    try {
        if (!ports.dry_run) {
            GateRefusal g;
            g.code = GateCode::Internal;
            g.reason = "not_wired";
            g.message = "service unavailable";
            g.caller_fault = false;
            return g;
        }
        // 1. A federated principal cannot submit, so it is refused before anything is read.
        if (is_federated_principal(principal)) {
            GateRefusal g;
            g.code = GateCode::PermissionDenied;
            g.reason = std::string{kFederatedReason};
            g.message = std::string{kFederatedMessage};
            g.remediation = std::string{kFederatedRemediation};
            g.caller_fault = true;
            return g;
        }
        // 2. The arguments.
        const auto args = parse_submit_arguments(arguments);
        if (!args)
            return refusal_for(args.error());

        // 3. The enqueue service's dry run: every refusal a submit makes before it writes.
        const SubmitRequest request = make_submit_request(*args, principal, std::string_view{},
                                                          std::string_view{}, requested_ttl(*args));
        const auto dry = ports.dry_run(request);
        if (!dry)
            return refusal_for(dry.error());

        // 4. The same key and payload as a stored request: that request is the answer.
        if (dry->existing)
            return GateExisting{dry->existing->request_id, dry->existing->state};

        // 5. The ticket's subject.
        auto subject = build_ticket_subject(*args, dry->payload_digest);
        if (!subject) {
            GateRefusal g;
            g.code = GateCode::Internal;
            g.reason = "digest_unavailable";
            g.message = "the approval subject could not be computed";
            g.remediation = "retry shortly; no approval was created or consumed";
            g.retry_after_ms = retry_after_ms_of(kStoreUnavailableRetrySeconds);
            g.caller_fault = false;
            return g;
        }
        return GateProceed{std::move(*subject)};
    } catch (...) {
        GateRefusal g;
        g.code = GateCode::Internal;
        g.reason = "internal";
        g.message = "the submit could not be checked";
        g.remediation = "retry shortly; no approval was created or consumed";
        g.retry_after_ms = retry_after_ms_of(kStoreUnavailableRetrySeconds);
        g.caller_fault = false;
        return g;
    }
}

} // namespace yuzu::server::outbound
