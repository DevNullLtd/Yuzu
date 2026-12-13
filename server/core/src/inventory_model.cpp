#include "inventory_model.hpp"

#include "list_keyset.hpp"       // keyset::b64url_encode / b64url_decode / kCursorMaxBytes
#include "mcp_jsonrpc.hpp"      // mcp::json_exceeds_depth / kMcpMaxJsonDepth: the shared depth guard
#include "model_param_helpers.hpp" // length_prefixed / fnv1a_hex16 / valid_text (cursor codec)
#include "query_int_parse.hpp"

#include <yuzu/server/auth.hpp> // auth::agent_id_is_audit_safe / is_audit_safe_bytes

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
#include <format>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::server::inventory_read {

namespace {

using ordered_json = nlohmann::ordered_json;

// An optional string argument: absent is "", present must be a JSON string.
[[nodiscard]] std::optional<ParseError> read_optional_string(const nlohmann::json& obj,
                                                             const char* key, std::string& out) {
    if (!obj.contains(key))
        return std::nullopt;
    const auto& v = obj[key];
    if (!v.is_string())
        return ParseError{key, std::string(key) + " must be a string"};
    out = v.get<std::string>();
    return std::nullopt;
}

[[nodiscard]] std::optional<ParseError> read_page_limit(const nlohmann::json& obj, int max_limit,
                                                        int& limit) {
    if (const auto err = read_json_page_limit(obj, "limit", kDefaultLimit, max_limit, limit))
        return ParseError{"limit", *err};
    return std::nullopt;
}

// The optional `cursor`: absent is the first page, present must be a string this server issued for
// the SAME filters (`fp`). The ids inside it were validated by `decode_cursor`.
[[nodiscard]] std::optional<ParseError> read_cursor(const nlohmann::json& obj, std::string_view fp,
                                                    std::optional<InventoryRowKey>& after) {
    if (!obj.contains("cursor"))
        return std::nullopt;
    const auto& v = obj["cursor"];
    if (!v.is_string())
        return ParseError{"cursor", "cursor must be a string"};
    const auto key = decode_cursor(v.get_ref<const std::string&>(), fp);
    if (!key)
        return ParseError{"cursor", std::string(cursor_error_message(key.error()))};
    after = *key;
    return std::nullopt;
}

[[nodiscard]] std::optional<ParseError> require_object(const nlohmann::json& obj) {
    if (!obj.is_object())
        return ParseError{"body", "request must be a JSON object"};
    return std::nullopt;
}

// A SAX handler that builds nothing: every event is accepted, and a parse error stops the scan.
// Running the grammar and UTF-8 checks through it validates a blob without creating a tree.
class ValidityHandler final : public nlohmann::json::json_sax_t {
public:
    bool null() override { return true; }
    bool boolean(bool) override { return true; }
    bool number_integer(number_integer_t) override { return true; }
    bool number_unsigned(number_unsigned_t) override { return true; }
    bool number_float(number_float_t, const string_t&) override { return true; }
    bool string(string_t&) override { return true; }
    bool binary(binary_t&) override { return true; }
    bool start_object(std::size_t) override { return true; }
    bool key(string_t&) override { return true; }
    bool end_object() override { return true; }
    bool start_array(std::size_t) override { return true; }
    bool end_array() override { return true; }
    bool parse_error(std::size_t, const std::string&, const nlohmann::json::exception&) override {
        return false;
    }
};

// ASCII JSON whitespace, the four bytes the JSON grammar allows around a value.
[[nodiscard]] bool is_json_ws(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

[[nodiscard]] std::string_view trim_json_ws(std::string_view s) noexcept {
    while (!s.empty() && is_json_ws(s.front()))
        s.remove_prefix(1);
    while (!s.empty() && is_json_ws(s.back()))
        s.remove_suffix(1);
    return s;
}

// True when `text` is one complete, valid JSON value (strict grammar, valid UTF-8). Builds no tree.
// The nlohmann lexer silently skips a leading UTF-8 byte-order mark, which would put those three
// bytes in front of a spliced value, so a BOM-prefixed text is not treated as JSON here.
[[nodiscard]] bool is_valid_json_text(std::string_view text) noexcept {
    if (text.starts_with("\xEF\xBB\xBF"))
        return false;
    // The nlohmann lexer treats a NUL byte as end of input, so a complete value followed by a NUL
    // and more bytes would pass the strict check and be spliced whole. A NUL is never valid JSON
    // outside an escape, so refuse it up front.
    if (text.find('\0') != std::string_view::npos)
        return false;
    try {
        ValidityHandler handler;
        const char* first = text.data();
        return nlohmann::json::sax_parse(first, first + text.size(), &handler);
    } catch (...) {
        return false;
    }
}

// How a stored blob is served.
enum class DataKind {
    Excluded, // nests deeper than the shared bound: left out and counted
    Json,     // valid JSON text: spliced verbatim (the trimmed view)
    Text,     // not valid JSON: served as a JSON string holding the stored text
};

struct DataPlan {
    DataKind kind{DataKind::Text};
    std::string_view spliced; // set for Json: the stored text without the surrounding whitespace
};

// The depth guard runs on the raw text first, then the non-materialising validity check.
[[nodiscard]] DataPlan plan_data(const std::string& stored) {
    if (mcp::json_exceeds_depth(stored, mcp::kMcpMaxJsonDepth))
        return {DataKind::Excluded, {}};
    const auto trimmed = trim_json_ws(stored);
    if (is_valid_json_text(trimmed))
        return {DataKind::Json, trimmed};
    return {DataKind::Text, {}};
}

// Append `s` as a JSON string. Invalid UTF-8 is replaced, never thrown.
void append_json_string(std::string& out, const std::string& s) {
    out += ordered_json(s).dump(-1, ' ', false, ordered_json::error_handler_t::replace);
}

// One record, `{"agent_id":..,"plugin":..,"data":..,"collected_at":..}`, in that order.
void append_record(std::string& out, const InventoryRecord& r, const DataPlan& plan) {
    out += "{\"agent_id\":";
    append_json_string(out, r.agent_id);
    out += ",\"plugin\":";
    append_json_string(out, r.plugin);
    out += ",\"data\":";
    if (plan.kind == DataKind::Json)
        out.append(plan.spliced);
    else
        append_json_string(out, r.data_json);
    out += ",\"collected_at\":";
    out += std::to_string(r.collected_at);
    out += '}';
}

} // namespace

// ── Cursor ───────────────────────────────────────────────────────────────────

namespace {
constexpr std::string_view kCursorPrefix = "i1";
// One shared bound: the request-side cap and the decode-side cap are the same number, so a token
// this server mints is never longer than a cursor a request parser would admit.
static_assert(kMaxCursorChars == keyset::kCursorMaxBytes);
// A read asking for one row past the evaluation cap must not be clamped by the store, or a cut
// result would look whole.
static_assert(kEvalRowCap + 1 <= kInventoryQueryRowCap);
} // namespace

std::string cursor_fingerprint(const std::string& agent_id, const std::string& plugin,
                               const std::optional<std::int64_t>& since,
                               const std::optional<std::int64_t>& until) {
    // `since`/`until` are presence-tracked (0 is a value, not "unset"), and joined behind a
    // separator byte no id can carry (ids below 0x20 are refused), so no filter can spell another.
    std::string bound = model_detail::length_prefixed({&agent_id, &plugin});
    bound += since ? std::format("\x1es={}", *since) : std::string("\x1es-");
    bound += until ? std::format("\x1eu={}", *until) : std::string("\x1eu-");
    return model_detail::fnv1a_hex16(bound);
}

namespace {

// What a cursor may name: any key the store can hold. Ids are bind parameters only (never SQL
// text, never logged), so a control byte is safe in them; they need only what a bound text
// parameter needs (strict UTF-8, no NUL), non-empty ids, and an `agent_id` within the registry
// bound. This is deliberately LOOSER than the request filters (`validate_request_ids`: no byte
// below 0x20): a stored row whose key carries a control byte must still be nameable at a page
// boundary, or the walk would end on it with no cursor. The sibling `h1` hardware cursor decodes
// control-byte ids for the same reason.
[[nodiscard]] bool cursor_key_nameable(const InventoryRowKey& key) {
    return !key.agent_id.empty() && !key.plugin.empty() &&
           key.agent_id.size() <= auth::kMaxAgentIdLength && model_detail::valid_text(key.agent_id) &&
           model_detail::valid_text(key.plugin);
}

} // namespace

std::optional<std::string> encode_cursor(const InventoryRowKey& key, std::string_view fp) {
    // Refuse to mint a token `decode_cursor` would refuse: a walk must never end on a 400 for a
    // cursor this server issued itself.
    if (!cursor_key_nameable(key))
        return std::nullopt;
    std::string out(kCursorPrefix);
    out += ':';
    out += fp;
    out += ':';
    out += keyset::b64url_encode(model_detail::length_prefixed({&key.agent_id, &key.plugin}));
    // Reachable only for a stored plugin name longer than the ingest bound (`kMaxPluginBytes`,
    // inventory_store.hpp), which an earlier build could store: a row no token can name.
    if (out.size() > kMaxCursorChars)
        return std::nullopt;
    return out;
}

std::expected<InventoryRowKey, CursorError> decode_cursor(std::string_view token,
                                                          std::string_view fp) {
    // Bound the work on hostile input before looking at it.
    if (token.empty() || token.size() > kMaxCursorChars)
        return std::unexpected(CursorError::kMalformed);
    const auto parts = model_detail::split(token, ':');
    if (parts.size() != 3 || parts[0] != kCursorPrefix || !model_detail::is_lower_hex16(parts[1]))
        return std::unexpected(CursorError::kMalformed);
    const auto payload = keyset::b64url_decode(parts[2]);
    if (!payload)
        return std::unexpected(CursorError::kMalformed);
    const auto fields = model_detail::read_length_prefixed(*payload, 2);
    if (!fields)
        return std::unexpected(CursorError::kMalformed);
    InventoryRowKey key{std::string((*fields)[0]), std::string((*fields)[1])};
    if (!cursor_key_nameable(key))
        return std::unexpected(CursorError::kMalformed);
    // One spelling per position: a token that does not re-encode to itself (non-canonical
    // base64url tail bits, a length with a leading zero) is malformed.
    const auto again = encode_cursor(key, parts[1]);
    if (!again || *again != token)
        return std::unexpected(CursorError::kMalformed);
    if (parts[1] != fp)
        return std::unexpected(CursorError::kFilterMismatch);
    return key;
}

std::string_view cursor_error_message(CursorError e) noexcept {
    switch (e) {
    case CursorError::kMalformed:
        return "cursor is not valid; restart from the first page";
    case CursorError::kFilterMismatch:
        return "cursor does not match this query: the filters (agent_id, plugin and, where the "
               "request has them, since and until) must be the same as on the request that issued "
               "it";
    }
    return "cursor is not valid; restart from the first page";
}

std::optional<ParseError> validate_request_ids(const std::string& agent_id,
                                               const std::string& plugin) {
    if (!auth::agent_id_is_audit_safe(agent_id))
        return ParseError{"agent_id", "agent_id must be at most 256 bytes with no byte below 0x20"};
    // No length rule for a plugin name here (its callers have none): only the control-byte rule.
    if (!auth::is_audit_safe_bytes(plugin, plugin.size()))
        return ParseError{"plugin", "plugin must not contain a byte below 0x20"};
    return std::nullopt;
}

std::expected<QueryArgs, ParseError> parse_query_args(const nlohmann::json& obj) {
    if (auto e = require_object(obj))
        return std::unexpected(std::move(*e));
    QueryArgs a;
    if (auto e = read_optional_string(obj, "agent_id", a.agent_id))
        return std::unexpected(std::move(*e));
    if (auto e = read_optional_string(obj, "plugin", a.plugin))
        return std::unexpected(std::move(*e));
    if (const auto err = read_json_epoch_window(obj, a.since, a.until)) {
        // The helper reports `since` problems first; name the field from its own message.
        return std::unexpected(ParseError{err->starts_with("since") ? "since" : "until", *err});
    }
    if (auto e = validate_request_ids(a.agent_id, a.plugin))
        return std::unexpected(std::move(*e));
    if (auto e = read_page_limit(obj, kMaxQueryLimit, a.limit))
        return std::unexpected(std::move(*e));
    a.cursor_fp = cursor_fingerprint(a.agent_id, a.plugin, a.since, a.until);
    if (auto e = read_cursor(obj, a.cursor_fp, a.after))
        return std::unexpected(std::move(*e));
    return a;
}

std::expected<GetArgs, ParseError> parse_get_args(const nlohmann::json& obj) {
    if (auto e = require_object(obj))
        return std::unexpected(std::move(*e));
    GetArgs a;
    if (auto e = read_optional_string(obj, "agent_id", a.agent_id))
        return std::unexpected(std::move(*e));
    if (a.agent_id.empty())
        return std::unexpected(ParseError{"agent_id", "agent_id is required"});
    if (auto e = read_optional_string(obj, "plugin", a.plugin))
        return std::unexpected(std::move(*e));
    if (auto e = validate_request_ids(a.agent_id, a.plugin))
        return std::unexpected(std::move(*e));
    if (auto e = read_page_limit(obj, kMaxGetAgentLimit, a.limit))
        return std::unexpected(std::move(*e));
    a.cursor_fp = cursor_fingerprint(a.agent_id, a.plugin, std::nullopt, std::nullopt);
    if (auto e = read_cursor(obj, a.cursor_fp, a.after))
        return std::unexpected(std::move(*e));
    return a;
}

InventoryAgentScope effective_agent_set(const authz::VisibleSet& visible,
                                        const std::string& named_agent) {
    if (!visible)
        return std::nullopt;
    if (!named_agent.empty()) {
        if (authz::in_scope(visible, named_agent))
            return std::vector<std::string>{named_agent};
        return std::vector<std::string>{};
    }
    std::vector<std::string> ids(visible->begin(), visible->end());
    std::sort(ids.begin(), ids.end());
    return ids;
}

Page project_page(const std::vector<InventoryRecord>& rows, const InventoryPageInfo& info,
                  std::string_view fp) {
    Page page;
    page.records_json = "[";
    for (const auto& r : rows) {
        const auto plan = plan_data(r.data_json);
        if (plan.kind == DataKind::Excluded) {
            ++page.excluded_by_poison;
            continue;
        }
        if (page.count > 0)
            page.records_json += ',';
        append_record(page.records_json, r, plan);
        ++page.count;
    }
    page.records_json += ']';
    page.truncated = info.row_limit_reached || info.byte_capped;
    if (!page.truncated)
        return page;

    // The store passed every row it returned, poisoned or not: resume after the last of them.
    std::optional<InventoryRowKey> resume;
    if (!rows.empty()) {
        const auto& last = rows.back();
        resume = InventoryRowKey{last.agent_id, last.plugin};
    } else if (info.byte_capped && info.candidate_rows > 0 && info.first_candidate) {
        // The page's first row alone is over the byte budget: it can never be returned, so step
        // past it rather than hand the client a cursor that makes no progress.
        resume = info.first_candidate;
        page.excluded_by_size = 1;
    }
    if (resume)
        page.next_cursor = encode_cursor(*resume, fp);
    return page;
}

CapReason classify_cap(const InventoryPageInfo& info, int row_cap) noexcept {
    // The byte budget cut a row from among the first `row_cap`: fewer rows came back than the
    // read would otherwise have served.
    const std::int64_t wanted = std::min<std::int64_t>(info.candidate_rows, row_cap);
    if (info.byte_capped && info.returned_rows < wanted)
        return CapReason::kByteCap;
    if (info.candidate_rows > row_cap)
        return CapReason::kRowCap;
    return CapReason::kNone;
}

std::int64_t unjudged_count(const InventoryPageInfo& info,
                            const std::unordered_set<std::string>* parent_members) noexcept {
    const bool list_complete =
        static_cast<std::int64_t>(info.excluded_agents.size()) == info.excluded_agent_count;
    if (parent_members == nullptr || !list_complete)
        return info.excluded_agent_count;
    return std::count_if(info.excluded_agents.begin(), info.excluded_agents.end(),
                         [&](const std::string& id) { return parent_members->contains(id); });
}

std::string_view cap_reason_text(CapReason r) noexcept {
    switch (r) {
    case CapReason::kRowCap:
        return "row_cap";
    case CapReason::kByteCap:
        return "byte_cap";
    case CapReason::kNone:
        break;
    }
    return {};
}

std::string cap_refusal_message(CapReason r) {
    std::string msg = std::string(kQueryTruncatedToken) + ": " + std::string(cap_reason_text(r)) +
                      ". inventory query truncated at the ";
    if (r == CapReason::kRowCap)
        msg += "row cap (more than " + std::to_string(kEvalRowCap) + " rows)";
    else
        msg += "byte cap";
    msg += " - refusing to materialise a partial result set";
    return msg;
}

std::optional<std::string> project_record(const InventoryRecord& row) {
    const auto plan = plan_data(row.data_json);
    if (plan.kind == DataKind::Excluded)
        return std::nullopt;
    std::string out;
    append_record(out, row, plan);
    return out;
}

ordered_json project_tables(const std::vector<InventoryTable>& tables) {
    auto arr = ordered_json::array();
    for (const auto& t : tables) {
        ordered_json o = ordered_json::object();
        o["plugin"] = t.plugin;
        o["agent_count"] = t.agent_count;
        o["last_collected"] = t.last_collected;
        arr.push_back(std::move(o));
    }
    return arr;
}

std::string json_text(const ordered_json& j) {
    return j.dump(-1, ' ', false, ordered_json::error_handler_t::replace);
}

} // namespace yuzu::server::inventory_read
