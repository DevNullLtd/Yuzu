#include "inventory_model.hpp"

#include "mcp_jsonrpc.hpp" // mcp::json_exceeds_depth / kMcpMaxJsonDepth: the shared depth guard
#include "query_int_parse.hpp"

#include <yuzu/server/auth.hpp> // auth::agent_id_is_audit_safe / is_audit_safe_bytes

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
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

[[nodiscard]] std::optional<ParseError> read_page_window(const nlohmann::json& obj, int max_limit,
                                                         int& limit, int& offset) {
    if (const auto err = read_json_page_limit(obj, "limit", kDefaultLimit, max_limit, limit))
        return ParseError{"limit", *err};
    const auto wide = read_json_int_strict(obj, "offset", 0);
    if (!wide)
        return ParseError{"offset", "offset must be a JSON integer"};
    if (*wide < 0 || *wide > kMaxOffset)
        return ParseError{"offset", "offset must be between 0 and " + std::to_string(kMaxOffset)};
    offset = static_cast<int>(*wide);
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
    if (auto e = read_page_window(obj, kMaxQueryLimit, a.limit, a.offset))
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
    if (auto e = read_page_window(obj, kMaxGetAgentLimit, a.limit, a.offset))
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
                  int offset) {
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

    // The store consumed `returned_rows` positions of the ordered permitted rows, poisoned or not.
    std::int64_t advance = info.returned_rows;
    if (advance == 0 && info.byte_capped && info.candidate_rows > 0) {
        // The page's first row alone is over the byte budget: it can never be returned, so step
        // past it rather than hand the client an offset that makes no progress.
        advance = 1;
        page.excluded_by_size = 1;
    }
    const std::int64_t next = static_cast<std::int64_t>(offset) + advance;
    if (advance > 0 && next <= kMaxOffset)
        page.next_offset = next;
    return page;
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
