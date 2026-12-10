#include "inventory_model.hpp"

#include "mcp_jsonrpc.hpp" // mcp::json_exceeds_depth / kMcpMaxJsonDepth: the shared depth guard
#include "query_int_parse.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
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

// A SAX handler that builds nothing and stops at the first object holding more than
// `kMaxObjectKeys` keys. The depth guard has already run, so the per-object counter stack is at
// most `kMcpMaxJsonDepth` deep.
class KeyBoundHandler final : public nlohmann::json::json_sax_t {
public:
    [[nodiscard]] bool exceeded() const noexcept { return exceeded_; }

    bool null() override { return true; }
    bool boolean(bool) override { return true; }
    bool number_integer(number_integer_t) override { return true; }
    bool number_unsigned(number_unsigned_t) override { return true; }
    bool number_float(number_float_t, const string_t&) override { return true; }
    bool string(string_t&) override { return true; }
    bool binary(binary_t&) override { return true; }
    bool start_object(std::size_t) override {
        counts_.push_back(0);
        return true;
    }
    bool key(string_t&) override {
        if (++counts_.back() > kMaxObjectKeys) {
            exceeded_ = true;
            return false;
        }
        return true;
    }
    bool end_object() override {
        counts_.pop_back();
        return true;
    }
    bool start_array(std::size_t) override { return true; }
    bool end_array() override { return true; }
    bool parse_error(std::size_t, const std::string&, const nlohmann::json::exception&) override {
        return false;
    }

private:
    std::vector<std::size_t> counts_;
    bool exceeded_{false};
};

// True when some object in the stored text has more than `kMaxObjectKeys` keys. Text that is not
// valid JSON stops the scan early and reports false: it is served as a string, never parsed.
[[nodiscard]] bool has_oversized_object(const std::string& stored) {
    KeyBoundHandler handler;
    (void)nlohmann::json::sax_parse(stored, &handler);
    return handler.exceeded();
}

// Project the stored text as a JSON value, or std::nullopt when it cannot be served safely. Both
// checks run on the raw text BEFORE the tree is built: a too-deep blob parses cleanly and then
// dump() would recurse without bound, and an object with very many keys makes the order-preserving
// parse quadratic (see `kMaxObjectKeys`). Text that is not valid JSON becomes a JSON string.
[[nodiscard]] std::optional<ordered_json> data_value(const std::string& stored) {
    if (mcp::json_exceeds_depth(stored, mcp::kMcpMaxJsonDepth) || has_oversized_object(stored))
        return std::nullopt;
    auto parsed = ordered_json::parse(stored, nullptr, /*allow_exceptions=*/false);
    if (parsed.is_discarded())
        return ordered_json(stored);
    return parsed;
}

[[nodiscard]] ordered_json record_json(const InventoryRecord& r, ordered_json data) {
    ordered_json o = ordered_json::object();
    o["agent_id"] = r.agent_id;
    o["plugin"] = r.plugin;
    o["data"] = std::move(data);
    o["collected_at"] = r.collected_at;
    return o;
}

} // namespace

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
    page.records = ordered_json::array();
    for (const auto& r : rows) {
        auto data = data_value(r.data_json);
        if (!data) {
            ++page.excluded_by_poison;
            continue;
        }
        page.records.push_back(record_json(r, std::move(*data)));
    }
    page.count = page.records.size();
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

std::optional<ordered_json> project_record(const InventoryRecord& row) {
    auto data = data_value(row.data_json);
    if (!data)
        return std::nullopt;
    return record_json(row, std::move(*data));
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
