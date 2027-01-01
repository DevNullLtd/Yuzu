#include "result_set_matcher.hpp"

#include "response_templates_engine.hpp"
#include "result_parsing.hpp"

#include <yuzu/log_token.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace yuzu::server::rs_matcher {

namespace {

constexpr const char* kDeclaredColumnsKey = "declared_columns";
constexpr const char* kPluginKey = "plugin";
constexpr const char* kRowDiscriminatorKey = "row_discriminator";
constexpr const char* kPartialWhenConstrainedKey = "partial_when_constrained";

// Split `text` on '\n' into non-owning views, dropping a trailing empty
// fragment. Deliberately keeps EVERY '\r' (even a trailing one): the cells decide result-set
// MEMBERSHIP (eq/in/contains over cell text), so changing this would silently change which
// devices are members. It is therefore NOT the same splitter as `split_output_lines`
// (deletes all '\r') or `live::split_lines` (drops a trailing '\r'); pinned by a test. Bounded by the caller's output size (responses are retention-
// capped) so no DoS surface here.
std::vector<std::string_view> split_lines(std::string_view text) {
    std::vector<std::string_view> out;
    size_t start = 0;
    while (start <= text.size()) {
        size_t nl = text.find('\n', start);
        if (nl == std::string_view::npos) {
            if (start < text.size())
                out.push_back(text.substr(start));
            break;
        }
        out.push_back(text.substr(start, nl - start));
        start = nl + 1;
    }
    return out;
}

// Split a `|`-joined echo row into cell views.
std::vector<std::string_view> split_cells(std::string_view line) {
    std::vector<std::string_view> out;
    size_t start = 0;
    while (true) {
        size_t bar = line.find('|', start);
        if (bar == std::string_view::npos) {
            out.push_back(line.substr(start));
            break;
        }
        out.push_back(line.substr(start, bar - start));
        start = bar + 1;
    }
    return out;
}

// A matcher's `value_set` strings, built once by ParsedMatcher (`in_set_` says why ordered).
using ValueSet = std::set<std::string_view>;

bool cell_satisfies(std::string_view cell, const std::string& op, const nlohmann::json& matcher,
                    const ValueSet& in_set) {
    if (op == "exists")
        return !cell.empty();
    if (op == "eq") {
        if (!matcher.contains("value") || !matcher["value"].is_string())
            return false;
        return cell == matcher["value"].get_ref<const std::string&>();
    }
    if (op == "contains") {
        if (!matcher.contains("value") || !matcher["value"].is_string())
            return false;
        return cell.find(matcher["value"].get_ref<const std::string&>()) != std::string_view::npos;
    }
    return op == "in" && in_set.contains(cell);
}

// True when `output` carries an echo `__schema__` header line that does not name `column`
// (the agent answered from a table without it). False with no header line at all (a JSON or
// plain-row shape), and false when the header names the column, even over zero data rows.
bool echo_schema_lacks_column(std::string_view output, const std::string& column) {
    for (const auto& line : split_lines(output)) {
        if (!line.starts_with("__schema__|"))
            continue;
        auto cells = split_cells(line);
        for (size_t i = 1; i < cells.size(); ++i)
            if (cells[i] == column)
                return false;
        return true;
    }
    return false;
}

// Column matcher over the echo `__schema__` / row / `__total__` shape. Returns
// true iff any data row's named column satisfies the op.
bool echo_column_match(std::string_view output, const std::string& column, const std::string& op,
                      const nlohmann::json& matcher, const ValueSet& in_set) {
    auto lines = split_lines(output);
    int col_idx = -1;
    bool saw_header = false;
    for (const auto& line : lines) {
        if (line.starts_with("__schema__|")) {
            if (saw_header) return false; // a second header cannot rebind this answer
            saw_header = true;
            // The schema line carries a leading `__schema__` marker cell;
            // data rows do NOT. So a column at schema cell `i` (i≥1) lands at
            // data-row index `i-1`.
            auto cells = split_cells(line);
            for (size_t i = 1; i < cells.size(); ++i)
                if (cells[i] == column) {
                    col_idx = static_cast<int>(i) - 1;
                    break;
                }
            continue;
        }
        if (line.starts_with("__total__|") || line.empty())
            continue;
        if (col_idx < 0)
            continue; // no schema seen yet → can't resolve the column
        auto cells = split_cells(line);
        if (static_cast<size_t>(col_idx) >= cells.size())
            continue;
        if (cell_satisfies(cells[col_idx], op, matcher, in_set))
            return true;
    }
    return false;
}

// Column matcher over a JSON array-of-objects output (`[{"sha256":"..."}]`).
// Best-effort fallback for instructions that emit structured JSON rather than
// the echo pipe format. Returns true iff any object's column satisfies the op.
bool json_column_match(std::string_view output, const std::string& column, const std::string& op,
                       const nlohmann::json& matcher, const ValueSet& in_set) {
    auto doc = nlohmann::json::parse(output, nullptr, false);
    if (doc.is_discarded())
        return false;
    const nlohmann::json* rows = nullptr;
    if (doc.is_array())
        rows = &doc;
    else if (doc.is_object() && doc.contains("rows") && doc["rows"].is_array())
        rows = &doc["rows"];
    if (!rows)
        return false;
    for (const auto& row : *rows) {
        if (!row.is_object() || !row.contains(column))
            continue;
        const auto& field = row[column];
        std::string cell;
        if (field.is_string())
            cell = field.get<std::string>();
        else if (field.is_number_unsigned()) // before the signed case: see json_value_to_string
            cell = std::to_string(field.get<std::uint64_t>());
        else if (field.is_number_integer())
            cell = std::to_string(field.get<std::int64_t>());
        else if (field.is_number_float())
            cell = std::to_string(field.get<double>());
        else if (field.is_boolean())
            cell = field.get<bool>() ? "true" : "false";
        else
            continue;
        if (cell_satisfies(cell, op, matcher, in_set))
            return true;
    }
    return false;
}

// Column matcher over a plugin's plain pipe rows, resolved by the definition's DECLARED column
// names (stored in the matcher at admission by bind_declared_columns). By default rows are split
// exactly as the dashboard / SSE / facets split them (`split_fields`). A definition that declares
// a leading row discriminator (`discriminator: true` on its first column, stored as
// `row_discriminator`) is split on every unescaped pipe instead, so its declared columns are the
// wire fields in order; without the flag a key/value plugin's rows are key + remainder and never
// match a wider declaration. Either way a row is a data row only when its field count equals the
// declared width: a line of any other width (status|not_found, not_available|<reason>, a longer
// trailer, a malformed row) or that equals the header is skipped. Under the discriminator the
// typed status row (`status|<action>|<level>|<tokens>`) answers only the discriminator column:
// it says how the read went and can be exactly as wide as a data row.
bool declared_column_match(std::string_view output, const std::string& column, const std::string& op,
                           const nlohmann::json& matcher, const ValueSet& in_set) {
    std::vector<std::string> declared;
    for (const auto& c : matcher[kDeclaredColumnsKey])
        declared.push_back(c.get<std::string>());
    std::size_t idx = declared.size();
    for (std::size_t i = 0; i < declared.size(); ++i)
        if (declared[i] == column) {
            idx = i;
            break;
        }
    if (idx == declared.size())
        return false;
    const std::string plugin = matcher.contains(kPluginKey) ? matcher[kPluginKey].get<std::string>()
                                                            : std::string();
    const bool all_pipes = matcher.value(kRowDiscriminatorKey, false);
    for (const auto& line_view : split_lines(output)) {
        std::string line(line_view);
        if (line.empty())
            continue;
        const auto cells = all_pipes ? yuzu::server::split_all_pipes(line)
                                     : yuzu::server::split_fields(plugin, line);
        if (cells.size() != declared.size() || cells == declared)
            continue;
        if (all_pipes && idx != 0 && yuzu::server::is_typed_status_row(cells))
            continue;
        if (cell_satisfies(cells[idx], op, matcher, in_set))
            return true;
    }
    return false;
}

// The `n` of an `echo_rows_ge` matcher (#4644). ABSENT is the documented default 1. A PRESENT `n`
// must be one JSON integer that fits an int; anything else (string, null, float, array, bool,
// 4294967297) is nullopt. `m.value("n", 1)` THREW on a wrong type -- out of the maintenance tick,
// where it re-threw every 2 s and starved the GC and retention reaps behind it -- and wrapped an
// out-of-range integer into a different threshold.
std::optional<int> read_row_threshold(const nlohmann::json& m) {
    if (!m.contains("n"))
        return 1;
    const auto& v = m["n"];
    if (!v.is_number_integer())
        return std::nullopt;
    if (v.is_number_unsigned()) {
        if (v.get<std::uint64_t>() > static_cast<std::uint64_t>(std::numeric_limits<int>::max()))
            return std::nullopt;
    } else {
        const auto w = v.get<std::int64_t>();
        if (w < std::numeric_limits<int>::min() || w > std::numeric_limits<int>::max())
            return std::nullopt;
    }
    return v.get<int>();
}

// A kind-less (column-shape) matcher whose column / op / value / value_set is PRESENT with the
// wrong JSON type, e.g. {"column":5,"op":"eq"}. A MISSING key is the documented "a typo cannot
// silently empty the set" fallthrough and is NOT a defect here; a present wrong-typed one used to
// fall through the same way and admit every responder, the fail-open shape the `kind` and `n`
// checks above already closed. Shared by admission and evaluation so they cannot drift.
std::optional<std::string> column_shape_defect(const nlohmann::json& m) {
    if (m.contains("column") && !m["column"].is_string())
        return "matcher.column must be a string";
    if (m.contains("op") && !m["op"].is_string())
        return "matcher.op must be a string";
    if (m.contains("value") && !m["value"].is_string())
        return "matcher.value must be a string";
    if (m.contains("value_set") && !m["value_set"].is_array())
        return "matcher.value_set must be an array";
    // Server-authored keys (bind_declared_columns). Admission refuses them from a caller outright;
    // a STORED row carrying one of the wrong type matches nobody.
    if (m.contains(kDeclaredColumnsKey)) {
        if (!m[kDeclaredColumnsKey].is_array())
            return "matcher.declared_columns must be an array of strings";
        for (const auto& c : m[kDeclaredColumnsKey])
            if (!c.is_string())
                return "matcher.declared_columns must be an array of strings";
    }
    if (m.contains(kPluginKey) && !m[kPluginKey].is_string())
        return "matcher.plugin must be a string";
    if (m.contains(kRowDiscriminatorKey) && !m[kRowDiscriminatorKey].is_boolean())
        return "matcher.row_discriminator must be a boolean";
    if (m.contains(kPartialWhenConstrainedKey) && !m[kPartialWhenConstrainedKey].is_boolean())
        return "matcher.partial_when_constrained must be a boolean";
    return std::nullopt;
}

// True when the definition's FIRST declared column carries `discriminator: true`: its columns are
// the wire fields in order, leading row-kind tag included (find_by_hash). Reads the same two
// shapes as columns_from_result_schema (array, or object with `columns`). Anything else, a stored
// definition that predates the key included, is false and keeps the plugin's own split.
bool declares_row_discriminator(const std::string& result_schema_json) {
    const auto parsed = nlohmann::json::parse(result_schema_json, nullptr, false);
    const nlohmann::json* cols = nullptr;
    if (parsed.is_array())
        cols = &parsed;
    else if (parsed.is_object() && parsed.contains("columns") && parsed["columns"].is_array())
        cols = &parsed["columns"];
    if (!cols || cols->empty() || !(*cols)[0].is_object())
        return false;
    const auto& first = (*cols)[0];
    return first.contains("discriminator") && first["discriminator"].is_boolean() &&
           first["discriminator"].get<bool>();
}

// True when `j` is an object whose `key` is the boolean true. Never throws on a wrong type.
bool flag_is_true(const nlohmann::json& j, const char* key) {
    return j.is_object() && j.contains(key) && j[key].is_boolean() && j[key].get<bool>();
}

} // namespace

bool result_schema_has_row_discriminator(const std::string& result_schema_json) {
    return declares_row_discriminator(result_schema_json);
}

std::optional<std::string> validate_matcher(std::string_view matcher_json) {
    if (matcher_json.empty())
        return std::nullopt;
    if (matcher_json.size() > kMatcherMaxBytes)
        return std::string(kMatcherTooLargeMessage);
    const auto m = nlohmann::json::parse(matcher_json, nullptr, false);
    if (m.is_discarded() || !m.is_object())
        return std::nullopt; // the unrecognised-shape default is unchanged
    if (m.contains("kind") && !m["kind"].is_string())
        return "matcher.kind must be a string";
    for (const char* key :
         {kDeclaredColumnsKey, kPluginKey, kRowDiscriminatorKey, kPartialWhenConstrainedKey})
        if (m.contains(key))
            return std::string("matcher.") + key + " is server-authored and cannot be supplied";
    if (!m.contains("kind")) {
        if (m.contains("where") || m.contains("n"))
            return "quantified matcher requires a kind";
        return column_shape_defect(m);
    }
    const auto kind = m["kind"].get<std::string>();
    // A closed set: an unknown kind would be admitted and then match nobody at evaluation
    // (below), so a stale client still sending the pre-rename `tar_rows_ge` would get a 202 and
    // an empty set indistinguishable from "no device matched". Refuse it at admission instead.
    if (is_quantified_matcher(m))
        return validate_quantified_matcher(m);
    if (m.contains("where"))
        return "matcher.where requires any, none, all or count_where";
    if (kind == "any_response" || kind == "echo_rows_ge") {
        for (const auto& [key, val] : m.items())
            if (key != "kind" && key != "n")
                return "unexpected field for matcher.kind";
    }
    if (kind == "any_response")
        return std::nullopt;
    // log_id_token is used here for its control-byte fold + length cap on caller input echoed
    // into the error body, not as a Guardian-id token (the SDK's safe_output_field folds only
    // backslash and CR/LF).
    if (kind != "echo_rows_ge")
        return "matcher.kind must be any_response, echo_rows_ge, any, none, all or count_where (got \"" +
               ::yuzu::log_id_token(kind) + "\")";
    const auto n = read_row_threshold(m);
    if (!n || *n < 1)
        return "matcher.n must be a JSON integer between 1 and 2147483647";
    return std::nullopt;
}

std::optional<std::string> validate_matcher_object(const nlohmann::json& matcher) {
    if (!matcher.is_object())
        return "matcher must be a JSON object";
    // The per-field bounds, read from the parsed value before it is serialised. Only a string
    // has a length here; a key of any other type is not measured.
    const auto too_long = [&matcher](const char* key, std::size_t bound) {
        const auto it = matcher.find(key);
        return it != matcher.end() && it->is_string() &&
               it->get_ref<const std::string&>().size() > bound;
    };
    if (too_long("column", kMatcherColumnMaxBytes) || too_long("op", kMatcherOpMaxBytes) ||
        too_long("value", kMatcherValueMaxBytes))
        return std::string(kMatcherFieldTooLargeMessage);
    return validate_matcher(matcher.dump());
}

std::optional<std::string> validate_echo_matcher(const nlohmann::json& matcher) {
    if (auto error = validate_matcher_object(matcher))
        return error;
    if (!matcher.contains("kind"))
        return "an explicit Echo matcher requires a kind";
    if (matcher.at("kind") == "echo_rows_ge" && read_row_threshold(matcher) != 1)
        return "Echo echo_rows_ge supports n=1; use count_where for a counted row predicate";
    return std::nullopt;
}

void bind_declared_columns(nlohmann::json& matcher, const std::string& result_schema_json,
                           const std::string& plugin) {
    const bool quantified = is_quantified_matcher(matcher);
    if (!quantified && (!matcher.is_object() || matcher.contains("kind") ||
                        !matcher.contains("column") || !matcher["column"].is_string()))
        return;
    // Same source as the dashboard's resolve_render_columns: only a definition that DECLARES a
    // result_schema (the plugin-default fallback is a display list, not the wire layout).
    if (result_schema_json.empty())
        return;
    const auto tmpl = ResponseTemplatesEngine{}.synthesise_default(result_schema_json, plugin);
    const auto& cols = tmpl.columns;
    if (cols.empty())
        return;
    if (!quantified) {
        const auto& column = matcher["column"].get_ref<const std::string&>();
        if (std::find(cols.begin(), cols.end(), column) == cols.end())
            return;
    }
    matcher[kDeclaredColumnsKey] = cols;
    matcher[kPluginKey] = plugin;
    if (declares_row_discriminator(result_schema_json))
        matcher[kRowDiscriminatorKey] = true;
    // `partialWhenConstrained: true` on the result schema (object form): opt-in only, so a
    // definition without the key binds without it.
    if (flag_is_true(nlohmann::json::parse(result_schema_json, nullptr, false),
                     "partialWhenConstrained"))
        matcher[kPartialWhenConstrainedKey] = true;
}

int echo_row_count(std::string_view output) {
    if (output.starts_with("error|"))
        return 0;
    // Prefer the authoritative trailer the plugin emits.
    // Legacy echo_rows_ge accepts the full non-negative int range and LF framing.
    // Only the last line can declare a total, never a marker within a data row.
    auto trailer = output;
    if (trailer.ends_with('\n'))
        trailer.remove_suffix(1);
    if (const auto nl = trailer.rfind('\n'); nl != std::string_view::npos)
        trailer.remove_prefix(nl + 1);
    constexpr std::string_view prefix = "__total__|";
    if (trailer.starts_with(prefix)) {
        const auto tail = trailer.substr(prefix.size());
        int n = 0;
        auto [ptr, ec] = std::from_chars(tail.data(), tail.data() + tail.size(), n);
        if (ec == std::errc{} && ptr == tail.data() + tail.size() && n >= 0)
            return n;
    }
    // Fallback: count data lines (exclude schema/total/blank).
    int n = 0;
    for (const auto& line : split_lines(output)) {
        if (line.empty() || line.starts_with("__schema__|") || line.starts_with("__total__|"))
            continue;
        ++n;
    }
    return n;
}

// The one parse of a stored matcher. Text that does not parse, the empty default included, is
// held as a discarded value, which every member below reads as the default matcher.
ParsedMatcher::ParsedMatcher(std::string_view matcher_json)
    : matcher_(std::make_unique<const nlohmann::json>(
          nlohmann::json::parse(matcher_json, nullptr, false))) {
    // `value_set` is walked here, once. An entry that is not a string never matched: left out.
    const auto& m = *matcher_;
    if (is_quantified_matcher(m) && !validate_quantified_matcher(m) && !column_shape_defect(m))
        quantified_ = std::make_unique<const QuantifiedMatcher>(m);
    if (m.is_object() && m.contains("value_set") && m["value_set"].is_array())
        for (const auto& v : m["value_set"])
            if (v.is_string())
                in_set_.insert(v.get_ref<const std::string&>());
}

ParsedMatcher::~ParsedMatcher() = default;

bool ParsedMatcher::answer_lacks_matcher_column(std::string_view output) const {
    const auto& m = *matcher_;
    if (m.is_discarded() || !m.is_object() || m.contains("kind") || !m.contains("column") ||
        !m["column"].is_string())
        return false;
    return echo_schema_lacks_column(output, m["column"].get<std::string>());
}

bool ParsedMatcher::constrained_answer_is_unresolved(int plugin_result_status) const {
    return (plugin_result_status == kPluginResultConstrained ||
            plugin_result_status == kPluginResultUnavailable ||
            plugin_result_status == kPluginResultPermissionDenied) &&
           flag_is_true(*matcher_, kPartialWhenConstrainedKey);
}

RowMatch ParsedMatcher::evaluate(int status, std::string_view output, int plugin_result_status,
                                 AnswerSource source, FrameEvidence evidence) const {
    if (status != kStatusSuccess)
        return RowMatch::False;
    if (quantified_)
        return quantified_->evaluate(output, plugin_result_status == kPluginResultOk ||
                                               (source == AnswerSource::CompleteInput && plugin_result_status == 0),
                                     source, evidence);
    if (is_quantified_matcher(*matcher_))
        return RowMatch::MalformedValue;
    // Old producers emitted unescaped data. A second schema or a trailer followed
    // by more data cannot establish column identity or an authoritative count.
    if (output.starts_with("__schema__|") && matcher_->is_object() &&
        (matcher_->contains("column") || (matcher_->contains("kind") && matcher_->at("kind") == "echo_rows_ge"))) {
        auto ambiguous = output.find("\n__schema__|");
        if (const auto trailer = output.find("\n__total__|"); trailer != output.npos) {
            const auto after = output.find('\n', trailer + 1);
            if (after != output.npos && after + 1 < output.size())
                ambiguous = std::min(ambiguous, trailer);
        }
        if (ambiguous != output.npos)
            return legacy_matches(status, output) ? RowMatch::True
                                                                       : RowMatch::MalformedValue;
    }
    return legacy_matches(status, output) ? RowMatch::True : RowMatch::False;
}

bool ParsedMatcher::response_matches(int status, std::string_view output) const {
    return evaluate(status, output) == RowMatch::True;
}

bool ParsedMatcher::legacy_matches(int status, std::string_view output) const {
    // A non-success response is never a hit, whatever the matcher says.
    if (status != kStatusSuccess)
        return false;

    // Empty or unparseable matcher → default: any SUCCESS responder qualifies.
    const auto& m = *matcher_;
    if (m.is_discarded() || !m.is_object() || m.empty())
        return true;

    // A PRESENT `kind` that is not a string is malformed, not absent: it must not fall through to
    // the accept-all default below, so nobody qualifies (fail CLOSED, like an unknown kind).
    if (m.contains("kind") && !m["kind"].is_string())
        return false;

    if (m.contains("kind")) {
        const auto kind = m["kind"].get<std::string>();
        if (kind == "any_response")
            return true;
        if (kind == "echo_rows_ge") {
            // A malformed threshold fails CLOSED, like an unknown kind: nobody qualifies, and the
            // tick carries on to the next set instead of throwing. n < 1 is malformed too
            // (admission refuses it; `count >= 0` would admit every responder, a row stored
            // before that refusal included).
            const auto need = read_row_threshold(m);
            return need && *need >= 1 && echo_row_count(output) >= *need;
        }
        return false; // unknown kind → conservatively exclude
    }

    // A PRESENT but wrong-typed column / op / value / value_set is malformed, not absent: nobody
    // qualifies (admission refuses it; this covers a row stored before that refusal).
    if (column_shape_defect(m))
        return false;

    if (m.contains("column") && m["column"].is_string() && m.contains("op") && m["op"].is_string()) {
        const auto column = m["column"].get<std::string>();
        const auto op = m["op"].get<std::string>();
        // Try the echo pipe shape first (its schema line is unambiguous),
        // then the JSON array-of-objects fallback.
        if (echo_column_match(output, column, op, m, in_set_) ||
            json_column_match(output, column, op, m, in_set_))
            return true;
        return m.contains(kDeclaredColumnsKey) &&
               declared_column_match(output, column, op, m, in_set_);
    }

    // Matcher present but a recognised key is MISSING (or no recognised key at all) → fall back to
    // default so a typo can't silently empty the set; the operator still gets responders.
    return true;
}

bool answer_lacks_matcher_column(std::string_view matcher_json, std::string_view output) {
    return ParsedMatcher(matcher_json).answer_lacks_matcher_column(output);
}

bool constrained_answer_is_unresolved(std::string_view matcher_json, int plugin_result_status) {
    return ParsedMatcher(matcher_json).constrained_answer_is_unresolved(plugin_result_status);
}

bool response_matches(std::string_view matcher_json, int status, std::string_view output) {
    return ParsedMatcher(matcher_json).response_matches(status, output);
}

bool references_raw_capture_table(std::string_view sql) {
    static constexpr std::array<std::string_view, 16> kRealNames{
        "process_live",  "tcp_live",     "service_live",   "user_live",
        "perf_live",     "procperf_live", "netqual_live",   "module_live",
        "software_live", "arp_live",     "dns_live",       "netconn_live",
        "mapdrive_live", "power_live",   "removable_live", "registry_live"};
    const auto is_word = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
    };
    // Single pass over SQLite's tokens: a '...' literal ('' escapes), a quoted identifier
    // ("..." and `...` double their delimiter, [...] ends at the first ']'), a -- line comment
    // and a /* block comment are each one token, so a `'`, `--` or `/*` INSIDE a quoted
    // identifier never opens a literal or comment that would hide the code after it. Literals
    // and comments are blanked; a quoted identifier's content is kept and read like code. Then
    // read maximal [A-Za-z0-9_] runs: '$' is not a word character, so `$Process_Live` reads as
    // the run `process_live`, and every registry dollar name lowercases to its real table name.
    // An unterminated token runs to the end of the input, as SQLite reads it.
    // A '...' token whose whole content is a raw table name (one leading '$' allowed,
    // case-folded) is a reference WHEREVER it stands. SQLite reads such a token as the table in
    // more positions than a keyword list can enumerate (`FROM 'process_live'`,
    // `JOIN 'tcp_live'`, `main.'process_live'`, `FROM ('process_live')`, `x IN 'process_live'`,
    // `NOT IN 'tcp_live'`, each verified on sqlite3; a position rule missed the IN forms), so
    // the rule has no look-behind and the scan stays one linear pass. The price is a documented
    // over-refusal: a string literal that is exactly a raw table name (`WHERE name =
    // 'process_live'`) is refused; a literal that merely contains one (`'see process_live'`)
    // is not.
    // The agent's scan_sql (echo_sql_executor.cpp) knows '...', -- and /* */ only and reads a
    // double-quoted, backtick or bracket token as code, so the two scanners disagree only where
    // this one refuses more, never less.
    // Two more shapes are refused although SQLite would never read the shim: a name inside a
    // double-quoted string literal (`SELECT "$Process_Live"`, read here as an identifier), and
    // a CTE that shadows a shim name (`WITH process_live AS (...) SELECT ... FROM process_live`).
    // Accepted: the predicate fails closed, and `"process_live"` must still be caught when it
    // is a quoted identifier, which only a real SQL parse could tell from the literal.
    std::string text(sql);
    const auto is_real_name = [&](std::string_view content) {
        if (!content.empty() && content.front() == '$')
            content.remove_prefix(1);
        std::string word(content);
        for (auto& c : word)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return std::find(kRealNames.begin(), kRealNames.end(), word) != kRealNames.end();
    };
    const auto quoted_end = [&](std::size_t i, char close, bool doubles) {
        std::size_t j = i + 1;
        while (j < text.size()) {
            if (text[j] == close) {
                if (doubles && j + 1 < text.size() && text[j + 1] == close) {
                    j += 2;
                    continue;
                }
                return j + 1;
            }
            ++j;
        }
        return text.size();
    };
    for (std::size_t i = 0; i < text.size();) {
        std::size_t end = i;
        bool blank = true;
        if (text[i] == '\'') {
            end = quoted_end(i, '\'', true);
            std::string_view content(text.data() + i + 1, end - i - 1);
            if (!content.empty() && text[end - 1] == '\'')
                content.remove_suffix(1); // the closing quote (absent when unterminated)
            if (is_real_name(content))
                return true;
        } else if (text[i] == '"' || text[i] == '`') {
            end = quoted_end(i, text[i], true);
            blank = false;
        } else if (text[i] == '[') {
            end = quoted_end(i, ']', false);
            blank = false;
        } else if (text.compare(i, 2, "--") == 0) {
            end = text.find('\n', i);
            end = end == std::string::npos ? text.size() : end;
        } else if (text.compare(i, 2, "/*") == 0) {
            end = text.find("*/", i + 2);
            end = end == std::string::npos ? text.size() : end + 2;
        } else {
            ++i;
            continue;
        }
        if (blank)
            text.replace(i, end - i, end - i, ' ');
        i = end;
    }
    for (std::size_t i = 0; i < text.size();) {
        if (!is_word(text[i])) {
            ++i;
            continue;
        }
        std::size_t j = i;
        while (j < text.size() && is_word(text[j]))
            ++j;
        std::string word = text.substr(i, j - i);
        for (auto& c : word)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (std::find(kRealNames.begin(), kRealNames.end(), word) != kRealNames.end())
            return true;
        i = j;
    }
    return false;
}

bool instruction_reads_raw_capture_table(const nlohmann::json& params,
                                         std::string_view parameter_schema) {
    if (params.is_object() && params.contains("sql") && params["sql"].is_string())
        return references_raw_capture_table(params["sql"].get_ref<const std::string&>());
    const auto schema = nlohmann::json::parse(parameter_schema, nullptr, false);
    if (!schema.is_object() || !schema.contains("properties") ||
        !schema["properties"].is_object() || !schema["properties"].contains("sql"))
        return false;
    const auto& prop = schema["properties"]["sql"];
    if (!prop.is_object() || !prop.contains("default") || !prop["default"].is_string())
        return false;
    return references_raw_capture_table(prop["default"].get_ref<const std::string&>());
}

} // namespace yuzu::server::rs_matcher
