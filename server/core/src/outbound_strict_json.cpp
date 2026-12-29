#include "outbound_strict_json.hpp"

#include "json_value_budget.hpp" // json_exceeds_value_count: the one raw-text value counter
#include "mcp_jsonrpc.hpp" // mcp::json_exceeds_depth / kMcpMaxJsonDepth: shared #2437 depth guard

#include <yuzu/log_token.hpp> // utf8_sequence_length: the one UTF-8 rule

#include <cstdint>
#include <optional>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace yuzu::server::outbound {

// Pins the outbound depth to the one mcp::json_exceeds_depth uses; it says nothing about the
// other JSON parse sites in the server.
static_assert(kMaxJsonDepth == mcp::kMcpMaxJsonDepth,
              "kMaxJsonDepth must equal mcp::kMcpMaxJsonDepth (defined in mcp_jsonrpc.hpp)");

namespace {

using nlohmann::json;

/// Reads the four hex digits at s[i..i+4) into `out`. False when there are fewer than four or one
/// is not a hex digit; the parser then refuses the escape as malformed.
[[nodiscard]] bool read_hex4(std::string_view s, std::size_t i, unsigned& out) noexcept {
    if (i + 4 > s.size())
        return false;
    unsigned v = 0;
    for (std::size_t j = i; j < i + 4; ++j) {
        const char c = s[j];
        unsigned d = 0;
        if (c >= '0' && c <= '9')
            d = static_cast<unsigned>(c - '0');
        else if (c >= 'a' && c <= 'f')
            d = static_cast<unsigned>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            d = static_cast<unsigned>(c - 'A' + 10);
        else
            return false;
        v = v * 16 + d;
    }
    out = v;
    return true;
}

[[nodiscard]] constexpr bool is_high_surrogate(unsigned cp) noexcept {
    return cp >= 0xD800 && cp <= 0xDBFF;
}
[[nodiscard]] constexpr bool is_low_surrogate(unsigned cp) noexcept {
    return cp >= 0xDC00 && cp <= 0xDFFF;
}

enum class TextVerdict : std::uint8_t { Ok, NotUtf8, HasNul };

/// One pass over the raw text: every byte of 0x80 and above must start or continue a well-formed
/// UTF-8 sequence (anywhere, not only in strings: RFC 8259 section 8.1 makes the whole text UTF-8),
/// and inside a string every `\u` surrogate escape must be a high one followed at once by a low
/// one. Also notes a NUL: a NUL byte anywhere in the text, and an escaped NUL (\u0000) in a
/// string, are refused. A bad sequence wins over a NUL wherever each sits, so the verdict does
/// not depend on which comes first. Escapes that are malformed in other ways are left to the
/// parser, which refuses them.
[[nodiscard]] TextVerdict scan_text(std::string_view s) noexcept {
    bool has_nul = false;
    bool in_string = false;
    std::size_t i = 0;
    while (i < s.size()) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c >= 0x80) {
            const std::size_t len = ::yuzu::utf8_sequence_length(s, i);
            if (len == 0)
                return TextVerdict::NotUtf8;
            i += len;
            continue;
        }
        if (c == 0)
            has_nul = true;
        if (!in_string) {
            in_string = c == '"';
            ++i;
            continue;
        }
        if (c == '"') {
            in_string = false;
            ++i;
            continue;
        }
        if (c != '\\' || i + 1 >= s.size()) {
            ++i;
            continue;
        }
        const auto e = static_cast<unsigned char>(s[i + 1]);
        if (e != 'u') {
            // A one-byte escape (\" \\ \/ \b \f \n \r \t, or a bad one the parser refuses). A
            // non-ASCII or NUL byte after the backslash is left for the loop to judge.
            i += (e >= 0x80 || e == 0) ? 1 : 2;
            continue;
        }
        unsigned cp = 0;
        if (!read_hex4(s, i + 2, cp)) {
            i += 2;
            continue;
        }
        i += 6;
        if (cp == 0)
            has_nul = true;
        if (is_low_surrogate(cp))
            return TextVerdict::NotUtf8; // a low surrogate with no high one before it
        if (!is_high_surrogate(cp))
            continue;
        unsigned low = 0;
        if (i + 1 < s.size() && s[i] == '\\' && s[i + 1] == 'u' && read_hex4(s, i + 2, low) &&
            is_low_surrogate(low)) {
            i += 6;
            continue;
        }
        return TextVerdict::NotUtf8; // a high surrogate not followed by a low one
    }
    return has_nul ? TextVerdict::HasNul : TextVerdict::Ok;
}

/// Builds the tree as nlohmann's own DOM parser would, with three refusals added: a key already
/// seen in the same object (keys arrive decoded, so "a" and "a" are the same key), nesting
/// past kMaxJsonDepth (the raw-text pre-scan already refused it; this is the backstop that keeps
/// the tree's depth a property of this class, not of the scan), and an integer literal that fits
/// neither int64 nor uint64 (nlohmann hands it over as a rounded double).
class StrictSax final : public nlohmann::json_sax<json> {
public:
    explicit StrictSax(json& root) noexcept : root_(root) {}

    [[nodiscard]] JsonFault fault() const noexcept { return fault_; }

    bool null() override { return put(json(nullptr)); }
    bool boolean(bool val) override { return put(json(val)); }
    bool number_integer(number_integer_t val) override { return put(json(val)); }
    bool number_unsigned(number_unsigned_t val) override { return put(json(val)); }
    bool number_float(number_float_t val, const string_t& raw) override {
        // No fraction and no exponent: an integer literal outside 64 bits, rounded. Refused.
        if (raw.find_first_of(".eE") == string_t::npos)
            return refuse(JsonFault::Malformed);
        return put(json(val));
    }
    bool string(string_t& val) override { return put(json(std::move(val))); }
    bool binary(binary_t& /*val*/) override {
        return refuse(JsonFault::Malformed);
    } // CBOR etc. only

    bool start_object(std::size_t /*elements*/) override {
        if (!open(json::object()))
            return false;
        keys_.emplace_back();
        return true;
    }
    bool key(string_t& val) override {
        // key() is only ever called with an object innermost, so keys_.back() is that object's set.
        if (!keys_.back().insert(val).second)
            return refuse(JsonFault::DuplicateKey);
        key_ = std::move(val);
        return true;
    }
    bool end_object() override {
        keys_.pop_back();
        stack_.pop_back();
        return true;
    }

    bool start_array(std::size_t /*elements*/) override { return open(json::array()); }
    bool end_array() override {
        stack_.pop_back();
        return true;
    }

    bool parse_error(std::size_t /*position*/, const std::string& /*last_token*/,
                     const nlohmann::json::exception& /*ex*/) override {
        return refuse(JsonFault::Malformed);
    }

private:
    bool refuse(JsonFault f) noexcept {
        fault_ = f;
        return false;
    }

    /// Places `v` as the root, the next array element or the value of the pending key. The
    /// pointer stays valid while `v` is innermost: nothing else is added to its parent until it
    /// closes, so an array parent never reallocates under it.
    json* place(json&& v) {
        if (stack_.empty()) {
            root_ = std::move(v);
            return &root_;
        }
        json& top = *stack_.back();
        if (top.is_array()) {
            top.push_back(std::move(v));
            return &top.back();
        }
        json& slot = top[key_];
        slot = std::move(v);
        return &slot;
    }

    bool put(json&& v) {
        place(std::move(v));
        return true;
    }

    bool open(json&& container) {
        if (stack_.size() >= static_cast<std::size_t>(kMaxJsonDepth))
            return refuse(JsonFault::TooDeep);
        stack_.push_back(place(std::move(container)));
        return true;
    }

    json& root_;
    std::vector<json*> stack_;                          // open containers, outermost first
    std::vector<std::unordered_set<std::string>> keys_; // keys seen, one set per open object
    std::string key_;                                   // the key whose value comes next
    JsonFault fault_ = JsonFault::Malformed;
};

/// RFC 6901 array index: "0", or digits with no leading zero, that fit a size_t.
[[nodiscard]] std::optional<std::size_t> array_index(std::string_view token) noexcept {
    if (token.empty() || (token.size() > 1 && token[0] == '0'))
        return std::nullopt;
    std::size_t v = 0;
    for (const char c : token) {
        if (c < '0' || c > '9')
            return std::nullopt;
        const auto d = static_cast<std::size_t>(c - '0');
        if (v > (SIZE_MAX - d) / 10)
            return std::nullopt;
        v = v * 10 + d;
    }
    return v;
}

/// One reference token of a pointer's string form, with "~1" -> '/' and "~0" -> '~' undone in a
/// single left-to-right pass (so "~01" is "~1", as RFC 6901 section 4 requires).
[[nodiscard]] std::string unescape_token(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '~' && i + 1 < raw.size() && (raw[i + 1] == '0' || raw[i + 1] == '1')) {
            out.push_back(raw[i + 1] == '0' ? '~' : '/');
            ++i;
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

/// Overwrites the bytes of `s` with zeros and keeps its length. The writes go through a volatile
/// pointer, so the compiler cannot drop them as dead stores before a destructor runs.
void zero_bytes(std::string& s) noexcept {
    volatile char* p = s.data();
    for (std::size_t i = 0; i < s.size(); ++i)
        p[i] = 0;
}

/// Zeroes the strings of `root` when it goes out of scope, unless `keep()` was called. `root` is
/// the tree parse_strict is building, so this runs on every refusal and on an exception.
class PartialTreeWipe {
public:
    explicit PartialTreeWipe(json& root) noexcept : root_(root) {}
    ~PartialTreeWipe() {
        if (!keep_)
            zero_strings(root_);
    }
    PartialTreeWipe(const PartialTreeWipe&) = delete;
    PartialTreeWipe& operator=(const PartialTreeWipe&) = delete;
    PartialTreeWipe(PartialTreeWipe&&) = delete;
    PartialTreeWipe& operator=(PartialTreeWipe&&) = delete;

    void keep() noexcept { keep_ = true; }

private:
    json& root_;
    bool keep_ = false;
};

} // namespace

std::string_view json_fault_name(JsonFault fault) noexcept {
    switch (fault) {
    case JsonFault::TooLarge:
        return "too_large";
    case JsonFault::TooManyValues:
        return "too_many_values";
    case JsonFault::TooDeep:
        return "too_deep";
    case JsonFault::DuplicateKey:
        return "duplicate_key";
    case JsonFault::NotUtf8:
        return "not_utf8";
    case JsonFault::Malformed:
        return "malformed";
    case JsonFault::kCount:
        break;
    }
    return "unknown";
}

void zero_strings(json& tree) noexcept {
    // Recursive, one small frame per level. The depth is the tree's depth, and every tree this
    // module builds is at most kMaxJsonDepth deep (StrictSax refuses to open a deeper container),
    // so the stack use is bounded by that cap (a deeper tree built elsewhere would use more). It
    // allocates nothing and cannot throw: a container iterates its values directly, with no key
    // copy.
    if (tree.is_string()) {
        zero_bytes(tree.get_ref<std::string&>());
        return;
    }
    if (tree.is_object() || tree.is_array()) {
        for (auto& child : tree)
            zero_strings(child);
    }
}

std::expected<json, JsonFault> parse_strict(std::string_view body, std::size_t max_bytes) {
    if (body.size() > max_bytes)
        return std::unexpected(JsonFault::TooLarge);
    if (json_exceeds_value_count(body, kMaxJsonValues))
        return std::unexpected(JsonFault::TooManyValues);
    if (mcp::json_exceeds_depth(body, kMaxJsonDepth))
        return std::unexpected(JsonFault::TooDeep);
    switch (scan_text(body)) {
    case TextVerdict::NotUtf8:
        return std::unexpected(JsonFault::NotUtf8);
    case TextVerdict::HasNul:
        return std::unexpected(JsonFault::Malformed);
    case TextVerdict::Ok:
        break;
    }
    // nlohmann skips a leading byte-order mark; RFC 8259 section 8.1 forbids sending one, and a
    // reader that keeps it would see a different first byte. Refused, not skipped.
    if (body.starts_with("\xEF\xBB\xBF"))
        return std::unexpected(JsonFault::Malformed);

    json root;
    // The tree is partial when the parse stops early. A document the parser refuses may hold a
    // secret in a string it had already stored (a token answer with a repeated key, or with bytes
    // after the object), so every string of the partial tree is zeroed on every way out except
    // success, an exception included. Object keys and the library's own buffers are not zeroed.
    PartialTreeWipe wipe{root};
    StrictSax sax(root);
    bool ok = false;
    try {
        ok = json::sax_parse(body.begin(), body.end(), &sax, json::input_format_t::json,
                             /*strict=*/true, /*ignore_comments=*/false);
    } catch (const json::exception&) {
        // The SAX parser reports through parse_error() and does not throw; this is a backstop so
        // a library change can never turn a hostile body into an exception.
        return std::unexpected(JsonFault::Malformed);
    }
    if (!ok)
        return std::unexpected(sax.fault());
    wipe.keep();
    return root;
}

const json* pointer_get(const json& doc, const json::json_pointer& ptr) {
    // Only an allocation failure throws (std::bad_alloc, from to_string or unescape_token); it
    // propagates, so the caller cannot mistake it for an absent value.
    // json_pointer keeps its tokens private; its string form is canonical ("/a~1b/0"), so
    // splitting on '/' recovers them exactly (a '/' inside a token is always "~1").
    const std::string text = ptr.to_string();
    const json* cur = &doc;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t next = text.find('/', pos + 1);
        const std::size_t end = next == std::string::npos ? text.size() : next;
        const std::string token =
            unescape_token(std::string_view(text).substr(pos + 1, end - pos - 1));
        if (cur->is_object()) {
            const auto it = cur->find(token);
            if (it == cur->end())
                return nullptr;
            cur = &*it;
        } else if (cur->is_array()) {
            const auto idx = array_index(token); // "-" and non-canonical forms: no value
            if (!idx || *idx >= cur->size())
                return nullptr;
            cur = &(*cur)[*idx];
        } else {
            return nullptr; // a scalar has no children
        }
        pos = end;
    }
    return cur;
}

} // namespace yuzu::server::outbound
