// session_bridge_wire.hpp -- the frames between the agent daemon and a user-session helper, the
// checks the daemon applies to what a helper sends, and the payload budgets both sides use.
//
// The helper runs as the signed-in user, so every byte it sends is untrusted: a frame is decoded
// strictly (one layout, defined once for both directions) and a row is reduced to the form the
// server will parse BEFORE it is checked for a key only the daemon may write.
//
// Frame: u32 LE body length (kHeaderBytes..kMaxFrameBody) | u8 type | u32 LE id | fields.
// Field: u32 LE length | bytes. An integer is a field of exactly its width; a list is a u16 count
// field followed by that many entries.
//
// Platform-agnostic pure C++, no OS call, no I/O (the agents/shared leaf-helper convention), so the
// fuzz harness builds it without agent core.
#pragma once

#include "wire_utf8.hpp"

#include <yuzu/plugin.h> // the typed result enums and the YUZU_STREAM_* / YUZU_COLLECT_* values

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace yuzu::shared::session_wire {

inline constexpr std::uint16_t kProtocolVersion = 1;
inline constexpr std::size_t kLengthBytes = 4;
inline constexpr std::size_t kHeaderBytes = 5; // type + id
inline constexpr std::size_t kMaxFrameBody = 1024 * 1024;

inline constexpr std::size_t kMaxPlugins = 64; // Hello plugins and HelloAck names
inline constexpr std::size_t kMaxParams = 64;
inline constexpr std::size_t kMaxStorageValues = 16;
inline constexpr std::size_t kMaxStorageValueBytes = 4096;
inline constexpr std::size_t kMaxNameBytes = 64;
inline constexpr std::size_t kMaxPathBytes = 32767;
inline constexpr std::size_t kSha256HexBytes = 64;
inline constexpr std::size_t kMaxProvenanceBytes = 256;

// One payload budget for both sides: what a call may capture in the helper, and what a Result may
// carry (the capture plus the host's truncation sentinel).
inline constexpr std::size_t kCallCaptureCap = 960 * 1024;
inline constexpr std::size_t kResultOutputMax = kCallCaptureCap + 128;
static_assert(kResultOutputMax + kMaxProvenanceBytes + 64 <= kMaxFrameBody);

inline constexpr std::size_t kStreamRowsPerRun = 64;
inline constexpr std::size_t kStreamRowMax = 4096;
inline constexpr std::size_t kStreamRowBytesPerRun = 32768;
static_assert(kStreamRowsPerRun == YUZU_STREAM_MAX_ROWS);
static_assert(kStreamRowMax == YUZU_STREAM_MAX_ROW_BYTES);
static_assert(kStreamRowBytesPerRun == YUZU_STREAM_MAX_BYTES);

inline constexpr std::uint8_t kByeReasonIdle = 1;

// ── Messages ─────────────────────────────────────────────────────────────────

struct PluginFile {
    std::string path; ///< UTF-8
    std::string sha256;
};
struct KeyValue {
    std::string key;
    std::string value;
    friend bool operator==(const KeyValue&, const KeyValue&) = default;
};

// Daemon to helper.
struct Hello {
    std::uint16_t version{kProtocolVersion};
    std::uint32_t idle_s{0};
    std::vector<PluginFile> plugins;
};
struct Call {
    std::string plugin;
    std::string action;
    std::uint32_t deadline_s{0};
    std::vector<KeyValue> params;
    std::vector<KeyValue> kv;
};
struct StreamStart {
    std::string plugin;
    std::string collector;
    std::int64_t expires_at{0};
    std::vector<KeyValue> params;
    std::vector<KeyValue> kv;
};
struct Cancel {};
struct Bye {};

// Helper to daemon.
struct HelloAck {
    std::uint16_t version{kProtocolVersion};
    std::vector<std::string> names;
};
struct Result {
    std::int32_t rc{0};
    std::uint8_t status{0};
    std::uint8_t completeness{0};
    std::uint8_t truncated{0};
    std::string provenance;
    std::string output;
};
struct Row {
    std::string text;
};
struct StreamEnd {
    std::int32_t rc{0};
};
struct HelperBye {
    std::uint8_t reason{kByeReasonIdle};
};

using Body = std::variant<Hello, Call, StreamStart, Cancel, Bye, HelloAck, Result, Row, StreamEnd,
                          HelperBye>;
/// The type byte of each Body alternative, in the variant's order.
inline constexpr std::uint8_t kFrameTypes[] = {1, 2, 3, 4, 5, 16, 17, 18, 19, 20};
static_assert(std::size(kFrameTypes) == std::variant_size_v<Body>);

struct Frame {
    std::uint32_t id{0}; ///< the call or stream run a frame belongs to; 0 for the channel itself
    Body body;
};

enum class WireError {
    bad_length,     ///< the frame is shorter or longer than its length says, or over the limit
    unknown_type,
    bad_field,      ///< a field is missing, short, or longer than its limit
    bad_identifier, ///< an identifier, hash or C string holds a byte it may not
    too_many,       ///< a list over its count limit
    trailing_bytes,
};

// ── Layout: one definition per message, used by the writer and the reader ───

namespace detail {

enum class Text {
    any,
    c_string, ///< no NUL
    name,     ///< non-empty [A-Za-z0-9_], at most kMaxNameBytes
    path,     ///< non-empty, no NUL
    sha256,   ///< exactly 64 lower-hex characters
};

[[nodiscard]] inline bool text_ok(std::string_view s, Text rule) noexcept {
    const auto name_byte = [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
               c == '_';
    };
    const auto hex_byte = [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); };
    switch (rule) {
    case Text::any:
        return true;
    case Text::c_string:
        return s.find('\0') == std::string_view::npos;
    case Text::name:
        return !s.empty() && std::ranges::all_of(s, name_byte);
    case Text::path:
        return !s.empty() && s.find('\0') == std::string_view::npos;
    case Text::sha256:
        return s.size() == kSha256HexBytes && std::ranges::all_of(s, hex_byte);
    }
    return false;
}

struct Writer {
    std::string out;
    std::optional<WireError> error;

    bool fail(WireError e) {
        error = e;
        return false;
    }
    void raw(std::uint64_t v, std::size_t width) {
        for (std::size_t i = 0; i < width; ++i)
            out.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
    }
    template <class T> bool num(const T& v) {
        raw(sizeof(T), kLengthBytes);
        raw(static_cast<std::uint64_t>(static_cast<std::make_unsigned_t<T>>(v)), sizeof(T));
        return true;
    }
    bool text(const std::string& s, std::size_t max, Text rule) {
        if (s.size() > max)
            return fail(WireError::bad_field);
        if (!text_ok(s, rule))
            return fail(WireError::bad_identifier);
        raw(s.size(), kLengthBytes);
        out += s;
        return true;
    }
    template <class E, class F> bool list(const std::vector<E>& items, std::size_t max, F each) {
        if (items.size() > max)
            return fail(WireError::too_many);
        num(static_cast<std::uint16_t>(items.size()));
        for (const auto& item : items)
            if (!each(item))
                return false;
        return true;
    }
};

struct Reader {
    std::string_view rest;
    std::optional<WireError> error;

    bool fail(WireError e) {
        error = e;
        return false;
    }
    static std::uint64_t le(std::string_view bytes) noexcept {
        std::uint64_t v = 0;
        for (std::size_t i = 0; i < bytes.size(); ++i)
            v |= static_cast<std::uint64_t>(static_cast<unsigned char>(bytes[i])) << (8 * i);
        return v;
    }
    std::optional<std::string_view> field() {
        if (rest.size() < kLengthBytes)
            return std::nullopt;
        const std::uint64_t len = le(rest.substr(0, kLengthBytes));
        if (len > rest.size() - kLengthBytes)
            return std::nullopt;
        const auto bytes = rest.substr(kLengthBytes, static_cast<std::size_t>(len));
        rest.remove_prefix(kLengthBytes + bytes.size());
        return bytes;
    }
    template <class T> bool num(T& v) {
        const auto f = field();
        if (!f || f->size() != sizeof(T))
            return fail(WireError::bad_field);
        v = static_cast<T>(le(*f));
        return true;
    }
    bool text(std::string& s, std::size_t max, Text rule) {
        const auto f = field();
        if (!f || f->size() > max)
            return fail(WireError::bad_field);
        if (!text_ok(*f, rule))
            return fail(WireError::bad_identifier);
        s.assign(*f);
        return true;
    }
    template <class E, class F> bool list(std::vector<E>& items, std::size_t max, F each) {
        std::uint16_t count = 0;
        if (!num(count))
            return false;
        if (count > max) // checked before anything is allocated for it
            return fail(WireError::too_many);
        items.resize(count);
        for (auto& item : items)
            if (!each(item))
                return false;
        return true;
    }
};

/// The fields of one message, in wire order. C is Writer (M const) or Reader (M mutable).
template <class C, class M> bool layout(C& c, M& m) {
    using T = std::remove_const_t<M>;
    const auto params = [&c](auto& p) {
        return c.text(p.key, kMaxFrameBody, Text::c_string) &&
               c.text(p.value, kMaxFrameBody, Text::c_string);
    };
    const auto storage = [&c](auto& p) {
        return c.text(p.key, kMaxNameBytes, Text::name) &&
               c.text(p.value, kMaxStorageValueBytes, Text::any);
    };
    if constexpr (std::is_same_v<T, Hello>) {
        return c.num(m.version) && c.num(m.idle_s) &&
               c.list(m.plugins, kMaxPlugins, [&c](auto& p) {
                   return c.text(p.path, kMaxPathBytes, Text::path) &&
                          c.text(p.sha256, kSha256HexBytes, Text::sha256);
               });
    } else if constexpr (std::is_same_v<T, Call>) {
        return c.text(m.plugin, kMaxNameBytes, Text::name) &&
               c.text(m.action, kMaxNameBytes, Text::name) && c.num(m.deadline_s) &&
               c.list(m.params, kMaxParams, params) && c.list(m.kv, kMaxStorageValues, storage);
    } else if constexpr (std::is_same_v<T, StreamStart>) {
        return c.text(m.plugin, kMaxNameBytes, Text::name) &&
               c.text(m.collector, kMaxNameBytes, Text::name) && c.num(m.expires_at) &&
               c.list(m.params, kMaxParams, params) && c.list(m.kv, kMaxStorageValues, storage);
    } else if constexpr (std::is_same_v<T, HelloAck>) {
        return c.num(m.version) && c.list(m.names, kMaxPlugins, [&c](auto& n) {
            return c.text(n, kMaxNameBytes, Text::name);
        });
    } else if constexpr (std::is_same_v<T, Result>) {
        return c.num(m.rc) && c.num(m.status) && c.num(m.completeness) && c.num(m.truncated) &&
               c.text(m.provenance, kMaxProvenanceBytes, Text::any) &&
               c.text(m.output, kResultOutputMax, Text::any);
    } else if constexpr (std::is_same_v<T, Row>) {
        return c.text(m.text, kStreamRowMax, Text::any);
    } else if constexpr (std::is_same_v<T, StreamEnd>) {
        return c.num(m.rc);
    } else if constexpr (std::is_same_v<T, HelperBye>) {
        if (!c.num(m.reason))
            return false;
        return m.reason == kByeReasonIdle || c.fail(WireError::bad_field);
    } else {
        static_assert(std::is_same_v<T, Cancel> || std::is_same_v<T, Bye>);
        return true;
    }
}

template <std::size_t I = 0> bool read_body(Reader& r, std::uint8_t type, Body& out) {
    if constexpr (I < std::variant_size_v<Body>) {
        if (kFrameTypes[I] == type)
            return layout(r, out.template emplace<I>());
        return read_body<I + 1>(r, type, out);
    } else {
        return r.fail(WireError::unknown_type);
    }
}

} // namespace detail

/// The whole frame, length prefix included. Refuses anything decode_frame() would refuse.
[[nodiscard]] inline std::expected<std::string, WireError> encode_frame(const Frame& frame) {
    detail::Writer w;
    w.raw(0, kLengthBytes); // patched below
    w.raw(kFrameTypes[frame.body.index()], 1);
    w.raw(frame.id, sizeof(frame.id));
    const bool ok = std::visit([&w](const auto& m) { return detail::layout(w, m); }, frame.body);
    if (!ok)
        return std::unexpected(*w.error);
    const std::size_t body = w.out.size() - kLengthBytes;
    if (body > kMaxFrameBody)
        return std::unexpected(WireError::bad_length);
    for (std::size_t i = 0; i < kLengthBytes; ++i)
        w.out[i] = static_cast<char>((body >> (8 * i)) & 0xFF);
    return std::move(w.out);
}

/// The body length announced by the first four bytes of a frame, or nullopt when it is outside the
/// limits. A reader checks this BEFORE it allocates room for the body.
[[nodiscard]] inline std::optional<std::size_t>
body_length(std::span<const std::byte> prefix) noexcept {
    if (prefix.size() < kLengthBytes)
        return std::nullopt;
    const auto n = detail::Reader::le(
        {reinterpret_cast<const char*>(prefix.data()), kLengthBytes});
    if (n < kHeaderBytes || n > kMaxFrameBody)
        return std::nullopt;
    return static_cast<std::size_t>(n);
}

/// Decode exactly one frame, length prefix included.
[[nodiscard]] inline std::expected<Frame, WireError>
decode_frame(std::span<const std::byte> bytes) {
    const auto length = body_length(bytes);
    if (!length || bytes.size() - kLengthBytes != *length)
        return std::unexpected(WireError::bad_length);
    const std::string_view all{reinterpret_cast<const char*>(bytes.data()), bytes.size()};
    Frame frame;
    frame.id = static_cast<std::uint32_t>(
        detail::Reader::le(all.substr(kLengthBytes + 1, sizeof(frame.id))));
    detail::Reader r{all.substr(kLengthBytes + kHeaderBytes), std::nullopt};
    if (!detail::read_body(r, static_cast<std::uint8_t>(all[kLengthBytes]), frame.body))
        return std::unexpected(*r.error);
    if (!r.rest.empty())
        return std::unexpected(WireError::trailing_bytes);
    return frame;
}

// ── What the daemon accepts from a helper ────────────────────────────────────

[[nodiscard]] constexpr YuzuResultStatus clamp_status(std::uint8_t v) noexcept {
    return v <= YUZU_RESULT_STATUS_CONSTRAINED ? static_cast<YuzuResultStatus>(v)
                                               : YUZU_RESULT_STATUS_UNDECLARED;
}
[[nodiscard]] constexpr YuzuResultCompleteness clamp_completeness(std::uint8_t v) noexcept {
    return v <= YUZU_RESULT_COMPLETENESS_PARTIAL ? static_cast<YuzuResultCompleteness>(v)
                                                 : YUZU_RESULT_COMPLETENESS_UNKNOWN;
}
/// Every value but DONE, SUPPRESSED and DECLINED means "run it again".
[[nodiscard]] constexpr std::int32_t clamp_collect_rc(std::int32_t rc) noexcept {
    return rc == YUZU_COLLECT_DONE || rc == YUZU_COLLECT_SUPPRESSED || rc == YUZU_COLLECT_DECLINED
               ? rc
               : YUZU_COLLECT_RETRY;
}

/// Well-formed UTF-8 (a bad byte or NUL becomes '?') with every control byte erased.
[[nodiscard]] inline std::string printable_text(std::string_view text) {
    std::string out{text};
    yuzu::shared::scrub_wire_bytes(out);
    std::erase_if(out, [](char c) {
        const auto u = static_cast<unsigned char>(c);
        return u < 0x20 || u == 0x7F;
    });
    return out;
}

struct SanitizedRows {
    std::vector<std::string> lines;
    std::size_t dropped{0};
};

/// True when the row's key, as the server would read it, is one a helper may send: non-empty
/// printable ASCII and not one of the keys only the daemon writes. The key is the text before the
/// first '|' that no backslash precedes (the whole row when there is none), with "\|" read as "|"
/// (server/core/src/result_parsing.hpp).
[[nodiscard]] inline bool helper_row_key_allowed(std::string_view row) {
    std::size_t end = row.find('|');
    while (end != std::string_view::npos && end > 0 && row[end - 1] == '\\')
        end = row.find('|', end + 1);
    const std::string_view raw = row.substr(0, end);
    std::string key;
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 1 < raw.size() && raw[i + 1] == '|')
            continue;
        const auto u = static_cast<unsigned char>(raw[i]);
        if (u < 0x21 || u > 0x7E)
            return false;
        key.push_back(u >= 'A' && u <= 'Z' ? static_cast<char>(u - 'A' + 'a') : raw[i]);
    }
    return !key.empty() && key != "user" && key != "session" && key != "stream_id" &&
           key != "state" && key != "expires_at" && key != "gap" && key != "trail";
}

/// Reduce a helper's output to rows in the server's own row form, and only then check each key: a
/// byte the server would drop must not be able to hide a reserved key. Empty lines are dropped
/// silently (the server drops them too); every other refused line is counted.
[[nodiscard]] inline SanitizedRows sanitize_output(std::string_view output) {
    SanitizedRows out;
    for (std::size_t pos = 0; pos < output.size();) {
        const std::size_t nl = (std::min)(output.find('\n', pos), output.size());
        std::string line = printable_text(output.substr(pos, nl - pos));
        pos = nl + 1;
        if (line.empty())
            continue;
        if (helper_row_key_allowed(line))
            out.lines.push_back(std::move(line));
        else
            ++out.dropped;
    }
    return out;
}

/// One stream row: refused whole when it is over the row budget, else as sanitize_output().
[[nodiscard]] inline SanitizedRows sanitize_row(std::string_view row) {
    if (row.size() > kStreamRowMax)
        return {{}, 1};
    return sanitize_output(row);
}

} // namespace yuzu::shared::session_wire
