// test_session_bridge_wire.cpp -- the user-session bridge's frame codec, the checks the daemon
// applies to a helper's output (held against the server's own row parser), and the payload budgets
// both sides share. Pure, plus one in-process dispatch for the capture's real truncation sentinel.

#include "local_dispatcher.hpp"
#include "../../server/core/src/result_parsing.hpp"

#include <session_bridge_wire.hpp>
#include <yuzu/plugin.h>

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace wire = yuzu::shared::session_wire;

namespace {

std::span<const std::byte> bytes_of(const std::string& s) {
    return std::as_bytes(std::span{s.data(), s.size()});
}

std::string encoded(const wire::Frame& frame) {
    const auto bytes = wire::encode_frame(frame);
    REQUIRE(bytes.has_value());
    return *bytes;
}

wire::Frame round_trip(const wire::Frame& frame) {
    const std::string bytes = encoded(frame);
    auto back = wire::decode_frame(bytes_of(bytes));
    REQUIRE(back.has_value());
    CHECK(back->id == frame.id);
    CHECK(back->body.index() == frame.body.index());
    CHECK(encoded(*back) == bytes);
    return std::move(*back);
}

wire::WireError decode_error(const std::string& bytes) {
    const auto frame = wire::decode_frame(bytes_of(bytes));
    REQUIRE_FALSE(frame.has_value());
    return frame.error();
}

wire::WireError encode_error(const wire::Frame& frame) {
    const auto bytes = wire::encode_frame(frame);
    REQUIRE_FALSE(bytes.has_value());
    return bytes.error();
}

std::string le(std::uint64_t value, std::size_t width) {
    std::string out;
    for (std::size_t i = 0; i < width; ++i)
        out.push_back(static_cast<char>((value >> (8 * i)) & 0xFF));
    return out;
}

std::string field(std::string_view bytes) { return le(bytes.size(), 4) + std::string{bytes}; }

/// A frame whose fields are written by hand, for layouts the encoder will not produce.
std::string raw_frame(std::uint8_t type, const std::string& fields) {
    return le(fields.size() + wire::kHeaderBytes, 4) + le(type, 1) + le(7, 4) + fields;
}

const std::string kSha(64, 'a');

const std::vector<std::string> kReserved{"user",  "session",    "stream_id",
                                         "state", "expires_at", "gap", "trail"};

/// Every key the SERVER would read from `rows`, under both of its row splits.
std::vector<std::string> server_keys(const std::vector<std::string>& rows) {
    std::string joined;
    for (const auto& row : rows)
        joined += row + "\n";
    std::vector<std::string> keys;
    for (const auto& line : yuzu::server::split_output_lines(joined)) {
        keys.push_back(yuzu::server::split_fields("interaction", line).front());
        keys.push_back(yuzu::server::split_all_pipes(line).front());
    }
    return keys;
}

bool reserved(std::string key) {
    std::ranges::transform(key, key.begin(), [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    });
    return std::ranges::find(kReserved, key) != kReserved.end();
}

int overflowing_execute(YuzuCommandContext* ctx, const char*, const YuzuParam*, size_t) {
    const std::string full(wire::kCallCaptureCap, 'x');
    yuzu_ctx_write_output(ctx, full.c_str());
    yuzu_ctx_write_output(ctx, "late|row");
    return 0;
}

} // namespace

TEST_CASE("session wire: every frame type survives a round trip", "[session_bridge][wire]") {
    {
        const auto f = round_trip({0, wire::Hello{{{"/opt/yuzu/plugins/a.so", kSha}}}});
        const auto& m = std::get<wire::Hello>(f.body);
        REQUIRE(m.plugins.size() == 1);
        CHECK(m.plugins[0].path == "/opt/yuzu/plugins/a.so");
        CHECK(m.plugins[0].sha256 == kSha);
    }
    {
        const auto f = round_trip(
            {5, wire::Call{"interaction", "notify", 119, {{"title", "a|b\n"}, {"empty", ""}},
                           {{"dnd_enabled", "true"}}}});
        const auto& m = std::get<wire::Call>(f.body);
        CHECK(m.plugin == "interaction");
        CHECK(m.action == "notify");
        CHECK(m.deadline_s == 119);
        REQUIRE(m.params.size() == 2);
        CHECK(m.params[0].value == "a|b\n");
        REQUIRE(m.kv.size() == 1);
        CHECK(m.kv[0].key == "dnd_enabled");
        CHECK(m.kv[0].value == "true");
    }
    {
        const auto f = round_trip(
            {6, wire::StreamStart{"interaction", "survey", -2, {{"k", "v"}}, {}}});
        const auto& m = std::get<wire::StreamStart>(f.body);
        CHECK(m.collector == "survey");
        CHECK(m.expires_at == -2);
        CHECK(m.params.size() == 1);
        CHECK(m.kv.empty());
    }
    round_trip({6, wire::Cancel{}});
    round_trip({0, wire::Bye{}});
    {
        const auto f = round_trip({0, wire::HelloAck{{"interaction", "other"}}});
        CHECK(std::get<wire::HelloAck>(f.body).names ==
              std::vector<std::string>{"interaction", "other"});
    }
    {
        const auto f = round_trip({9, wire::Result{-1, 4, 2, 1, "prov", "a|1\nb|2"}});
        const auto& m = std::get<wire::Result>(f.body);
        CHECK(m.rc == -1);
        CHECK(m.status == 4);
        CHECK(m.completeness == 2);
        CHECK(m.truncated == 1);
        CHECK(m.provenance == "prov");
        CHECK(m.output == "a|1\nb|2");
    }
    CHECK(std::get<wire::Row>(round_trip({9, wire::Row{"response|ok"}}).body).text ==
          "response|ok");
    CHECK(std::get<wire::StreamEnd>(round_trip({9, wire::StreamEnd{3}}).body).rc == 3);
    round_trip({0, wire::HelperBye{}});
}

TEST_CASE("session wire: malformed frames are refused", "[session_bridge][wire]") {
    using enum wire::WireError;
    const std::string row = encoded({1, wire::Row{"k|v"}});

    CHECK(decode_error("") == bad_length);
    CHECK(decode_error("\x05\x00\x00") == bad_length); // short header
    CHECK(decode_error(le(4, 4) + "abcd") == bad_length); // body shorter than type and id
    CHECK(decode_error(row.substr(0, row.size() - 1)) == bad_length);
    CHECK(decode_error(row + "x") == bad_length);
    CHECK(decode_error(le(wire::kMaxFrameBody + 1, 4) + std::string(8, '\0')) == bad_length);
    CHECK_FALSE(wire::body_length(bytes_of(le(wire::kMaxFrameBody + 1, 4))).has_value());
    CHECK(wire::body_length(bytes_of(le(wire::kMaxFrameBody, 4))).has_value());

    CHECK(decode_error(raw_frame(9, "")) == unknown_type);
    // Wrong field count: one missing, one too many.
    CHECK(decode_error(raw_frame(18, "")) == bad_field);
    CHECK(decode_error(raw_frame(19, field(le(0, 2)))) == bad_field); // wrong width
    CHECK(decode_error(raw_frame(4, field(le(0, 4)))) == trailing_bytes);
    CHECK(decode_error(raw_frame(19, field(le(0, 4)) + "x")) == trailing_bytes);
    CHECK(decode_error(raw_frame(18, le(100, 4) + "short")) == bad_field);
    CHECK(decode_error(raw_frame(20, field(le(1, 1)))) == trailing_bytes); // a HelperBye has no field

    // Identifiers: a NUL or a byte outside [A-Za-z0-9_] is refused in both directions.
    for (const std::string& bad : {std::string{"a\0b", 3}, std::string{"a b"}, std::string{"a-b"},
                                   std::string{}}) {
        CHECK(encode_error({1, wire::Call{bad, "act", 1, {}, {}}}) == bad_identifier);
        CHECK(encode_error({1, wire::Call{"p", bad, 1, {}, {}}}) == bad_identifier);
        CHECK(decode_error(raw_frame(16, field(le(1, 2)) + field(bad))) ==
              bad_identifier);
    }
    CHECK(encode_error({1, wire::Call{std::string(65, 'a'), "act", 1, {}, {}}}) == bad_field);
    CHECK(encode_error({1, wire::Call{"p", "a", 1, {{"k", std::string{"v\0", 2}}}, {}}}) ==
          bad_identifier);
    CHECK(encode_error({1, wire::Call{"p", "a", 1, {{std::string{"\0", 1}, "v"}}, {}}}) ==
          bad_identifier);
    CHECK(encode_error({0, wire::Hello{{{"/p", std::string(64, 'A')}}}}) == bad_identifier);
    CHECK(encode_error({0, wire::Hello{{{"", kSha}}}}) == bad_identifier);
    CHECK(encode_error({1, wire::Call{"p", "a", 1, {}, {{"k", std::string(4097, 'v')}}}}) ==
          bad_field);
    CHECK(encode_error({1, wire::Result{0, 0, 0, 0, std::string(257, 'p'), ""}}) == bad_field);
    CHECK(encode_error({1, wire::Row{std::string(wire::kStreamRowMax + 1, 'r')}}) == bad_field);
    // Over the frame limit although every field is within its own.
    CHECK(encode_error({1, wire::Call{"p",
                                      "a",
                                      1,
                                      {{"x", std::string(600 * 1024, 'x')},
                                       {"y", std::string(600 * 1024, 'y')}},
                                      {}}}) == bad_length);
}

TEST_CASE("session wire: list limits", "[session_bridge][wire]") {
    using enum wire::WireError;
    const std::vector<wire::KeyValue> many(65, {"k", "v"});
    CHECK(encode_error({1, wire::Call{"p", "a", 1, many, {}}}) == too_many);
    CHECK(encode_error({1, wire::Call{"p", "a", 1, {}, {17, {"k", "v"}}}}) == too_many);
    CHECK(encode_error({0, wire::Hello{{65, {"/p", kSha}}}}) == too_many);
    CHECK(encode_error({0, wire::HelloAck{{65, "n"}}}) == too_many);
    round_trip({1, wire::Call{"p", "a", 1, {64, {"k", "v"}}, {16, {"k", "v"}}}});

    // The decoder checks the announced count before it reads or reserves a single entry.
    const std::string call_head = field("p") + field("a") + field(le(1, 4));
    CHECK(decode_error(raw_frame(2, call_head + field(le(65, 2)))) == too_many);
    CHECK(decode_error(raw_frame(2, call_head + field(le(0, 2)) + field(le(17, 2)))) == too_many);
    CHECK(decode_error(raw_frame(1, field(le(65, 2)))) == too_many);
    CHECK(decode_error(raw_frame(16, field(le(65535, 2)))) == too_many);
}

TEST_CASE("session wire: lower-case hex helpers", "[session_bridge][wire]") {
    const std::uint8_t bytes[] = {0x00, 0x0f, 0xa5, 0xff};
    CHECK(wire::hex_lower(bytes) == "000fa5ff");
    CHECK(wire::hex_lower({}).empty());
    CHECK(wire::is_lower_hex("000fa5ff", 8));
    CHECK_FALSE(wire::is_lower_hex("000fa5ff", 7)); // the length is exact
    CHECK_FALSE(wire::is_lower_hex("000FA5FF", 8)); // lower case only
    CHECK_FALSE(wire::is_lower_hex("000fa5fg", 8));
    CHECK(wire::is_lower_hex("", 0));
}

TEST_CASE("session wire: helper codes are clamped", "[session_bridge][wire]") {
    for (int v = 0; v <= 255; ++v) {
        const auto byte = static_cast<std::uint8_t>(v);
        CHECK(wire::clamp_status(byte) ==
              (v <= 4 ? static_cast<YuzuResultStatus>(v) : YUZU_RESULT_STATUS_UNDECLARED));
        CHECK(wire::clamp_completeness(byte) ==
              (v <= 2 ? static_cast<YuzuResultCompleteness>(v) : YUZU_RESULT_COMPLETENESS_UNKNOWN));
    }
    CHECK(wire::clamp_collect_rc(0) == YUZU_COLLECT_DONE);
    CHECK(wire::clamp_collect_rc(2) == YUZU_COLLECT_SUPPRESSED);
    CHECK(wire::clamp_collect_rc(3) == YUZU_COLLECT_DECLINED);
    for (const int rc : {1, 4, -1, 255, INT32_MIN, INT32_MAX})
        CHECK(wire::clamp_collect_rc(rc) == YUZU_COLLECT_RETRY);
}

TEST_CASE("session wire: a helper cannot write a daemon-only row", "[session_bridge][wire]") {
    const auto out = wire::sanitize_output(
        "user|x\nsession|1\nstream_id|a\nstate|done\nexpires_at|1\ngap|x\ntrail|x\n"
        "response|ok\n\n");
    CHECK(out.lines == std::vector<std::string>{"response|ok"});
    CHECK(out.dropped == 7);
}

TEST_CASE("session wire: rows are reduced to the server's form before the key check",
          "[session_bridge][wire]") {
    // Each of these reads as a reserved key (or hides one) in the server's parser, or tries to.
    const std::vector<std::string> hostile{"us\rer|x",      "user\r|x", "\ruser|x",
                                           "user\r\n|x",    "user",     "USER|x",
                                           "a|b\nuser|x",   "user\\||x", "u\x01ser|x",
                                           "\x7fsession|2", "Gap|y",    "state\t|z"};
    for (const auto& input : hostile) {
        INFO("input: " << input);
        for (const auto& rows : {wire::sanitize_output(input), wire::sanitize_row(input)})
            for (const auto& key : server_keys(rows.lines))
                CHECK_FALSE(reserved(key));
    }
    // The control: taken raw, the server would read a reserved key from the first of them.
    CHECK(reserved(server_keys({hostile.front()}).front()));
}

TEST_CASE("session wire: a row key is non-empty printable ASCII", "[session_bridge][wire]") {
    // A space or non-ASCII byte in the key, and a key that is only a control byte (erased, so
    // nothing is left of it).
    const auto bad = wire::sanitize_output("a b|x\n\x01|x\nk\xc3\xa9y|x\n|x\n ok|x");
    CHECK(bad.lines.empty());
    CHECK(bad.dropped == 5);
    const auto good = wire::sanitize_output("response|ok\nplain line\nquestion_1|a b \xc3\xa9");
    CHECK(good.lines ==
          std::vector<std::string>{"response|ok", "question_1|a b \xc3\xa9"});
    CHECK(good.dropped == 1); // "plain line" is a key holding a space
    CHECK(wire::sanitize_output("key|va\rl\x01ue").lines ==
          std::vector<std::string>{"key|value"});
}

TEST_CASE("session wire: a stream row has its own budget and valid UTF-8",
          "[session_bridge][wire]") {
    STATIC_REQUIRE(wire::kStreamRowsPerRun == YUZU_STREAM_MAX_ROWS);
    STATIC_REQUIRE(wire::kStreamRowMax == YUZU_STREAM_MAX_ROW_BYTES);
    STATIC_REQUIRE(wire::kStreamRowBytesPerRun == YUZU_STREAM_MAX_BYTES);

    const std::string fits = "k|" + std::string(wire::kStreamRowMax - 2, 'v');
    CHECK(wire::sanitize_row(fits).lines.size() == 1);
    const auto over = wire::sanitize_row(fits + "v");
    CHECK(over.lines.empty());
    CHECK(over.dropped == 1);
    const auto scrubbed = wire::sanitize_row(std::string{"k|a\xff\0b", 6});
    CHECK(scrubbed.lines == std::vector<std::string>{"k|a??b"});
}

TEST_CASE("session wire: a truncated capture still fits one Result", "[session_bridge][wire]") {
    static const char* const kActions[] = {"big", nullptr};
    YuzuPluginDescriptor descriptor{};
    descriptor.abi_version = YUZU_PLUGIN_ABI_VERSION;
    descriptor.name = "overflow";
    descriptor.actions = kActions;
    descriptor.execute = overflowing_execute;
    yuzu::agent::LocalDispatcher dispatcher;
    const auto run = dispatcher.run(&descriptor, "big", {}, wire::kCallCaptureCap);
    REQUIRE(run.truncated);
    REQUIRE(run.captured.size() > wire::kCallCaptureCap); // the capture plus the sentinel
    CHECK(run.captured.size() <= wire::kResultOutputMax);

    const auto back = round_trip(
        {1, wire::Result{0, 0, 0, 1, std::string(wire::kMaxProvenanceBytes, 'p'), run.captured}});
    CHECK(std::get<wire::Result>(back.body).truncated == 1);
    CHECK(std::get<wire::Result>(back.body).output == run.captured);
}
