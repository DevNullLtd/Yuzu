/**
 * test_result_set_matcher.cpp — unit coverage for the async result-set
 * membership matcher (scope walking PR-D, design §3.3).
 *
 * The matcher is a pure function of (matcher_json, status, output), so it
 * needs no SQLite / dispatch / tracker fixtures — every per-producer rule
 * (SUCCESS default, echo_rows_ge, any_response, column/op/value over both the
 * echo pipe shape and a JSON array-of-objects) is asserted directly here. The
 * server maintenance thread is a thin caller; this is where the rule lives.
 */

#include "../../../agents/plugins/antivirus/src/antivirus_parsers.hpp" // the rows the plugin writes
#include "../../../agents/plugins/processes/src/processes_rows.hpp" // the rows the plugin writes
#include "result_set_matcher.hpp"
#include "agent.pb.h"
#include "live_model.hpp"
#include "result_parsing.hpp"
#include "unverified_frame_registry.hpp"
#include "bundled_content.hpp" // kBundledDefinitions

#include <inventory_status_row.hpp>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace yuzu::server::rs_matcher;

namespace {

static_assert(yuzu::server::rs_matcher::kPluginResultOk == yuzu::agent::v1::CommandResponse::PLUGIN_RESULT_OK);
static_assert(yuzu::server::rs_matcher::kPluginResultConstrained == yuzu::agent::v1::CommandResponse::PLUGIN_RESULT_CONSTRAINED);

// An echo.sql response: `__schema__` header, `|`-joined rows, `__total__` trailer.
std::string echo_rows(int n, const std::string& col = "pid") {
    std::string out = "__schema__|" + col;
    for (int i = 0; i < n; ++i)
        out += "\n" + std::to_string(1000 + i);
    out += "\n__total__|" + std::to_string(n);
    return out;
}
constexpr int kOk = kStatusSuccess; // 1
constexpr int kFail = 2;            // any non-SUCCESS
} // namespace

TEST_CASE("matcher: non-success response never qualifies", "[result_set][matcher]") {
    // Even a matcher that would otherwise pass must reject a failed exec —
    // an errored plugin is not evidence of a hit.
    REQUIRE_FALSE(response_matches("", kFail, echo_rows(5)));
    REQUIRE_FALSE(response_matches(R"({"kind":"any_response"})", kFail, echo_rows(5)));
    REQUIRE_FALSE(response_matches(R"({"kind":"echo_rows_ge","n":1})", kFail, echo_rows(5)));
}

TEST_CASE("matcher: empty / blank matcher = SUCCESS default", "[result_set][matcher]") {
    REQUIRE(response_matches("", kOk, "anything"));
    REQUIRE(response_matches("{}", kOk, "anything"));
    // Unparseable JSON falls back to the SUCCESS default rather than emptying.
    REQUIRE(response_matches("not json", kOk, "anything"));
}

TEST_CASE("matcher: any_response includes every SUCCESS responder", "[result_set][matcher]") {
    REQUIRE(response_matches(R"({"kind":"any_response"})", kOk, echo_rows(0)));
    REQUIRE(response_matches(R"({"kind":"any_response"})", kOk, "error|whatever"));
    REQUIRE_FALSE(response_matches(R"({"kind":"any_response"})", kFail, echo_rows(3)));
}

TEST_CASE("matcher: echo_rows_ge thresholds on row count", "[result_set][matcher]") {
    REQUIRE(response_matches(R"({"kind":"echo_rows_ge","n":1})", kOk, echo_rows(1)));
    REQUIRE(response_matches(R"({"kind":"echo_rows_ge","n":1})", kOk, echo_rows(5)));
    REQUIRE_FALSE(response_matches(R"({"kind":"echo_rows_ge","n":1})", kOk, echo_rows(0)));
    REQUIRE(response_matches(R"({"kind":"echo_rows_ge","n":3})", kOk, echo_rows(3)));
    REQUIRE_FALSE(response_matches(R"({"kind":"echo_rows_ge","n":3})", kOk, echo_rows(2)));
    // n defaults to 1 when omitted.
    REQUIRE(response_matches(R"({"kind":"echo_rows_ge"})", kOk, echo_rows(1)));
    REQUIRE_FALSE(response_matches(R"({"kind":"echo_rows_ge"})", kOk, echo_rows(0)));
}

TEST_CASE("matcher: echo error output counts as 0 rows", "[result_set][matcher]") {
    REQUIRE(echo_row_count("error|missing required 'sql' parameter") == 0);
    REQUIRE_FALSE(response_matches(R"({"kind":"echo_rows_ge","n":1})", kOk, "error|nope"));
}

TEST_CASE("matcher: echo_row_count trailer + fallback", "[result_set][matcher]") {
    REQUIRE(echo_row_count(echo_rows(4)) == 4);
    REQUIRE(echo_row_count(echo_rows(0)) == 0);
    // No trailer → fall back to counting data lines (schema excluded).
    REQUIRE(echo_row_count("__schema__|a\nx\ny") == 2);
    REQUIRE(echo_row_count("") == 0);
    CHECK(echo_row_count("__schema__|name\n__schema__suffix\n__total__suffix") == 2);
    CHECK(echo_row_count("__schema__|name\ndata__total__|9999") == 1);
    CHECK(echo_row_count("__schema__|name\n__total__|9999\nhealth") == 1);
    CHECK_FALSE(response_matches(R"({"column":"forged","op":"eq","value":"match"})", kOk,
                                 "__schema__|name\n__schema__|forged\nmatch\n__total__|2"));
    const yuzu::server::rs_matcher::ParsedMatcher legacy(R"({"column":"name","op":"eq","value":"target"})");
    CHECK(legacy.evaluate(kOk, "__schema__|name\n__schema__|other\ntarget\n__total__|2") ==
          yuzu::server::rs_matcher::RowMatch::MalformedValue);
    CHECK(legacy.evaluate(kOk, "__schema__|name\n__total__|99\ntarget") ==
          yuzu::server::rs_matcher::RowMatch::True);
    CHECK(legacy.evaluate(kOk, "__schema__|name\ntarget\n__schema__|other\nx") ==
          yuzu::server::rs_matcher::RowMatch::True);
    CHECK(legacy.evaluate(kOk, "__schema__|name\ntarget\n__total__|99\nx") ==
          yuzu::server::rs_matcher::RowMatch::True);
    const yuzu::server::rs_matcher::ParsedMatcher two(R"({"kind":"echo_rows_ge","n":2})");
    CHECK(two.evaluate(kOk, "__schema__|name\na\nb\n__total__|99\nx") ==
          yuzu::server::rs_matcher::RowMatch::True);
    CHECK(two.evaluate(kOk, "__schema__|name\na\n__total__|99\nx") ==
          yuzu::server::rs_matcher::RowMatch::True);
    CHECK(two.evaluate(kOk, "__schema__|name\na\nb\n__schema__|other\n__total__|0") ==
          yuzu::server::rs_matcher::RowMatch::MalformedValue);
    const auto display = yuzu::server::split_output_lines("__schema__|real\n__sche\rma__|data");
    REQUIRE(display.size() == 2);
    CHECK(yuzu::server::is_echo_protocol_line(display[0]));
    CHECK_FALSE(yuzu::server::is_echo_protocol_line(display[1]));
}

TEST_CASE("matcher: echo_row_count malformed __total__ trailer falls back to line count",
          "[result_set][matcher]") {
    // Trailing characters or a negative value must not be trusted as the authoritative count.
    REQUIRE(echo_row_count("__schema__|a\nx\ny\n__total__|12abc") == 2);
    REQUIRE(echo_row_count("__schema__|a\nx\ny\n__total__|-5") == 2);
    REQUIRE(echo_row_count("__schema__|a\nx\ny\n__total__|") == 2);
    // A well-formed trailer still wins over the line count.
    REQUIRE(echo_row_count("__schema__|a\nx\ny\n__total__|7") == 7);
    REQUIRE(echo_row_count("__schema__|a\nx\ny\n__total__|7\n") == 7);
}

TEST_CASE("matcher: echo_row_count __total__ trailer edge values", "[result_set][matcher]") {
    // Out of int range: from_chars reports result_out_of_range, so the line count is used.
    REQUIRE(echo_row_count("__schema__|a\nx\ny\n__total__|99999999999") == 2);
    // INT_MAX is representable and accepted.
    REQUIRE(echo_row_count("__schema__|a\nx\ny\n__total__|2147483647") == 2147483647);
    // Zero is a valid count (`n >= 0` is inclusive): it wins over the two data lines.
    REQUIRE(echo_row_count("__schema__|a\nx\ny\n__total__|0") == 0);
    // A CRLF-terminated trailer is not fully consumed (the '\r' remains), so the line count is
    // used. Accepted behaviour: agent core joins plugin output lines with '\n' only (agent.cpp flush_output_locked), so a real agent does not emit a CR.
    REQUIRE(echo_row_count("__schema__|a\nx\ny\n__total__|7\r\n") == 2);
    // Two trailers: rfind selects the last one.
    REQUIRE(echo_row_count("__schema__|a\nx\n__total__|5\n__total__|7") == 7);
}

TEST_CASE("matcher: unknown kind excludes conservatively", "[result_set][matcher]") {
    REQUIRE_FALSE(response_matches(R"({"kind":"does_not_exist"})", kOk, echo_rows(9)));
}

// Echo rename: a stale client still sending the pre-rename kind literal used to be admitted (202)
// and then match nobody - an empty set indistinguishable from "no device matched". Admission now
// refuses any kind outside the closed set {any_response, echo_rows_ge}.
TEST_CASE("matcher: validate_matcher refuses a kind outside the closed set and names it",
          "[result_set][matcher][echo_rename]") {
    const std::string old_kind = R"({"kind":"tar_rows_ge","n":1})"; // legacy spelling, on purpose
    const auto err = validate_matcher(old_kind);
    REQUIRE(err.has_value());
    CHECK(err->find("tar_rows_ge") != std::string::npos);
    CHECK(err->find("echo_rows_ge") != std::string::npos);
    CHECK(validate_matcher_object(nlohmann::json::parse(old_kind)).has_value());
    CHECK(validate_matcher(R"({"kind":""})").has_value());
    CHECK(validate_matcher(R"({"kind":"does_not_exist"})").has_value());

    // The renamed kind is admitted and matches on the same output the old literal would have.
    const auto out = echo_rows(2);
    CHECK_FALSE(validate_matcher(R"({"kind":"echo_rows_ge","n":1})").has_value());
    CHECK(response_matches(R"({"kind":"echo_rows_ge","n":1})", kOk, out));
    CHECK_FALSE(validate_matcher(R"({"kind":"any_response"})").has_value());
}

TEST_CASE("matcher: column op over echo pipe shape", "[result_set][matcher]") {
    std::string out = "__schema__|pid|sha256\n42|abc\n43|def\n__total__|2";
    REQUIRE(response_matches(R"({"column":"sha256","op":"eq","value":"abc"})", kOk, out));
    REQUIRE(response_matches(R"({"column":"sha256","op":"eq","value":"def"})", kOk, out));
    REQUIRE_FALSE(response_matches(R"({"column":"sha256","op":"eq","value":"zzz"})", kOk, out));
    // in / value_set
    REQUIRE(response_matches(R"({"column":"sha256","op":"in","value_set":["x","def"]})", kOk, out));
    REQUIRE_FALSE(
        response_matches(R"({"column":"sha256","op":"in","value_set":["x","y"]})", kOk, out));
    // contains
    REQUIRE(response_matches(R"({"column":"sha256","op":"contains","value":"e"})", kOk, out));
    // exists (non-empty cell)
    REQUIRE(response_matches(R"({"column":"pid","op":"exists"})", kOk, out));
    // unknown column never matches
    REQUIRE_FALSE(response_matches(R"({"column":"nope","op":"exists"})", kOk, out));
}

TEST_CASE("matcher: column op over JSON array-of-objects fallback", "[result_set][matcher]") {
    std::string out = R"([{"sha256":"bad1","path":"/a"},{"sha256":"good","path":"/b"}])";
    REQUIRE(response_matches(R"({"column":"sha256","op":"in","value_set":["bad1","bad2"]})", kOk,
                             out));
    REQUIRE_FALSE(
        response_matches(R"({"column":"sha256","op":"in","value_set":["nope"]})", kOk, out));
    // {"rows":[...]} envelope is also accepted.
    std::string env = R"({"rows":[{"n":7}]})";
    REQUIRE(response_matches(R"({"column":"n","op":"eq","value":"7"})", kOk, env));
}

TEST_CASE("matcher: malformed column matcher falls back to default", "[result_set][matcher]") {
    // Has neither value nor value_set for eq → row never satisfies, but the
    // matcher SHAPE is recognised, so it's not the "typo → default" path; it
    // simply finds no matching row. A SUCCESS responder with such a matcher
    // and no rows yields no membership.
    std::string out = "__schema__|c\nv\n__total__|1";
    REQUIRE_FALSE(response_matches(R"({"column":"c","op":"eq"})", kOk, out));
    // A matcher object with neither kind nor column is treated as default.
    REQUIRE(response_matches(R"({"foo":"bar"})", kOk, out));
}

// #4644: `m.value("n", 1)` THREW on a wrong-typed n (string/null/array/object), and the
// maintenance tick calls response_matches for every pending set without a try/catch, so one bad
// stored matcher re-threw every 2 s and starved the GC and retention reaps behind it. A numeric n
// outside int range also wrapped (4294967297 read as 1). Now a malformed n fails CLOSED like an
// unknown kind: nobody qualifies, nothing throws.
TEST_CASE("matcher: a malformed echo_rows_ge n never throws and matches nobody (#4644)",
          "[result_set][matcher][numeric_params]") {
    const std::vector<std::string> bad_n = {
        "\"2\"", "\"\"", "null", "true", "[]", "{}", "5.5", "1e3", "4294967297",
        "-4294967295", "9223372036854775808", "18446744073709551615", "2147483648",
        // Below 1 parses as a valid int but is refused at admission; a row stored before that
        // refusal must not read `count >= 0` as "every responder qualifies".
        "0", "-1", "-2147483648"};
    for (const auto& n : bad_n) {
        const std::string m = R"({"kind":"echo_rows_ge","n":)" + n + "}";
        INFO(m);
        bool r = true;
        REQUIRE_NOTHROW(r = response_matches(m, kOk, echo_rows(5)));
        CHECK_FALSE(r);
    }

    // The maintenance tick walks every pending set in one loop: a bad set must not stop the
    // sets after it (the old code threw out of the loop on the first one).
    const std::vector<std::string> pending = {R"({"kind":"echo_rows_ge","n":"x"})",
                                              R"({"kind":"echo_rows_ge","n":2})",
                                              R"({"kind":"any_response"})"};
    std::vector<bool> member;
    REQUIRE_NOTHROW([&] {
        for (const auto& m : pending)
            member.push_back(response_matches(m, kOk, echo_rows(3)));
    }());
    REQUIRE(member.size() == 3);
    CHECK_FALSE(member[0]);
    CHECK(member[1]);
    CHECK(member[2]);

    // A PRESENT `kind` that is not a string is malformed, not absent: it must not fall through to
    // the accept-all default (or to a column matcher) and so admit every responder.
    for (const char* bad_kind :
         {R"({"kind":1})", R"({"kind":null})", R"({"kind":true})", R"({"kind":["echo_rows_ge"]})",
          R"({"kind":{}})", R"({"kind":1,"column":"sha256","op":"exists"})"}) {
        INFO(bad_kind);
        bool r = true;
        REQUIRE_NOTHROW(r = response_matches(bad_kind, kOk, echo_rows(5)));
        CHECK_FALSE(r);
    }

    // Well-formed thresholds keep their meaning, including the INT_MAX boundary and an absent n.
    CHECK(response_matches(R"({"kind":"echo_rows_ge","n":2147483647})", kOk, echo_rows(3)) == false);
    CHECK(response_matches(R"({"kind":"echo_rows_ge","n":3})", kOk, echo_rows(3)));
    CHECK(response_matches(R"({"kind":"echo_rows_ge"})", kOk, echo_rows(1)));
}

TEST_CASE("matcher: validate_matcher accepts only an integer n of at least 1 (#4644)",
          "[result_set][matcher][numeric_params]") {
    for (const char* ok :
         {"", "{}", R"({"kind":"any_response"})", R"({"kind":"echo_rows_ge"})",
          R"({"kind":"echo_rows_ge","n":1})", R"({"kind":"echo_rows_ge","n":2147483647})",
          R"({"column":"sha256","op":"eq","value":"x"})",
          // n only means something for echo_rows_ge, and an unrecognised shape keeps its default.
          R"({"kind":"any_response","n":"x"})", "not json", "[]"}) {
        INFO(ok);
        CHECK_FALSE(validate_matcher(ok).has_value());
    }
    for (const char* bad :
         {R"({"kind":"echo_rows_ge","n":0})", R"({"kind":"echo_rows_ge","n":-1})",
          R"({"kind":"echo_rows_ge","n":4294967297})",
          R"({"kind":"echo_rows_ge","n":9223372036854775808})",
          R"({"kind":"echo_rows_ge","n":18446744073709551615})", R"({"kind":"echo_rows_ge","n":2147483648})",
          R"({"kind":"echo_rows_ge","n":1e3})", R"({"kind":"echo_rows_ge","n":5.5})",
          R"({"kind":"echo_rows_ge","n":"7"})", R"({"kind":"echo_rows_ge","n":""})",
          R"({"kind":"echo_rows_ge","n":null})", R"({"kind":"echo_rows_ge","n":true})",
          R"({"kind":"echo_rows_ge","n":[]})", R"({"kind":"echo_rows_ge","n":{}})",
          // A present kind that is not a string would otherwise fall through to accept-all.
          R"({"kind":1})", R"({"kind":null})", R"({"kind":true})", R"({"kind":[]})",
          R"({"kind":{}})"}) {
        INFO(bad);
        CHECK(validate_matcher(bad).has_value());
    }
}

// The admission check for a parsed caller `matcher`: a value that is not a JSON object is refused
// here (it used to be dropped, i.e. accept-all), so a producer cannot admit accept-all by calling
// only the validator.
TEST_CASE("matcher: validate_matcher_object refuses a non-object and defers to validate_matcher",
          "[result_set][matcher][numeric_params]") {
    using nlohmann::json;
    for (const char* bad : {"null", "[]", "[1]", "5", "5.5", "true", R"("x")", R"("{}")"}) {
        INFO(bad);
        const auto err = validate_matcher_object(json::parse(bad));
        REQUIRE(err.has_value());
        CHECK(err->find("JSON object") != std::string::npos);
    }
    for (const char* ok : {"{}", R"({"kind":"any_response"})", R"({"kind":"echo_rows_ge","n":3})",
                           R"({"column":"c","op":"eq","value":"v"})"}) {
        INFO(ok);
        CHECK_FALSE(validate_matcher_object(json::parse(ok)).has_value());
    }
    for (const char* bad : {R"({"kind":"echo_rows_ge","n":0})", R"({"kind":1})",
                            R"({"column":5,"op":"eq","value":"v"})"}) {
        INFO(bad);
        CHECK(validate_matcher_object(json::parse(bad)).has_value());
    }
}

// A PRESENT but wrong-typed column / op / value / value_set used to fall through the "unrecognised
// shape" default and admit every responder; a MISSING key keeps that documented default.
TEST_CASE("matcher: a present wrong-typed column/op/value matches nobody and is refused at admission",
          "[result_set][matcher][numeric_params]") {
    const std::string out = "__schema__|c\nv\n__total__|1";
    for (const char* bad :
         {R"({"column":5,"op":"eq","value":"v"})", R"({"column":"c","op":5,"value":"v"})",
          R"({"column":null,"op":"exists"})", R"({"column":["c"],"op":"exists"})",
          R"({"column":"c","op":{},"value":"v"})", R"({"column":"c","op":"eq","value":5})",
          R"({"column":"c","op":"exists","value":true})",
          R"({"column":"c","op":"in","value_set":"v"})", R"({"column":"c","op":"in","value_set":{}})",
          R"({"column":5})", R"({"op":5})"}) {
        INFO(bad);
        bool r = true;
        REQUIRE_NOTHROW(r = response_matches(bad, kOk, out));
        CHECK_FALSE(r);
        CHECK(validate_matcher(bad).has_value());
    }

    // A MISSING key is unchanged: the unrecognised-shape default still admits the responder.
    for (const char* missing : {R"({"column":"c"})", R"({"op":"eq"})", R"({"foo":"bar"})"}) {
        INFO(missing);
        CHECK(response_matches(missing, kOk, out));
        CHECK_FALSE(validate_matcher(missing).has_value());
    }
    // Well-formed column matchers are unaffected.
    CHECK(response_matches(R"({"column":"c","op":"eq","value":"v"})", kOk, out));
    CHECK(response_matches(R"({"column":"c","op":"in","value_set":["v"]})", kOk, out));
    CHECK_FALSE(validate_matcher(R"({"column":"c","op":"in","value_set":["v"]})").has_value());
}

// A JSON-array output cell that is an unsigned integer above INT64_MAX renders as itself. The
// signed read first wrapped 18446744073709551615 to "-1", so `eq "-1"` admitted the responder.
TEST_CASE("matcher: a JSON unsigned cell above INT64_MAX is not read as its int64 wrap",
          "[result_set][matcher]") {
    const std::string out = R"([{"c":18446744073709551615}])";
    CHECK(response_matches(R"({"column":"c","op":"eq","value":"18446744073709551615"})", kOk, out));
    CHECK_FALSE(response_matches(R"({"column":"c","op":"eq","value":"-1"})", kOk, out));
}

// ── declared-column matcher over plain pipe rows ─────────────────────────────
// A plugin that is neither echo nor JSON writes a header row then pipe rows; the column is resolved from the
// definition's declared names, which admission stores in the matcher (bind_declared_columns).
namespace {
const char* kCertSchema =
    R"([{"name":"subject","type":"string"},{"name":"issuer","type":"string"},)"
    R"({"name":"thumbprint","type":"string"},{"name":"not_before","type":"string"},)"
    R"({"name":"not_after","type":"string"},{"name":"serial","type":"string"},)"
    R"({"name":"store","type":"string"},{"name":"key_usage","type":"string"}])";

const char* kCertHeader = "subject|issuer|thumbprint|not_before|not_after|serial|store|key_usage";

std::string cert_matcher(const std::string& column, const std::string& op,
                         const std::string& value = {}) {
    nlohmann::json m{{"column", column}, {"op", op}};
    if (!value.empty())
        m["value"] = value;
    bind_declared_columns(m, kCertSchema, "certificates");
    return m.dump();
}

std::string cert_output(const std::string& extra = {}) {
    return std::string(kCertHeader) +
           "\nCN=a|CN=DigiCert CA|aa|2020|2030|01|Root|sig"
           "\nCN=b|CN=eMudhra Sub CA|bb|2020|2030|02|Root|sig"
           "\nCN=c|CN=Other CA|cc|2020|2030|03|Root|sig" +
           extra;
}
} // namespace

TEST_CASE("matcher: declared columns resolve a plain pipe-row column", "[result_set][matcher]") {
    const auto m = cert_matcher("issuer", "contains", "eMudhra");
    const auto j = nlohmann::json::parse(m);
    REQUIRE(j["declared_columns"].size() == 8);
    REQUIRE(j["declared_columns"][1] == "issuer");
    REQUIRE(j["plugin"] == "certificates");
    REQUIRE(response_matches(m, kOk, cert_output()));
    REQUIRE_FALSE(response_matches(cert_matcher("issuer", "contains", "Nonexistent"), kOk,
                                   cert_output()));
    REQUIRE(response_matches(cert_matcher("issuer", "eq", "CN=Other CA"), kOk, cert_output()));
    REQUIRE_FALSE(response_matches(m, kFail, cert_output()));
}

TEST_CASE("matcher: declared columns skip the header and short status rows",
          "[result_set][matcher]") {
    // The header's own cells would satisfy exists/contains if it were read as data.
    const auto exists = cert_matcher("issuer", "exists");
    REQUIRE_FALSE(response_matches(exists, kOk, kCertHeader));
    REQUIRE_FALSE(response_matches(exists, kOk, std::string(kCertHeader) + "\nstatus|not_found"));
    REQUIRE_FALSE(response_matches(cert_matcher("issuer", "contains", "issuer"), kOk,
                                   std::string(kCertHeader) + "\n"));
    REQUIRE_FALSE(response_matches(exists, kOk, "not_available|no store reachable"));
    REQUIRE(response_matches(exists, kOk, cert_output()));
    // A short status row after real data does not change the verdict either way.
    REQUIRE(response_matches(cert_matcher("issuer", "contains", "eMudhra"), kOk,
                             cert_output("\nstatus|not_found")));
    REQUIRE_FALSE(response_matches(cert_matcher("issuer", "contains", "not_found"), kOk,
                                   "status|not_found"));
}

TEST_CASE("matcher: declared columns keep row width across an escaped pipe",
          "[result_set][matcher]") {
    const std::string out = std::string(kCertHeader) +
                            "\nCN=a\\|b|CN=eMudhra CA|aa|2020|2030|01|Root|sig";
    REQUIRE(response_matches(cert_matcher("issuer", "contains", "eMudhra"), kOk, out));
    REQUIRE(response_matches(cert_matcher("subject", "eq", "CN=a|b"), kOk, out));
    // An UNescaped extra pipe makes the row 9 wide: dropped, not shifted.
    REQUIRE_FALSE(response_matches(
        cert_matcher("issuer", "contains", "eMudhra"), kOk,
        std::string(kCertHeader) + "\nCN=a|b|CN=eMudhra CA|aa|2020|2030|01|Root|sig"));
}

TEST_CASE("matcher: a column outside the declared list binds nothing", "[result_set][matcher]") {
    nlohmann::json m{{"column", "nope"}, {"op", "exists"}};
    bind_declared_columns(m, kCertSchema, "certificates");
    REQUIRE_FALSE(m.contains("declared_columns"));
    REQUIRE_FALSE(m.contains("plugin"));
    nlohmann::json empty{{"column", "issuer"}, {"op", "exists"}};
    bind_declared_columns(empty, "", "certificates");
    REQUIRE_FALSE(empty.contains("declared_columns"));
    nlohmann::json kind{{"kind", "any_response"}, {"column", "issuer"}};
    bind_declared_columns(kind, kCertSchema, "certificates");
    REQUIRE_FALSE(kind.contains("declared_columns"));
}

TEST_CASE("matcher: wrong-typed declared_columns / plugin match nobody", "[result_set][matcher]") {
    const auto good = nlohmann::json::parse(cert_matcher("issuer", "exists"));
    for (const auto& bad : {nlohmann::json("issuer"), nlohmann::json::array({1, 2}),
                            nlohmann::json::object()}) {
        auto m = good;
        m["declared_columns"] = bad;
        REQUIRE_FALSE(response_matches(m.dump(), kOk, cert_output()));
    }
    auto m = good;
    m["plugin"] = 5;
    REQUIRE_FALSE(response_matches(m.dump(), kOk, cert_output()));
}

TEST_CASE("matcher: admission refuses caller-supplied server-authored keys",
          "[result_set][matcher]") {
    const auto dc = validate_matcher(R"({"column":"issuer","op":"exists","declared_columns":["issuer"]})");
    REQUIRE(dc);
    CHECK(dc->find("declared_columns") != std::string::npos);
    const auto pl = validate_matcher(R"({"column":"issuer","op":"exists","plugin":"x"})");
    REQUIRE(pl);
    CHECK(pl->find("plugin") != std::string::npos);
    REQUIRE_FALSE(validate_matcher(R"({"column":"issuer","op":"exists"})"));
}

TEST_CASE("matcher: declared columns leave echo and json matching unchanged",
          "[result_set][matcher]") {
    nlohmann::json m{{"column", "pid"}, {"op", "eq"}, {"value", "1000"}};
    bind_declared_columns(m, kCertSchema, "certificates"); // pid not declared: unchanged
    REQUIRE(response_matches(m.dump(), kOk, echo_rows(2)));
    REQUIRE(response_matches(R"({"column":"sha256","op":"eq","value":"x"})", kOk,
                             R"([{"sha256":"x"}])"));
}

// ── declared columns wider than a key/value plugin's key + remainder schema (#5624) ──
// A definition that OPTS IN with `discriminator: true` on its first column is split on every pipe,
// and a row is a data row only when its field count equals the declared width, so a longer trailer
// and a two-field summary are never data rows. Without the key a definition keeps the key +
// remainder split and never matches a wider declaration. The schemas below are literal ones in the
// object form embed_content.py stores (this binary has no YAML loader): fixtures of the matcher.
namespace {
const char* kFindByHashSchema =
    R"({"columns":[{"name":"row_kind","type":"string","discriminator":true},)"
    R"({"name":"path","type":"string"},{"name":"size","type":"int64"}]})";

// find_by_hash 0.3.0 as an upgraded server still stores it: no discriminator.
const char* kFindByHash030Schema =
    R"({"columns":[{"name":"path","type":"string"},{"name":"size","type":"int64"},)"
    R"({"name":"matches_found","type":"int32"}]})";

// content/definitions/t2_capabilities.yaml: three declared columns, wire rows `match|<line>|<text>`
// and `result|<path>|<type>` (a three-field row whose leading tag is not a declared column).
const char* kSearchSchema =
    R"({"columns":[{"name":"line_number","type":"int32"},{"name":"content","type":"string"},)"
    R"({"name":"total_matches","type":"int32"}]})";
// search_dir 0.4.0 as an upgraded server still stores it: no discriminator.
const char* kSearchDirSchema =
    R"({"columns":[{"name":"path","type":"string"},{"name":"entry_type","type":"string"},)"
    R"({"name":"total_matches","type":"int32"}]})";
// A schema with a row discriminator and `partialWhenConstrained` over `result|<path>|<entry_type>`
// rows (#6478): a fixture of the matcher, not a shipped definition.
const char* kSearchDir050Schema =
    R"({"partialWhenConstrained":true,)"
    R"("columns":[{"name":"row_kind","type":"string","discriminator":true},)"
    R"({"name":"path","type":"string"},{"name":"entry_type","type":"string"}]})";

// A nine-field scan trailer row: a fixture of the matcher, not output of a shipped action.
const char* kTrailer = "truncated|deadline|visited=5|hashed=9|skipped_unreadable=1|"
                       "skipped_symlink=0|skipped_not_regular=0|skipped_oversize=0|"
                       "skipped_network_mount=0";

const char* kHitOutput = "match|/etc/hosts|413\n"
                         "truncated|deadline|visited=5|hashed=9|skipped_unreadable=1|"
                         "skipped_symlink=0|skipped_not_regular=0|skipped_oversize=0|"
                         "skipped_network_mount=0\n"
                         "matches_found|1";

// A device with no hit that skipped one entry: only the trailer and the zero count.
const char* kZeroHitOutput = "truncated|none|visited=5|hashed=0|skipped_unreadable=0|"
                             "skipped_symlink=1|skipped_not_regular=0|skipped_oversize=0|"
                             "skipped_network_mount=0\n"
                             "matches_found|0";

// One column matcher through the production bind + evaluate path.
bool matches(const char* schema, const std::string& column, const std::string& op,
             const std::string& value, std::string_view output) {
    nlohmann::json m{{"column", column}, {"op", op}};
    if (!value.empty())
        m["value"] = value;
    bind_declared_columns(m, schema, "files");
    return response_matches(m.dump(), kOk, output);
}

bool find_by_hash_matches(const std::string& column, const std::string& op,
                          const std::string& value = {}, const char* output = kHitOutput) {
    return matches(kFindByHashSchema, column, op, value, output);
}
} // namespace

TEST_CASE("matcher: a definition that declares a row discriminator matches match rows by "
          "declared position",
          "[result_set][matcher]") {
    CHECK(find_by_hash_matches("row_kind", "eq", "match"));
    CHECK(find_by_hash_matches("path", "contains", "/etc/hosts"));
    CHECK(find_by_hash_matches("path", "exists"));
    CHECK(find_by_hash_matches("size", "eq", "413"));
    CHECK_FALSE(find_by_hash_matches("path", "contains", "/etc/passwd"));
    CHECK_FALSE(find_by_hash_matches("size", "eq", "414"));
}

TEST_CASE("matcher: the trailer and the matches_found summary are not data rows (strict width)",
          "[result_set][matcher]") {
    // Neither row has three fields, so neither can satisfy a column matcher.
    CHECK_FALSE(find_by_hash_matches("row_kind", "eq", "truncated"));
    CHECK_FALSE(find_by_hash_matches("row_kind", "eq", "matches_found"));
    CHECK_FALSE(find_by_hash_matches("size", "contains", "skipped_unreadable=1"));

    // A zero-hit device that skipped an entry is NOT selected by an `exists` matcher: the trailer
    // must not read as a match row.
    CHECK_FALSE(find_by_hash_matches("path", "exists", {}, kZeroHitOutput));
    CHECK_FALSE(find_by_hash_matches("size", "exists", {}, kZeroHitOutput));
    CHECK_FALSE(find_by_hash_matches("row_kind", "exists", {}, kZeroHitOutput));
    CHECK_FALSE(find_by_hash_matches("path", "contains", "none", kZeroHitOutput));
    CHECK_FALSE(find_by_hash_matches("row_kind", "eq", "match", kTrailer));

    // The unreadable-mount-table signal row has one value, so it is not a data row either.
    CHECK_FALSE(find_by_hash_matches("row_kind", "exists", {},
                                     "network_mount_guard|unavailable\nmatches_found|0"));
}

TEST_CASE("matcher: the discriminator is stored only from the definition and only when true",
          "[result_set][matcher]") {
    nlohmann::json opted{{"column", "path"}, {"op", "exists"}};
    bind_declared_columns(opted, kFindByHashSchema, "files");
    CHECK(opted["row_discriminator"] == true);

    // The array form of result_schema binds the same way.
    nlohmann::json array_form{{"column", "path"}, {"op", "exists"}};
    bind_declared_columns(array_form,
                          R"([{"name":"row_kind","type":"string","discriminator":true},)"
                          R"({"name":"path","type":"string"},{"name":"size","type":"int64"}])",
                          "files");
    CHECK(array_form["row_discriminator"] == true);

    // Absent, false, non-boolean, or on a later column: not opted in.
    for (const char* schema :
         {kSearchSchema,
          R"({"columns":[{"name":"line_number","type":"int32","discriminator":false}]})",
          R"({"columns":[{"name":"line_number","type":"int32","discriminator":"true"}]})",
          R"({"columns":[{"name":"x","type":"string"},)"
          R"({"name":"line_number","type":"int32","discriminator":true}]})"}) {
        CAPTURE(schema);
        nlohmann::json m{{"column", "line_number"}, {"op", "exists"}};
        bind_declared_columns(m, schema, "files");
        REQUIRE(m.contains("declared_columns"));
        CHECK_FALSE(m.contains("row_discriminator"));
    }

    // A caller may not supply it, and a wrong-typed stored value matches nobody.
    const auto refused =
        validate_matcher(R"({"column":"path","op":"exists","row_discriminator":true})");
    REQUIRE(refused.has_value());
    CHECK(refused->find("row_discriminator") != std::string::npos);
    nlohmann::json bad = nlohmann::json::parse(opted.dump());
    bad["row_discriminator"] = "yes";
    CHECK_FALSE(response_matches(bad.dump(), kOk, "match|/etc/hosts|413"));
}

TEST_CASE("matcher: real search and search_dir rows never bind one position off without the "
          "opt-in (#5624 review)",
          "[result_set][matcher]") {
    // `search` emits `match|<line>|<content>` against declared line_number/content/total_matches;
    // `search_dir` emits `result|<path>|<type>` against path/entry_type/total_matches. The leading
    // tag is not a declared column, so a three-cell split would read every cell one position
    // early. Without the opt-in these rows split to key + remainder and never match.
    const std::string search =
        "match|19|# localhost name resolution is handled within DNS itself.\ntotal_matches|1";
    CHECK_FALSE(matches(kSearchSchema, "content", "eq", "19", search));
    CHECK_FALSE(matches(kSearchSchema, "content", "eq", "benign", search));
    CHECK_FALSE(matches(kSearchSchema, "line_number", "eq", "match", search));
    CHECK_FALSE(matches(kSearchSchema, "line_number", "eq", "19", search));
    CHECK_FALSE(matches(kSearchSchema, "content", "contains", "localhost", search));

    const std::string search_dir = "result|/tmp/foo|directory\ntotal_matches|1";
    CHECK_FALSE(matches(kSearchDirSchema, "path", "eq", "result", search_dir));
    CHECK_FALSE(matches(kSearchDirSchema, "path", "eq", "/tmp/foo", search_dir));
    CHECK_FALSE(matches(kSearchDirSchema, "entry_type", "eq", "/tmp/foo", search_dir));
    CHECK_FALSE(matches(kSearchDirSchema, "entry_type", "eq", "directory", search_dir));
}

TEST_CASE("matcher: search_dir 0.5.0 result rows are data rows; trailer, count and guard rows never are",
          "[result_set][matcher]") {
    const std::string out = "result|/tmp/foo|directory\n"
                            "network_mount_guard|unavailable\n"
                            "truncated|deadline|visited=5|hashed=0|skipped_unreadable=1|"
                            "skipped_symlink=0|skipped_not_regular=0|skipped_oversize=0|"
                            "skipped_network_mount=0\n"
                            "total_matches|1";
    CHECK(matches(kSearchDir050Schema, "path", "eq", "/tmp/foo", out));
    CHECK(matches(kSearchDir050Schema, "entry_type", "eq", "directory", out));
    CHECK_FALSE(matches(kSearchDir050Schema, "entry_type", "eq", "file", out));
    // none of the non-data rows is a row of the three declared columns
    CHECK_FALSE(matches(kSearchDir050Schema, "path", "eq", "deadline", out));
    CHECK_FALSE(matches(kSearchDir050Schema, "path", "eq", "unavailable", out));
    CHECK_FALSE(matches(kSearchDir050Schema, "path", "eq", "1", out));
    // a device whose only rows are the trailer and the count has no data row
    const std::string none = "truncated|none|visited=5|hashed=0|skipped_unreadable=0|"
                             "skipped_symlink=1|skipped_not_regular=0|skipped_oversize=0|"
                             "skipped_network_mount=0\n"
                             "total_matches|0";
    CHECK_FALSE(matches(kSearchDir050Schema, "path", "exists", "", none));
    // the stored 0.4.0 schema keeps the old never-match behaviour (case above)
}

TEST_CASE("matcher: partialWhenConstrained is bound from the definition only and marks only a "
          "degraded answer unresolved (#6478)",
          "[result_set][matcher]") {
    nlohmann::json m{{"column", "path"}, {"op", "eq"}, {"value", "/tmp/absent"}};
    bind_declared_columns(m, kSearchDir050Schema, "files");
    CHECK(m["partial_when_constrained"] == true);
    // Who matches is unchanged; an UNAVAILABLE (2), PERMISSION_DENIED (3) or CONSTRAINED (4)
    // answer is unresolved. 0 is a row with no typed status and 1 is OK.
    CHECK_FALSE(response_matches(m.dump(), kOk, "total_matches|0"));
    CHECK(kPluginResultUnavailable == 2);
    CHECK(kPluginResultPermissionDenied == 3);
    CHECK(kPluginResultConstrained == 4);
    for (int status : {2, 3, 4}) {
        CAPTURE(status);
        CHECK(constrained_answer_is_unresolved(m.dump(), status));
    }
    for (int status : {0, 1, 5}) {
        CAPTURE(status);
        CHECK_FALSE(constrained_answer_is_unresolved(m.dump(), status));
    }

    // Not opted in: find_by_hash, a stored search_dir 0.4.0, a value that is not the boolean true,
    // and the key on a column or in the array form (it is read from the schema object only).
    for (const char* schema :
         {kFindByHashSchema, kSearchDirSchema,
          R"({"partialWhenConstrained":"true","columns":[{"name":"path","type":"string"}]})",
          R"({"partialWhenConstrained":false,"columns":[{"name":"path","type":"string"}]})",
          R"({"columns":[{"name":"path","type":"string","partialWhenConstrained":true}]})",
          R"([{"name":"path","type":"string","partialWhenConstrained":true}])"}) {
        CAPTURE(schema);
        nlohmann::json other{{"column", "path"}, {"op", "exists"}};
        bind_declared_columns(other, schema, "files");
        REQUIRE(other.contains("declared_columns"));
        CHECK_FALSE(other.contains("partial_when_constrained"));
        CHECK_FALSE(constrained_answer_is_unresolved(other.dump(), 4));
    }
    // A matcher that was never bound carries no key: the default, a kind, text that is not JSON.
    for (const char* unbound : {"", R"({"kind":"any_response"})", R"({"column":"path"})", "{"})
        CHECK_FALSE(constrained_answer_is_unresolved(unbound, 4));

    // A caller may not supply it; a wrong-typed stored value matches nobody and marks nothing.
    const auto refused =
        validate_matcher(R"({"column":"path","op":"exists","partial_when_constrained":true})");
    REQUIRE(refused.has_value());
    CHECK(refused->find("partial_when_constrained") != std::string::npos);
    m["value"] = "/tmp/foo";
    CHECK(response_matches(m.dump(), kOk, "result|/tmp/foo|file"));
    m["partial_when_constrained"] = "yes";
    CHECK_FALSE(response_matches(m.dump(), kOk, "result|/tmp/foo|file"));
    CHECK_FALSE(constrained_answer_is_unresolved(m.dump(), 4));
}

TEST_CASE("matcher: admission refuses a matcher over the size bound (#6478)",
          "[result_set][matcher]") {
    // The bound is on the compact JSON text the routes pass in: a matcher exactly at it passes.
    // One value_set entry carries the size: an entry has no bound of its own.
    nlohmann::json m{{"column", "c"}, {"op", "in"}, {"value_set", nlohmann::json::array({""})}};
    m["value_set"][0] = std::string(kMatcherMaxBytes - m.dump().size(), 'v');
    REQUIRE(m.dump().size() == kMatcherMaxBytes);
    CHECK_FALSE(validate_matcher_object(m));
    m["value_set"][0] = m["value_set"][0].get<std::string>() + "v";
    const auto over = validate_matcher_object(m);
    REQUIRE(over);
    CHECK(*over == "matcher exceeds 65536 bytes as compact JSON");
    // value_set is the part that grows: its entries count together, however short each is.
    nlohmann::json set{{"column", "sha256"}, {"op", "in"}, {"value_set", nlohmann::json::array()}};
    for (int i = 0; i < 900; ++i)
        set["value_set"].push_back(std::string(64, 'a'));
    CHECK_FALSE(validate_matcher_object(set));
    for (int i = 0; i < 100; ++i)
        set["value_set"].push_back(std::string(64, 'a'));
    CHECK(validate_matcher_object(set));
    // A key the matcher does not read counts too, and the text check refuses on length alone.
    CHECK(validate_matcher_object(
        {{"column", "c"}, {"op", "exists"}, {"note", std::string(kMatcherMaxBytes, 'n')}}));
    CHECK(validate_matcher(std::string(kMatcherMaxBytes + 1, ' ')));
}

TEST_CASE("matcher: admission refuses a column, op or value over its byte bound (#6478)",
          "[result_set][matcher]") {
    using nlohmann::json;
    const std::optional<std::string> refused{
        "a matcher field exceeds its bound (column<=128, op<=32, value<=512 bytes)"};
    struct Field {
        const char* key;
        std::size_t bound;
    };
    for (const Field& f : {Field{"column", kMatcherColumnMaxBytes}, Field{"op", kMatcherOpMaxBytes},
                           Field{"value", kMatcherValueMaxBytes}}) {
        INFO(f.key);
        json m{{"column", "c"}, {"op", "eq"}, {"value", "v"}};
        m[f.key] = std::string(f.bound, 'x');
        CHECK_FALSE(validate_matcher_object(m));
        m[f.key] = std::string(f.bound + 1, 'x');
        CHECK(validate_matcher_object(m) == refused);
        // The object's own three keys are bounded whatever its kind: either known kind, an
        // unknown one and one that is not a string.
        for (const json& kind : {json("any_response"), json("echo_rows_ge"), json("x"), json(5)}) {
            m["kind"] = kind;
            CHECK(validate_matcher_object(m) == refused);
        }
    }
    // The bounds count the bytes of the parsed string, not its characters: U+00E9 is two bytes
    // and U+20AC three, so a field can be over its bound with fewer characters than the bound.
    const auto of = [](std::string_view character, std::size_t count) {
        std::string text;
        while (count-- > 0)
            text += character;
        return text;
    };
    CHECK_FALSE(validate_matcher_object(json{{"column", of("\xc3\xa9", 64)}}));
    CHECK(validate_matcher_object(json{{"column", of("\xc3\xa9", 65)}}) == refused);
    CHECK_FALSE(validate_matcher_object(json{{"value", of("\xc3\xa9", 256)}}));
    CHECK(validate_matcher_object(json{{"value", of("\xc3\xa9", 257)}}) == refused);
    CHECK(validate_matcher_object(json{{"column", of("\xe2\x82\xac", 128)}}) == refused);
    // Only those three: a value_set entry and a key the matcher does not read have no bound of
    // their own, and a nested object is not searched.
    const std::string big(kMatcherValueMaxBytes + 1, 'x');
    CHECK_FALSE(validate_matcher_object(
        json{{"column", "c"}, {"op", "in"}, {"value_set", json::array({big, big})}}));
    CHECK_FALSE(validate_matcher_object(
        json{{"column", "c"}, {"op", "exists"}, {"note", json::object({{"value", big}})}}));
    // A field over its bound is reported ahead of the whole-matcher bound, as the MCP tool did.
    CHECK(validate_matcher_object(
              json{{"column", big}, {"note", std::string(kMatcherMaxBytes, 'n')}}) ==
          std::string(kMatcherFieldTooLargeMessage));
}

TEST_CASE("matcher: one parsed matcher answers every row as the one-shot predicates do (#6478)",
          "[result_set][matcher]") {
    nlohmann::json bound{{"column", "path"}, {"op", "eq"}, {"value", "/tmp/foo"}};
    bind_declared_columns(bound, kSearchDir050Schema, "files"); // the four stored keys
    const std::vector<std::string> matchers{
        "", "{}", "{", "[]", R"({"kind":"any_response"})", R"({"kind":"echo_rows_ge","n":2})",
        R"({"kind":"echo_rows_ge","n":"2"})", R"({"kind":5})", R"({"column":"pid"})",
        R"({"column":"pid","op":"exists"})", R"({"column":"pid","op":"eq","value":"1001"})",
        R"({"column":"pid","op":"contains","value":"00"})",
        R"({"column":"sha256","op":"in","value_set":["x",5,null]})",
        R"({"column":"sha256","op":"in","value_set":[]})",
        R"({"column":"sha256","op":"in","value_set":"x"})", bound.dump()};
    const std::vector<std::string> outputs{
        "", "error|boom", echo_rows(2), "__schema__|name\nx\n__total__|1", R"([{"sha256":"x"}])",
        "result|/tmp/foo|file\ntotal_matches|1", "total_matches|0"};
    int members = 0, lacking = 0, unresolved = 0;
    for (const auto& text : matchers) {
        const ParsedMatcher parsed(text); // built once, asked about every row below
        for (const auto& out : outputs) {
            CAPTURE(text, out);
            for (int status : {0, kOk, kFail}) {
                CHECK(parsed.response_matches(status, out) == response_matches(text, status, out));
                members += parsed.response_matches(status, out);
            }
            CHECK(parsed.answer_lacks_matcher_column(out) ==
                  answer_lacks_matcher_column(text, out));
            lacking += parsed.answer_lacks_matcher_column(out);
        }
        for (int status = 0; status <= 5; ++status) {
            CHECK(parsed.constrained_answer_is_unresolved(status) ==
                  constrained_answer_is_unresolved(text, status));
            unresolved += parsed.constrained_answer_is_unresolved(status);
        }
    }
    // The table is not one-sided: each question is answered yes somewhere in it, and no elsewhere.
    CHECK(members == 49);
    CHECK(lacking == 12);
    CHECK(unresolved == 3);
}

TEST_CASE("matcher: `in` matches a cell equal to a value_set entry byte for byte (#6478)",
          "[result_set][matcher]") {
    using namespace std::string_literals;
    struct Row {
        const char* value_set;
        std::string cell;
        bool member;
    };
    // A prefix is not a match either way; an empty entry matches an empty cell; an entry given
    // twice is one entry; a NUL is a byte like any other, in an entry and in a cell. Letter case
    // and a space at either end count, and any entry of several matches, not only the smallest.
    // Empty matches only empty; a space at either end of an entry counts, and so does a NUL, CR
    // or TAB ending a cell; two entries that differ only in an inner byte are both entries.
    for (const Row& r : {Row{R"(["xy"])", "x", false}, Row{R"(["x"])", "xy", false},
                         Row{R"([""])", "", true}, Row{R"(["x","x"])", "x", true},
                         Row{R"(["a\u0000b"])", "a\0b"s, true},
                         Row{R"(["a\u0000b"])", "a", false}, Row{R"(["x"])", "X", false},
                         Row{R"(["x"])", "x ", false}, Row{R"(["x"])", " x", false},
                         Row{R"(["a","b"])", "b", true}, Row{R"(["xay","xby"])", "xby", true},
                         Row{R"([""])", "x", false}, Row{R"(["x"])", "", false},
                         Row{R"([" x "])", "x", false}, Row{R"(["x"])", "x\0"s, false},
                         Row{R"(["x"])", "x\r", false}, Row{R"(["x"])", "x\t", false}}) {
        const std::string m = R"({"column":"c","op":"in","value_set":)"s + r.value_set + "}";
        // The echo pipe shape (the cell is the first of two, so it may be empty) and the JSON one.
        const std::string echo = "__schema__|c|d\n" + r.cell + "|d\n__total__|1";
        const auto rows = nlohmann::json::array({nlohmann::json::object({{"c", r.cell}})});
        for (const std::string& out : {echo, rows.dump()}) {
            CAPTURE(r.value_set, out);
            CHECK(response_matches(m, kOk, out) == r.member);
        }
    }
}

TEST_CASE("matcher: a stored find_by_hash 0.3.0 definition keeps the old never-match behaviour",
          "[result_set][matcher]") {
    // 0.3.0 declares path/size/matches_found and carries no discriminator, so `path eq match`
    // must not read the leading tag of a 0.4.0-agent match row as the path.
    CHECK_FALSE(matches(kFindByHash030Schema, "path", "eq", "match", kHitOutput));
    CHECK_FALSE(matches(kFindByHash030Schema, "path", "contains", "/etc/hosts", kHitOutput));
    CHECK_FALSE(matches(kFindByHash030Schema, "size", "eq", "413", kHitOutput));
}

TEST_CASE("matcher: list_dir's four-field wire row is not a row of its three declared columns",
          "[result_set][matcher]") {
    // list_dir does not opt in, so its `entry|name|type|size` row splits to key + remainder.
    nlohmann::json m{{"column", "entry_name"}, {"op", "eq"}, {"value", "entry"}};
    bind_declared_columns(m,
                          R"([{"name":"entry_name","type":"string"},)"
                          R"({"name":"entry_type","type":"string"},)"
                          R"({"name":"entry_size","type":"int64"}])",
                          "files");
    CHECK_FALSE(response_matches(m.dump(), kOk, "entry|foo.txt|file|12"));
}

// The walk actions of the `files` plugin declare row_kind plus field_1..field_6 with row_kind the
// discriminator (names and keys pinned on the shipped definitions by tests/test_files_definition.py);
// search_dir also opts in to partialWhenConstrained, find_by_hash does not.
TEST_CASE("matcher: files search_dir and find_by_hash match rows bind by declared position",
          "[result_set][matcher]") {
    const std::string found =
        "match|/srv/data/a.pdf|file|00000000000000fd:0000000000a1b2c3|48213|1763251200|system\n"
        "coverage|complete|slices=1|prior_gaps=0|consistency=single_pass\n"
        "search|ok|-|-|seq=1|q=0011aabb|links_skipped=0";
    const std::string none = "coverage|partial|slices=1|prior_gaps=0|consistency=single_pass\n"
                             "search|ok|-|-|seq=1|q=0011aabb|links_skipped=0";
    for (const bool partial : {false, true}) {
        CAPTURE(partial);
        std::string schema = partial ? R"({"partialWhenConstrained":true,"columns":[)" : R"({"columns":[)";
        schema += R"({"name":"row_kind","type":"string","discriminator":true})";
        for (int i = 1; i <= 6; ++i)
            schema += R"(,{"name":"field_)" + std::to_string(i) + R"(","type":"string"})";
        schema += "]}";
        CHECK(matches(schema.c_str(), "row_kind", "eq", "match", found));
        CHECK(matches(schema.c_str(), "field_1", "eq", "/srv/data/a.pdf", found));
        CHECK(matches(schema.c_str(), "field_2", "eq", "file", found));
        CHECK(matches(schema.c_str(), "field_4", "eq", "48213", found));
        CHECK_FALSE(matches(schema.c_str(), "field_1", "eq", "/srv/data/b.pdf", found));
        CHECK_FALSE(matches(schema.c_str(), "row_kind", "eq", "match", none));
        nlohmann::json m{{"column", "row_kind"}, {"op", "eq"}, {"value", "match"}};
        bind_declared_columns(m, schema, "files");
        CHECK(constrained_answer_is_unresolved(m.dump(), kPluginResultConstrained) == partial);
    }
}

TEST_CASE("matcher: files search and package_files rows bind by declared position only with the "
          "discriminator",
          "[result_set][matcher]") {
    // search declares row_kind and six fields, package_files row_kind and eight.
    struct Case {
        int fields;
        const char* kind;
        const char* row;
    };
    for (const Case& c :
         {Case{6, "match", "match|/srv/a.pdf|file|00fd:00a1|48213|1763251200|system"},
          Case{8, "files",
               "files|checked=2|found=2|dirs=0|links=0|missing=0|listed=2|list=0011223344556677|"
               "next_offset=-"}}) {
        CAPTURE(c.kind);
        std::string rest;
        for (int i = 1; i <= c.fields; ++i)
            rest += R"(,{"name":"field_)" + std::to_string(i) + R"(","type":"string"})";
        const std::string opted =
            R"({"columns":[{"name":"row_kind","type":"string","discriminator":true})" + rest + "]}";
        const std::string plain = R"({"columns":[{"name":"row_kind","type":"string"})" + rest + "]}";
        CHECK(matches(opted.c_str(), "row_kind", "eq", c.kind, c.row));
        CHECK_FALSE(matches(plain.c_str(), "row_kind", "eq", c.kind, c.row));
    }
}

TEST_CASE("matcher: a two-column definition over a key/value plugin is unchanged",
          "[result_set][matcher]") {
    nlohmann::json m{{"column", "value"}, {"op", "eq"}, {"value", "ok"}};
    bind_declared_columns(m, R"([{"name":"key","type":"string"},{"name":"value","type":"string"}])",
                          "files");
    CHECK(response_matches(m.dump(), kOk, "status|ok"));
    CHECK_FALSE(response_matches(m.dump(), kOk, "status|no"));
}

// ── references_raw_capture_table: persisted SQL that still reads a raw capture table ───────────

TEST_CASE("raw capture table predicate: dollar names and real names", "[result_set][matcher]") {
    CHECK(references_raw_capture_table("SELECT pid FROM $Process_Live"));
    CHECK(references_raw_capture_table("select * from $process_live where pid = 1"));
    // The shape of the chained sets in test_chrome_ir_chain.cpp.
    CHECK(references_raw_capture_table("SELECT pid FROM process_live WHERE name='chrome.exe'"));
    CHECK(references_raw_capture_table("SELECT 1 FROM main.PROCESS_LIVE"));
    CHECK(references_raw_capture_table("SELECT a FROM t JOIN $TCP_Live ON 1"));
    CHECK(references_raw_capture_table("SELECT 1 FROM \"registry_live\""));
}

TEST_CASE("raw capture table predicate: every one of the sixteen real tables", "[result_set][matcher]") {
    for (const char* t : {"process", "tcp", "service", "user", "perf", "procperf", "netqual",
                          "module", "software", "arp", "dns", "netconn", "mapdrive", "power",
                          "removable", "registry"}) {
        INFO(t);
        CHECK(references_raw_capture_table(std::string("SELECT 1 FROM ") + t + "_live"));
    }
}

TEST_CASE("raw capture table predicate: roll-up tiers and look-alikes pass", "[result_set][matcher]") {
    CHECK_FALSE(references_raw_capture_table("SELECT name FROM $Process_Hourly"));
    CHECK_FALSE(references_raw_capture_table("SELECT name FROM $Process_Daily"));
    CHECK_FALSE(references_raw_capture_table("SELECT name FROM process_hourly"));
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM process_lived"));
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM my_process_live"));
    // usage_live is the open-runs table, not a raw capture table.
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM usage_live"));
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM $Usage_Live"));
    // An unknown shim is the agent's error path (counted by agents_failed), not a server refusal.
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM $Foo_Live"));
    CHECK_FALSE(references_raw_capture_table(""));
}

TEST_CASE("raw capture table predicate: literals and comments are not table references",
          "[result_set][matcher]") {
    CHECK_FALSE(references_raw_capture_table("SELECT 'label $Process_Live' FROM $Process_Hourly"));
    CHECK_FALSE(references_raw_capture_table("SELECT 'it''s process_live' FROM $Process_Hourly"));
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM $Process_Hourly -- was $Process_Live\n"));
    CHECK_FALSE(references_raw_capture_table("SELECT /* process_live */ 1 FROM $Process_Hourly"));
    // A literal that ends before the reference does not hide it.
    CHECK(references_raw_capture_table("SELECT 'x' FROM process_live"));
    // An unterminated literal hides the rest, never the part before it.
    CHECK(references_raw_capture_table("SELECT 1 FROM process_live WHERE a = 'unterminated"));
}

TEST_CASE("raw capture table predicate: quoted identifiers are tokens and never hide the code "
          "after them",
          "[result_set][matcher]") {
    // A quote, comment opener or bracket INSIDE a quoted identifier is part of the name.
    CHECK(references_raw_capture_table("SELECT 1 AS \"a'\" FROM process_live"));
    CHECK(references_raw_capture_table("SELECT 1 AS \"--\" FROM process_live"));
    CHECK(references_raw_capture_table("SELECT 1 AS \"/*\" FROM process_live"));
    CHECK(references_raw_capture_table("SELECT 1 AS [--] FROM process_live"));
    CHECK(references_raw_capture_table("SELECT 1 AS [a'] FROM process_live"));
    CHECK(references_raw_capture_table("SELECT 1 AS `a'` FROM process_live"));
    CHECK(references_raw_capture_table("SELECT 1 AS `--` FROM $Process_Live"));
    // A doubled delimiter is an escape inside "..." and `...`, not a close.
    CHECK(references_raw_capture_table("SELECT 1 AS \"a\"\"'\" FROM process_live"));
    CHECK(references_raw_capture_table("SELECT 1 AS `a``'` FROM tcp_live"));
    // The identifier's own content is read like code.
    CHECK(references_raw_capture_table("SELECT 1 FROM \"Process_Live\""));
    CHECK(references_raw_capture_table("SELECT 1 FROM [process_live]"));
    CHECK(references_raw_capture_table("SELECT 1 FROM `PROCESS_LIVE`"));
    // A literal after a quoted identifier is still a literal (its content is not a bare raw
    // table name, so the comma before it does not make it a table reference).
    CHECK_FALSE(references_raw_capture_table("SELECT \"x'\" , 'see process_live' FROM $Process_Hourly"));
    CHECK_FALSE(references_raw_capture_table("SELECT [x'] , 'see process_live' FROM $Process_Hourly"));
    CHECK_FALSE(references_raw_capture_table("SELECT `x'` , 'see $Process_Live' FROM $Process_Hourly"));
    // An unterminated quoted identifier runs to the end, as SQLite reads it; its content is
    // still read like code (fails closed), and it never hides a reference before it.
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE a = \"process_live"));
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE a = \"x"));
    CHECK(references_raw_capture_table("SELECT 1 FROM process_live WHERE a = \"unterminated"));
    // Schema-qualified, tab and newline separated.
    CHECK(references_raw_capture_table("SELECT 1\nFROM\tmain.process_live"));
    CHECK(references_raw_capture_table("SELECT 1 FROM main.\"process_live\""));
    // The accepted false positive: a name inside a double-quoted string literal is read as an
    // identifier and refused (the predicate fails closed).
    CHECK(references_raw_capture_table("SELECT \"$Process_Live\" FROM $Process_Hourly"));
}

TEST_CASE("raw capture table predicate: a single-quoted raw table name is a reference wherever "
          "it stands",
          "[result_set][matcher]") {
    // SQLite reads a single-quoted token where a table name is expected as an identifier
    // (verified against sqlite3: each of these returns the raw table's rows).
    CHECK(references_raw_capture_table("SELECT * FROM 'process_live'"));
    CHECK(references_raw_capture_table("SELECT * FROM 'PROCESS_LIVE'"));
    CHECK(references_raw_capture_table("SELECT * FROM '$Process_Live'"));
    CHECK(references_raw_capture_table("SELECT * FROM main.'process_live'"));
    CHECK(references_raw_capture_table("SELECT * FROM 'main'.'process_live'"));
    CHECK(references_raw_capture_table("SELECT * FROM main . 'process_live'"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $TCP_Hourly JOIN 'tcp_live' ON 1"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $TCP_Hourly LEFT JOIN 'tcp_live' ON 1"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $TCP_Hourly, 'tcp_live'"));
    CHECK(references_raw_capture_table("SELECT 1 FROM ('process_live')"));
    CHECK(references_raw_capture_table("SELECT 1\nFROM\t'process_live'"));
    CHECK(references_raw_capture_table("SELECT 1 FROM/* c */'process_live'"));
    CHECK(references_raw_capture_table("SELECT 1 FROM -- c\n'process_live'"));
    // The IN forms SQLite also reads as the table (`select 42 in 'process_live'` scans it); a
    // rule keyed on the preceding keyword missed every one of these.
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE a IN 'process_live'"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE a NOT IN 'tcp_live'"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE a IN/**/'tcp_live'"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE a IN -- c\n'tcp_live'"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE (a, b) IN 'process_live'"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE a IN main.'process_live'"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE a IN '$Process_Live'"));
    // The documented over-refusal: a string literal that is exactly a raw table name is refused
    // wherever it stands, the position-free rule's price for closing every IN form.
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE name = 'process_live'"));
    CHECK(references_raw_capture_table("SELECT 'process_live' AS label FROM $Process_Hourly"));
    CHECK(references_raw_capture_table("SELECT '$Process_Live' AS label FROM $Process_Hourly"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE name LIKE 'tcp_live'"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE name IS NOT 'tcp_live'"));
    CHECK(references_raw_capture_table("SELECT a, 'process_live' FROM $Process_Hourly"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE name IN ('process_live')"));
    // Content that is not a bare raw table name is never a reference, wherever it stands.
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM $Process_Hourly, 'process_lives'"));
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM 'it''s process_live'"));
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE name = 'see process_live'"));
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE a IN 'see tcp_live'"));
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE name = 'process_live '"));
    CHECK_FALSE(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE name = '$$process_live'"));
    // An unterminated single-quoted name is refused (fail closed); SQLite would reject the
    // statement as unterminated, so nothing is lost.
    CHECK(references_raw_capture_table("SELECT 1 FROM 'process_live"));
    CHECK(references_raw_capture_table("SELECT 1 FROM $Process_Hourly WHERE a = 'process_live"));
}

TEST_CASE("raw capture table predicate: a 100000-byte run of literals is decided correctly",
          "[result_set][matcher]") {
    // The request cap is 100000 bytes. Every literal is blanked in the one pass that finds it
    // (no look-behind over the earlier blanks), so a run of thousands of literals costs one
    // scan; the assertions pin the verdicts at that size, with no wall-clock bound.
    std::string sql = "SELECT 1 FROM $Process_Hourly WHERE a = ";
    while (sql.size() < 100000 - 20)
        sql += "'x' || ";
    CHECK_FALSE(references_raw_capture_table(sql + "'x'"));
    CHECK(references_raw_capture_table(sql + "'process_live'"));
    std::string words = "SELECT 1 FROM $Process_Hourly WHERE a = ";
    words += std::string(50000, 'w');
    while (words.size() < 100000 - 20)
        words += " || 'x'";
    CHECK_FALSE(references_raw_capture_table(words + " || ''"));
    CHECK(references_raw_capture_table(words + " || '$TCP_Live'"));
}

TEST_CASE("answer_lacks_matcher_column: a success answer from a table without the column",
          "[result_set][matcher]") {
    const std::string pid_exists = R"({"column":"pid","op":"exists"})";
    // Schema present, column absent: the agent answered from a table without it.
    CHECK(answer_lacks_matcher_column(pid_exists, "__schema__|hour_ts|name\n1|a\n__total__|1"));
    CHECK(answer_lacks_matcher_column(pid_exists, "__schema__|hour_ts|name\n__total__|0"));
    // Schema present and the column named, zero rows: a legitimate empty answer.
    CHECK_FALSE(answer_lacks_matcher_column(pid_exists, "__schema__|pid\n__total__|0"));
    CHECK_FALSE(answer_lacks_matcher_column(pid_exists, "__schema__|name|pid\n__total__|0"));
    // No schema line at all (JSON or plain rows): nothing to decide.
    CHECK_FALSE(answer_lacks_matcher_column(pid_exists, R"([{"name":"a"}])"));
    CHECK_FALSE(answer_lacks_matcher_column(pid_exists, ""));
    // Not a column matcher: never.
    CHECK_FALSE(answer_lacks_matcher_column("", "__schema__|name\n__total__|0"));
    CHECK_FALSE(answer_lacks_matcher_column(R"({"kind":"echo_rows_ge","n":1})",
                                            "__schema__|name\n__total__|0"));
    CHECK_FALSE(answer_lacks_matcher_column(R"({"column":5,"op":"exists"})",
                                            "__schema__|name\n__total__|0"));
    CHECK_FALSE(answer_lacks_matcher_column("not json", "__schema__|name\n__total__|0"));
}

TEST_CASE("instruction raw capture predicate: stored param first then schema default",
          "[result_set][matcher]") {
    const std::string schema =
        R"({"type":"object","properties":{"sql":{"type":"string","default":"SELECT 1 FROM $TCP_Live"}}})";
    const std::string hourly_schema =
        R"({"type":"object","properties":{"sql":{"type":"string","default":"SELECT 1 FROM $TCP_Hourly"}}})";
    // A stored param decides, whatever the default is.
    CHECK(instruction_reads_raw_capture_table(nlohmann::json{{"sql", "SELECT 1 FROM process_live"}},
                                              hourly_schema));
    CHECK_FALSE(instruction_reads_raw_capture_table(nlohmann::json{{"sql", "SELECT 1 FROM $TCP_Hourly"}},
                                                    schema));
    // No stored param: the definition's own default runs.
    CHECK(instruction_reads_raw_capture_table(nlohmann::json::object(), schema));
    CHECK_FALSE(instruction_reads_raw_capture_table(nlohmann::json::object(), hourly_schema));
    CHECK_FALSE(instruction_reads_raw_capture_table(nlohmann::json(), hourly_schema));
    // Nothing to read: not a refusal.
    CHECK_FALSE(instruction_reads_raw_capture_table(nlohmann::json::object(), ""));
    CHECK_FALSE(instruction_reads_raw_capture_table(nlohmann::json::object(), "not json"));
    CHECK_FALSE(instruction_reads_raw_capture_table(nlohmann::json::object(), R"({"properties":{}})"));
}

TEST_CASE("unanswered_agent_count: terminal is zero and unproven completion is at least one",
          "[result_set][rs_matcher][agents_unanswered]") {
    CHECK(unanswered_agent_count(3, 1, true) == 2);
    CHECK(unanswered_agent_count(1, 1, true) == 0);
    CHECK(unanswered_agent_count(3, 5, true) == 0);
    CHECK(unanswered_agent_count(0, 0, true) == 1);
    CHECK(unanswered_agent_count(3, 3, false) == 1);
    CHECK(unanswered_agent_count(0, 0, false) == 1);
}

TEST_CASE("unanswered_agent_count: a counted answer whose response was not stored is unanswered",
          "[result_set][rs_matcher][agents_unanswered]") {
    // Every targeted agent responded, but one terminal answer was lost on ingest.
    CHECK(unanswered_agent_count(1, 1, true, 1) == 1);
    CHECK(unanswered_agent_count(3, 3, true, 2) == 2);
    // Dropped answers add to agents that never responded; the two sets are disjoint.
    CHECK(unanswered_agent_count(5, 3, true, 1) == 3);
    // No dropped answers: unchanged.
    CHECK(unanswered_agent_count(3, 3, true, 0) == 0);
    CHECK(unanswered_agent_count(3, 3, true) == 0);
    // A negative count never lowers the result.
    CHECK(unanswered_agent_count(3, 1, true, -4) == 2);
}

TEST_CASE("fill_count_decision: an unreadable count waits then fills as incomplete",
          "[result_set][agents_failed]") {
    // A readable count is used as is, at any age.
    CHECK(fill_count_decision(std::optional<int64_t>{0}, 10, 900) == std::optional<int64_t>{0});
    CHECK(fill_count_decision(std::optional<int64_t>{3}, 5000, 900) == std::optional<int64_t>{3});
    // Unreadable: skipped for this tick up to and including the give-up age.
    CHECK(fill_count_decision(std::nullopt, 0, 900) == std::nullopt);
    CHECK(fill_count_decision(std::nullopt, 900, 900) == std::nullopt);
    // Past it: filled with one lost answer, so the set reads incomplete.
    CHECK(fill_count_decision(std::nullopt, 901, 900) == std::optional<int64_t>{1});
}

// The registry the ingest paths use to carry a non-terminal frame whose provenance lookup failed
// to the same agent's terminal frame (UP-1). The clock is injected, so expiry is tested without
// waiting. Every case where it cannot keep an entry must fail closed (report the answer dropped).
using yuzu::server::UnverifiedFrameRegistry;

TEST_CASE("UnverifiedFrameRegistry: a noted pair is reported until forgotten",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg;
    CHECK(reg.note("cmd-1", "agent-a", 100).evicted == 0);
    CHECK(reg.note("cmd-1", "agent-a", 101).evicted == 0); // a repeat keeps one entry
    CHECK(reg.size() == 1);
    CHECK_FALSE(reg.contains("cmd-1", "agent-b", 102)); // another agent of the same command
    CHECK_FALSE(reg.contains("cmd-2", "agent-a", 102)); // another command of the same agent
    // Checking erases nothing: a terminal frame that could not be recorded leaves the entry, so a
    // replayed terminal frame still reports it.
    CHECK(reg.contains("cmd-1", "agent-a", 102));
    CHECK(reg.contains("cmd-1", "agent-a", 103));
    CHECK(reg.size() == 1);
    reg.forget("cmd-1", "agent-b"); // another pair: no effect
    CHECK(reg.size() == 1);
    reg.forget("cmd-1", "agent-a"); // recorded: erased
    CHECK_FALSE(reg.contains("cmd-1", "agent-a", 104));
    CHECK(reg.size() == 0);
}

TEST_CASE("UnverifiedFrameRegistry: a repeated note keeps the first-seen time",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(16, 60);
    (void)reg.note("cmd", "agent-a", 1000);
    (void)reg.note("cmd", "agent-a", 1050); // must not restart the age
    CHECK(reg.contains("cmd", "agent-a", 1059));
    CHECK_FALSE(reg.contains("cmd", "agent-a", 1060)); // 60 s after the FIRST note
}

TEST_CASE("UnverifiedFrameRegistry: an entry past the age bound is forgotten",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(16, 60);
    (void)reg.note("cmd", "old", 1000);
    (void)reg.note("cmd", "new", 1050);
    CHECK(reg.size() == 2);
    // Expiry alone (no forget) removes the old entry: exactly at the bound it is gone.
    CHECK_FALSE(reg.contains("cmd", "old", 1060));
    CHECK(reg.size() == 1);
    CHECK(reg.contains("cmd", "new", 1060));
    (void)reg.note("cmd", "late", 2000);
    CHECK(reg.size() == 1); // expiry runs on note too
}

TEST_CASE("UnverifiedFrameRegistry: an evicted pair still reads as not fully stored",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(2, 3600);
    CHECK(reg.note("cmd-a", "a1", 10).evicted == 0);
    CHECK(reg.note("cmd-b", "a2", 11).evicted == 0);
    const auto third = reg.note("cmd-c", "a3", 12);
    CHECK(third.evicted == 1);
    CHECK_FALSE(third.latched);
    CHECK(reg.size() == 2);
    // The oldest pair was evicted, but its command is remembered: every agent of it reports.
    CHECK(reg.contains("cmd-a", "a1", 13));
    CHECK(reg.contains("cmd-a", "other-agent", 13));
    CHECK(reg.contains("cmd-b", "a2", 13));
    CHECK(reg.contains("cmd-c", "a3", 13));
    CHECK_FALSE(reg.contains("cmd-d", "a1", 13));
    // The remembered command ages out like an entry, counted from the eviction (t=12).
    CHECK(reg.contains("cmd-a", "a1", 12 + 3599));
    CHECK_FALSE(reg.contains("cmd-a", "a1", 12 + 3600));
}

TEST_CASE("UnverifiedFrameRegistry: an agent past its own cap is marked and other agents are "
          "unaffected",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(100, 3600, 3, 50);
    (void)reg.note("cmd-b", "agent-b", 1);
    for (int i = 0; i < 10; ++i) {
        const auto r = reg.note("many-" + std::to_string(i), "agent-a", 2 + i);
        CHECK(r.evicted == std::size_t{i < 3 ? 0u : 1u});
        CHECK(r.marked == (i == 3)); // set once, then refreshed
        CHECK_FALSE(r.latched);
    }
    CHECK(reg.size() == 4); // agent-a holds its cap of three, agent-b its one entry
    // agent-a's marker covers every answer of agent-a, including commands it never sent.
    CHECK(reg.contains("many-0", "agent-a", 20));
    CHECK(reg.contains("never-sent", "agent-a", 20));
    // Nothing reaches another agent: no remembered command and no latch.
    CHECK_FALSE(reg.contains("many-0", "agent-b", 20));
    CHECK_FALSE(reg.contains("never-sent", "agent-c", 20));
    reg.forget("cmd-b", "agent-a"); // not agent-b's pair
    CHECK(reg.contains("cmd-b", "agent-b", 20));
    reg.forget("cmd-b", "agent-b");
    CHECK_FALSE(reg.contains("cmd-b", "agent-b", 20));
    // The marker ages out counted from its last refresh (t=11).
    CHECK(reg.contains("never-sent", "agent-a", 11 + 3599));
    CHECK_FALSE(reg.contains("never-sent", "agent-a", 11 + 3600));
}

TEST_CASE("UnverifiedFrameRegistry: a full set of agent markers sets the latch",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(100, 60, 1, 64, 2);
    (void)reg.note("c0", "a", 100);
    CHECK(reg.note("c1", "a", 101).marked); // a's own cap of one: a is marked
    (void)reg.note("c0", "b", 102);
    const auto b = reg.note("c1", "b", 103);
    CHECK(b.marked);
    CHECK_FALSE(b.latched); // two markers fit
    CHECK_FALSE(reg.contains("c9", "z", 103));
    (void)reg.note("c0", "c", 104);
    const auto c = reg.note("c1", "c", 105); // a third marker: the oldest is dropped
    CHECK(c.latched);
    CHECK(reg.contains("c9", "z", 106)); // the latch covers every pair
    CHECK(reg.contains("c9", "a", 106)); // including the dropped marker's agent
    CHECK_FALSE(reg.contains("c9", "z", 105 + 60));
}

TEST_CASE("UnverifiedFrameRegistry: a long command id and a 256-byte agent id round-trip",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(16, 60);
    const std::string long_cmd(100000, 'c');
    const std::string agent(UnverifiedFrameRegistry::kMaxAgentIdBytes, 'a');
    const auto r = reg.note(long_cmd, agent, 100);
    CHECK(r.evicted == 0);
    CHECK_FALSE(r.latched);
    CHECK(reg.size() == 1);
    CHECK(reg.contains(long_cmd, agent, 101));
    CHECK_FALSE(reg.contains(long_cmd, agent.substr(1), 101)); // a prefix is another agent
    CHECK_FALSE(reg.contains("other-cmd", "other-agent", 101)); // no latch
    reg.forget(long_cmd, agent);
    CHECK(reg.size() == 0);
}

TEST_CASE("UnverifiedFrameRegistry: an agent id past the bound is never stored and fails closed",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(16, 60);
    const std::string too_long(UnverifiedFrameRegistry::kMaxAgentIdBytes + 1, 'a');
    const auto r = reg.note("cmd", too_long, 100);
    CHECK(r.latched);
    CHECK(r.evicted == 1); // counted, so the overflow counter moves
    CHECK(reg.size() == 0);
    CHECK(reg.contains("cmd", too_long, 101));
    CHECK(reg.contains("other-cmd", "other-agent", 101)); // the latch covers every pair
    CHECK_FALSE(reg.contains("other-cmd", "other-agent", 100 + 60));
}

// Every command id shares one digest here, so only the exact agent id tells pairs apart.
static uint64_t colliding_command_digest(uint64_t, std::string_view) { return 7; }

TEST_CASE("UnverifiedFrameRegistry: with colliding command digests one agent never erases or reads "
          "another agent's entry",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(16, 60, 64, 1024, 1024, &colliding_command_digest);
    (void)reg.note("cmd-1", "agent-b", 100);
    CHECK_FALSE(reg.contains("cmd-1", "agent-a", 101)); // agent-a does not see agent-b's entry
    CHECK_FALSE(reg.contains("cmd-2", "agent-a", 101));
    reg.forget("cmd-1", "agent-a"); // agent-a's recorded terminal frame
    reg.forget("cmd-2", "agent-a");
    CHECK(reg.contains("cmd-1", "agent-b", 102)); // agent-b's entry survives
    CHECK(reg.size() == 1);
    // Within one agent a shared digest reads as the same pair.
    CHECK(reg.contains("cmd-2", "agent-b", 102));
    CHECK(reg.note("cmd-2", "agent-b", 103).evicted == 0);
    CHECK(reg.size() == 1);
}

TEST_CASE("UnverifiedFrameRegistry: two agents of one command are kept apart by the exact agent id",
          "[result_set][unverified_frames]") {
    // An agent id chosen to look like another agent's (one character apart) is another agent.
    UnverifiedFrameRegistry reg;
    (void)reg.note("cmd-issued-1", "host-B-7f3a9c21", 100);
    CHECK_FALSE(reg.contains("cmd-issued-1", "host-B-7f3a9c22", 101));
    reg.forget("cmd-issued-1", "host-B-7f3a9c22");
    CHECK(reg.contains("cmd-issued-1", "host-B-7f3a9c21", 102));
    CHECK(reg.size() == 1);
}

TEST_CASE("UnverifiedFrameRegistry: an agent marker covers only that exact agent id",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(100, 3600, 1, 50, 50);
    (void)reg.note("c0", "agent-a", 1);
    CHECK(reg.note("c1", "agent-a", 2).marked);
    CHECK(reg.contains("never-sent", "agent-a", 3));
    CHECK_FALSE(reg.contains("never-sent", "agent-b", 3)); // one character apart
    CHECK_FALSE(reg.contains("never-sent", "agent-", 3));  // a prefix
    CHECK_FALSE(reg.contains("never-sent", "agent-aa", 3));
}

TEST_CASE("UnverifiedFrameRegistry: a lost answer noted after a failed tracker write reaches the "
          "replayed terminal frame",
          "[result_set][unverified_frames]") {
    // notify_exec_tracker notes the pair when the store did not keep the frame and the tracker
    // row could not be written either; the replayed terminal frame then reads it, and it is
    // erased only after a tracker write that carried the flag.
    UnverifiedFrameRegistry reg;
    CHECK_FALSE(reg.contains("cmd", "agent-a", 100));
    (void)reg.note("cmd", "agent-a", 100);
    CHECK(reg.contains("cmd", "agent-a", 101)); // replayed terminal frame: still dropped
    (void)reg.note("cmd", "agent-a", 102);      // its write failed too: noted again, one entry
    CHECK(reg.size() == 1);
    CHECK(reg.contains("cmd", "agent-a", 103));
    reg.forget("cmd", "agent-a"); // a write that carried the flag
    CHECK_FALSE(reg.contains("cmd", "agent-a", 104));
}

TEST_CASE("UnverifiedFrameRegistry: a pair noted while its agent marker covers it outlives the "
          "marker",
          "[result_set][unverified_frames]") {
    // notify_exec_tracker notes a lost answer even when the pair already reads as not fully
    // stored: the marker that covers it may expire before a fresh entry would. A cap of two, and
    // the agent below it when the pair is noted, so the note inserts without refreshing the marker.
    UnverifiedFrameRegistry reg(100, 60, 2, 50, 50);
    (void)reg.note("c0", "agent-a", 1);
    (void)reg.note("c1", "agent-a", 2);
    CHECK(reg.note("c2", "agent-a", 3).marked); // evicts c0: marker set at t=3
    reg.forget("c2", "agent-a");                // agent-a now holds one entry (c1)
    CHECK(reg.contains("lost", "agent-a", 50)); // covered by the marker
    const auto r = reg.note("lost", "agent-a", 50);
    CHECK(r.evicted == 0); // inserted below the cap: the marker is not refreshed
    CHECK(reg.size() == 2);
    CHECK_FALSE(reg.contains("other", "agent-a", 50 + 59)); // the marker ended at t=63
    CHECK(reg.contains("lost", "agent-a", 50 + 59));         // the fresh entry still covers
    CHECK_FALSE(reg.contains("lost", "agent-a", 50 + 60));
}

TEST_CASE("UnverifiedFrameRegistry: a pair noted while the latch covers it outlives the latch",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(100, 60, 1, 64, 1);
    (void)reg.note("c0", "a", 0);
    (void)reg.note("c1", "a", 1); // marker a
    (void)reg.note("c0", "b", 2);
    CHECK(reg.note("c1", "b", 3).latched);   // a second marker past a cap of one: latch until t=63
    CHECK(reg.contains("lost", "z", 50));    // covered by the latch
    CHECK(reg.note("lost", "z", 50).evicted == 0);
    CHECK_FALSE(reg.contains("other", "y", 50 + 59)); // the latch has ended
    CHECK(reg.contains("lost", "z", 50 + 59));         // the fresh entry still covers
    CHECK_FALSE(reg.contains("lost", "z", 50 + 60));
}

TEST_CASE("UnverifiedFrameRegistry: a pair noted while its remembered command covers it outlives "
          "the command",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(1, 60, 64, 50, 50);
    (void)reg.note("cA", "a0", 0);
    CHECK(reg.note("cB", "a1", 2).evicted == 1); // evicts cA: cA remembered until t=62
    CHECK(reg.contains("cA", "z", 50));          // covered by the remembered command
    (void)reg.note("cA", "z", 50);               // evicts cB (cA is not refreshed)
    CHECK_FALSE(reg.contains("cA", "other", 50 + 59)); // the remembered command has ended
    CHECK(reg.contains("cA", "z", 50 + 59));            // the fresh entry still covers
    CHECK_FALSE(reg.contains("cA", "z", 50 + 60));
}

TEST_CASE("UnverifiedFrameRegistry: a refreshed marker no longer holds back the expiry of a later "
          "one",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(100, 60, 1, 50, 50);
    (void)reg.note("c0", "x", 0);
    CHECK(reg.note("c1", "x", 10).marked); // marker x at t=10
    (void)reg.note("c0", "y", 15);
    CHECK(reg.note("c1", "y", 20).marked); // marker y at t=20
    (void)reg.note("c2", "x", 30);         // refreshes marker x to t=30
    CHECK_FALSE(reg.contains("never-sent", "y", 20 + 60)); // y ends behind the refreshed x
    CHECK(reg.contains("never-sent", "x", 20 + 60));
    CHECK(reg.contains("never-sent", "x", 30 + 59));
    CHECK_FALSE(reg.contains("never-sent", "x", 30 + 60));
}

TEST_CASE("UnverifiedFrameRegistry: a refreshed remembered command no longer holds back the expiry "
          "of a later one",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(1, 60, 64, 50, 50);
    (void)reg.note("cA", "a0", 10);
    (void)reg.note("cB", "a1", 15); // evicts cA: cA remembered at t=15
    (void)reg.note("cC", "a2", 20); // evicts cB: cB at t=20
    (void)reg.note("cA", "a3", 25); // evicts cC: cC at t=25
    (void)reg.note("cX", "a4", 30); // evicts cA/a3: cA refreshed to t=30
    CHECK_FALSE(reg.contains("cB", "other", 20 + 60)); // cB ends behind the refreshed cA
    CHECK(reg.contains("cA", "other", 20 + 60));
    CHECK_FALSE(reg.contains("cC", "other", 25 + 60));
    CHECK(reg.contains("cA", "other", 30 + 59));
    CHECK_FALSE(reg.contains("cA", "other", 30 + 60));
}

TEST_CASE("UnverifiedFrameRegistry: the command digest depends on the salt",
          "[result_set][unverified_frames]") {
    CHECK(UnverifiedFrameRegistry::default_command_digest(1, "cmd-1") !=
          UnverifiedFrameRegistry::default_command_digest(2, "cmd-1"));
    CHECK(UnverifiedFrameRegistry::default_command_digest(1, "cmd-1") ==
          UnverifiedFrameRegistry::default_command_digest(1, "cmd-1"));
    UnverifiedFrameRegistry reg;
    CHECK_FALSE(reg.salt_fell_back());
}

TEST_CASE("UnverifiedFrameRegistry: concurrent note contains and forget stay consistent",
          "[result_set][unverified_frames]") {
    UnverifiedFrameRegistry reg(64, 3600, 8, 32, 32);
    std::thread writer([&reg] {
        for (int i = 0; i < 5000; ++i) {
            const std::string cmd = "c" + std::to_string(i % 200);
            const std::string agent = "a" + std::to_string(i % 13);
            (void)reg.note(cmd, agent, i);
            if (i % 3 == 0)
                reg.forget(cmd, agent);
        }
    });
    for (int i = 0; i < 5000; ++i)
        (void)reg.contains("c" + std::to_string(i % 200), "a" + std::to_string(i % 13), i);
    writer.join();
    CHECK(reg.size() <= 64);
    // The writer's last pair (i = 4999, never forgotten) is still reported after the join.
    CHECK(reg.contains("c" + std::to_string(4999 % 200), "a" + std::to_string(4999 % 13), 4999));
}

TEST_CASE("UnverifiedFrameRegistry: a full set of remembered commands sets the latch",
          "[result_set][unverified_frames]") {
    // Distinct agents, so every eviction is by the global cap of one entry.
    UnverifiedFrameRegistry reg(1, 60, 64, 2);
    (void)reg.note("c0", "a0", 100);
    CHECK_FALSE(reg.note("c1", "a1", 101).latched); // evicts c0: one remembered command
    CHECK_FALSE(reg.note("c2", "a2", 102).latched); // evicts c1: two
    const auto r = reg.note("c3", "a3", 103);       // evicts c2: three > 2, the oldest is dropped
    CHECK(r.latched);
    CHECK_FALSE(r.marked);                          // a global eviction never marks an agent
    CHECK(reg.contains("never-seen", "b", 104));   // the latch covers every pair
    CHECK(reg.contains("c0", "a0", 104));          // including the dropped command
    CHECK_FALSE(reg.note("c4", "a4", 105).latched); // already set: not reported again
    CHECK_FALSE(reg.contains("never-seen", "b", 103 + 60 + 2)); // the latch ages out
}

// Pins a DELIBERATE divergence (WP07 review): split_output_lines (SSE rows) deletes every CR, but
// the matcher keeps CR in a cell because the cell text decides result-set MEMBERSHIP. A CRLF
// answer's last cell therefore does not `eq`-match its CR-stripped value. Changing this changes
// membership: an owner decision, not a drive-by.
TEST_CASE("matcher: a CR is kept in the cell text (membership semantics pinned)",
          "[result_set][matcher]") {
    const std::string out = "__schema__|pid|sha256\n42|abc\r\n__total__|1\n";
    CHECK_FALSE(response_matches(R"({"column":"sha256","op":"eq","value":"abc"})", kOk, out));
    CHECK(response_matches(R"({"column":"sha256","op":"contains","value":"abc"})", kOk, out));
}

TEST_CASE("the three line splitters' CR handling is pinned (WP07 review)", "[result_set][matcher]") {
    const std::string in = "a\rb\r\nc";
    CHECK(yuzu::server::split_output_lines(in) == std::vector<std::string>{"ab", "c"});
    CHECK(yuzu::server::live::split_lines(in) == std::vector<std::string>{"a\rb", "c"});
}

TEST_CASE("Quantified matcher preserves unknown until the selection boundary",
          "[result_set][matcher][quantified]") {
    const nlohmann::json name = {{"column", "name"}, {"op", "eq"}, {"value", "alpha"}};
    const nlohmann::json active = {{"column", "state"}, {"op", "eq"}, {"value", "active"}};
    const auto make = [&](std::string_view kind, const nlohmann::json& where) {
        return nlohmann::json{{"kind", kind}, {"where", where}}.dump();
    };
    const auto none = make("none", name);
    const auto all = make("all", name);
    const auto any = make("any", name);
    CHECK_FALSE(validate_matcher(none).has_value());
    CHECK(ParsedMatcher(none).evaluate(kOk, R"([{"other":"beta"}])") == RowMatch::MissingValue);
    CHECK_FALSE(response_matches(none, kOk, R"([{"other":"beta"}])"));
    CHECK(response_matches(none, kOk, "[]"));
    CHECK(response_matches(all, kOk, R"({"rows":[]})"));
    CHECK_FALSE(response_matches(any, kOk, "[]"));
    CHECK(response_matches(any, kOk, R"([{},{"name":"alpha"}])"));
    CHECK_FALSE(response_matches(all, kOk, R"([{},{"name":"beta"}])"));
    CHECK(ParsedMatcher(none).evaluate(kOk, R"([{"name":{}}])") == RowMatch::MalformedValue);
    CHECK(ParsedMatcher(none).evaluate(kOk, "error|failed") == RowMatch::MalformedValue);
    CHECK_FALSE(response_matches(none, kFail, "[]"));
    const auto disj = make("any", {{"or", {name, active}}});
    CHECK(response_matches(disj, kOk, R"([{"state":"active"}])"));
    const auto conj = make("all", {{"and", {name, active}}});
    CHECK(ParsedMatcher(conj).evaluate(kOk, R"([{"state":"inactive"}])") == RowMatch::False);
    const auto neg = make("none", {{"not",name}});
    CHECK(ParsedMatcher(neg).evaluate(kOk, "[{}]") == RowMatch::MissingValue);
    CHECK(response_matches(none, kOk, "__schema__|name\n__total__|0"));
    for (const auto& ambiguous : {"__schema__|name|name\n|alpha\n__total__|1",
                                  "__schema__|name|name\nbeta|alpha\n__total__|1",
                                  "__schema__|name|\nalpha|beta\n__total__|1"}) {
        CHECK(ParsedMatcher(any).evaluate(kOk, ambiguous) == RowMatch::MalformedValue);
        CHECK(ParsedMatcher(none).evaluate(kOk, ambiguous) == RowMatch::MalformedValue);
    }
    CHECK(ParsedMatcher(none).evaluate(kOk, "__schema__|name\n") == RowMatch::CoverageUnproven);
    CHECK(ParsedMatcher(none).evaluate(kOk, "__schema__|name\nx\n__total__|0") == RowMatch::MalformedValue);
    CHECK(ParsedMatcher(none).evaluate(kOk, "__schema__|name\n__total__|0\nextra") == RowMatch::MalformedValue);
    CHECK(ParsedMatcher(none).evaluate(kOk, "__schema__|name\nbeta\n__total__|2") == RowMatch::RowBound);
    CHECK(response_matches(any, kOk, "__schema__|name\nalpha\n__total__|2"));
}

TEST_CASE("Count where compares the whole possible count range", "[result_set][matcher][quantified]") {
    const nlohmann::json leaf{{"column","name"},{"op","eq"},{"value","alpha"}};
    auto compare = [&](std::string_view op, unsigned n, std::string_view rows) {
        nlohmann::json matcher{{"kind","count_where"},{"where",leaf},{"op",op},{"n",n}};
        REQUIRE_FALSE(validate_matcher_object(matcher).has_value());
        return ParsedMatcher(matcher.dump()).evaluate(kOk, rows);
    };
    constexpr std::string_view rows = R"([{"name":"alpha"},{},{"name":"beta"}])";
    CHECK(compare("ge", 1, rows) == RowMatch::True);
    CHECK(compare("gt", 2, rows) == RowMatch::False);
    CHECK(compare("eq", 1, rows) == RowMatch::MissingValue);
    CHECK(compare("lt", 2, rows) == RowMatch::MissingValue);
    CHECK(compare("le", 2, rows) == RowMatch::True);
    CHECK(compare("eq", 0, "[]") == RowMatch::True);
    CHECK(compare("eq", 0, "__schema__|name\n__total__|10001") == RowMatch::RowBound);
    CHECK(compare("lt", 1, "__schema__|name\nalpha\n__total__|10001") == RowMatch::False);
    auto many = nlohmann::json::array();
    for (std::size_t n=0; n<=kQuantifiedRowLimit; ++n) many.push_back({{"name","beta"}});
    CHECK(compare("eq", 0, many.dump()) == RowMatch::RowBound);
}

TEST_CASE("Quantified predicates reject malformed operators and enforce nested field bounds",
          "[result_set][matcher][quantified]") {
    const auto validate=[](nlohmann::json where) {
        return validate_matcher_object({{"kind","none"},{"where",std::move(where)}});
    };
    CHECK(validate({{"not", nlohmann::json::object()}}).has_value());
    CHECK(validate({{"and", nlohmann::json::array()}}).has_value());
    CHECK(validate({{"column","name"},{"op","eq"},{"value","ok"},{"plugin","forged"}}).has_value());
    CHECK(validate({{"column","name"},{"op","eq"},{"value",std::string(513,'x')}})==kMatcherFieldTooLargeMessage);
    CHECK(validate({{"column","name"},{"op","in"},{"value_set", {1,2}}}).has_value());
    auto nested=nlohmann::json{{"column","name"},{"op","exists"}};
    for (int n=0;n<17;++n) nested=nlohmann::json{{"not",std::move(nested)}};
    CHECK(validate(nested).has_value());
}

TEST_CASE("Quantified result-set membership requires server-known source completeness",
          "[result_set][matcher][quantified]") {
    const auto none = ParsedMatcher(R"({"kind":"none","where":{"column":"n","op":"exists"}})");
    CHECK(none.evaluate(kOk,"[]",0,AnswerSource::UnframedInstruction) == RowMatch::CoverageUnproven);
    CHECK(none.evaluate(kOk,"__schema__|n\n__total__|0",0,AnswerSource::UnframedInstruction) ==
          RowMatch::CoverageUnproven);
    CHECK(none.evaluate(kOk,"__schema__|n\n__total__|0",0,AnswerSource::EchoSql) == RowMatch::CoverageUnproven);
    CHECK(none.evaluate(kOk,"__schema__|n\n__total__|0",kPluginResultOk,AnswerSource::EchoSql) == RowMatch::True);
    const auto any = ParsedMatcher(R"({"kind":"any","where":{"column":"n","op":"exists"}})");
    CHECK(any.evaluate(kOk,"__schema__|n\nx",0,AnswerSource::EchoSql) == RowMatch::CoverageUnproven);
    const auto count = ParsedMatcher(R"({"kind":"count_where","op":"ge","n":2,"where":{"column":"n","op":"exists"}})");
    CHECK(count.evaluate(kOk,R"([{"n":"x"},{"n":"x"}])",0,AnswerSource::UnframedInstruction) ==
          RowMatch::CoverageUnproven);
    CHECK(validate_matcher(R"({"kind":"any_response","where":{"column":"name","op":"exists"}})"));
}

TEST_CASE("Quantified predicates distinguish the exact Echo row limit from constrained results",
          "[result_set][matcher][quantified]") {
    std::string output = "__schema__|name\n";
    for (std::size_t i = 0; i < kQuantifiedRowLimit; ++i) output += "alpha\n";
    output += "__total__|10000";
    const ParsedMatcher count(R"({"kind":"count_where","op":"eq","n":10000,"where":{"column":"name","op":"contains","value":"pha"}})");
    CHECK(count.evaluate(kOk, output, 0, AnswerSource::EchoSql) == RowMatch::CoverageUnproven);
    CHECK(count.evaluate(kOk, output, kPluginResultOk, AnswerSource::EchoSql) == RowMatch::True);
    CHECK(count.evaluate(kOk, output, kPluginResultConstrained, AnswerSource::EchoSql) == RowMatch::CoverageUnproven);
    const ParsedMatcher every(R"({"kind":"all","where":{"column":"name","op":"in","value_set":["alpha","beta"]}})");
    CHECK(every.evaluate(kOk, output, 0, AnswerSource::EchoSql) == RowMatch::CoverageUnproven);
    CHECK(every.evaluate(kOk, output, kPluginResultOk, AnswerSource::EchoSql) == RowMatch::True);
    const nlohmann::json leaf{{"column","name"},{"op","exists"}};
    auto operands = nlohmann::json::array();
    for (unsigned i = 0; i < 64; ++i) operands.push_back(leaf);
    CHECK(validate_matcher_object({{"kind","all"},{"where",{{"or",operands}}}}));
    for (const auto& value : nlohmann::json::array({-1, 1.5}))
        CHECK(validate_matcher_object({{"kind","count_where"},{"op","eq"},{"n",value},{"where",leaf}}));
}

TEST_CASE("Echo explicit legacy matchers preserve the existing one-row threshold",
          "[result_set][matcher][quantified]") {
    const nlohmann::json threshold{{"kind", "echo_rows_ge"}, {"n", 2}};
    CHECK(validate_echo_matcher(threshold).has_value());
    CHECK_FALSE(validate_matcher_object(threshold).has_value());
    CHECK_FALSE(validate_echo_matcher({{"kind", "echo_rows_ge"}}).has_value());
    CHECK_FALSE(validate_echo_matcher({{"kind", "echo_rows_ge"}, {"n", 1}}).has_value());
    CHECK_FALSE(validate_echo_matcher({{"kind", "any_response"}}).has_value());
}

// processes.detail declares one schema for both its row kinds and opts in to the every-pipe split,
// so a column matcher reads each declared column of a process row and of the summary row. A literal
// copy of the names and of `partialWhenConstrained`; tests/test_processes_definition.py pins both to
// the shipped definition.
namespace {
const char* kProcessDetailSchema =
    R"({"partialWhenConstrained":true,)"
    R"("columns":[{"name":"row_kind","type":"string","discriminator":true},)"
    R"({"name":"pid"},{"name":"ppid"},{"name":"name"},)"
    R"({"name":"owner_id"},{"name":"owner_name"},{"name":"owner_name_status"},)"
    R"({"name":"real_uid"},{"name":"start_unix_ms"},{"name":"age_seconds"},)"
    R"({"name":"state"},{"name":"cpu_time_100ns"},{"name":"resident_bytes"},)"
    R"({"name":"private_bytes"},{"name":"threads"},{"name":"handles"},)"
    R"({"name":"io_read_bytes"},{"name":"io_write_bytes"},{"name":"session_id"},)"
    R"({"name":"controlling_tty"},{"name":"integrity_rid"},{"name":"elevated"},)"
    R"({"name":"arch"},{"name":"start_token"},{"name":"list_verdict"},)"
    R"({"name":"list_causes"},{"name":"rows_read"},{"name":"rows_matched"},)"
    R"({"name":"rows_written"},{"name":"exited"},{"name":"torn"},)"
    R"({"name":"refused"},{"name":"unidentified"},{"name":"names_unread"},)"
    R"({"name":"filter_unevaluated"}]})";

const char* kProcessDetailRow =
    "process|4242|1|nginx|33|www-data|ok|33|1700000000000|90|sleeping|1234|4096|2048|3|12|7|8|4242|0|"
    "unsupported|unsupported|unsupported|987654|||||||||||";
const char* kProcessSummaryRow =
    "summary||||||||||||||||||||||||partial|permission_denied|9|1|1|0|0|1|0|0|0";

bool process_detail_matches(const std::string& column, const std::string& op,
                            const std::string& value, std::string_view output) {
    nlohmann::json m{{"column", column}, {"op", op}, {"value", value}};
    bind_declared_columns(m, kProcessDetailSchema, "processes");
    return response_matches(m.dump(), kOk, output);
}
} // namespace

TEST_CASE("matcher: processes.detail columns bind on its process rows and its summary row",
          "[result_set][matcher]") {
    const std::string output = std::string{kProcessDetailRow} + "\n" + kProcessSummaryRow;
    CHECK(process_detail_matches("pid", "eq", "4242", output));
    CHECK(process_detail_matches("owner_id", "eq", "33", output));
    CHECK_FALSE(process_detail_matches("owner_id", "eq", "34", output));
    CHECK(process_detail_matches("list_verdict", "eq", "partial", output));
    // The summary row's process columns are empty, so an owner filter does not select it.
    CHECK_FALSE(process_detail_matches("owner_id", "eq", "33", kProcessSummaryRow));
    // A refusal is one short row and no data row.
    CHECK_FALSE(process_detail_matches("row_kind", "eq", "error", "error|filter_not_supported|user"));
}

TEST_CASE("matcher: a partial processes.detail answer with no matching process is unresolved",
          "[result_set][matcher]") {
    nlohmann::json m{{"column", "name"}, {"op", "eq"}, {"value", "nginx"}};
    bind_declared_columns(m, kProcessDetailSchema, "processes");
    CHECK_FALSE(response_matches(m.dump(), kOk, kProcessSummaryRow));
    CHECK(constrained_answer_is_unresolved(m.dump(), kPluginResultConstrained));
}

// device.wifi.connected opts in to partialWhenConstrained (tests/test_wifi_definition.py pins it
// on the shipped definition), so a read that did not complete is not a clean non-member. A literal
// copy of the column names.
TEST_CASE("matcher: a partial wifi.connected answer with no matching channel is unresolved",
          "[result_set][matcher]") {
    nlohmann::json m{{"column", "channel"}, {"op", "eq"}, {"value", "36"}};
    bind_declared_columns(
        m,
        R"({"partialWhenConstrained":true,)"
        R"("columns":[{"name":"row_kind","type":"string","discriminator":true},)"
        R"({"name":"ssid"},{"name":"signal"},{"name":"security"},{"name":"bssid"},)"
        R"({"name":"interface_or_channel"},{"name":"channel"},{"name":"noise_dbm"}]})",
        "wifi");

    CHECK(response_matches(m.dump(), kOk,
                           "connected|lab|80|WPA2-Personal|AA:BB:CC:DD:EE:FF|wlan0|36|-"));

    // A capped or abandoned read: no match, and unresolved under CONSTRAINED.
    CHECK_FALSE(response_matches(m.dump(), kOk,
                                 "connected|unknown|Wi-Fi connection state could not be "
                                 "determined|0|none|none|-|-"));
    CHECK(constrained_answer_is_unresolved(m.dump(), kPluginResultConstrained));
    CHECK(constrained_answer_is_unresolved(m.dump(), kPluginResultUnavailable));

    // A disconnected station carries no CONSTRAINED status: a clean non-match.
    CHECK_FALSE(response_matches(m.dump(), kOk, "connected|none|Not connected|0|none|none|-|-"));
    CHECK_FALSE(constrained_answer_is_unresolved(m.dump(), 0));
}

// processes.list_hashed and list_tree rows as the plugin formats them, against literal copies of
// the two definitions' column names; tests/test_processes_definition.py pins both copies.
namespace {
const char* kListHashedSchema =
    R"({"columns":[{"name":"row_kind","type":"string","discriminator":true},)"
    R"({"name":"pid"},{"name":"name"},{"name":"sha256"},{"name":"path"}]})";
const char* kListTreeSchema =
    R"({"columns":[{"name":"row_kind","type":"string","discriminator":true},)"
    R"({"name":"pid"},{"name":"ppid"},{"name":"name"},{"name":"sha256"},{"name":"path"}]})";

const char* kListSchema =
    R"({"columns":[{"name":"row_kind","type":"string","discriminator":true},)"
    R"({"name":"pid"},{"name":"name"}]})";
const char* kQuerySchema =
    R"({"columns":[{"name":"row_kind","type":"string","discriminator":true},)"
    R"({"name":"pid"},{"name":"name"}]})";

bool hashed_matches(const char* schema, const std::string& column, const std::string& value,
                    std::string_view output) {
    nlohmann::json m{{"column", column}, {"op", "eq"}, {"value", value}};
    bind_declared_columns(m, schema, "processes");
    return response_matches(m.dump(), kOk, output);
}
} // namespace

TEST_CASE("matcher: processes.list_hashed and list_tree columns bind on the rows the plugin writes",
          "[result_set][matcher]") {
    const std::string hashed = yuzu::processes::format_hashed_row(4242, "nginx", "ab12", "/usr/sbin/nginx");
    CHECK(hashed_matches(kListHashedSchema, "name", "nginx", hashed));
    CHECK(hashed_matches(kListHashedSchema, "pid", "4242", hashed));
    CHECK(hashed_matches(kListHashedSchema, "path", "/usr/sbin/nginx", hashed));
    CHECK_FALSE(hashed_matches(kListHashedSchema, "name", "sshd", hashed));
    const std::string tree = yuzu::processes::format_tree_row(4242, 1, "nginx", "ab12", "/usr/sbin/nginx");
    CHECK(hashed_matches(kListTreeSchema, "name", "nginx", tree));
    CHECK(hashed_matches(kListTreeSchema, "ppid", "1", tree));
    CHECK_FALSE(hashed_matches(kListTreeSchema, "ppid", "2", tree));
}

TEST_CASE("matcher: processes.list and query columns bind on the rows the plugin writes",
          "[result_set][matcher]") {
    const std::string row = yuzu::processes::format_query_row(4242, "nginx");
    CHECK(hashed_matches(kListSchema, "name", "nginx", row));
    CHECK(hashed_matches(kListSchema, "pid", "4242", row));
    CHECK_FALSE(hashed_matches(kListSchema, "name", "sshd", row));
    const std::string found = "found|true\n" + row;
    CHECK(hashed_matches(kQuerySchema, "name", "nginx", found));
    CHECK(hashed_matches(kQuerySchema, "pid", "4242", found));
    CHECK_FALSE(hashed_matches(kQuerySchema, "name", "sshd", found));
    // The two-field found row is narrower than the declaration: no column matcher reads it.
    CHECK_FALSE(hashed_matches(kQuerySchema, "row_kind", "found", found));
    CHECK_FALSE(hashed_matches(kQuerySchema, "pid", "true", found));
    CHECK_FALSE(hashed_matches(kQuerySchema, "row_kind", "found", "found|false"));
}

// The shipped disk-encryption definition, bound as admission binds it, over the rows the plugin writes.
#include "bundled_content.hpp" // kBundledDefinitions

namespace {
std::string bind_encryption_matcher(nlohmann::json m) {
    for (const auto& raw : yuzu::server::kBundledDefinitions) {
        const auto envelope = nlohmann::json::parse(raw);
        if (envelope.at("id") == "security.encryption.state")
            bind_declared_columns(m, envelope.at("result_schema").get<std::string>(), "bitlocker");
    }
    return m.dump();
}

std::string encryption_matcher(const std::string& column, const std::string& value) {
    return bind_encryption_matcher({{"column", column}, {"op", "eq"}, {"value", value}});
}
} // namespace

TEST_CASE("matcher: encryption columns bind on the rows the plugin writes",
          "[result_set_matcher][declared_columns][bitlocker]") {
    const std::string rows = "status|state|supported|-\n"
                             "encryption|C:|encrypted|xts_aes_128\n"
                             "encryption|D:|not_encrypted|-";

    CHECK(response_matches(encryption_matcher("state", "not_encrypted"), kOk, rows));
    CHECK(response_matches(encryption_matcher("method", "xts_aes_128"), kOk, rows));
    CHECK_FALSE(response_matches(encryption_matcher("state", "suspended"), kOk, rows));
    // the status row is as wide as a volume row: only the discriminator column reads it
    CHECK(response_matches(encryption_matcher("row_kind", "status"), kOk, rows));
    CHECK_FALSE(response_matches(encryption_matcher("state", "supported"), kOk, rows));
    CHECK_FALSE(response_matches(encryption_matcher("volume", "state"), kOk, rows));
    CHECK_FALSE(response_matches(encryption_matcher("method", "-"), kOk,
                                 "status|state|supported|-\nencryption|C:|encrypted|xts_aes_128"));
    for (const char* level : {"constrained", "unsupported"}) {
        CAPTURE(level);
        CHECK_FALSE(response_matches(encryption_matcher("state", level), kOk,
                                     "status|state|" + std::string(level) + "|bitlocker:access_denied"));
    }
    // a `status` row of another shape is data
    CHECK(response_matches(encryption_matcher("volume", "E:"), kOk, "status|E:|other|-"));
    CHECK(constrained_answer_is_unresolved(encryption_matcher("state", "not_encrypted"),
                                           kPluginResultConstrained));
}

TEST_CASE("quantified matchers read only the discriminator on typed status rows",
          "[result_set][matcher][quantified][bitlocker]") {
    const auto any = [](const std::string& column, const std::string& value) {
        return bind_encryption_matcher({
            {"kind", "any"},
            {"where", {{"column", column}, {"op", "eq"}, {"value", value}}}
        });
    };
    const auto status = any("row_kind", "status");
    const auto state = any("state", "supported");
    CHECK(response_matches(status, kOk, "status|state|supported|-"));
    CHECK_FALSE(response_matches(state, kOk, "status|state|supported|-"));
    const nlohmann::json encrypted = {{"column", "state"}, {"op", "eq"}, {"value", "encrypted"}};
    const auto negated = bind_encryption_matcher({{"kind", "any"}, {"where", {{"not", encrypted}}}});
    CHECK_FALSE(response_matches(negated, kOk, "status|state|supported|-"));
    CHECK_FALSE(response_matches(any("volume", "state"), kOk, "status|state|constrained|-"));
    CHECK_FALSE(response_matches(any("method", "-"), kOk, "status|state|unsupported|-"));
    CHECK(response_matches(any("volume", "E:"), kOk, "status|E:|other|-"));
    CHECK(response_matches(any("state", "encrypted"), kOk,
                           "status|state|supported|-\nencryption|C:|encrypted|xts_aes_128"));
}

// The shipped antivirus definitions, bound as admission binds them, over the rows the plugin writes.
namespace {
std::string antivirus_matcher(std::string_view definition, const std::string& column,
                              const std::string& value) {
    nlohmann::json m{{"column", column}, {"op", "eq"}, {"value", value}};
    for (const auto& raw : yuzu::server::kBundledDefinitions) {
        const auto envelope = nlohmann::json::parse(raw);
        if (envelope.at("id") == definition)
            bind_declared_columns(m, envelope.at("result_schema").get<std::string>(), "antivirus");
    }
    return m.dump();
}
} // namespace

TEST_CASE("matcher: the shipped antivirus definitions bind the plugin's rows",
          "[result_set][matcher]") {
    namespace av = yuzu::antivirus;
    using yuzu::shared::StatusLevel;
    const std::string products =
        yuzu::shared::format_status_row("products", StatusLevel::supported, "") + "\n" +
        *av::format_av_product_row("Windows Defender", "active");
    const std::string status =
        yuzu::shared::format_status_row("status", StatusLevel::supported, "") + "\n" +
        av::format_av_status_row("disabled", "2026-09-06");
    const auto id = [](const char* name) { return std::string("security.antivirus.") + name; };

    CHECK(response_matches(antivirus_matcher(id("products"), "name", "Windows Defender"), kOk,
                           products));
    CHECK(response_matches(antivirus_matcher(id("products"), "state", "active"), kOk, products));
    // The status row is one field wider than declared: never a data row.
    CHECK_FALSE(response_matches(antivirus_matcher(id("products"), "name", "products"), kOk,
                                 products));
    for (const char* name : {"defender_status", "xprotect_status"}) {
        CAPTURE(name);
        const auto off = antivirus_matcher(id(name), "value", "disabled");
        // Detail rows are as wide as the columns, so a column matcher reads them.
        CHECK(response_matches(antivirus_matcher(id(name), "value", "5380"), kOk,
                               "definition_version|5380|-"));
        CHECK(response_matches(off, kOk, status));
        CHECK_FALSE(response_matches(antivirus_matcher(id(name), "value", "enabled"), kOk, status));
        // A read that did not complete is unresolved, not a clean non-match.
        const auto unread = yuzu::shared::format_status_row("status", StatusLevel::constrained,
                                                            "defender:no_status_instance");
        CHECK_FALSE(response_matches(off, kOk, unread));
        CHECK(constrained_answer_is_unresolved(off, kPluginResultConstrained));
    }
}

TEST_CASE("matcher: every cell of a windows_updates installed row binds its declared column",
          "[result_set][matcher]") {
    // device.windows_updates.installed: the kind cell is declared as the row discriminator, so the
    // five-cell row splits at every pipe rather than into the plugin's two-cell key and remainder.
    constexpr const char* kSchema =
        R"({"columns":[{"name":"row_kind","type":"string","discriminator":true},)"
        R"({"name":"identifier","type":"string"},{"name":"description","type":"string"},)"
        R"({"name":"install_date","type":"string"},{"name":"source","type":"string"}]})";
    const auto hit = [](const char* column, const char* value) {
        nlohmann::json m{{"column", column}, {"op", "eq"}, {"value", value}};
        bind_declared_columns(m, kSchema, "windows_updates");
        return response_matches(m.dump(), kOk, "package|bash|5.2-1|2026-09-01T10:22:31Z|dpkg");
    };
    CHECK(hit("row_kind", "package"));
    CHECK(hit("identifier", "bash"));
    CHECK(hit("description", "5.2-1"));
    CHECK(hit("install_date", "2026-09-01T10:22:31Z"));
    CHECK(hit("source", "dpkg"));
    CHECK_FALSE(hit("source", "rpm"));

    // The row a failed or empty read writes is narrower than the declaration: no matcher reads it.
    const std::string failed = "status|none|package database unavailable: dpkg_list:unreadable";
    for (auto m : {nlohmann::json{{"column", "identifier"}, {"op", "exists"}},
                   nlohmann::json{{"column", "row_kind"}, {"op", "eq"}, {"value", "package"}}}) {
        bind_declared_columns(m, kSchema, "windows_updates");
        CHECK_FALSE(response_matches(m.dump(), kOk, failed));
    }
}
