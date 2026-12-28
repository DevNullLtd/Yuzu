/**
 * test_outbound_encoders.cpp -- PR 1.1 (outbound REST engine): the position-specific encoders and
 * path canonicalisation of outbound_encoders.hpp (gold plan §6.3; build plan T6, T7, T8, T16 and
 * the wire-key charset half of T33). Pure: no I/O, no network.
 *
 * Each refusal below is a breakout attempt a pack variable must not achieve: a second query
 * parameter, a second header, a path outside the connection's prefix. encode_path_segment,
 * encode_query_value, check_query_name, check_header_value, is_token and join_and_canonicalise
 * also get a loop over all 256 byte values, one byte at a time, that pins which bytes each
 * accepts and, for the two encoders, what each outputs. Multi-byte UTF-8 and %HH inputs are
 * pinned by separate cases.
 */
#include "outbound_encoders.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::server::outbound;
using namespace std::string_literals;

namespace {

bool is_upper_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
}

bool is_unreserved_char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
           c == '.' || c == '_' || c == '~';
}

/// True when `s` is only unreserved bytes and `%HH` triplets with uppercase hex.
bool in_encoded_alphabet(std::string_view s) {
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (is_unreserved_char(s[i]))
            continue;
        if (s[i] != '%' || i + 2 >= s.size() || !is_upper_hex(s[i + 1]) || !is_upper_hex(s[i + 2]))
            return false;
        i += 2;
    }
    return true;
}

int hex_value(char c) {
    return c <= '9' ? c - '0' : c - 'A' + 10;
}

/// Test-local decoder for an `in_encoded_alphabet` string.
std::string percent_decode(std::string_view s) {
    std::string out;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%') {
            out.push_back(static_cast<char>(hex_value(s[i + 1]) * 16 + hex_value(s[i + 2])));
            i += 2;
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

std::string hex_triplet(unsigned char b) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    return std::string{'%', kHex[b >> 4], kHex[b & 0x0F]};
}

std::string byte_str(unsigned b) {
    return std::string(1, static_cast<char>(b));
}

std::expected<std::string, PathFault> join(std::string_view prefix,
                                           std::vector<std::string> segments) {
    return join_and_canonicalise(prefix, segments);
}

// Malformed UTF-8 that every encoder must refuse (overlong, surrogate, above U+10FFFF, truncated,
// stray continuation, never-valid bytes). C0 AF and E0 80 AF are overlong spellings of '/'.
const std::vector<std::string> kBadUtf8 = {
    "\xC0\xAF"s,
    "\xC1\xBF"s,
    "\xE0\x80\xAF"s,
    "\xF0\x80\x80\xAF"s,
    "\xED\xA0\x80"s,
    "\xF4\x90\x80\x80"s,
    "\xC3"s,
    "a\xE2\x82"s,
    "\x80"s,
    "\xBF"s,
    "\xFE"s,
    "\xFF"s,
    "\xF8\x88\x80\x80"s,
    "\xC0\x80"s, // overlong NUL
};

} // namespace

// ---------------------------------------------------------------------------------------------
// Fault names and the alphabet helpers
// ---------------------------------------------------------------------------------------------

TEST_CASE("encoders: every fault has a distinct non-empty snake_case name", "[outbound_encoders]") {
    std::vector<std::string_view> seen;
    const auto check = [&](std::string_view n) {
        CHECK(!n.empty());
        CHECK(n != "unknown");
        for (const char c : n)
            CHECK(((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'));
        for (const auto s : seen)
            CHECK(s != n);
        seen.push_back(n);
    };
    for (const auto f : kAllEncodeFaults)
        check(encode_fault_name(f));
    for (const auto f : kAllPathFaults)
        check(path_fault_name(f));
}

TEST_CASE("encoders: is_unreserved is exactly the RFC 3986 unreserved set", "[outbound_encoders]") {
    int count = 0;
    for (unsigned b = 0; b < 256; ++b) {
        const bool expect = is_unreserved_char(static_cast<char>(b));
        CHECK(is_unreserved(static_cast<unsigned char>(b)) == expect);
        count += expect ? 1 : 0;
    }
    CHECK(count == 66); // 26 + 26 + 10 + 4
}

// ---------------------------------------------------------------------------------------------
// T6: path segment
// ---------------------------------------------------------------------------------------------

TEST_CASE("encode_path_segment: unreserved bytes pass, everything else is %HH uppercase",
          "[outbound_encoders]") {
    CHECK(encode_path_segment("abcXYZ019-._~").value() == "abcXYZ019-._~");
    CHECK(encode_path_segment("INC0010001").value() == "INC0010001");
    CHECK(encode_path_segment("a b").value() == "a%20b");
    CHECK(encode_path_segment("a?b").value() == "a%3Fb");
    CHECK(encode_path_segment("a#b").value() == "a%23b");
    CHECK(encode_path_segment("a&b=c").value() == "a%26b%3Dc");
    CHECK(encode_path_segment("a+b").value() == "a%2Bb");
    CHECK(encode_path_segment("a;b").value() == "a%3Bb");
    CHECK(encode_path_segment("a:b@c").value() == "a%3Ab%40c");
    // A bare '%' that does not start a triplet is data, encoded as %25.
    CHECK(encode_path_segment("50%").value() == "50%25");
    CHECK(encode_path_segment("%zz").value() == "%25zz");
    CHECK(encode_path_segment("%4").value() == "%254");
    // Well-formed UTF-8 is encoded byte by byte, uppercase hex.
    CHECK(encode_path_segment("\xC3\xA9").value() == "%C3%A9");
    CHECK(encode_path_segment("\xE2\x82\xAC").value() == "%E2%82%AC");
    CHECK(encode_path_segment("\xF0\x9F\x98\x80").value() == "%F0%9F%98%80");
    CHECK(encode_path_segment("\xEF\xBF\xBF").value() == "%EF%BF%BF");
}

TEST_CASE("encode_path_segment: refuses empty, separators and dot segments (D5)",
          "[outbound_encoders]") {
    CHECK(encode_path_segment("").error() == EncodeFault::EmptySegment);
    for (const char* s : {"/", "a/b", "/a", "a/", "\\", "a\\b", "..\\x", "../x"})
        CHECK(encode_path_segment(s).error() == EncodeFault::PathSeparator);
    for (const char* s : {".", "..", "...", "a..b", "..a", "a.."})
        CHECK(encode_path_segment(s).error() == EncodeFault::DotSegment);
    // A single dot inside a segment is ordinary data.
    CHECK(encode_path_segment("a.b").value() == "a.b");
    CHECK(encode_path_segment(".a").value() == ".a");
}

TEST_CASE("encode_path_segment: refuses pre-encoded input (%2e%2e, %2F, %252F)",
          "[outbound_encoders]") {
    for (const char* s : {"%2e%2e", "%2E%2E", "%2e", ".%2e", "%2F", "%2f", "a%2Fb", "%5C", "%5c",
                          "%252F", "%252f", "%2541", "%00", "%41", "x%C3%A9"})
        CHECK(encode_path_segment(s).error() == EncodeFault::PercentTriplet);
}

TEST_CASE("encode_path_segment: refuses control bytes and malformed UTF-8", "[outbound_encoders]") {
    for (const auto& s :
         {"a\0b"s, "\0"s, "a\rb"s, "a\nb"s, "a\r\nb"s, "a\tb"s, "a\x7F"s, "\x01"s, "\x1F"s})
        CHECK(encode_path_segment(s).error() == EncodeFault::ControlByte);
    for (const auto& s : kBadUtf8) {
        INFO("input bytes: " << s.size());
        CHECK(encode_path_segment(s).error() == EncodeFault::InvalidUtf8);
    }
}

TEST_CASE("encode_path_segment: all 256 byte values, exact accept set and output alphabet",
          "[outbound_encoders]") {
    std::vector<unsigned> wrong;
    for (unsigned b = 0; b < 256; ++b) {
        const std::string in = "x" + byte_str(b) + "x";
        const auto r = encode_path_segment(in);
        std::optional<EncodeFault> expect_fault;
        if (b < 0x20 || b == 0x7F)
            expect_fault = EncodeFault::ControlByte;
        else if (b == '/' || b == '\\')
            expect_fault = EncodeFault::PathSeparator;
        else if (b >= 0x80)
            expect_fault = EncodeFault::InvalidUtf8;
        if (expect_fault) {
            if (r.has_value() || r.error() != *expect_fault)
                wrong.push_back(b);
            continue;
        }
        const std::string mid = is_unreserved_char(static_cast<char>(b))
                                    ? byte_str(b)
                                    : hex_triplet(static_cast<unsigned char>(b));
        if (!r.has_value() || *r != "x" + mid + "x" || !in_encoded_alphabet(*r) ||
            percent_decode(*r) != in)
            wrong.push_back(b);
    }
    CHECK(wrong.empty());
}

// ---------------------------------------------------------------------------------------------
// T7: query value and query name
// ---------------------------------------------------------------------------------------------

TEST_CASE("encode_query_value: breakout characters are encoded, never passed",
          "[outbound_encoders]") {
    CHECK(encode_query_value("abcXYZ019-._~").value() == "abcXYZ019-._~");
    CHECK(encode_query_value("").value().empty());
    CHECK(encode_query_value("a&b").value() == "a%26b");
    CHECK(encode_query_value("a=b").value() == "a%3Db");
    CHECK(encode_query_value("a#b").value() == "a%23b");
    CHECK(encode_query_value("a+b").value() == "a%2Bb");
    CHECK(encode_query_value("a?b").value() == "a%3Fb");
    CHECK(encode_query_value("a/b").value() == "a%2Fb");
    CHECK(encode_query_value("a;b").value() == "a%3Bb");
    CHECK(encode_query_value("a b").value() == "a%20b"); // %20, never '+'
    CHECK(encode_query_value("100%").value() == "100%25");
    // Pre-encoded text in a query value is data: encoded again, never decoded or refused.
    CHECK(encode_query_value("%41").value() == "%2541");
    CHECK(encode_query_value("%26admin%3Dtrue").value() == "%2526admin%253Dtrue");
    CHECK(encode_query_value("\xC3\xA9").value() == "%C3%A9");
    // The classic second-parameter injection stays one value.
    const auto inj = encode_query_value("x&limit=100000#frag").value();
    CHECK(inj == "x%26limit%3D100000%23frag");
    CHECK(inj.find_first_of("&=#+?/ ") == std::string::npos);
}

TEST_CASE("encode_query_value: refuses control bytes and malformed UTF-8", "[outbound_encoders]") {
    for (const auto& s : {"a\0b"s, "\0"s, "a\r\nX-Evil: 1"s, "a\nb"s, "a\tb"s, "\x7F"s, "\x1B"s})
        CHECK(encode_query_value(s).error() == EncodeFault::ControlByte);
    for (const auto& s : kBadUtf8)
        CHECK(encode_query_value(s).error() == EncodeFault::InvalidUtf8);
}

TEST_CASE("encode_query_value: all 256 byte values, exact accept set and output alphabet",
          "[outbound_encoders]") {
    std::vector<unsigned> wrong;
    for (unsigned b = 0; b < 256; ++b) {
        const std::string in = byte_str(b);
        const auto r = encode_query_value(in);
        if (b < 0x20 || b == 0x7F) {
            if (r.has_value() || r.error() != EncodeFault::ControlByte)
                wrong.push_back(b);
            continue;
        }
        if (b >= 0x80) {
            if (r.has_value() || r.error() != EncodeFault::InvalidUtf8)
                wrong.push_back(b);
            continue;
        }
        const std::string expect = is_unreserved_char(static_cast<char>(b))
                                       ? in
                                       : hex_triplet(static_cast<unsigned char>(b));
        if (!r.has_value() || *r != expect || !in_encoded_alphabet(*r))
            wrong.push_back(b);
    }
    CHECK(wrong.empty());
}

TEST_CASE("encode_query_value: every two-byte input that is accepted round-trips",
          "[outbound_encoders]") {
    std::size_t bad = 0;
    std::size_t accepted = 0;
    for (unsigned a = 0; a < 256; ++a) {
        for (unsigned b = 0; b < 256; ++b) {
            const std::string in = byte_str(a) + byte_str(b);
            const auto r = encode_query_value(in);
            if (!r.has_value())
                continue;
            ++accepted;
            if (!in_encoded_alphabet(*r) || percent_decode(*r) != in)
                ++bad;
        }
    }
    CHECK(bad == 0);
    // 95 printable ASCII squared, plus the 1,920 two-byte sequences C2..DF x 80..BF.
    CHECK(accepted == 95u * 95u + 30u * 64u);
}

TEST_CASE("check_query_name: names are constants from the unreserved set", "[outbound_encoders]") {
    for (const char* n : {"q", "limit", "api-version", "a.b~c", "X1"})
        CHECK(check_query_name(n).has_value());
    for (const auto& n : {""s, "a=b"s, "a&b"s, "a b"s, "a#"s, "a?"s, "a+b"s, "$filter"s,
                          "fields[]"s, "a/b"s, "a%20b"s, "\xC3\xA9"s, "a\0"s, "a\r\n"s})
        CHECK(check_query_name(n).error() == EncodeFault::InvalidQueryName);
}

TEST_CASE("check_query_name: all 256 byte values", "[outbound_encoders]") {
    std::vector<unsigned> wrong;
    for (unsigned b = 0; b < 256; ++b) {
        const bool ok = check_query_name("n" + byte_str(b)).has_value();
        if (ok != is_unreserved_char(static_cast<char>(b)))
            wrong.push_back(b);
    }
    CHECK(wrong.empty());
}

// ---------------------------------------------------------------------------------------------
// T8: header value
// ---------------------------------------------------------------------------------------------

TEST_CASE("check_header_value: visible ASCII and inner spaces pass", "[outbound_encoders]") {
    CHECK(check_header_value("").has_value());
    CHECK(check_header_value("application/json").has_value());
    CHECK(check_header_value("a b  c").has_value());
    CHECK(check_header_value("\"quoted\", (comment); q=0.5").has_value());
    std::string all_visible;
    for (char c = 0x21; c <= 0x7E; ++c)
        all_visible.push_back(c);
    CHECK(check_header_value(all_visible).has_value());
}

TEST_CASE("check_header_value: refuses CR, LF, NUL and every other CTL (header injection)",
          "[outbound_encoders]") {
    for (const auto& v : {"x\r\nX-Evil: 1"s, "x\nX-Evil: 1"s, "x\rX-Evil: 1"s, "x\r\n\r\nbody"s,
                          "a\0b"s, "\0"s, "a\tb"s, "a\x0B"s, "a\x7F"s, "a\x01"s, "a\x1F"s})
        CHECK(check_header_value(v).error() == EncodeFault::ControlByte);
}

TEST_CASE("check_header_value: obs-text and non-ASCII are refused, valid UTF-8 included",
          "[outbound_encoders]") {
    for (const auto& v : {"\xC3\xA9"s, "caf\xC3\xA9"s, "\x80"s, "\xFF"s, "\xC0\xAF"s,
                          "\xE2\x80\xA8"s, // U+2028, a line break to some readers
                          "\xC2\x85"s})    // NEL
        CHECK(check_header_value(v).error() == EncodeFault::NonAsciiHeaderByte);
}

TEST_CASE("check_header_value: leading or trailing whitespace is refused", "[outbound_encoders]") {
    for (const char* v : {" a", "a ", " ", "  a  "})
        CHECK(check_header_value(v).error() == EncodeFault::HeaderEdgeWhitespace);
}

TEST_CASE("check_header_value: all 256 byte values", "[outbound_encoders]") {
    std::vector<unsigned> wrong;
    for (unsigned b = 0; b < 256; ++b) {
        const auto r = check_header_value("a" + byte_str(b) + "a");
        std::optional<EncodeFault> expect;
        if (b < 0x20 || b == 0x7F)
            expect = EncodeFault::ControlByte;
        else if (b >= 0x80)
            expect = EncodeFault::NonAsciiHeaderByte;
        const bool right = expect ? (!r.has_value() && r.error() == *expect) : r.has_value();
        if (!right)
            wrong.push_back(b);
    }
    CHECK(wrong.empty());
}

// ---------------------------------------------------------------------------------------------
// T8b: header-name token (RFC 9110 tchar, 1..256 bytes)
// ---------------------------------------------------------------------------------------------

TEST_CASE("is_token: exact accept set over all 256 bytes, 256 bytes ok, 257 and empty refused",
          "[outbound_encoders]") {
    STATIC_REQUIRE(is_token("X-Request-Id"));
    STATIC_REQUIRE(!is_token("a b"));
    STATIC_REQUIRE(!is_token(""));
    constexpr std::string_view kTchar = "!#$%&'*+-.^_`|~";
    int count = 0;
    std::vector<unsigned> wrong;
    for (unsigned b = 0; b < 256; ++b) {
        const char c = static_cast<char>(b);
        const bool expect = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                            (c >= '0' && c <= '9') || kTchar.find(c) != std::string_view::npos;
        count += expect ? 1 : 0;
        if (is_token(byte_str(b)) != expect)
            wrong.push_back(b);
        // the same byte inside a longer name is judged the same way
        if (is_token("a" + byte_str(b) + "a") != expect)
            wrong.push_back(b + 1000);
    }
    CHECK(wrong.empty());
    CHECK(count == 26 + 26 + 10 + 15);
    CHECK(is_token(std::string(256, 'a')));
    CHECK(!is_token(std::string(257, 'a')));
    CHECK(!is_token(std::string(300, 'a')));
    CHECK(!is_token(std::string(255, 'a') + " "));
    CHECK(!is_token(""));
    CHECK(!is_token("X-Request-Id\r\n"));
    CHECK(!is_token("X-Request-Id:"));
}

// ---------------------------------------------------------------------------------------------
// T16: join, canonicalise, prefix check
// ---------------------------------------------------------------------------------------------

TEST_CASE("join_and_canonicalise: joins encoded segments under the prefix", "[outbound_encoders]") {
    CHECK(join("/api/v1/records", {"item", "abc123"}).value() == "/api/v1/records/item/abc123");
    CHECK(join("/api/v1/records/", {"item"}).value() == "/api/v1/records/item");
    CHECK(join("/api/v1/records", {}).value() == "/api/v1/records");
    CHECK(join("/api/v1/records/", {}).value() == "/api/v1/records");
    CHECK(join("", {"x"}).value() == "/x");
    CHECK(join("/", {"x", "y"}).value() == "/x/y");
    CHECK(join("", {}).value() == "/");
    CHECK(join("/", {}).value() == "/");
    CHECK(join("/v1", {encode_path_segment("a b&c").value()}).value() == "/v1/a%20b%26c");
    CHECK(join("/v1", {encode_path_segment("\xC3\xA9").value()}).value() == "/v1/%C3%A9");
    CHECK(join("/v1", {"a..b", ".a", "~x"}).value() == "/v1/a..b/.a/~x");
}

TEST_CASE("join_and_canonicalise: dot segments refused, raw or encoded", "[outbound_encoders]") {
    for (const char* s : {".", "..", "%2e", "%2E", "%2e%2e", "%2E%2E", ".%2e", "%2e.", "%2E."})
        CHECK(join("/api", {"x", s}).error() == PathFault::DotSegment);
}

TEST_CASE("join_and_canonicalise: encoded slash or backslash refused in any case",
          "[outbound_encoders]") {
    for (const char* s : {"%2F", "%2f", "%5C", "%5c", "a%2Fb", "a%5cb", "%2F%2F"})
        CHECK(join("/api", {s}).error() == PathFault::EncodedSeparator);
}

TEST_CASE("join_and_canonicalise: double encoding refused", "[outbound_encoders]") {
    for (const char* s : {"%252F", "%252f", "%255C", "%252e%252e", "%2541", "a%2500"})
        CHECK(join("/api", {s}).error() == PathFault::DoubleEncoding);
    // %25 not followed by two hex digits is a literal percent sign, accepted.
    CHECK(join("/api", {"50%25"}).value() == "/api/50%25");
    CHECK(join("/api", {"%25zz"}).value() == "/api/%25zz");
    CHECK(join("/api", {"%254"}).value() == "/api/%254");
}

TEST_CASE("join_and_canonicalise: non-canonical, malformed and raw reserved bytes refused",
          "[outbound_encoders]") {
    for (const char* s : {"%00", "%0A", "%0d", "%1F", "%7F", "%7f"})
        CHECK(join("/api", {s}).error() == PathFault::EncodedControl);
    for (const char* s : {"%41", "%7E", "%2D", "%c3%a9", "%3f", "a%2eb"})
        CHECK(join("/api", {s}).error() == PathFault::NonCanonicalPercent);
    for (const char* s : {"%", "a%", "%4", "%zz", "%G0", "%0G"})
        CHECK(join("/api", {s}).error() == PathFault::MalformedPercent);
    for (const auto& s :
         {"a/b"s, "a?b"s, "a#b"s, "a b"s, "a;b"s, "a\\b"s, "a+b"s, "\xC3\xA9"s, "a\0b"s, "a\r\nb"s})
        CHECK(join("/api", {s}).error() == PathFault::InvalidSegmentByte);
    CHECK(join("/api", {""}).error() == PathFault::EmptySegment);
    CHECK(join("/api", {"x", ""}).error() == PathFault::EmptySegment);
}

TEST_CASE("join_and_canonicalise: an invalid prefix is refused", "[outbound_encoders]") {
    for (const char* p : {"api", "/api//now", "//", "/api/../x", "/api/./x", "/api/%2e%2e",
                          "/api/%2F", "/a?b", "/a#b", "/a b", "/api/%252F"})
        CHECK(join(p, {"x"}).error() == PathFault::InvalidPrefix);
}

TEST_CASE("check_path_within_prefix: segment-wise prefix match", "[outbound_encoders]") {
    CHECK(check_path_within_prefix("/api/v1/records", "/api/v1/records/x").has_value());
    CHECK(check_path_within_prefix("/api/v1/records", "/api/v1/records").has_value());
    CHECK(check_path_within_prefix("/api/v1/records/", "/api/v1/records/x/y").has_value());
    CHECK(check_path_within_prefix("", "/anything").has_value());
    CHECK(check_path_within_prefix("/", "/").has_value());
    for (const char* p :
         {"/api/v1/recordsx", "/api/v1", "/", "/API/v1/records/x", "api/v1/records/x", "", "x"})
        CHECK(check_path_within_prefix("/api/v1/records", p).error() == PathFault::OutsidePrefix);
    CHECK(check_path_within_prefix("/api/v1/records", "/api/v1/records/../../x").error() ==
          PathFault::DotSegment);
    CHECK(check_path_within_prefix("/api/v1/records", "/api/v1/records/%2e%2e/x").error() ==
          PathFault::DotSegment);
    CHECK(check_path_within_prefix("/api/v1/records", "/api/v1/records/a%2Fb").error() ==
          PathFault::EncodedSeparator);
    CHECK(check_path_within_prefix("/api/v1/records", "/api/v1/records/%252F").error() ==
          PathFault::DoubleEncoding);
    CHECK(check_path_within_prefix("/api/v1/records", "/api/v1/records//x").error() ==
          PathFault::EmptySegment);
    CHECK(check_path_within_prefix("/api/v1/records", "/api/v1/records/x/").error() ==
          PathFault::EmptySegment);
    CHECK(check_path_within_prefix("/api/v1/records", "/api/v1/records/x?y=1").error() ==
          PathFault::InvalidSegmentByte);
    CHECK(check_path_within_prefix("/a//b", "/a/b").error() == PathFault::InvalidPrefix);
}

TEST_CASE("join_and_canonicalise: all 256 byte values as a raw segment", "[outbound_encoders]") {
    std::vector<unsigned> wrong;
    for (unsigned b = 0; b < 256; ++b) {
        const auto r = join("/api", {"x" + byte_str(b) + "x"});
        const bool ok = r.has_value();
        if (ok != is_unreserved_char(static_cast<char>(b)))
            wrong.push_back(b);
        if (ok && (r->rfind("/api/", 0) != 0 || r->find('/', 5) != std::string::npos))
            wrong.push_back(b);
    }
    CHECK(wrong.empty());
}

TEST_CASE("join_and_canonicalise: every encoder output joins and stays inside the prefix",
          "[outbound_encoders]") {
    std::vector<unsigned> wrong;
    for (unsigned a = 0; a < 256; ++a) {
        for (unsigned b = 0; b < 256; ++b) {
            const auto seg = encode_path_segment(byte_str(a) + byte_str(b));
            if (!seg.has_value())
                continue;
            const auto r = join("/api/v1", {*seg});
            if (!r.has_value() || *r != "/api/v1/" + *seg ||
                !check_path_within_prefix("/api/v1", *r).has_value())
                wrong.push_back(a * 256 + b);
        }
    }
    CHECK(wrong.empty());
}

// ---------------------------------------------------------------------------------------------
// T33: the wire-key charset and its length cap
// ---------------------------------------------------------------------------------------------

TEST_CASE("wire key: kWireKeyCharset is exactly A-Za-z0-9-_", "[outbound_encoders]") {
    STATIC_REQUIRE(kWireKeyCharset == std::string_view{"A-Za-z0-9-_"});
    STATIC_REQUIRE(is_wire_key("abc-DEF_09"));
    STATIC_REQUIRE(!is_wire_key(""));
    int count = 0;
    std::vector<unsigned> wrong;
    for (unsigned b = 0; b < 256; ++b) {
        const char c = static_cast<char>(b);
        const bool expect = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                            (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (is_wire_key_byte(static_cast<unsigned char>(b)) != expect)
            wrong.push_back(b);
        count += expect ? 1 : 0;
    }
    CHECK(wrong.empty());
    CHECK(count == 64);
}

TEST_CASE("wire key: is_wire_key refuses every byte outside the charset", "[outbound_encoders]") {
    CHECK(is_wire_key("0f8c2d1e-4b3a-g1"));
    CHECK(is_wire_key("A_b-9"));
    for (const auto& k : {""s, "a.b"s, "a=b"s, "a b"s, "a&b"s, "a^b"s, "a~b"s, "a%2D"s, "a/b"s,
                          "\xC3\xA9"s, "a\0b"s, "a\nb"s})
        CHECK(!is_wire_key(k));
    // A wire key is fixed by its charset: the query encoder leaves it unchanged.
    CHECK(encode_query_value("0f8c2d1e-4b3a-g1").value() == "0f8c2d1e-4b3a-g1");
}

TEST_CASE("wire key: length cap kMaxWireKeyLen", "[outbound_encoders]") {
    STATIC_REQUIRE(kMaxWireKeyLen == 64);
    constexpr std::string_view k64 =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    constexpr std::string_view k65 =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0";
    STATIC_REQUIRE(k64.size() == 64);
    STATIC_REQUIRE(k65.size() == 65);
    STATIC_REQUIRE(is_wire_key(k64));
    STATIC_REQUIRE(!is_wire_key(k65));
    // Run time: the cap counts bytes, applies at every charset byte, and the charset still holds
    // at the last permitted position.
    CHECK(is_wire_key(std::string(kMaxWireKeyLen, 'a')));
    CHECK(is_wire_key(std::string(kMaxWireKeyLen, '-')));
    CHECK(is_wire_key(std::string(kMaxWireKeyLen - 1, 'a') + "_"));
    CHECK(!is_wire_key(std::string(kMaxWireKeyLen + 1, 'a')));
    CHECK(!is_wire_key(std::string(kMaxWireKeyLen + 1, '_')));
    CHECK(!is_wire_key(std::string(kMaxWireKeyLen - 1, 'a') + "."));
    CHECK(!is_wire_key(std::string(10000, 'a')));
    CHECK(is_wire_key("a"));
}

// ---------------------------------------------------------------------------------------------
// Key filter: the field name and the equality text
// ---------------------------------------------------------------------------------------------

TEST_CASE("key filter: is_key_filter_field is a letter then letters, digits and underscore",
          "[outbound_encoders]") {
    STATIC_REQUIRE(kMaxKeyFilterFieldLen == 64);
    STATIC_REQUIRE(is_key_filter_field("ref"));
    STATIC_REQUIRE(is_key_filter_field("u_ref_2"));
    STATIC_REQUIRE(is_key_filter_field("X"));
    STATIC_REQUIRE(!is_key_filter_field(""));
    // Every byte at the first position: only a letter passes.
    int first_ok = 0;
    int later_ok = 0;
    std::vector<unsigned> wrong;
    for (unsigned b = 0; b < 256; ++b) {
        const char c = static_cast<char>(b);
        const bool letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        const bool other = (c >= '0' && c <= '9') || c == '_';
        if (is_key_filter_field(std::string(1, c)) != letter)
            wrong.push_back(b);
        if (is_key_filter_field("a" + std::string(1, c)) != (letter || other))
            wrong.push_back(b + 1000);
        first_ok += letter ? 1 : 0;
        later_ok += (letter || other) ? 1 : 0;
    }
    CHECK(wrong.empty());
    CHECK(first_ok == 52);
    CHECK(later_ok == 63);
    // Other spellings a filter must never carry.
    for (const auto& f : {"1a"s, "_a"s, "a b"s, "a=b"s, "a&b"s, "a.b"s, "a-b"s, "a%3D"s, "a\0b"s,
                          "caf\xC3\xA9"s, "a\n"s, "a/b"s})
        CHECK(!is_key_filter_field(f));
}

TEST_CASE("key filter: the length cap kMaxKeyFilterFieldLen", "[outbound_encoders]") {
    CHECK(is_key_filter_field(std::string(kMaxKeyFilterFieldLen, 'a')));
    CHECK(is_key_filter_field("a" + std::string(kMaxKeyFilterFieldLen - 1, '_')));
    CHECK(!is_key_filter_field(std::string(kMaxKeyFilterFieldLen + 1, 'a')));
    CHECK(!is_key_filter_field(std::string(kMaxKeyFilterFieldLen - 1, 'a') + "."));
    CHECK(!is_key_filter_field(std::string(10000, 'a')));
}

TEST_CASE("key filter: build_equality_filter gives the unencoded field=key text",
          "[outbound_encoders]") {
    const auto r = build_equality_filter("u_ref", "abc-123_X");
    REQUIRE(r.has_value());
    CHECK(*r == "u_ref=abc-123_X");
    // The caller encodes it as one query value: the '=' is data there.
    CHECK(encode_query_value(*r).value() == "u_ref%3Dabc-123_X");
    // The longest field and the longest key.
    const std::string field(kMaxKeyFilterFieldLen, 'f');
    const std::string key(kMaxWireKeyLen, 'k');
    CHECK(build_equality_filter(field, key).value() == field + "=" + key);
}

TEST_CASE("key filter: build_equality_filter refuses a bad field or a bad wire key",
          "[outbound_encoders]") {
    for (const auto& f : {""s, "1a"s, "a=b"s, "a b"s, "a&b"s, "a%3D"s, "a\nb"s,
                          std::string(kMaxKeyFilterFieldLen + 1, 'a')}) {
        const auto r = build_equality_filter(f, "key");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == EncodeFault::InvalidFilterField);
    }
    for (const auto& k : {""s, "a b"s, "a&b=c"s, "a.b"s, "a%2D"s, "a/b"s, "a\nb"s, "caf\xC3\xA9"s,
                          std::string(kMaxWireKeyLen + 1, 'k')}) {
        const auto r = build_equality_filter("ref", k);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == EncodeFault::InvalidWireKey);
    }
    // Both bad: the field is checked first.
    const auto both = build_equality_filter("", "");
    REQUIRE_FALSE(both.has_value());
    CHECK(both.error() == EncodeFault::InvalidFilterField);
    CHECK(encode_fault_name(EncodeFault::InvalidFilterField) == "invalid_filter_field");
    CHECK(encode_fault_name(EncodeFault::InvalidWireKey) == "invalid_wire_key");
}
