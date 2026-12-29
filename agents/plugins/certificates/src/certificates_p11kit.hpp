// certificates_p11kit.hpp -- the pure parser of p11-kit trust source files (`*.p11-kit`), for the
// certificates `discover` action (ADR-3010).
//
// A file is a series of objects, each a stanza:
//
//     [p11-kit-object-v1]
//     label: "Some CA"
//     trusted: true
//     nss-server-distrust-after: "20240401000000Z"
//     -----BEGIN CERTIFICATE-----
//     ...
//     -----END CERTIFICATE-----
//
// The attributes are `name: value` lines before the PEM block; the value is `true`, `false` or a double-quoted
// string. An object that carries no certificate block (a trust-assertion object, for one) yields nothing. The
// parser reads nothing but bytes it is handed, never decodes a block whose label is not a certificate label
// (cert_object.hpp's scan_pem), and holds the stanza only for as long as it scans it.
//
// Properties, per object: p11kit.label, p11kit.trusted, p11kit.distrusted (also set by `x-distrusted`),
// p11kit.distrust_after.server and p11kit.distrust_after.email (a GeneralizedTime as RFC 3339, or the text as
// written when it does not parse).
#pragma once

#include <cert_budget.hpp>
#include <cert_object.hpp>
#include <cert_rows.hpp>
#include <secret_bytes.hpp>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::certificates_p11kit {

namespace sc = ::yuzu::shared::cert;

inline constexpr std::string_view kStanza = "[p11-kit-object-v1]";

struct Object {
    yuzu::shared::SecretBytes der;   ///< the certificate block's decoded body
    std::size_t offset = 0;          ///< of the block's BEGIN line in the file
    std::vector<sc::Prop> props;
    bool malformed = false;          ///< a block with no END line or a body that is not base64: `der` is empty
};

struct Parsed {
    std::vector<Object> objects;
    bool cut = false; ///< the budget refused (the cap, the steps, the stop): the rest of the file was not read
};

namespace detail {

[[nodiscard]] inline std::string_view trim(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
        s.remove_suffix(1);
    return s;
}

/// The value of a line without its quotes, as a view of the line (no copy: a value over the property bound is
/// never built).
[[nodiscard]] inline std::string_view unquote(std::string_view v) {
    v = trim(v);
    if (v.size() >= 2 && v.front() == '"' && v.back() == '"')
        v = v.substr(1, v.size() - 2);
    return v;
}

/// A text property under the one property rule (sc::fitted_prop): the size is judged on the view, before any copy, with
/// `kept` the bytes of long values the object already holds; a value past the ceiling is reported with its real length and
/// no value.
[[nodiscard]] inline sc::Prop text_prop(std::string key, std::string_view value, std::uint64_t& kept) {
    return sc::fitted_prop(std::move(key), sc::FieldType::text, value, kept);
}

[[nodiscard]] inline sc::Prop bool_prop(std::string key, bool v) {
    return {std::move(key), sc::FieldType::boolean, v ? "true" : "false", v ? 4u : 5u, false};
}

/// A distrust-after value: a GeneralizedTime `YYYYMMDDHHMMSSZ` as RFC 3339, else the text as written.
[[nodiscard]] inline sc::Prop distrust_after_prop(std::string key, std::string_view text, std::uint64_t& kept) {
    if (text.size() == 15) { // a GeneralizedTime is YYYYMMDDHHMMSSZ: no other length is built into a buffer
        const std::vector<unsigned char> raw(text.begin(), text.end());
        if (const auto t = sc::der::parse_time(sc::der::kGenTime, raw))
            return {std::move(key), sc::FieldType::time, t->rfc3339, t->rfc3339.size(), false};
    }
    return text_prop(std::move(key), text, kept);
}

} // namespace detail

/// Parses `text`. A stanza that does not start with the marker line is ignored; attributes after the first
/// PEM line are ignored. Each stanza is one step of `budget` and each certificate block one admitted object
/// (cert_object.hpp's scan_pem): a refusal ends the read with `cut` set and the objects before it kept.
[[nodiscard]] inline Parsed parse(std::string_view text, sc::Budget& budget) {
    Parsed out;
    std::size_t at = 0;
    while (at < text.size()) {
        const std::size_t marker = text.find(kStanza, at);
        if (marker == std::string_view::npos)
            break;
        const std::size_t body = marker + kStanza.size();
        const std::size_t next = text.find(kStanza, body);
        const std::string_view stanza = text.substr(body, (next == std::string_view::npos ? text.size() : next) - body);
        at = next == std::string_view::npos ? text.size() : next;
        if (!budget.step()) {
            out.cut = true;
            break;
        }
        Object obj;
        std::uint64_t kept = 0; // bytes of the long values of this object kept so far
        bool trusted = false, distrusted = false, have_trusted = false, have_distrusted = false;
        std::size_t pos = 0;
        while (pos < stanza.size()) {
            const std::size_t eol = stanza.find('\n', pos);
            const std::string_view line = detail::trim(stanza.substr(pos, (eol == std::string_view::npos ? stanza.size() : eol) - pos));
            pos = eol == std::string_view::npos ? stanza.size() : eol + 1;
            if (line.starts_with("-----BEGIN "))
                break;
            const std::size_t colon = line.find(':');
            if (colon == std::string_view::npos)
                continue;
            const std::string_view key = detail::trim(line.substr(0, colon));
            const std::string_view value = detail::unquote(line.substr(colon + 1));
            if (key == "label") {
                obj.props.push_back(detail::text_prop("p11kit.label", value, kept));
            } else if (key == "trusted") {
                trusted = value == "true";
                have_trusted = true;
            } else if (key == "distrusted" || key == "x-distrusted") {
                distrusted = distrusted || value == "true";
                have_distrusted = true;
            } else if (key == "nss-server-distrust-after") {
                obj.props.push_back(detail::distrust_after_prop("p11kit.distrust_after.server", value, kept));
            } else if (key == "nss-email-distrust-after") {
                obj.props.push_back(detail::distrust_after_prop("p11kit.distrust_after.email", value, kept));
            }
        }
        if (have_trusted)
            obj.props.push_back(detail::bool_prop("p11kit.trusted", trusted));
        if (have_distrusted)
            obj.props.push_back(detail::bool_prop("p11kit.distrusted", distrusted));
        sc::PemScan scan = sc::scan_pem(stanza, budget);
        if (!scan.blocks.empty()) { // an object with no certificate block yields nothing
            sc::PemBlock& block = scan.blocks.front();
            obj.offset = body + block.offset;
            if (block.der)
                obj.der = std::move(*block.der);
            else
                obj.malformed = true;
            out.objects.push_back(std::move(obj));
        }
        if (scan.cut) {
            out.cut = true;
            break;
        }
    }
    return out;
}

} // namespace yuzu::certificates_p11kit
