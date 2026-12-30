#pragma once

// protocols_parsers_ipsec.hpp -- pure parsers for IPsec, IKE, VPN and 802.1X configuration:
// swanctl.conf (strongSwan), ipsec.conf (strongSwan and Libreswan), OpenVPN, NetworkManager keyfiles,
// wpa_supplicant and the Windows WLAN and wired profile XML. Strings in, rows out through the Emitter; no I/O.
//
// SECRETS. These files hold pre-shared keys, passwords, private keys and Wi-Fi key material. Every
// parser copies only the keys of its constexpr allow-list into the model and drops every other line
// unparsed; a `secrets` block, an inline `<key>` block, a `keyMaterial` element and every private-key
// or password key are never read into a row, a scope or a value. No key directive is followed.
//
// Four sources have no parser here and are not read at all: win.winrm, win.ipsec, mac.profiles and
// mac.managed_prefs are `unsupported` coverage rows with closed reasons (protocols_legs.hpp), because no capture
// proves their format; a parser is added with the capture that proves it.

#include "protocols_model.hpp"
#include "protocols_parsers_servers.hpp"
#include "protocols_parsers_tls.hpp"
#include "protocols_registry.hpp"

#include <ini_parse.hpp>
#include <sshd_config_lex.hpp>

#include <algorithm>
#include <array>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::certificates_protocols {

namespace detail {

[[nodiscard]] inline std::string dirname_of(std::string_view path) {
    const auto slash = path.find_last_of("/\\");
    return slash == std::string_view::npos ? std::string{} : std::string(path.substr(0, slash));
}

/// The pieces of a comma list, trimmed, empty ones dropped: views into `v`, so no piece is copied and a PIN stays in
/// the file's own buffer.
inline std::vector<std::string_view> split_commas(std::string_view v) {
    std::vector<std::string_view> out;
    while (!v.empty()) {
        const auto c = v.find(',');
        if (const auto part = trim(v.substr(0, c)); !part.empty())
            out.push_back(part);
        if (c == std::string_view::npos)
            break;
        v.remove_prefix(c + 1);
    }
    return out;
}

/// A name ipsec.conf reads as a certificate file without a `/`.
[[nodiscard]] inline bool has_cert_extension(std::string_view ref) {
    return ref.ends_with(".pem") || ref.ends_with(".crt") || ref.ends_with(".der") || ref.ends_with(".cer");
}

/// The one rule of a certificate list (swanctl certs and cacerts, ipsec.conf leftcert and rightcert). It is split at
/// commas first and `bind(reference)` emits one row per piece, at most kMaxPendingRefs (more is block_ref_cap).
/// When a piece is a reference opaque_ref cuts, the boundaries cannot be known (a URI and a PIN can hold a comma), so
/// the WHOLE value is one row: `bind(value)` cuts it, and a value that is not cut as a whole (a path leads it) is
/// `withhold()`, a row that shows nothing. That one row is complete when the value is one URI: no blank follows its
/// first comma (a URI holds none) and no later piece reads as another reference (one opaque_ref cuts, one holding `/`,
/// one led by `%`, one with a certificate extension). Otherwise it ends the source partial (unsupported_layout). False when
/// the sink stops.
template <typename Bind, typename Withhold>
inline bool bind_list(std::string_view value, ParseEnd& end, Bind&& bind, Withhold&& withhold) {
    const auto pieces = split_commas(value);
    if (std::ranges::none_of(pieces, [](std::string_view p) { return opaque_ref(p).has_value(); })) {
        if (pieces.size() > kMaxPendingRefs)
            end.partial(reason::block_ref_cap);
        for (std::size_t i = 0; i < pieces.size() && i < kMaxPendingRefs; ++i)
            if (!bind(pieces[i]))
                return false;
        return true;
    }
    const auto another = [](std::string_view p) {
        return p.find('/') != std::string_view::npos || p.starts_with('%') || has_cert_extension(p) || opaque_ref(p).has_value();
    };
    const bool one_uri = !uri_scheme(value).empty() && value.find_first_of(" \t", value.find(',')) == std::string_view::npos &&
                         std::ranges::none_of(pieces | std::views::drop(1), another);
    if (pieces.size() > 1 && !one_uri)
        end.partial(reason::unsupported_layout);
    return opaque_ref(value) ? bind(value) : withhold(); // the view itself: nothing is copied out of the file's buffer
}

/// A certificate reference that no read can follow (a nickname, a `%smartcard` selector, a withheld list): the
/// reference as make_binding cuts it, resolve unsupported_ref.
[[nodiscard]] inline Binding unreadable_binding(const FileCtx& f, std::size_t line, std::string scope, RefKind kind,
                                                std::string_view ref, Use use) {
    auto b = make_binding(f, Role::both, line, std::move(scope), "-", kind, ref, use);
    b.resolve = Resolve::unsupported_ref;
    return b;
}

/// The line without a trailing `#` comment: the `#` ends the line only outside double quotes, as in
/// strongSwan's settings syntax. Trimmed; a line that is only a comment becomes empty.
[[nodiscard]] inline std::string_view strip_trailing_comment(std::string_view line) {
    bool quoted = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        if (line[i] == '"')
            quoted = !quoted;
        else if (line[i] == '#' && !quoted)
            return trim(line.substr(0, i));
    }
    return line;
}

} // namespace detail

// ---------------------------------------------------------------------------
// swanctl.conf (strongSwan)
// ---------------------------------------------------------------------------

inline constexpr std::array<std::string_view, 4> kSwanctlKeys = {"version", "proposals", "esp_proposals", "ah_proposals"};

struct SwanctlState {
    std::string root; ///< the swanctl directory (`/etc/swanctl`): `certs` live under x509, `cacerts` under x509ca
    std::vector<std::string> path; ///< open block names, outermost first
    int skip_depth = 0;            ///< inside `secrets`: lines are counted for braces and read no further
};

/// swanctl.conf: connections, their proposals and the certificate files they name. The `secrets`
/// block is skipped unread. A certs or cacerts value is a list, read by detail::bind_list.
inline bool parse_swanctl_conf(std::string_view text, const FileCtx& f, SwanctlState& st, Emitter& out,
                               const IncludeFn& inc) {
    return for_each_line(text, [&](std::size_t no, std::string_view raw) {
        // The comment goes first: `home { # note` opens a block, and a value never keeps its trailing comment.
        const auto line = detail::strip_trailing_comment(trim(raw));
        if (line.empty())
            return true;
        const bool opens = line.back() == '{';
        if (st.skip_depth > 0) {
            if (opens)
                ++st.skip_depth;
            else if (line[0] == '}')
                --st.skip_depth;
            return true;
        }
        if (opens) {
            const auto name = std::string(trim(line.substr(0, line.size() - 1)));
            if (st.path.empty() && lower_ascii(name) == "secrets")
                st.skip_depth = 1;
            else if (detail::may_open(st.path.size(), name, out.end()))
                st.path.push_back(name);
            else
                return false; // too deep or too long to keep: the source ends partial
            return true;
        }
        if (line[0] == '}') {
            if (st.path.empty())
                out.end().partial(reason::malformed_config);
            else
                st.path.pop_back();
            return true;
        }
        if (line.starts_with("include") && line.size() > 7 && (line[7] == ' ' || line[7] == '\t')) {
            return follow_include(inc, detail::unquote(trim(line.substr(7))), f, out,
                                  [&](std::string_view sub, const FileCtx& child) {
                                      return parse_swanctl_conf(sub, child, st, out, inc);
                                  });
        }
        const auto kv = detail::split_kv(line);
        if (!kv || st.path.size() < 2 || st.path[0] != "connections")
            return true;
        std::string scope = "connection=" + st.path[1];
        for (std::size_t i = 2; i + 1 < st.path.size(); ++i)
            if (st.path[i] == "children") {
                scope += "/child=" + st.path[i + 1];
                break;
            }
        if (allow_listed(kSwanctlKeys, kv->key))
            return out.emit(make_setting(f, Role::both, Origin::explicit_, no, scope, kv->key, std::string(kv->value)));
        const bool local = lower_ascii(st.path.back()).starts_with("local");
        const bool remote = lower_ascii(st.path.back()).starts_with("remote");
        if ((kv->key == "certs" && local) || (kv->key == "cacerts" && remote)) {
            const std::string dir = st.root + (kv->key == "certs" ? "/x509" : "/x509ca");
            const Use use = kv->key == "certs" ? Use::presented : Use::trust_anchor;
            return detail::bind_list(
                kv->value, out.end(),
                [&](std::string_view file) {
                    if (file.starts_with('%')) // a selector such as %smartcard names no file
                        return out.emit(detail::unreadable_binding(f, no, scope, RefKind::none, file, use));
                    return out.emit(detail::path_binding(f, Role::both, no, scope, "-", dir, file, use));
                },
                [&] { return out.emit(detail::unreadable_binding(f, no, scope, RefKind::path, "-", use)); });
        }
        return true;
    });
}

inline void finish_swanctl_conf(const SwanctlState& st, ParseEnd& end) {
    if (!st.path.empty() || st.skip_depth > 0)
        end.partial(reason::malformed_config);
}

// ---------------------------------------------------------------------------
// ipsec.conf (strongSwan and Libreswan)
// ---------------------------------------------------------------------------

inline constexpr std::array<std::string_view, 6> kIpsecConfKeys = {"ike", "esp", "phase2alg", "keyexchange", "ikev2", "rightca"};

namespace detail {

/// The lines of one ipsec.conf text. `scope` is the section the lines belong to and is SHARED with every include:
/// an ipsec.conf `include` is lexical, so a `conn` continued in an included file keeps its lines, and a `conn`
/// opened in an included file scopes the lines after it in the including file.
inline bool ipsec_conf_lines(std::string_view text, const FileCtx& f, Emitter& out, const IncludeFn& inc, std::string& scope) {
    return for_each_line(text, [&](std::size_t no, std::string_view raw) {
        const auto line = trim(raw);
        if (line.empty() || line[0] == '#')
            return true;
        const auto first = line.substr(0, line.find_first_of(" \t="));
        const bool has_eq_first = line.find('=') != std::string_view::npos && line.find('=') < line.find_first_of(" \t");
        if (!has_eq_first && (first == "conn" || first == "config" || first == "ca")) {
            scope = std::string(first) + ":" + std::string(trim(line.substr(first.size())));
            return true;
        }
        if (first == "include" && !has_eq_first) {
            return follow_include(inc, unquote(trim(line.substr(7))), f, out, [&](std::string_view sub, const FileCtx& child) {
                return ipsec_conf_lines(sub, child, out, inc, scope);
            });
        }
        const auto kv = split_kv(line);
        if (!kv || !scope.starts_with("conn:"))
            return true;
        if (allow_listed(kIpsecConfKeys, kv->key))
            return out.emit(make_setting(f, Role::both, Origin::explicit_, no, scope, kv->key, std::string(kv->value)));
        const bool right = kv->key == "rightcert" || kv->key == "rightcert2";
        if (right || kv->key == "leftcert" || kv->key == "leftcert2") {
            // the peer's certificate is one the device trusts, not one it presents
            const Use use = right ? Use::trust_anchor : Use::presented;
            return bind_list(
                kv->value, out.end(),
                [&](std::string_view ref) {
                    const bool file =
                        !ref.starts_with('%') && (ref.find('/') != std::string_view::npos || has_cert_extension(ref));
                    if (file)
                        return out.emit(path_binding(f, Role::both, no, scope, "-", "/etc/ipsec.d/certs", ref, use));
                    return out.emit(unreadable_binding(f, no, scope, RefKind::none, ref, use));
                },
                [&] { return out.emit(unreadable_binding(f, no, scope, RefKind::path, "-", use)); });
        }
        return true;
    });
}

} // namespace detail

/// ipsec.conf: `conn` sections with their algorithm proposals, `leftcert` and `leftcert2` as bindings, `rightcert`
/// and `rightcert2` as trust anchors. A Libreswan
/// `leftcert` is an NSS nickname, not a file: it is a binding whose resolve is `unsupported_ref`.
/// ipsec.secrets is never opened. The value is a list, read by detail::bind_list. The section in force is shared
/// across an `include` (detail::ipsec_conf_lines).
inline bool parse_ipsec_conf(std::string_view text, const FileCtx& f, Emitter& out, const IncludeFn& inc) {
    std::string scope = "config";
    return detail::ipsec_conf_lines(text, f, out, inc, scope);
}

// ---------------------------------------------------------------------------
// OpenVPN
// ---------------------------------------------------------------------------

inline constexpr std::array<std::string_view, 7> kOpenvpnKeys = {"tls-version-min", "tls-version-max", "tls-cipher",
                                                                 "tls-ciphersuites", "cipher", "data-ciphers", "auth"};

namespace detail {

/// How a walk over an OpenVPN file ended: `ok` is false when the callback stopped it, `block_open` when an inline
/// block never closed and swallowed the rest of the file.
struct OpenvpnScan {
    bool ok = true;
    bool block_open = false;
};

/// The one walk over an OpenVPN file: `fn(line_no, line)` sees every directive line outside an inline block
/// (`<key>` ... `</key>`); blank and comment lines and the blocks are never offered, and the blocks are not read.
/// With `enter_connection` a `<connection>` block is not one of them: it holds directives, so its lines are offered
/// (an inline block inside it is still skipped).
template <typename Fn>
inline OpenvpnScan for_each_openvpn_directive(std::string_view text, Fn&& fn, bool enter_connection = false) {
    std::string skip;
    OpenvpnScan scan;
    scan.ok = for_each_line(text, [&](std::size_t no, std::string_view raw) {
        const auto line = trim(raw);
        if (line.empty() || line[0] == '#' || line[0] == ';')
            return true;
        if (!skip.empty()) {
            if (line == skip)
                skip.clear();
            return true;
        }
        if (enter_connection && (line == "<connection>" || line == "</connection>"))
            return true;
        if (line[0] == '<') {
            const auto close = line.find('>');
            skip = "</" + std::string(line.substr(1, close == std::string_view::npos ? 0 : close - 1)) + ">";
            return true;
        }
        return fn(no, line);
    });
    scan.block_open = !skip.empty();
    return scan;
}

/// client if the file says `client` or `remote`, server if `server`, `server-bridge` or `mode server`,
/// both if it says both, else unknown. A `<connection>` block's lines count (its `remote`); other inline blocks are
/// not looked into.
inline Role openvpn_role(std::string_view text) {
    bool client = false, server = false;
    for_each_openvpn_directive(text, [&](std::size_t, std::string_view line) {
        const auto word = lower_ascii(line.substr(0, line.find_first_of(" \t")));
        client |= word == "client" || word == "remote";
        server |= word == "server" || word == "server-bridge" || (word == "mode" && lower_ascii(line).find("server") != std::string::npos);
        return true;
    }, /*enter_connection=*/true);
    return client && server ? Role::both : client ? Role::client : server ? Role::server : Role::unknown;
}

} // namespace detail

/// One OpenVPN configuration file: its TLS and cipher settings and the `ca` and `cert` files it
/// names (relative to the config file's directory: the directory part of `f.path`, whose last component the
/// leg replaces with the profile's ordinal so that the profile's name reaches no locator). Inline blocks (`<key>`, `<cert>`, `<tls-auth>`,
/// `<secret>`) are skipped unread; `key`, `tls-auth`, `tls-crypt`, `pkcs12`, `auth-user-pass` and every
/// other directive are dropped. A file with no tls-version-min gets one default row, but only while the source
/// ended complete (emit_default_if_complete): a block left open, a refused line or a `config` line leaves what
/// the file set unknown. A block never closed, and a line the splitter refuses (an unterminated quote), each
/// end the source partial with malformed_config.
inline bool parse_openvpn_conf(std::string_view text, const FileCtx& f, Emitter& out) {
    const Role role = detail::openvpn_role(text);
    const std::string dir = detail::dirname_of(f.path);
    bool saw_min = false;
    const auto scan = detail::for_each_openvpn_directive(text, [&](std::size_t no, std::string_view line) {
        const auto words = yuzu::shared::sshd_lex::argv_split(line, true);
        if (!words) { // an unterminated quote: the line is dropped, and the source says so
            out.end().partial(reason::malformed_config);
            return true;
        }
        if (words->empty())
            return true;
        const auto key = lower_ascii((*words)[0]);
        if (key == "config") { // `config <file>` includes another file, which no parser follows
            out.end().partial(reason::include_unsupported);
            return true;
        }
        if (words->size() < 2)
            return true;
        if (allow_listed(kOpenvpnKeys, key)) {
            saw_min |= key == "tls-version-min";
            return out.emit(make_setting(f, role, Origin::explicit_, no, "config", key, detail::join_args(*words, 1)));
        }
        if (key == "ca" || key == "cert")
            return out.emit(detail::path_binding(f, role, no, "config", "-", dir, (*words)[1],
                                                 key == "cert" ? Use::presented : Use::trust_anchor));
        return true;
    });
    if (!scan.ok)
        return false;
    if (scan.block_open) { // a block that never closes swallowed the rest of the file
        out.end().partial(reason::malformed_config);
        return true;
    }
    if (!saw_min)
        return emit_default_if_complete(out, f, role, "config", "tls-version-min", kImplementationDefault);
    return true;
}

// ---------------------------------------------------------------------------
// NetworkManager keyfiles
// ---------------------------------------------------------------------------

/// The only keys of a keyfile that reach the model; `psk`, `password`, `private-key*`, `pin`, `wep-key*`
/// and every other key never do.
inline constexpr std::array<std::string_view, 5> kNmKeys = {"eap", "ca-cert", "client-cert", "key-mgmt", "service-type"};

namespace detail {
/// parse_ini's canonicaliser: drops (and wipes the copy of) every key that is not allow-listed.
inline void nm_canon(std::string& key, std::string& value) {
    if (allow_listed(kNmKeys, key))
        return;
    wipe(value);
    key.clear();
}
} // namespace detail

/// A `*.nmconnection` keyfile: the 802.1X EAP method and certificate files, the Wi-Fi key management
/// and the VPN service type. The INI model has no line numbers: the locator is the one the leg hands in, the
/// source directory and the keyfile's ordinal (never its name, which NetworkManager takes from the connection
/// id: a Wi-Fi name or a person).
inline bool parse_nm_keyfile(std::string_view text, const FileCtx& f, Emitter& out) {
    // parse_ini builds a map of the whole file, so a file with too many section headers (or one too long to keep)
    // is not handed to it: the source is partial, and this file is not read.
    std::size_t headers = 0;
    bool fits = true;
    for_each_line(text, [&](std::size_t, std::string_view line) {
        line = trim(line);
        if (line.starts_with('[') && (++headers > kMaxIniSections || !detail::name_fits(line, out.end()))) {
            out.end().partial(reason::config_over_parse_bound);
            fits = false;
            return false;
        }
        return true;
    });
    if (!fits)
        return true;
    const auto doc = yuzu::shared::parse_ini(text, detail::nm_canon);
    const auto find = [&](std::string_view section, std::string_view key) -> const std::string* {
        const auto s = doc.sections.find(std::string(section));
        if (s == doc.sections.end())
            return nullptr;
        const auto k = s->second.find(std::string(key));
        return k == s->second.end() ? nullptr : &k->second;
    };
    const auto setting = [&](std::string_view section, std::string_view key) {
        const auto* v = find(section, key);
        return v == nullptr ||
               out.emit(make_setting(f, Role::client, Origin::explicit_, 0, std::string(section), std::string(key), *v));
    };
    const auto cert = [&](std::string_view key) {
        const auto* v = find("802-1x", key);
        if (v == nullptr)
            return true;
        const std::string_view ref = v->starts_with("file://") ? std::string_view(*v).substr(7) : std::string_view(*v);
        return out.emit(detail::path_binding(f, Role::client, 0, "802-1x", "-", {}, ref,
                                             key == "client-cert" ? Use::presented : Use::trust_anchor));
    };
    return setting("802-1x", "eap") && cert("ca-cert") && cert("client-cert") && setting("wifi-security", "key-mgmt") &&
           setting("vpn", "service-type");
}

// ---------------------------------------------------------------------------
// wpa_supplicant
// ---------------------------------------------------------------------------

inline constexpr std::array<std::string_view, 4> kWpaKeys = {"key_mgmt", "eap", "proto", "phase1"};

/// wpa_supplicant.conf: each `network={ ... }` block (scope `network:<index>`, never the SSID) with its
/// key management, EAP method, protocol, phase1 string and the `ca_cert` and `client_cert` files.
/// `ssid`, `psk`, `password`, `identity`, `private_key*` and every other key are dropped.
inline bool parse_wpa_supplicant(std::string_view text, const FileCtx& f, Emitter& out) {
    std::size_t index = 0;
    bool in_net = false;
    const bool ok = for_each_line(text, [&](std::size_t no, std::string_view raw) {
        const auto line = trim(raw);
        if (line.empty() || line[0] == '#')
            return true;
        if (!in_net) {
            if (line.starts_with("network") && line.back() == '{')
                in_net = true, ++index;
            return true;
        }
        if (line[0] == '}') {
            in_net = false;
            return true;
        }
        const auto kv = detail::split_kv(line);
        if (!kv)
            return true;
        const std::string scope = "network:" + std::to_string(index);
        if (allow_listed(kWpaKeys, kv->key))
            return out.emit(make_setting(f, Role::client, Origin::explicit_, no, scope, kv->key, std::string(kv->value)));
        if (kv->key == "ca_cert" || kv->key == "client_cert")
            return out.emit(detail::path_binding(f, Role::client, no, scope, "-", {}, kv->value,
                                                 kv->key == "client_cert" ? Use::presented : Use::trust_anchor));
        return true;
    });
    if (ok && in_net) // a network block still open at the end of the file was cut: never a complete source
        out.end().partial(reason::malformed_config);
    return ok;
}

// ---------------------------------------------------------------------------
// Windows WLAN and wired (dot3) profile XML
// ---------------------------------------------------------------------------

namespace detail {

/// How deep a WLAN or wired profile is walked; a deeper element ends the source partial (a cut walk is never a
/// complete one) and its siblings are still walked.
inline constexpr int kMaxEapDepth = 64;

inline bool eap_walk(xmlNodePtr n, const FileCtx& f, Emitter& out, int depth) {
    if (depth > kMaxEapDepth) {
        out.end().partial(reason::config_over_parse_bound);
        return true;
    }
    for (auto* c = xmlFirstElementChild(n); c != nullptr; c = xmlNextElementSibling(c)) {
        // The Wi-Fi key lives under sharedKey/keyMaterial: never descended into, never read.
        if (xml_is(c, "sharedKey") || xml_is(c, "keyMaterial"))
            continue;
        if (xml_is(c, "EapMethod")) {
            if (auto* t = xml_child(c, "Type")) {
                if (!out.emit(make_setting(f, Role::client, Origin::explicit_, static_cast<std::size_t>(xmlGetLineNo(t)),
                                           "eap", "eap_type", xml_text(t))))
                    return false;
            }
        } else if (xml_is(c, "TrustedRootCA")) {
            const auto sha1 = normalize_thumbprint(xml_text(c));
            if (sha1 && !out.emit(sha1_binding(f, Role::client, "store=Root;eap", "-", *sha1, Use::trust_anchor, "Root")))
                return false;
        } else if (!eap_walk(c, f, out, depth + 1)) {
            return false;
        }
    }
    return true;
}

} // namespace detail

/// A WLAN or wired profile: the EAP method type and the TrustedRootCA thumbprints (bindings into the
/// Trusted Root store). The profile name, SSID and `keyMaterial` are never read.
inline bool parse_eap_profile_xml(std::string_view xml, const FileCtx& f, Emitter& out) {
    const auto doc = detail::parse_xml(xml, out.end());
    if (doc.d == nullptr)
        return true;
    auto* root = xmlDocGetRootElement(doc.d);
    if (!detail::xml_is(root, "WLANProfile") && !detail::xml_is(root, "LANProfile")) {
        out.end().partial(reason::malformed_xml);
        return true;
    }
    return detail::eap_walk(root, f, out, 0);
}

} // namespace yuzu::certificates_protocols
