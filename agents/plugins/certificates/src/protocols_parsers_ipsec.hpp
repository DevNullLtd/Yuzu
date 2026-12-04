#pragma once

// protocols_parsers_ipsec.hpp -- pure parsers for IPsec, IKE, VPN and 802.1X configuration:
// swanctl.conf (strongSwan), ipsec.conf (strongSwan and Libreswan), OpenVPN, NetworkManager keyfiles,
// wpa_supplicant, the Windows WLAN and wired profile XML, and the macOS configuration-profile and
// managed-preference plists (XML form). Strings in, rows out through the Emitter; no I/O.
//
// SECRETS. These files hold pre-shared keys, passwords, private keys and Wi-Fi key material. Every
// parser copies only the keys of its constexpr allow-list into the model and drops every other line
// unparsed; a `secrets` block, an inline `<key>` block, a `keyMaterial` element and every private-key
// or password key are never read into a row, a scope or a value. No key directive is followed.
//
// The mac profile and managed-preference parsers are UNVERIFIED (kUnverifiedSources, protocols_legs.hpp): their
// allow-lists come from Apple's profile documentation and still need a capture on a lab Mac.

#include "protocols_model.hpp"
#include "protocols_parsers_servers.hpp"
#include "protocols_parsers_tls.hpp"

#include <ini_parse.hpp>
#include <sshd_config_lex.hpp>

#include <algorithm>
#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::certificates_protocols {

namespace detail {

[[nodiscard]] inline std::string dirname_of(std::string_view path) {
    const auto slash = path.find_last_of("/\\");
    return slash == std::string_view::npos ? std::string{} : std::string(path.substr(0, slash));
}

inline std::vector<std::string> split_commas(std::string_view v) {
    std::vector<std::string> out;
    while (!v.empty()) {
        const auto c = v.find(',');
        const auto part = trim(v.substr(0, c));
        if (!part.empty())
            out.emplace_back(part);
        if (c == std::string_view::npos)
            break;
        v.remove_prefix(c + 1);
    }
    return out;
}

/// True when `value` is a reference opaque_ref cuts. Such a value is ONE reference and is never split, because a
/// PIN can hold a comma (its tail would read as a path). If it holds a comma it may also have been a LIST of
/// references, whose other entries then get no row, so the source ends partial (unsupported_layout): a named
/// gap, never a complete source.
inline bool cut_list_value(std::string_view value, ParseEnd& end) {
    if (!opaque_ref(value))
        return false;
    if (value.find(',') != std::string_view::npos)
        end.partial(reason::unsupported_layout);
    return true;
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
/// block is skipped unread. A certs or cacerts value that is cut as one reference and holds a comma ends the
/// source partial (unsupported_layout): the entries beside the cut one are not read (cut_list_value).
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
            if (!inc) { // no include function: the file is not read, and the source says so
                out.end().partial(reason::include_unsupported);
                return true;
            }
            return inc(detail::unquote(trim(line.substr(7))), [&](std::string_view sub, std::string_view path) {
                FileCtx child = f;
                child.path = std::string(path);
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
            // A value opaque_ref cuts is ONE reference, not split at its commas (the tail of a PIN would read as a
            // path), and a comma in it means a list may have hidden: cut_list_value notes the source partial.
            const auto files = detail::cut_list_value(kv->value, out.end()) ? std::vector<std::string>{std::string(kv->value)}
                                                                            : detail::split_commas(kv->value);
            for (const auto& file : files)
                if (!out.emit(detail::path_binding(f, Role::both, no, scope, "-", dir, file,
                                                   kv->key == "certs" ? Use::presented : Use::trust_anchor)))
                    return false;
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

/// ipsec.conf: `conn` sections with their algorithm proposals, `leftcert` as a binding. A Libreswan
/// `leftcert` is an NSS nickname, not a file: it is a binding whose resolve is `unsupported_ref`.
/// ipsec.secrets is never opened. A `leftcert` is never split, but one that is cut and holds a comma ends the
/// source partial (unsupported_layout), as in swanctl.conf: a list may have hidden behind the cut.
inline bool parse_ipsec_conf(std::string_view text, const FileCtx& f, Emitter& out, const IncludeFn& inc) {
    std::string scope = "config";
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
            if (!inc) { // no include function: the file is not read, and the source says so
                out.end().partial(reason::include_unsupported);
                return true;
            }
            return inc(detail::unquote(trim(line.substr(7))), [&](std::string_view sub, std::string_view path) {
                FileCtx child = f;
                child.path = std::string(path);
                return parse_ipsec_conf(sub, child, out, inc);
            });
        }
        const auto kv = detail::split_kv(line);
        if (!kv || !scope.starts_with("conn:"))
            return true;
        if (allow_listed(kIpsecConfKeys, kv->key))
            return out.emit(make_setting(f, Role::both, Origin::explicit_, no, scope, kv->key, std::string(kv->value)));
        if (kv->key == "leftcert") {
            detail::cut_list_value(kv->value, out.end()); // the value is one reference either way; the call only notes a hidden list
            const bool file = kv->value.find('/') != std::string_view::npos || kv->value.ends_with(".pem") ||
                              kv->value.ends_with(".crt") || kv->value.ends_with(".der") || kv->value.ends_with(".cer");
            if (file)
                return out.emit(detail::path_binding(f, Role::both, no, scope, "-", "/etc/ipsec.d/certs", kv->value));
            auto b = make_binding(f, Role::both, no, scope, "-", RefKind::none, std::string(kv->value));
            b.resolve = Resolve::unsupported_ref;
            return out.emit(std::move(b));
        }
        return true;
    });
}

// ---------------------------------------------------------------------------
// OpenVPN
// ---------------------------------------------------------------------------

inline constexpr std::array<std::string_view, 7> kOpenvpnKeys = {"tls-version-min", "tls-version-max", "tls-cipher",
                                                                 "tls-ciphersuites", "cipher", "data-ciphers", "auth"};

namespace detail {

/// client if the file says `client` or `remote`, server if `server`, `server-bridge` or `mode server`,
/// both if it says both, else unknown. Inline blocks are not looked into.
inline Role openvpn_role(std::string_view text) {
    bool client = false, server = false;
    std::string skip;
    for_each_line(text, [&](std::size_t, std::string_view raw) {
        const auto line = trim(raw);
        if (line.empty() || line[0] == '#' || line[0] == ';')
            return true;
        if (!skip.empty()) {
            if (line == skip)
                skip.clear();
            return true;
        }
        if (line[0] == '<') {
            const auto close = line.find('>');
            skip = "</" + std::string(line.substr(1, close == std::string_view::npos ? 0 : close - 1)) + ">";
            return true;
        }
        const auto word = lower_ascii(line.substr(0, line.find_first_of(" \t")));
        client |= word == "client" || word == "remote";
        server |= word == "server" || word == "server-bridge" || (word == "mode" && lower_ascii(line).find("server") != std::string::npos);
        return true;
    });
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
    std::string skip;
    const bool ok = for_each_line(text, [&](std::size_t no, std::string_view raw) {
        const auto line = trim(raw);
        if (line.empty() || line[0] == '#' || line[0] == ';')
            return true;
        if (!skip.empty()) {
            if (line == skip)
                skip.clear();
            return true;
        }
        if (line[0] == '<') {
            const auto close = line.find('>');
            skip = "</" + std::string(line.substr(1, close == std::string_view::npos ? 0 : close - 1)) + ">";
            return true;
        }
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
    if (!ok)
        return false;
    if (!skip.empty()) { // a block that never closes swallowed the rest of the file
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
    return for_each_line(text, [&](std::size_t no, std::string_view raw) {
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

// ---------------------------------------------------------------------------
// macOS configuration profiles and managed preferences (XML plist) -- UNVERIFIED
// ---------------------------------------------------------------------------

/// Keys of a profile payload or managed-preference plist that carry protocol policy.
inline constexpr std::array<std::string_view, 7> kPlistKeys = {
    "encryptionalgorithm", "integrityalgorithm", "diffiehellmangroup", "authenticationmethod",
    "accepteaptypes",      "tlsminimumversion",  "tlsmaximumversion"};

namespace detail {

/// A plist scalar, or an array of scalars joined with `,`; nullopt for a dict or anything else.
inline std::optional<std::string> plist_scalar(xmlNodePtr v) {
    if (xml_is(v, "string") || xml_is(v, "integer") || xml_is(v, "real"))
        return xml_text(v);
    if (xml_is(v, "true"))
        return "true";
    if (xml_is(v, "false"))
        return "false";
    if (!xml_is(v, "array"))
        return std::nullopt;
    std::string out;
    for (auto* e = xmlFirstElementChild(v); e != nullptr; e = xmlNextElementSibling(e)) {
        const auto s = plist_scalar(e);
        if (!s || xml_is(e, "array"))
            return std::nullopt;
        out += (out.empty() ? "" : ",") + *s;
    }
    return out;
}

/// How deep a plist is walked; same rule as kMaxEapDepth.
inline constexpr int kMaxPlistDepth = 32;

inline bool plist_walk(xmlNodePtr n, const FileCtx& f, std::string scope, Emitter& out, int depth);

inline bool plist_dict(xmlNodePtr dict, const FileCtx& f, std::string scope, Emitter& out, int depth) {
    for (auto* k = xmlFirstElementChild(dict); k != nullptr; k = xmlNextElementSibling(k)) // PayloadType first
        if (xml_is(k, "key") && xml_text(k) == "PayloadType")
            if (auto* v = xmlNextElementSibling(k); xml_is(v, "string"))
                scope = xml_text(v);
    for (auto* k = xmlFirstElementChild(dict); k != nullptr; k = xmlNextElementSibling(k)) {
        if (!xml_is(k, "key"))
            continue;
        auto* v = xmlNextElementSibling(k);
        if (v == nullptr)
            break;
        const auto key = lower_ascii(xml_text(k));
        if (allow_listed(kPlistKeys, key)) {
            if (const auto s = plist_scalar(v)) {
                auto row = make_setting(f, Role::client, Origin::explicit_, static_cast<std::size_t>(xmlGetLineNo(k)),
                                        scope, key, *s);
                row.family = key.starts_with("tls") || key == "accepteaptypes" ? Family::tls : Family::ipsec;
                if (!out.emit(std::move(row)))
                    return false;
            }
        } else if (!plist_walk(v, f, scope, out, depth + 1)) {
            return false;
        }
        k = v;
    }
    return true;
}

inline bool plist_walk(xmlNodePtr n, const FileCtx& f, std::string scope, Emitter& out, int depth) {
    if (depth > kMaxPlistDepth) {
        out.end().partial(reason::config_over_parse_bound);
        return true;
    }
    if (xml_is(n, "dict"))
        return plist_dict(n, f, std::move(scope), out, depth);
    if (xml_is(n, "array"))
        for (auto* e = xmlFirstElementChild(n); e != nullptr; e = xmlNextElementSibling(e))
            if (!plist_walk(e, f, scope, out, depth + 1))
                return false;
    return true;
}

} // namespace detail

/// An XML plist (`profiles show -output stdout-xml`, or a managed-preference file): the allow-listed
/// keys wherever they sit, scoped to the enclosing payload's PayloadType (else `default_scope`). A
/// binary plist is not read here: the leg refuses it first (partial, binary_plist_unsupported). Profile names, identifiers, passwords and
/// every other key are dropped.
inline bool parse_plist_tls_keys(std::string_view xml, const FileCtx& f, std::string_view default_scope, Emitter& out) {
    const auto doc = detail::parse_xml(xml, out.end());
    if (doc.d == nullptr)
        return true;
    auto* root = xmlDocGetRootElement(doc.d);
    if (!detail::xml_is(root, "plist")) {
        out.end().partial(reason::malformed_xml);
        return true;
    }
    for (auto* c = xmlFirstElementChild(root); c != nullptr; c = xmlNextElementSibling(c))
        if (!detail::plist_walk(c, f, std::string(default_scope), out, 0))
            return false;
    return true;
}

} // namespace yuzu::certificates_protocols
