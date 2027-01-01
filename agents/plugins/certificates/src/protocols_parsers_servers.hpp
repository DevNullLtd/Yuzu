#pragma once

// protocols_parsers_servers.hpp -- pure parsers for the common servers' TLS settings and certificate
// bindings: nginx and Apache configuration (nested blocks, include), IIS applicationHost.config
// (libxml2), and the Windows HTTP.sys, RDP and SQL Server registry records. Strings and
// registry records in, rows out through the Emitter; no I/O, no retained row list beyond one
// server block's pending certificate bindings (each already built and bounded).
//
// What a parser cannot evaluate (variables, macros, conditional includes) is emitted as written
// with origin explicit; a certificate reference the model cannot read (a variable, an inline
// `data:` literal) is a binding whose resolve is `unsupported_ref`. A private-key directive
// (`ssl_certificate_key`, `SSLCertificateKeyFile`) is never followed and never emitted, and a private-key file
// is never opened. A key path inside an `ssl_conf_command` or `SSLOpenSSLConfCmd` value is emitted as written,
// like every allow-listed value, unless the value names a PIN (`pin-value`, `pin-source`): make_setting then
// withholds the whole value as `-`.

#include "protocols_model.hpp"
#include "protocols_parsers_tls.hpp"
#include "protocols_registry.hpp" // the shared registry readers: reg_probe, reg_number, reg_sha1

#include <yuzu/agent/win_registry_read.hpp>

#include <libxml/dict.h>
#include <libxml/parser.h>
#include <libxml/tree.h>

#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::certificates_protocols {

// ---------------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------------

/// Pending certificate bindings one server block may hold before its close.
inline constexpr std::size_t kMaxPendingRefs = 64;
/// XML sources (applicationHost.config, WLAN profiles) are parsed into a DOM, so they get a smaller
/// bound than the general config bound; over it the source is partial, reason config_over_parse_bound.
inline constexpr std::size_t kMaxXmlBytes = 2 * 1024 * 1024;

namespace detail {

[[nodiscard]] inline bool is_absolute_ref(std::string_view p) {
    return !p.empty() && (p[0] == '/' || p[0] == '\\' || (p.size() > 2 && p[1] == ':'));
}

/// A relative reference resolves against the configuration's own root (nginx prefix, Apache
/// ServerRoot); with no root it stays as written.
[[nodiscard]] inline std::string join_ref(std::string_view root, std::string_view ref) {
    if (root.empty() || is_absolute_ref(ref))
        return std::string(ref);
    std::string out(root);
    if (out.back() != '/' && out.back() != '\\')
        out += '/';
    out += ref;
    return out;
}

[[nodiscard]] inline Binding path_binding(const FileCtx& f, Role role, std::size_t line, std::string scope,
                                          std::string endpoint, std::string_view root, std::string_view ref,
                                          Use use = Use::presented) {
    // A reference opaque_ref cuts (a URI-form one, which can carry a PIN, or one naming a PIN) is never joined
    // under the root: a quoted value with leading blanks has no scheme once the root is in front of it. It
    // goes to make_binding as written, and make_binding cuts it. A `$variable`, an empty value and `[inline]`
    // stay as written.
    const bool unreadable = detail::opaque_ref(ref) || ref.empty() || ref[0] == '$' || ref == "[inline]";
    // only a readable reference is joined: a cut one is passed on as the view it is, so no copy of it is made
    const std::string joined = unreadable ? std::string{} : join_ref(root, ref);
    auto b = make_binding(f, role, line, std::move(scope), std::move(endpoint), RefKind::path,
                          unreadable ? ref : std::string_view(joined), use);
    if (unreadable)
        b.resolve = Resolve::unsupported_ref;
    return b;
}

} // namespace detail

// ---------------------------------------------------------------------------
// nginx
// ---------------------------------------------------------------------------

inline constexpr std::array<std::string_view, 5> kNginxKeys = {"ssl_protocols", "ssl_ciphers", "ssl_conf_command",
                                                               "ssl_prefer_server_ciphers", "ssl_ecdh_curve"};

struct NginxServer {
    std::size_t ordinal = 0;  ///< 1-based position of this block among the source's server blocks
    std::string context;      ///< http, stream or mail (main outside all three): where it inherits from
    std::string first_listen; ///< the first `listen ... ssl` argument: the bindings' endpoint
    bool tls = false;
    bool set_protocols = false;
    /// Each binding is finished at its directive, so its locator is that directive's own file and line, and
    /// bounded there; only the endpoint is filled when the block closes (`listen` may follow the directive).
    std::vector<Binding> refs;
};

/// What the source says about ssl_protocols at one level (http, stream, mail or main).
struct NginxLevelFacts {
    bool tls_server_without_protocols = false; ///< a TLS server closed without its own ssl_protocols
    bool protocols_set = false;                ///< ssl_protocols seen directly at this level
};

/// What one nginx parse remembers across its files. `conf_prefix` is the directory relative
/// certificate paths resolve against (set by the leg).
struct NginxState {
    std::string conf_prefix;
    std::vector<std::string> blocks; ///< open block names, innermost last
    std::optional<NginxServer> server;
    std::size_t servers_opened = 0; ///< counted across every file of the source: a block's scope is its ordinal
    std::map<std::string, NginxLevelFacts> levels; ///< by level name; the default row is decided at the end
};

namespace detail {

struct NginxTok {
    enum class K { word, semi, open, close, end } kind = K::end;
    std::string text;
    std::size_t line = 0;
};

class NginxLexer {
public:
    explicit NginxLexer(std::string_view t) : t_(t) {}
    NginxTok next() {
        skip();
        NginxTok tok;
        tok.line = line_;
        if (i_ >= t_.size())
            return tok;
        const char c = t_[i_];
        if (c == ';' || c == '{' || c == '}') {
            ++i_;
            tok.kind = c == ';' ? NginxTok::K::semi : c == '{' ? NginxTok::K::open : NginxTok::K::close;
            return tok;
        }
        tok.kind = NginxTok::K::word;
        if (c == '"' || c == '\'') {
            ++i_;
            std::size_t stop = i_; // the closing quote, or the end of the text: the word is reserved once
            while (stop < t_.size() && t_[stop] != c)
                stop += t_[stop] == '\\' && stop + 1 < t_.size() ? 2 : 1;
            tok.text.reserve(stop - i_);
            while (i_ < t_.size() && t_[i_] != c) {
                if (t_[i_] == '\\' && i_ + 1 < t_.size()) {
                    // nginx's own rule (ngx_conf_read_token): a backslash is dropped before a quote or a backslash
                    // and \t \r \n are the control characters; before any other character it stays, as written
                    // (a regex such as "~^(?<y>\d{4})" keeps its \d)
                    const char e = t_[i_ + 1];
                    if (e == '"' || e == '\'' || e == '\\') {
                        ++i_;
                    } else if (e == 't' || e == 'r' || e == 'n') {
                        tok.text += e == 't' ? '\t' : e == 'r' ? '\r' : '\n';
                        i_ += 2;
                        continue;
                    }
                }
                if (t_[i_] == '\n')
                    ++line_;
                tok.text += t_[i_++];
            }
            if (i_ < t_.size())
                ++i_;
            return tok;
        }
        const std::size_t from = i_; // an unquoted word is a run of the text: copied once, at its own size
        while (i_ < t_.size()) {
            const char d = t_[i_];
            if (std::isspace(static_cast<unsigned char>(d)) != 0 || d == ';' || d == '"' || d == '\'')
                break;
            if (d == '{' || d == '}') {
                if (i_ > from && t_[i_ - 1] == '$') { // ${var}
                    while (i_ < t_.size() && t_[i_] != '}')
                        ++i_;
                    if (i_ < t_.size())
                        ++i_;
                    continue;
                }
                break;
            }
            ++i_;
        }
        tok.text = t_.substr(from, i_ - from);
        return tok;
    }

private:
    void skip() {
        while (i_ < t_.size()) {
            const char c = t_[i_];
            if (c == '\n') {
                ++line_;
                ++i_;
            } else if (std::isspace(static_cast<unsigned char>(c)) != 0) {
                ++i_;
            } else if (c == '#') {
                while (i_ < t_.size() && t_[i_] != '\n')
                    ++i_;
            } else {
                break;
            }
        }
    }
    std::string_view t_;
    std::size_t i_ = 0;
    std::size_t line_ = 1;
};

/// The nearest enclosing http, stream or mail block: the level a server block inherits ssl_protocols from.
inline std::string nginx_level(const NginxState& st) {
    for (auto it = st.blocks.rbegin(); it != st.blocks.rend(); ++it)
        if (*it == "http" || *it == "stream" || *it == "mail")
            return *it;
    return "main";
}

inline std::string nginx_scope(const NginxState& st) {
    return st.server ? "server:" + std::to_string(st.server->ordinal) : nginx_level(st);
}

/// Emits the block's bindings with the endpoint now known, and records on its level whether it relied on an
/// inherited ssl_protocols. No default row here: an http-level directive applies wherever it sits in the
/// source, so the row is decided once, at the end (finish_nginx_conf).
inline bool nginx_close_server(NginxState& st, Emitter& out) {
    auto srv = std::move(*st.server);
    st.server.reset();
    const std::string endpoint = srv.first_listen.empty() ? "-" : srv.first_listen;
    for (auto& b : srv.refs) {
        b.endpoint = endpoint;
        if (!out.emit(std::move(b)))
            return false;
    }
    if (srv.tls && !srv.set_protocols)
        st.levels[srv.context].tls_server_without_protocols = true;
    return true;
}

} // namespace detail

/// One nginx configuration text (the main file or an included one). Includes are inlined at their
/// point through `inc`, in the context they appear in. Each `server` block yields its settings as
/// they appear and its certificate bindings when it closes (so `listen` may follow them); both carry
/// scope `server:<n>`, n the block's ordinal among the source's server blocks across every file (a line
/// number restarts in each included file, so it cannot name a block), and each binding's locator is its own
/// directive's file and line.
inline bool parse_nginx_conf(std::string_view text, const FileCtx& f, NginxState& st, Emitter& out,
                             const IncludeFn& inc) {
    detail::NginxLexer lex(text);
    std::vector<detail::NginxTok> stmt;
    bool over_bound = false; // the statement passed the word bound: its words are discarded up to its `;`, `{` or `}`
    for (;;) {
        auto tok = lex.next();
        using K = detail::NginxTok::K;
        if (tok.kind == K::end) {
            if (!stmt.empty())
                out.end().partial(reason::malformed_config); // a statement with no `;`
            return true;
        }
        if (tok.kind == K::word) {
            if (over_bound)
                continue;
            if (stmt.size() >= kMaxStatementWords) { // a statement is held until its `;`: one more word skips it
                out.end().partial(reason::config_over_parse_bound);
                stmt.clear();
                over_bound = true;
                continue;
            }
            stmt.push_back(std::move(tok));
            continue;
        }
        over_bound = false; // with no statement held, `{` opens an unnamed block and `}` closes as usual
        if (tok.kind == K::close) {
            if (st.blocks.empty()) {
                out.end().partial(reason::malformed_config);
                stmt.clear();
                continue;
            }
            const bool was_server = st.blocks.back() == "server";
            st.blocks.pop_back();
            stmt.clear();
            if (was_server && st.server && !detail::nginx_close_server(st, out))
                return false;
            continue;
        }
        if (stmt.empty()) { // a stray `;` or `{`
            if (tok.kind == K::open) {
                if (!detail::may_open(st.blocks.size(), {}, out.end()))
                    return false;
                st.blocks.emplace_back();
            }
            continue;
        }
        const auto name = lower_ascii(stmt[0].text);
        const auto line = stmt[0].line;
        std::vector<std::string> args; // the words are moved: a statement is held once
        args.reserve(stmt.size() - 1);
        for (std::size_t i = 1; i < stmt.size(); ++i)
            args.push_back(std::move(stmt[i].text));
        stmt.clear();
        if (tok.kind == K::open) {
            if (!detail::may_open(st.blocks.size(), name, out.end()))
                return false;
            // a `server` inside a `server` (nginx refuses the file): the outer block and its pending bindings stay, and
            // the inner one is an unnamed block, so its `}` does not close the outer server
            const bool nested = name == "server" && st.server.has_value();
            if (nested)
                out.end().partial(reason::malformed_config);
            else if (name == "server")
                st.server = NginxServer{.ordinal = ++st.servers_opened, .context = detail::nginx_level(st)};
            st.blocks.push_back(nested ? std::string{} : name);
            continue;
        }
        // a directive
        if (name == "include") {
            if (args.empty())
                continue;
            const auto depth = st.blocks.size();
            const bool more = follow_include(inc, args[0], f, out, [&](std::string_view sub, const FileCtx& child) {
                return parse_nginx_conf(sub, child, st, out, inc);
            });
            if (!more)
                return false;
            if (st.blocks.size() != depth)
                out.end().partial(reason::malformed_config); // an included file left a block open or closed one
            continue;
        }
        if (st.server && name == "listen") {
            for (std::size_t i = 1; i < args.size(); ++i)
                if (args[i] == "ssl") {
                    st.server->tls = true;
                    if (st.server->first_listen.empty() && !args.empty()) {
                        if (!detail::name_fits(args[0], out.end()))
                            return false;
                        st.server->first_listen = args[0];
                    }
                }
            continue;
        }
        if (st.server && name == "ssl" && !args.empty() && args[0] == "on") {
            st.server->tls = true;
            continue;
        }
        if (name == "ssl_certificate" || name == "ssl_client_certificate" || name == "ssl_trusted_certificate") {
            if (args.empty())
                continue;
            auto b = detail::path_binding(f, Role::server, line, detail::nginx_scope(st), "-", st.conf_prefix, args[0],
                                          name == "ssl_certificate" ? Use::presented : Use::trust_anchor);
            if (!st.server) {
                if (!out.emit(std::move(b)))
                    return false;
            } else if (st.server->refs.size() >= kMaxPendingRefs) {
                out.end().partial(reason::block_ref_cap);
            } else {
                if (bound_row(b)) // bounded before it is retained: what a block holds is never larger than its row
                    out.end().partial(reason::value_over_bound);
                st.server->refs.push_back(std::move(b));
            }
            continue;
        }
        if (st.server && name == "server_name") {
            if (!out.emit(make_setting(f, Role::server, Origin::explicit_, line, detail::nginx_scope(st), name,
                                       detail::join_args(args))))
                return false;
            continue;
        }
        if (allow_listed(kNginxKeys, name)) {
            if (name == "ssl_protocols") {
                if (st.server)
                    st.server->set_protocols = true;
                else
                    st.levels[detail::nginx_level(st)].protocols_set = true;
            }
            if (!out.emit(make_setting(f, Role::server, Origin::explicit_, line, detail::nginx_scope(st), name,
                                       detail::join_args(args))))
                return false;
        }
    }
}

/// After every file of an nginx source, when the parse ran to its end: a block still open is malformed,
/// never a complete source; and a level (http, stream, mail) whose TLS server blocks relied on an inherited
/// ssl_protocols that the whole source never set there gets ONE default row at that level, the same as any
/// other key a source does not set (and, as any, only while the source ended complete). Decided here, not at the block's close, because the directive applies
/// wherever it sits: after the block, or in a later file.
inline bool finish_nginx_conf(const FileCtx& f, const NginxState& st, Emitter& out) {
    if (!st.blocks.empty())
        out.end().partial(reason::malformed_config);
    for (const auto& [level, facts] : st.levels)
        if (facts.tls_server_without_protocols && !facts.protocols_set &&
            !emit_default_if_complete(out, f, Role::server, level, "ssl_protocols", kImplementationDefault))
            return false;
    return true;
}

// ---------------------------------------------------------------------------
// Apache httpd
// ---------------------------------------------------------------------------

inline constexpr std::array<std::string_view, 4> kApacheKeys = {"sslprotocol", "sslciphersuite", "sslopensslconfcmd",
                                                                "sslhonorcipherorder"};

struct ApacheSection {
    std::string name;         ///< lowercase
    std::size_t ordinal = 0;  ///< a VirtualHost's 1-based position among the source's VirtualHosts
    std::string endpoint;     ///< a VirtualHost's first address
    bool ssl_engine = false;
    bool set_protocols = false;
};

struct ApacheState {
    std::string server_root; ///< `ServerRoot`; the leg seeds it with the configured root
    std::vector<ApacheSection> sections;
    std::size_t vhosts_opened = 0; ///< counted across every file of the source: a block's scope is its ordinal
    // these two judge ONE server configuration: the leg clears them before each main file
    bool vhost_without_protocols = false; ///< a TLS VirtualHost closed without its own SSLProtocol
    bool global_protocols_set = false;    ///< SSLProtocol seen outside every VirtualHost
};

namespace detail {

/// Apache argument splitting: whitespace separated, double or single quotes group. Inside a quote a backslash
/// is dropped only before a backslash or the active quote (Apache's substring_conf); before any other character
/// it stays, as written. nullopt when a quote is never closed: the rest of the line would be one swallowed
/// argument, so the caller drops the line and ends the source partial.
inline std::optional<std::vector<std::string>> apache_args(std::string_view s) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i])) != 0)
            ++i;
        if (i >= s.size())
            break;
        std::string a; // built at its final size: one allocation an argument
        if (s[i] == '"' || s[i] == '\'') {
            const char q = s[i++];
            const auto escapes = [&](std::size_t at) {
                return s[at] == '\\' && at + 1 < s.size() && (s[at + 1] == '\\' || s[at + 1] == q);
            };
            std::size_t stop = i;
            while (stop < s.size() && s[stop] != q)
                stop += escapes(stop) ? 2 : 1;
            if (stop >= s.size())
                return std::nullopt;
            a.reserve(stop - i);
            while (i < stop) {
                if (escapes(i))
                    ++i;
                a += s[i++];
            }
            ++i; // the closing quote
        } else {
            const std::size_t from = i;
            while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i])) == 0)
                ++i;
            a = s.substr(from, i - from);
        }
        out.push_back(std::move(a));
    }
    return out;
}

inline ApacheSection* apache_vhost(ApacheState& st) {
    for (auto it = st.sections.rbegin(); it != st.sections.rend(); ++it)
        if (it->name == "virtualhost")
            return &*it;
    return nullptr;
}

} // namespace detail

/// One Apache configuration text (httpd.conf or an Include). Settings and bindings carry scope
/// `global` or `vhost:<n>`, n the VirtualHost's ordinal among the source's VirtualHosts across every file (a
/// line number restarts in each included file); a binding's endpoint is the VirtualHost's first
/// address. Conditional sections (`IfModule`, `IfDefine`) are transparent: their content is emitted
/// as written.
inline bool parse_apache_conf(std::string_view text, const FileCtx& f, ApacheState& st, Emitter& out,
                              const IncludeFn& inc, const IncludeFn& optional_inc = {}) {
    return for_each_logical_line(text, [&](std::size_t no, std::string_view raw) {
        const auto line = trim(raw);
        if (line.empty() || line[0] == '#')
            return true;
        if (line[0] == '<') {
            const auto close = line.find('>');
            if (close == std::string_view::npos) {
                out.end().partial(reason::malformed_config);
                return true;
            }
            if (line.size() > 1 && line[1] == '/') {
                const auto name = lower_ascii(trim(line.substr(2, close - 2)));
                if (st.sections.empty() || st.sections.back().name != name) {
                    out.end().partial(reason::malformed_config);
                    return true;
                }
                const auto sec = std::move(st.sections.back());
                st.sections.pop_back();
                // No default row here: a global SSLProtocol applies wherever it sits (apache_needs_default).
                if (sec.name == "virtualhost" && sec.ssl_engine && !sec.set_protocols)
                    st.vhost_without_protocols = true;
                return true;
            }
            const auto inner = trim(line.substr(1, close - 1));
            const auto sp = inner.find_first_of(" \t");
            ApacheSection sec;
            sec.name = lower_ascii(sp == std::string_view::npos ? inner : inner.substr(0, sp));
            if (sec.name == "virtualhost")
                sec.ordinal = ++st.vhosts_opened;
            if (sp != std::string_view::npos) {
                const auto a = detail::apache_args(inner.substr(sp));
                // an unterminated quote in the section line: the source is partial and the section is still opened (with
                // no endpoint), so its closing tag pops it and not the section around it
                if (!a)
                    out.end().partial(reason::malformed_config);
                else if (!a->empty())
                    sec.endpoint = (*a)[0];
            }
            if (!detail::may_open(st.sections.size(), sec.name, out.end()) || !detail::name_fits(sec.endpoint, out.end()))
                return false; // an Apache section (or its endpoint) too deep or too long to keep ends the source
            st.sections.push_back(std::move(sec));
            return true;
        }
        const auto sp = line.find_first_of(" \t");
        const auto name = lower_ascii(sp == std::string_view::npos ? line : line.substr(0, sp));
        auto parsed_args = detail::apache_args(sp == std::string_view::npos ? std::string_view{} : line.substr(sp));
        if (!parsed_args) { // an unterminated quote: the line is dropped, never a row from the swallowed rest
            out.end().partial(reason::malformed_config);
            return true;
        }
        const auto args = std::move(*parsed_args);
        auto* vh = detail::apache_vhost(st);
        const std::string scope = vh ? "vhost:" + std::to_string(vh->ordinal) : "global";
        if (name == "serverroot" && !args.empty()) {
            if (!detail::name_fits(args[0], out.end()))
                return false; // held for every later relative path: bounded like every kept name
            st.server_root = args[0];
        } else if ((name == "include" || name == "includeoptional") && !args.empty()) {
            const auto depth = st.sections.size();
            // A relative Include resolves against the ServerRoot in force at this line: the include function was
            // built on the seeded root, so a later ServerRoot would otherwise be ignored and the file never read.
            // IncludeOptional follows the include function for which an absent target is not a gap
            const bool more = follow_include(name == "includeoptional" && optional_inc ? optional_inc : inc,
                                             detail::join_ref(st.server_root, args[0]), f, out,
                                             [&](std::string_view sub, const FileCtx& child) {
                                                 return parse_apache_conf(sub, child, st, out, inc, optional_inc);
                                             });
            if (!more)
                return false;
            if (st.sections.size() != depth)
                out.end().partial(reason::malformed_config);
        } else if (name == "sslengine" && vh != nullptr && !args.empty()) {
            vh->ssl_engine = lower_ascii(args[0]) == "on";
        } else if ((name == "sslcertificatefile" || name == "sslcacertificatefile") && !args.empty()) {
            return out.emit(detail::path_binding(f, Role::server, no, scope, vh ? vh->endpoint : "-", st.server_root,
                                                 args[0], name == "sslcertificatefile" ? Use::presented : Use::trust_anchor));
        } else if (allow_listed(kApacheKeys, name)) {
            if (name == "sslprotocol") {
                if (vh)
                    vh->set_protocols = true;
                else
                    st.global_protocols_set = true;
            }
            return out.emit(make_setting(f, Role::server, Origin::explicit_, no, scope, name, detail::join_args(args)));
        }
        return true;
    });
}

/// TLS VirtualHosts relied on an inherited SSLProtocol that the configuration never set outside one. Decided after a
/// main file and everything it includes, because the directive applies wherever it sits.
[[nodiscard]] inline bool apache_needs_default(const ApacheState& st) {
    return st.vhost_without_protocols && !st.global_protocols_set;
}

/// The one default row of an Apache source, at scope `global`, only while the source ended complete.
[[nodiscard]] inline bool emit_apache_default(const FileCtx& f, Emitter& out) {
    return emit_default_if_complete(out, f, Role::server, "global", "sslprotocol", kImplementationDefault);
}

/// After one configuration, when the parse ran to its end: a section still open is malformed, and the default row
/// is written when it is needed.
inline bool finish_apache_conf(const FileCtx& f, const ApacheState& st, Emitter& out) {
    if (!st.sections.empty())
        out.end().partial(reason::malformed_config);
    return !apache_needs_default(st) || emit_apache_default(f, out);
}

// ---------------------------------------------------------------------------
// Windows registry records: HTTP.sys, RDP, SQL Server
// ---------------------------------------------------------------------------

/// What the IIS join needs of an HTTP.sys binding: its endpoint (the child name), certificate hash
/// and store.
struct HttpSysRecord {
    std::string endpoint;
    std::string sha1;  ///< 40 lowercase hex, or empty when there is no usable SHA-1
    std::string store; ///< SslCertStoreName
    std::string app_id;
    bool hash_invalid = false; ///< SslCertHash is there but is not a SHA-1 (wrong type, size or digits)
    bool unreadable = false;   ///< its key, or one of its values, could not be read: no certificate is claimed
    std::uint32_t key_error = 0; ///< the error its key, or its first refused value, answered (else 0)
};

/// Reads the HTTP.sys records of `SslBindingInfo` (`sni == false`) or `SslSniBindingInfo`. A record deleted
/// since it was listed (ERROR_FILE_NOT_FOUND) is not there; one that was refused is an `unreadable` record.
[[nodiscard]] inline std::vector<HttpSysRecord> read_httpsys_records(
    std::span<const yuzu::agent::win::RegKeyValues> children) {
    std::vector<HttpSysRecord> out;
    for (const auto& k : children) {
        const auto state = detail::child_state(k);
        if (state == detail::ChildState::gone)
            continue;
        HttpSysRecord r;
        r.endpoint = k.child;
        if (state == detail::ChildState::refused) {
            r.unreadable = true;
            r.key_error = k.win_error;
            out.push_back(std::move(r));
            continue;
        }
        const auto hash = detail::reg_sha1(k, "SslCertHash");
        const auto store = detail::reg_probe(k, "SslCertStoreName");
        const auto app = detail::reg_probe(k, "AppId");
        r.unreadable = hash.state == detail::RegState::unreadable || store.state == detail::RegState::unreadable ||
                       app.state == detail::RegState::unreadable;
        for (const std::uint32_t error : {hash.win_error, store.win_error, app.win_error}) // the first refused value names the reason
            if (r.key_error == 0)
                r.key_error = error;
        r.hash_invalid = hash.state == detail::RegState::invalid;
        r.sha1 = hash.hex;
        if (store.state == detail::RegState::value && store.value->type == detail::kRegSz)
            r.store = store.value->text;
        if (app.state == detail::RegState::value && app.value->type == detail::kRegBinary)
            r.app_id = detail::hex_lower(app.value->bytes);
        out.push_back(std::move(r));
    }
    return out;
}

namespace detail {
inline Binding sha1_binding(const FileCtx& f, Role role, std::string scope, std::string endpoint, const std::string& sha1,
                            Use use = Use::presented, std::string store = {}) {
    auto b = make_binding(f, role, 0, std::move(scope), std::move(endpoint), sha1.empty() ? RefKind::none : RefKind::sha1,
                          sha1.empty() ? "-" : sha1, use);
    b.store = std::move(store);
    return b;
}

/// A binding for a registry-held thumbprint: a SHA-1 is a sha1 reference, an absent hash is ref_kind none (no
/// certificate is configured), and a value that is not a SHA-1 is ref_kind none with resolve unsupported_ref.
/// An unreadable hash has NO binding: the caller notes it and emits nothing (a no-certificate binding would
/// claim there is none).
inline Binding hash_binding(const FileCtx& f, Role role, std::string scope, std::string endpoint, const RegSha1& h,
                            std::string store = {}) {
    auto b = sha1_binding(f, role, std::move(scope), std::move(endpoint), h.state == RegState::value ? h.hex : std::string{},
                          Use::presented, std::move(store));
    if (h.state == RegState::invalid)
        b.resolve = Resolve::unsupported_ref;
    return b;
}
} // namespace detail

/// HTTP.sys certificate bindings: one binding row per record; scope `store=<name>;appid=<hex>`
/// (the action's resolver reads the store from Binding::store, which this parser sets from the record). A record that could not be read has no row and
/// makes the source inaccessible; one whose hash is not a SHA-1 is a binding with ref_kind none and resolve
/// unsupported_ref.
inline bool parse_httpsys(const FileCtx& f, std::span<const HttpSysRecord> records, Emitter& out) {
    for (const auto& r : records) {
        if (r.unreadable) {
            out.end().note(CoverageState::inaccessible, detail::refusal_reason(r.key_error));
            continue;
        }
        auto b = detail::sha1_binding(f, Role::server, "store=" + (r.store.empty() ? "-" : r.store) + ";appid=" +
                                                           (r.app_id.empty() ? "-" : r.app_id),
                                      r.endpoint, r.sha1, Use::presented, r.store);
        if (r.hash_invalid)
            b.resolve = Resolve::unsupported_ref;
        if (!out.emit(std::move(b)))
            return false;
    }
    return true;
}

/// RDP-Tcp: the security layer and encryption level settings and, when one is configured, the
/// certificate binding (SSLCertificateSHA1Hash; RDP otherwise generates its own certificate). A value that is
/// absent is a default row; one of the wrong type is `invalid_type`; one that could not be read is
/// `unreadable` and never a default (and an unreadable hash has no binding).
inline bool parse_rdp(const FileCtx& f, const yuzu::agent::win::RegKeyValues& key, Emitter& out) {
    const auto emit_num = [&](std::string_view value_name, std::string_view k, auto&& words) {
        FileCtx where = f;
        where.path = f.path + "\\" + std::string(value_name);
        return detail::emit_reg_number(out, where, Role::server, "rdp-tcp", k, detail::reg_number(key, value_name), words,
                                       kOsDefault);
    };
    const auto layer = [](std::uint64_t n) -> std::string {
        return n == 0 ? "rdp" : n == 1 ? "negotiate" : n == 2 ? "tls" : "unknown:" + std::to_string(n);
    };
    const auto number = [](std::uint64_t n) { return std::to_string(n); };
    if (!emit_num("SecurityLayer", "security_layer", layer) || !emit_num("MinEncryptionLevel", "min_encryption_level", number) ||
        !emit_num("UserAuthentication", "user_authentication", detail::yes_no_of))
        return false;
    const auto hash = detail::reg_sha1(key, "SSLCertificateSHA1Hash");
    if (hash.state == detail::RegState::unreadable) {
        out.end().note(CoverageState::inaccessible, detail::refusal_reason(hash.win_error));
        return true;
    }
    if (hash.state == detail::RegState::absent)
        return true; // RDP generates its own certificate
    FileCtx where = f;
    where.path = f.path + "\\SSLCertificateSHA1Hash";
    return out.emit(detail::hash_binding(where, Role::server, "store=Remote Desktop", "rdp-tcp", hash, "Remote Desktop"));
}

/// An instance key under `SOFTWARE\Microsoft\Microsoft SQL Server` that may be put into a registry
/// path: letters, digits, `_`, `.`, `$`, `#` (SQL Server allows `_`, `$` and `#` in an instance name), one to
/// 64 bytes, and never a parent or empty component.
[[nodiscard]] inline bool valid_sql_instance_key(std::string_view k) {
    if (k.empty() || k.size() > 64 || k.front() == '.' || k.back() == '.' || k.find("..") != std::string_view::npos)
        return false;
    for (const char c : k) { // ASCII letters and digits only, whatever the C locale
        const bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!alnum && c != '_' && c != '.' && c != '$' && c != '#')
            return false;
    }
    return true;
}

/// SQL Server `SuperSocketNetLib` of one instance: ForceEncryption and the configured certificate. An absent
/// ForceEncryption is a default row, a wrong-type one `invalid_type`, an unreadable one `unreadable` (never a
/// default); an absent Certificate means no binding (SQL Server then makes its own), a value that is not a
/// SHA-1 is a binding with ref_kind none and resolve unsupported_ref, and an unreadable one has no binding.
inline bool parse_sql_server(const FileCtx& f, std::string_view instance, const yuzu::agent::win::RegKeyValues& key,
                             Emitter& out) {
    const std::string scope = "instance=" + std::string(instance);
    FileCtx where = f;
    where.path = f.path + "\\ForceEncryption";
    if (!detail::emit_reg_number(out, where, Role::server, scope, "force_encryption", detail::reg_number(key, "ForceEncryption"),
                                 detail::yes_no_of, kImplementationDefault))
        return false;
    const auto hash = detail::reg_sha1(key, "Certificate");
    if (hash.state == detail::RegState::unreadable) {
        out.end().note(CoverageState::inaccessible, detail::refusal_reason(hash.win_error));
        return true;
    }
    if (hash.state == detail::RegState::absent)
        return true;
    where.path = f.path + "\\Certificate";
    return out.emit(detail::hash_binding(where, Role::server, "store=My;" + scope, "-", hash));
}

// ---------------------------------------------------------------------------
// XML (libxml2) and IIS applicationHost.config
// ---------------------------------------------------------------------------

namespace detail {

/// Overwrites in place the content of every text and CDATA node, under elements and under their attributes,
/// through a volatile pointer: a document can hold a Wi-Fi key or a password. Node-owned buffers only: an entity
/// reference is never entered (its content belongs to the entity) and a buffer the document's dictionary owns is
/// left alone. libxml2's own parse buffers are not reached. Run by ~XmlDocGuard.
inline void overwrite_xml_text(xmlDocPtr doc) noexcept {
    if (doc == nullptr)
        return;
    const auto overwrite = [doc](xmlNodePtr n) noexcept {
        if ((n->type != XML_TEXT_NODE && n->type != XML_CDATA_SECTION_NODE) || n->content == nullptr ||
            (doc->dict != nullptr && xmlDictOwns(doc->dict, n->content) == 1))
            return;
        for (volatile xmlChar* p = n->content; *p != 0; ++p)
            *p = 0; // floor-ok: ~XmlDocGuard runs this
    };
    for (xmlNodePtr n = doc->children; n != nullptr;) {
        overwrite(n);
        if (n->type == XML_ELEMENT_NODE) {
            for (xmlAttrPtr a = n->properties; a != nullptr; a = a->next)
                for (xmlNodePtr v = a->children; v != nullptr; v = v->next)
                    overwrite(v);
            if (n->children != nullptr) {
                n = n->children;
                continue;
            }
        }
        while (n->next == nullptr && n->parent != nullptr && n->parent->type == XML_ELEMENT_NODE)
            n = n->parent;
        n = n->next;
    }
}

struct XmlDocGuard {
    xmlDocPtr d = nullptr;
    explicit XmlDocGuard(xmlDocPtr doc) : d(doc) {}
    ~XmlDocGuard() {
        if (d != nullptr) {
            overwrite_xml_text(d);
            xmlFreeDoc(d);
        }
    }
    XmlDocGuard(XmlDocGuard&& o) noexcept : d(o.d) { o.d = nullptr; }
    XmlDocGuard(const XmlDocGuard&) = delete;
    XmlDocGuard& operator=(const XmlDocGuard&) = delete;
    XmlDocGuard& operator=(XmlDocGuard&&) = delete;
};

/// A buffer libxml2 allocated (xmlNodeGetContent, xmlGetProp): only xmlFree releases it. The owner is taken
/// BEFORE any std::string is built from the buffer, so a bad_alloc while copying cannot leak it.
using XmlBuf = std::unique_ptr<xmlChar, void (*)(void*)>;

/// The text content of a node, trimmed; empty when the node has none.
[[nodiscard]] inline std::string xml_text(xmlNodePtr n) {
    const XmlBuf v{xmlNodeGetContent(n), xmlFree};
    return v ? std::string(trim(reinterpret_cast<const char*>(v.get()))) : std::string{};
}

/// The same XXE-safe posture as the autoruns and SAML parsers: no network, no entity expansion, a
/// DOCTYPE refused. A document over kMaxXmlBytes, or one that does not parse, is a coverage reason
/// and returns a null guard.
[[nodiscard]] inline XmlDocGuard parse_xml(std::string_view text, ParseEnd& end) {
    if (text.size() > kMaxXmlBytes) {
        end.partial(reason::config_over_parse_bound);
        return XmlDocGuard{nullptr};
    }
    XmlDocGuard g{xmlReadMemory(text.data(), static_cast<int>(text.size()), "config.xml", nullptr,
                                XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_BIG_LINES |
                                    XML_PARSE_NODICT)}; // NODICT: every value is the node's own buffer
    if (g.d == nullptr || g.d->intSubset != nullptr || g.d->extSubset != nullptr) {
        end.partial(reason::malformed_xml);
        return XmlDocGuard{nullptr};
    }
    return g;
}

[[nodiscard]] inline xmlNodePtr xml_child(xmlNodePtr parent, const char* local) {
    if (parent == nullptr)
        return nullptr;
    for (auto* n = xmlFirstElementChild(parent); n != nullptr; n = xmlNextElementSibling(n))
        if (n->name != nullptr && xmlStrEqual(n->name, reinterpret_cast<const xmlChar*>(local)) != 0)
            return n;
    return nullptr;
}

[[nodiscard]] inline std::string xml_attr(xmlNodePtr n, const char* name) {
    const XmlBuf v{xmlGetProp(n, reinterpret_cast<const xmlChar*>(name)), xmlFree};
    return v ? std::string(reinterpret_cast<const char*>(v.get())) : std::string{};
}

[[nodiscard]] inline bool xml_is(xmlNodePtr n, const char* local) {
    return n != nullptr && n->name != nullptr && xmlStrEqual(n->name, reinterpret_cast<const xmlChar*>(local)) != 0;
}

/// Splits `ip:port:host` (the host may be empty; an IPv6 literal is bracketed).
inline void split_iis_binding(std::string_view info, std::string& ip, std::string& port, std::string& host) {
    std::size_t i = 0;
    if (!info.empty() && info[0] == '[') {
        const auto close = info.find(']');
        i = close == std::string_view::npos ? info.size() : close + 1;
    } else {
        i = info.find(':');
        if (i == std::string_view::npos)
            i = info.size();
    }
    ip = std::string(info.substr(0, i));
    const auto rest = i < info.size() ? info.substr(i + 1) : std::string_view{};
    const auto colon = rest.find(':');
    port = std::string(rest.substr(0, colon));
    host = colon == std::string_view::npos ? std::string{} : std::string(rest.substr(colon + 1));
}

} // namespace detail

/// IIS `applicationHost.config`: each https binding of each site becomes a binding row whose
/// certificate is the HTTP.sys record of the same endpoint: the SNI record `host:port` for a binding
/// with the SNI flag (sslFlags bit 0) and a host name, otherwise the `ip:port` record (`*` is
/// `0.0.0.0`), else `0.0.0.0:port`. No record: ref_kind none. `sites` is bounded by the XML bound.
inline bool parse_iis_application_host(std::string_view xml, const FileCtx& f, std::span<const HttpSysRecord> ip_records,
                                       std::span<const HttpSysRecord> sni_records, Emitter& out) {
    const auto doc = detail::parse_xml(xml, out.end());
    if (doc.d == nullptr)
        return true;
    auto* root = xmlDocGetRootElement(doc.d);
    if (!detail::xml_is(root, "configuration")) {
        out.end().partial(reason::malformed_xml);
        return true;
    }
    auto* sites = detail::xml_child(detail::xml_child(root, "system.applicationHost"), "sites");
    if (sites == nullptr)
        return true;
    const auto find = [](std::span<const HttpSysRecord> recs, const std::string& endpoint) -> const HttpSysRecord* {
        for (const auto& r : recs)
            if (r.endpoint == endpoint)
                return &r;
        return nullptr;
    };
    for (auto* site = xmlFirstElementChild(sites); site != nullptr; site = xmlNextElementSibling(site)) {
        if (!detail::xml_is(site, "site"))
            continue;
        const auto name = detail::xml_attr(site, "name");
        auto* bindings = detail::xml_child(site, "bindings");
        for (auto* b = bindings ? xmlFirstElementChild(bindings) : nullptr; b != nullptr; b = xmlNextElementSibling(b)) {
            if (!detail::xml_is(b, "binding") || lower_ascii(detail::xml_attr(b, "protocol")) != "https")
                continue;
            const auto info = detail::xml_attr(b, "bindingInformation");
            std::string ip, port, host;
            detail::split_iis_binding(info, ip, port, host);
            const std::string ip_key = (ip == "*" ? "0.0.0.0" : ip) + ":" + port;
            const bool sni = (std::strtoul(detail::xml_attr(b, "sslFlags").c_str(), nullptr, 10) & 1U) != 0 && !host.empty();
            const HttpSysRecord* rec = nullptr;
            std::string key_used;
            if (sni && (rec = find(sni_records, host + ":" + port)) != nullptr)
                key_used = host + ":" + port;
            else if ((rec = find(ip_records, ip_key)) != nullptr)
                key_used = ip_key;
            else if ((rec = find(ip_records, "0.0.0.0:" + port)) != nullptr)
                key_used = "0.0.0.0:" + port;
            else if (!ip.empty() && ip != "*" && (rec = find(ip_records, "[::]:" + port)) != nullptr)
                key_used = "[::]:" + port;
            const std::string scope =
                "site=" + name + ";store=" + (rec && !rec->store.empty() ? rec->store : std::string("-")) +
                (key_used.empty() ? "" : ";httpsys=" + key_used);
            if (rec != nullptr && rec->unreadable) { // the record that holds the certificate could not be read
                out.end().note(CoverageState::inaccessible, detail::refusal_reason(rec->key_error)); // as win.httpsys does
                continue;
            }
            auto row = detail::sha1_binding(f, Role::server, scope, info, rec ? rec->sha1 : std::string{}, Use::presented,
                                            rec ? rec->store : std::string{});
            if (rec != nullptr && rec->hash_invalid)
                row.resolve = Resolve::unsupported_ref;
            row.locator = locator_of(f, static_cast<std::size_t>(xmlGetLineNo(b)));
            if (!out.emit(std::move(row)))
                return false;
        }
    }
    return true;
}

} // namespace yuzu::certificates_protocols
