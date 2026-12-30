/**
 * cert_ssh.hpp -- SSH public keys and SSH certificates as objects of kind `ssh_key` and `ssh_cert`: the
 * decoder of one blob (`decode_ssh`), the three line grammars that find blobs in text (`parse_ssh_text`: an
 * authorized_keys file, a known_hosts file, a file of bare key lines) and the content sniff that tells a key
 * file from other text (`ssh_key_line_start`). Pure and portable: no I/O, no library; the blob decoder is
 * agents/shared/cert_ssh_blob.hpp, which remote_access_audit reads through too, so there is one SSH decoder.
 *
 * OBJECT BYTES. The object's bytes are the base64-decoded blob exactly as the line holds it (a certificate's
 * blob whole). The text of the line never reaches a `bytes`, `field` or `prop` row: not the key comment, not an
 * option VALUE (command=, from=, environment=), not a known_hosts host name, salt or hash. A line contributes
 * option NAMES, and for known_hosts a hashed-or-plain flag and a host count.
 *
 * TOTALITY. The decode refuses a blob with a trailing byte, a type this table does not know, a certificate
 * whose signature algorithm is not a plain or security-key name of the table (a webauthn-sk name is refused, #6263),
 * a certificate whose signature field is not exactly an algorithm and a payload, and any length that runs past its
 * container. A line the decoder refuses is never an object: it is counted, in exactly one of `objects`,
 * `unknown_type` (a key type or a signature algorithm this build does not read), `refused`, `oversized` or
 * `other_lines`, and the caller makes its source partial.
 *
 * THE BUDGET. `parse_ssh_text` spends the caller's Budget (cert_budget.hpp): one step per line, one admitted object per
 * key, so the cap on keys is the budget's (kMaxCertsPerSource). A refusal ends the read with `capped` set and the keys
 * read so far kept.
 *
 * A certificate's critical option and extension VALUES (force-command, source-address) exist only inside the
 * certificate's own bytes; the typed fields carry their NAMES. Nothing here verifies a signature.
 */
#pragma once

#include <cert_budget.hpp>
#include <cert_object.hpp>
#include <cert_ssh_blob.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::cert {

/// Decodes one SSH key or certificate blob. A blob the decoder refuses is a failed decode that is not a
/// certificate (a driver delivers nothing of it); an accepted one has kind `ssh_cert` or `ssh_key`, id the
/// SHA-256 of the exact bytes and decode `ok`.
[[nodiscard]] inline ObjectRecord decode_ssh(std::span<const unsigned char> blob) {
    namespace sb = yuzu::shared::ssh_blob;
    ObjectRecord rec;
    rec.kind = Kind::ssh_key;
    rec.id = object_id(blob);
    const std::string_view bv(reinterpret_cast<const char*>(blob.data()), blob.size());
    const auto facts = sb::decode_key_blob(bv);
    if (!facts)
        return rec;
    rec.decode = DecodeStatus::ok;
    rec.walked_as_object = true;
    rec.kind = facts->cert ? Kind::ssh_cert : Kind::ssh_key;
    rec.key_alg = sb::plain_type_name(facts->info);
    rec.key_bits = facts->bits;

    const auto add = [&rec](std::string key, FieldType type, std::string value, std::optional<Span> span = std::nullopt) {
        rec.fields.push_back(Field{std::move(key), type, std::move(value), span});
    };
    const auto add_ranges = [&](const char* key, const std::vector<sb::Range>& ranges) {
        for (const auto& r : ranges)
            add(key, FieldType::text, std::string(bv.substr(r.off, r.len)), Span{r.off, r.len});
    };

    // the blob's leading string: a u32 length, then the name
    add("ssh.key.type", FieldType::text, facts->type_name, Span{4, facts->type_name.size()});
    add("ssh.key.bits", FieldType::integer, std::to_string(facts->bits));
    const std::string fingerprint = sb::fingerprint_sha256(facts->plain_blob);
    add("ssh.fingerprint", FieldType::text, fingerprint);
    if (!facts->cert)
        return rec;

    const sb::CertFacts& c = *facts->cert;
    const std::string ca_fingerprint = sb::fingerprint_sha256(c.ca_plain_blob);
    add("ssh.cert.type", FieldType::text, c.type == 1 ? "user" : "host");
    add("ssh.cert.serial", FieldType::text, std::to_string(c.serial));
    add("ssh.cert.key_id", FieldType::text, std::string(bv.substr(c.key_id.off, c.key_id.len)),
        Span{c.key_id.off, c.key_id.len});
    add_ranges("ssh.principal", c.principals);
    const auto valid_after = year9999_rfc3339(c.valid_after);
    const auto valid_before = year9999_rfc3339(c.valid_before);
    if (valid_after)
        add("ssh.cert.valid_after", FieldType::time, *valid_after);
    if (valid_before)
        add("ssh.cert.valid_before", FieldType::time, *valid_before);
    add_ranges("ssh.cert.critical_option", c.critical_options);
    add_ranges("ssh.cert.extension", c.extensions);
    add("ssh.cert.ca_key_type", FieldType::text, std::string(bv.substr(c.ca_type_name.off, c.ca_type_name.len)),
        Span{c.ca_type_name.off, c.ca_type_name.len});
    add("ssh.cert.ca_fingerprint", FieldType::text, ca_fingerprint);
    std::string sig_alg(bv.substr(c.sig_alg.off, c.sig_alg.len));
    add("ssh.cert.sig_alg", FieldType::text, sig_alg, Span{c.sig_alg.off, c.sig_alg.len});

    rec.subject = std::string(bv.substr(c.key_id.off, c.key_id.len));
    rec.issuer = ca_fingerprint;
    rec.not_before = valid_after.value_or("");
    rec.not_after = valid_before.value_or("");
    rec.sig_alg = std::move(sig_alg);
    return rec;
}

// ---- the line grammars ----

enum class SshGrammar : std::uint8_t { authorized_keys, known_hosts, bare_keys };

/// One key a text holds: the blob exactly as the line has it, and the properties of its line.
struct SshObject {
    SecretBytes blob; ///< wiped when the parse is destroyed
    Kind kind{Kind::ssh_key};
    std::size_t offset{0}; ///< of the line in the text
    std::vector<Prop> props;
};

/// Every line of the text is counted in exactly one of: an object, `unknown_type`, `refused`, `oversized`,
/// `other_lines` (bare_keys only: prose and other text, which refuses nothing). Blank and `#` lines are not
/// counted.
struct SshTextParse {
    std::vector<SshObject> objects;
    std::size_t refused{0};
    std::size_t unknown_type{0};
    std::size_t oversized{0};
    std::size_t other_lines{0};
    bool capped{false}; ///< the budget refused (the cap on objects, or a stop): the lines read so far are kept, nothing past them was read
};

namespace detail {

[[nodiscard]] inline Prop ssh_prop(std::string key, FieldType type, std::string value) {
    const auto len = value.size();
    return Prop{std::move(key), type, std::move(value), len, false};
}

/// What one line gave: a key (with the properties of its line), or nothing and whether the reason was a
/// recognisable key of a type this table does not know.
struct SshLine {
    std::optional<yuzu::shared::ssh_blob::ReadKey> key;
    bool unknown{false};
    bool other{false};
    std::vector<Prop> props;
};

[[nodiscard]] inline bool ssh_blank(char c) {
    return c == ' ' || c == '\t';
}

/// authorized_keys: the key at the front, or options (names only) and then the key.
[[nodiscard]] inline SshLine read_authorized_keys_line(std::string_view line, std::size_t pos) {
    namespace sb = yuzu::shared::ssh_blob;
    SshLine out;
    auto first = sb::try_read_key(line, pos);
    if (first.key) {
        out.key = std::move(first.key);
        return out;
    }
    const std::size_t start = pos;
    if (!sb::advance_past_options(line, pos)) {
        out.unknown = first.unknown_named;
        return out;
    }
    const auto parsed = sb::parse_key_options(line.substr(start, pos - start));
    while (pos < line.size() && ssh_blank(line[pos]))
        ++pos;
    auto second = sb::try_read_key(line, pos);
    if (!second.key || !parsed) {
        // options that parsed were not a key type, so only the key behind them can be an unknown one; a
        // leading token that did not parse as options may itself be
        out.unknown = second.unknown_named || (!parsed && first.unknown_named);
        return out;
    }
    out.key = std::move(second.key);
    for (const auto& name : parsed->names)
        out.props.push_back(ssh_prop("ssh.line.option", FieldType::text, name));
    return out;
}

/// known_hosts: the marker and the host field give a flag and a count only, then the key.
[[nodiscard]] inline SshLine read_known_hosts_line(std::string_view line) {
    namespace sb = yuzu::shared::ssh_blob;
    SshLine out;
    const auto prefix = sb::read_known_hosts_prefix(line);
    if (!prefix)
        return out;
    auto k = sb::try_read_key(line, prefix->key_at);
    if (!k.key) {
        out.unknown = k.unknown_named;
        return out;
    }
    out.key = std::move(k.key);
    if (prefix->marker == sb::KnownHostsMarker::cert_authority)
        out.props.push_back(ssh_prop("ssh.line.option", FieldType::text, "cert-authority"));
    else if (prefix->marker == sb::KnownHostsMarker::revoked)
        out.props.push_back(ssh_prop("ssh.line.option", FieldType::text, "revoked"));
    out.props.push_back(ssh_prop("ssh.known_hosts.hashed", FieldType::boolean, prefix->hashed ? "true" : "false"));
    out.props.push_back(ssh_prop("ssh.known_hosts.host_count", FieldType::integer, std::to_string(prefix->host_count)));
    return out;
}

/// bare keys: a key at the first column and nothing else; a line that does not start like a key is other text.
[[nodiscard]] inline SshLine read_bare_key_line(std::string_view line, std::size_t pos) {
    namespace sb = yuzu::shared::ssh_blob;
    SshLine out;
    auto k = sb::try_read_key(line, pos);
    if (k.key) {
        out.key = std::move(k.key);
        return out;
    }
    if (k.unknown_named) {
        out.unknown = true;
        return out;
    }
    const auto token = line.substr(pos, std::min(line.find_first_of(" \t", pos), line.size()) - pos);
    out.other = !sb::type_info(token); // a table key type that gave no key is refused, anything else is other text
    return out;
}

} // namespace detail

/// Reads the keys a text holds under one grammar. Each line is one step of `budget` and each key one admitted object,
/// so the cap is the budget's: a refusal sets `capped` and the read stops, keeping the lines read so far. There is no
/// secret check in a text of public keys, so a stop is a partial answer, never an empty one.
[[nodiscard]] inline SshTextParse parse_ssh_text(std::string_view text, SshGrammar grammar, Budget& budget) {
    namespace sb = yuzu::shared::ssh_blob;
    SshTextParse out;
    std::size_t at = 0;
    while (at < text.size()) {
        if (!budget.step()) {
            out.capped = true;
            return out;
        }
        const std::size_t line_at = at;
        const auto nl = text.find('\n', at);
        std::string_view line = nl == std::string_view::npos ? text.substr(at) : text.substr(at, nl - at);
        at = nl == std::string_view::npos ? text.size() : nl + 1;
        if (const auto nul = line.find('\0'); nul != std::string_view::npos)
            line = line.substr(0, nul); // sshd reads a line as a C string
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        std::size_t pos = 0;
        while (pos < line.size() && detail::ssh_blank(line[pos]))
            ++pos;
        if (pos >= line.size() || line[pos] == '#')
            continue;
        if (line.size() > sb::kMaxKeyLine) {
            ++out.oversized;
            continue;
        }
        detail::SshLine got;
        switch (grammar) {
        case SshGrammar::authorized_keys:
            got = detail::read_authorized_keys_line(line, pos);
            break;
        case SshGrammar::known_hosts:
            got = detail::read_known_hosts_line(line);
            break;
        case SshGrammar::bare_keys:
            got = detail::read_bare_key_line(line, pos);
            break;
        }
        if (!got.key) {
            if (got.unknown)
                ++out.unknown_type;
            else if (got.other)
                ++out.other_lines;
            else
                ++out.refused;
            continue;
        }
        if (!budget.admit_object(got.key->blob.size())) {
            out.capped = true;
            return out;
        }
        SshObject obj;
        obj.kind = got.key->facts.cert ? Kind::ssh_cert : Kind::ssh_key;
        obj.blob = SecretBytes(std::string_view(got.key->blob));
        obj.offset = line_at;
        obj.props = std::move(got.props);
        out.objects.push_back(std::move(obj));
    }
    return out;
}

namespace detail {

/// True when the base64 text `token` begins with the encoding of the length-prefixed string `name`, which is how the
/// blob of a key of type `name` begins. Decided from the text alone: nothing of the token is decoded.
[[nodiscard]] inline bool token_leads_with_name(std::string_view token, std::string_view name) {
    SecretBytes lead; // the name behind its four-octet length, as the blob of the type opens
    lead.reserve(4 + name.size());
    for (int shift = 24; shift >= 0; shift -= 8)
        lead.push_back(static_cast<char>((name.size() >> shift) & 0xFF));
    lead.append(name);
    const std::string encoded = yuzu::shared::base64_encode(lead.view(), false);
    // a last group of one or two octets also holds bits of the octet after it, which are not known here
    const std::size_t known = lead.size() % 3 == 0 ? encoded.size() : encoded.size() - 1;
    return token.starts_with(std::string_view(encoded).substr(0, known));
}

} // namespace detail

/// The content sniff for a file with no SSH name: true when a line of the text starts at column 0 with a key
/// type of this table, spaces or tabs, then `AAAA`, or with a type name the table does not know (it passes
/// is_key_type_name) followed by a token whose text starts as the blob of that type name does. The sniff reads text
/// and decodes nothing: a line that passes is read in full and decoded by the file's parser.
[[nodiscard]] inline bool ssh_key_line_start(std::string_view text) {
    namespace sb = yuzu::shared::ssh_blob;
    std::size_t at = 0;
    while (at < text.size()) {
        const auto nl = text.find('\n', at);
        const std::string_view line = nl == std::string_view::npos ? text.substr(at) : text.substr(at, nl - at);
        at = nl == std::string_view::npos ? text.size() : nl + 1;
        if (line.empty() || line.size() > sb::kMaxKeyLine)
            continue;
        const auto type_end = line.find_first_of(" \t");
        if (type_end == std::string_view::npos || type_end == 0)
            continue;
        const auto type = line.substr(0, type_end);
        if (!sb::detail::is_key_type_name(type))
            continue;
        std::size_t b = type_end;
        while (b < line.size() && detail::ssh_blank(line[b]))
            ++b;
        const auto token = line.substr(b, std::min(line.find_first_of(" \t", b), line.size()) - b);
        if (!token.starts_with("AAAA"))
            continue;
        if (sb::type_info(type) || detail::token_leads_with_name(token, type))
            return true;
    }
    return false;
}

} // namespace yuzu::shared::cert
