#pragma once

// remote_access_audit_keys_parsers.hpp -- pure parsers and row formatters for the
// authorized_keys half of the remote_access_audit plugin: which public keys let someone log
// in to an account. Header-only and portable; no file I/O, no subprocess, no OS header.
//
// parse_authorized_keys (file -> key rows), parse_key_options (auth-options.c rules),
// decode_key_blob (complete bounded decode, sshkey.c; returns the PLAIN public blob),
// fingerprint_sha256 (byte-identical to `ssh-keygen -lf`; a certificate fingerprints the key
// it carries), expand_authorized_keys_file (one AuthorizedKeysFile token -> which file to open).
//
// FINGERPRINTS AND OPTION NAMES ONLY. A key comment, an option VALUE (command=, from=, ...)
// and a key-file path are NEVER emitted; option values are dequoted only to find where they end.
// The row is a SYNTACTIC inventory: option VALUES are not validated and an ECDSA point is
// checked for length and 0x04 prefix, not curve membership (README caveat).
//
// Every parser charges the caller's RowByteBudget BEFORE materialising a row and stops at the
// first refusal, so allocation is bounded by the budget plus the input.

#include "remote_access_audit_config_parsers.hpp"

#include <base64.hpp>
#include <cert_ssh_blob.hpp>
#include <sha256.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::remote_access_audit {

// ---------------------------------------------------------------------------
// The key blob decoder, the options grammar and the key-line reader are agents/shared/cert_ssh_blob.hpp, shared with the
// certificates plugin; this header re-exports every name.
// ---------------------------------------------------------------------------

using yuzu::shared::ssh_blob::kMaxKeyLine;
using yuzu::shared::ssh_blob::Family;
using yuzu::shared::ssh_blob::TypeInfo;
using yuzu::shared::ssh_blob::type_info;
using yuzu::shared::ssh_blob::plain_type_name;
using yuzu::shared::ssh_blob::KeyFacts;
using yuzu::shared::ssh_blob::decode_key_blob;
using yuzu::shared::ssh_blob::fingerprint_sha256;
using yuzu::shared::ssh_blob::advance_past_options;
using yuzu::shared::ssh_blob::KeyOptions;
using yuzu::shared::ssh_blob::parse_key_options;
using yuzu::shared::ssh_blob::ReadKey;
using yuzu::shared::ssh_blob::ReadKeyResult;
using yuzu::shared::ssh_blob::try_read_key;

namespace detail {
using yuzu::shared::ssh_blob::detail::Reader;
using yuzu::shared::ssh_blob::detail::put_string;
using yuzu::shared::ssh_blob::detail::read_bignum;
using yuzu::shared::ssh_blob::detail::put_mpint;
using yuzu::shared::ssh_blob::detail::bit_length;
using yuzu::shared::ssh_blob::detail::decode_blob;
using yuzu::shared::ssh_blob::detail::read_certificate_body;
using yuzu::shared::ssh_blob::detail::starts_with_ci;
using yuzu::shared::ssh_blob::detail::skip_dequoted;
using yuzu::shared::ssh_blob::detail::is_key_type_name;
} // namespace detail


struct KeysParse {
    std::vector<std::string> rows;
    std::size_t keys = 0;
    std::size_t malformed = 0;
    std::size_t oversized = 0;
    bool truncated = false;       ///< the row budget refused a row
    bool unknown_type = false;    ///< an unknown-type line was refused (counted in malformed)
    bool field_oversized = false;
    bool nul_truncated = false;   ///< a line held a NUL byte and was read only up to it, as sshd reads it
};

[[nodiscard]] inline std::string key_row(std::string_view account, std::string_view kind,
                                         std::string_view type, std::string_view fingerprint,
                                         std::string_view bits, std::string_view flags,
                                         std::string_view options, bool& oversized) {
    return pipe_row("key", {account, kind, type, fingerprint, bits, flags, options}, oversized);
}

[[nodiscard]] inline std::string file_row(std::string_view account, std::string_view kind, SourceState state,
                                          std::optional<std::size_t> keys,
                                          std::optional<std::size_t> malformed,
                                          std::optional<std::size_t> oversized, bool& field_oversized) {
    const auto num = [](std::optional<std::size_t> n) { return n ? std::to_string(*n) : std::string{"-"}; };
    return pipe_row("file", {account, kind, state_token(state), num(keys), num(malformed), num(oversized)},
                    field_oversized);
}

/// Parses one authorized_keys file's text into `out.rows` (one `key|...` row per accepted line,
/// in file order, duplicates kept). Blank and `#` lines are uncounted; a line over kMaxKeyLine
/// is counted oversized, one this decoder refuses is counted malformed. Each row is charged
/// before it is retained; stops at the first refusal (`out.truncated`). A line is cut at its
/// first NUL (`out.nul_truncated`): sshd treats it as a C string, so a key before the NUL is
/// still trusted.
inline void parse_authorized_keys(std::string_view text, std::string_view account, std::string_view kind,
                                  yuzu::shared::RowByteBudget& budget, KeysParse& out) {
    std::size_t at = 0;
    while (at < text.size()) {
        const auto nl = text.find('\n', at);
        std::string_view line = nl == std::string_view::npos ? text.substr(at) : text.substr(at, nl - at);
        at = nl == std::string_view::npos ? text.size() : nl + 1;
        if (const auto nul = line.find('\0'); nul != std::string_view::npos) {
            line = line.substr(0, nul);
            out.nul_truncated = true;
        }

        std::size_t pos = 0;
        while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t'))
            ++pos;
        if (pos >= line.size() || line[pos] == '#')
            continue;
        if (line.size() > kMaxKeyLine) {
            ++out.oversized;
            continue;
        }

        auto first = try_read_key(line, pos);
        std::optional<ReadKey> key = std::move(first.key);
        KeyOptions opts;
        if (!key) {
            const std::size_t start = pos;
            if (!advance_past_options(line, pos)) {
                ++out.malformed;
                out.unknown_type = out.unknown_type || first.unknown_refused;
                continue;
            }
            const auto parsed = parse_key_options(line.substr(start, pos - start));
            while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t'))
                ++pos;
            auto second = try_read_key(line, pos);
            key = std::move(second.key);
            if (!key || !parsed) {
                ++out.malformed;
                // Options that parsed were not a key type, so only the key behind them can be an
                // unknown one; a leading token that did not parse as options may itself be.
                out.unknown_type = out.unknown_type || second.unknown_refused ||
                                   (!parsed && first.unknown_refused);
                continue;
            }
            opts = *parsed;
        }

        std::string options_field;
        for (const auto& n : opts.names) {
            if (!options_field.empty())
                options_field += ',';
            options_field += n;
        }
        std::string flags;
        const auto flag = [&](bool on, std::string_view name) {
            if (!on)
                return;
            if (!flags.empty())
                flags += ',';
            flags += name;
        };
        flag(opts.cert_authority, "cert_authority");
        flag(key->facts.info.cert, "certificate");
        flag(opts.has_command, "has_command");
        flag(opts.has_from, "has_from");
        flag(opts.has_principals, "has_principals");

        // Charge the row as it goes on the wire (escaped and cut), never an estimate of its
        // parts: a pipe in the account doubles on the wire. A refusal stops the whole parse
        // and leaves every counter and flag as the last admitted row left it.
        bool row_oversized = false;
        const std::string bits = std::to_string(key->facts.bits);
        std::string row = key_row(account, kind, key->type_token,
                                  fingerprint_sha256(key->facts.plain_blob), bits, flags,
                                  options_field, row_oversized);
        if (!budget.charge(row.size() + kRowOverhead)) {
            out.truncated = true;
            return;
        }
        out.field_oversized = out.field_oversized || row_oversized;
        out.rows.push_back(std::move(row));
        ++out.keys;
    }
}

// ---------------------------------------------------------------------------
// AuthorizedKeysFile resolution
// ---------------------------------------------------------------------------

/// Which file one AuthorizedKeysFile token names, resolved against one account's home.
struct KeyFileSpec {
    enum class Where { home_relative, absolute };
    Where where = Where::home_relative;
    std::vector<std::string> components; ///< home_relative: single path components under the home
    std::string path;                    ///< absolute: the whole path
    std::string kind;                    ///< authorized_keys | authorized_keys2 | custom
};

/// Expands `%%` and `%h` ONLY. `%u`, `%U` and every other `%X`, a trailing `%`, and a `~`
/// form need the account's login name or uid, which a home found by directory walk does not
/// authoritatively have: they are unsupported (nullopt), never guessed. A `..` component is
/// unsupported too. A relative result is joined under the home, as sshd does; an absolute
/// result is first normalised lexically (empty and `.` components and a trailing `/` dropped;
/// an absolute path with no component left is unsupported), then, when inside the home,
/// reduced to home-relative components so it is read through the home's directory descriptor.
/// An absolute result outside the home is stored in that normalised form, the one spelling the
/// network-mount prefix compare and the open both use.
inline std::optional<KeyFileSpec> expand_authorized_keys_file(std::string_view entry, std::string_view home) {
    KeyFileSpec out;
    out.kind = entry == ".ssh/authorized_keys" ? "authorized_keys"
               : entry == ".ssh/authorized_keys2" ? "authorized_keys2"
                                                   : "custom";
    if (entry.empty() || entry[0] == '~' || entry.find('\0') != std::string_view::npos)
        return std::nullopt;
    std::string path;
    for (std::size_t i = 0; i < entry.size(); ++i) {
        if (entry[i] != '%') {
            path += entry[i];
            continue;
        }
        if (i + 1 >= entry.size())
            return std::nullopt;
        const char c = entry[++i];
        if (c == '%')
            path += '%';
        else if (c == 'h')
            path += home;
        else
            return std::nullopt;
    }
    // The components of `p` with empty and `.` parts dropped; nullopt on `..`.
    const auto split = [](std::string_view p) -> std::optional<std::vector<std::string>> {
        std::vector<std::string> parts;
        std::size_t i = 0;
        while (i <= p.size()) {
            const auto slash = p.find('/', i);
            const auto part = p.substr(i, slash == std::string_view::npos ? std::string_view::npos : slash - i);
            if (part == "..")
                return std::nullopt;
            if (!part.empty() && part != ".")
                parts.emplace_back(part);
            if (slash == std::string_view::npos)
                break;
            i = slash + 1;
        }
        return parts;
    };
    auto parts = split(path);
    if (!parts)
        return std::nullopt;
    if (!path.empty() && path[0] == '/') {
        if (parts->empty())
            return std::nullopt;
        // Lexically normalised BEFORE classification (never realpath: it would touch a dead
        // mount), so the home-prefix test, the network-mount prefix compare and the open all see
        // the one spelling: `//`, `/./` and a trailing `/` cannot slip past a byte compare.
        std::string norm;
        for (const auto& c : *parts) {
            norm += '/';
            norm += c;
        }
        const std::string prefix = std::string(home) + "/";
        if (home.empty() || norm.compare(0, prefix.size(), prefix) != 0) {
            out.where = KeyFileSpec::Where::absolute;
            out.path = std::move(norm);
            return out;
        }
        // norm was rebuilt from an already-validated split, so this re-split cannot fail.
        parts = split(std::string_view{norm}.substr(prefix.size()));
    }
    if (parts->empty())
        return std::nullopt;
    out.components = std::move(*parts);
    return out;
}

} // namespace yuzu::remote_access_audit
