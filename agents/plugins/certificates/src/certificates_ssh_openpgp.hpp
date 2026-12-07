// certificates_ssh_openpgp.hpp -- SSH and OpenPGP in the certificates plugin: the one decode seam that picks the
// decoder of an object by its kind. The decoders themselves are pure and live in agents/shared (cert_x509.hpp,
// cert_ssh.hpp, cert_openpgp.hpp); this header adapts them to the slice driver (certificates_discover.hpp), which
// carries each object's kind from the source that found it to the decode.
//
// PRIVACY AND TOTALITY of what these kinds return are stated where they are decided: the decoders' header banners
// and ADR-3010 D4 and D9 (a key comment, an option value and a known_hosts host name never reach a row; a blob or a
// packet stream the decoder refuses is never an object).
#pragma once

#include "certificates_discover.hpp"

#include <cert_keybox.hpp>
#include <cert_openpgp.hpp>
#include <cert_ssh.hpp>
#include <cert_x509.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::certificates_ssh_openpgp {

namespace sc = ::yuzu::shared::cert;
namespace cd = ::yuzu::certificates_discover;

/// The decode of one object: the decoder of its kind. SHA-1 for an OpenPGP fingerprint is libcrypto's, injected.
[[nodiscard]] inline sc::ObjectRecord decode_object(sc::Kind kind, std::span<const unsigned char> bytes,
                                                    std::optional<std::int64_t> as_of) {
    switch (kind) {
    case sc::Kind::x509:
        return ::yuzu::certificates_x509::decode_x509(bytes, as_of);
    case sc::Kind::ssh_cert:
    case sc::Kind::ssh_key:
        return sc::decode_ssh(bytes);
    case sc::Kind::openpgp:
        return sc::decode_openpgp(bytes, [](std::span<const unsigned char> d) {
            return ::yuzu::certificates_x509::detail::digest_hex(EVP_sha1(), d);
        });
    }
    return {};
}

// ---- reading a key file ----
//
// A file of SSH public keys, an OpenPGP public keyring (binary or armored) or a GnuPG keybox, read in full, as the
// parser of a FileRoot. The file's text is read by the decoders' own grammars (cert_ssh.hpp, cert_openpgp.hpp,
// cert_keybox.hpp); this adapter only maps what they return onto file objects and coverage gaps:
//  - an object is a refused item NEVER: a line or packet the decoder refuses is counted, never delivered, and makes
//    the file `partial` (`unreadable_file` for a malformed one, `format_unsupported` for a key type, key version or
//    algorithm this build does not read);
//  - a tag 5 or 7 packet in any stream of an OpenPGP file, and a secret blob of a keybox, means NO object from the
//    file (`partial` with `format_unsupported`);
//  - an OpenPGP or keybox object is marked `needs_whole_file`: it is delivered only from a read that covered the file
//    to its end (certificates_discover.hpp), so a cut read cannot hide a secret packet beyond the cut;
//  - the line text of an SSH file (comment, option values, host field) never reaches an object: the object's bytes are
//    the decoded blob and its properties are option names, a hashed flag and a host count.
// `by_name`: the file was opened because of its NAME (a dedicated key directory), so a file that holds no key and is
// not blank is `unsupported` with `format_unsupported`; a file reached by a content sniff that finds nothing says
// nothing.

enum class KeyFormat : std::uint8_t { ssh, openpgp, keybox };

inline constexpr std::string_view kContainerFormatKey = "container.format";

namespace detail {

[[nodiscard]] inline std::string ascii_lower(const std::string& name) {
    std::string out = name;
    for (char& c : out)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return out;
}

[[nodiscard]] inline std::span<const unsigned char> bytes_of(const std::string& s) noexcept {
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

[[nodiscard]] inline sc::Prop format_prop(std::string_view format) {
    return sc::Prop{std::string(kContainerFormatKey), sc::FieldType::text, std::string(format), format.size(), false};
}

[[nodiscard]] inline cd::FileObject object_of(const std::string& der, sc::Kind kind, std::optional<std::uint64_t> offset,
                                              std::optional<std::size_t> index, std::string_view format, bool whole_file) {
    cd::FileObject o;
    o.der.assign(der.begin(), der.end());
    o.kind = kind;
    o.offset = offset;
    o.index = index;
    o.props.push_back(format_prop(format));
    o.needs_whole_file = whole_file;
    return o;
}

[[nodiscard]] inline bool has_content(const std::string& bytes) {
    return std::ranges::any_of(bytes, [](char c) { return c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '\0'; });
}

} // namespace detail

/// The line grammar of a file name (lower case), when the name says one: authorized_keys, known_hosts, or a public key
/// file `*.pub`.
[[nodiscard]] inline std::optional<sc::SshGrammar> ssh_grammar_of(const std::string& lower) {
    if (lower == "authorized_keys" || lower == "authorized_keys2" || lower == "administrators_authorized_keys")
        return sc::SshGrammar::authorized_keys;
    if (lower == "known_hosts" || lower == "ssh_known_hosts")
        return sc::SshGrammar::known_hosts;
    if (lower.size() > 4 && lower.ends_with(".pub"))
        return sc::SshGrammar::bare_keys;
    return std::nullopt;
}

[[nodiscard]] inline cd::ParsedFile parse_ssh_file(const std::string& name, const std::string& bytes, bool by_name) {
    cd::ParsedFile out;
    const sc::SshGrammar grammar = ssh_grammar_of(detail::ascii_lower(name)).value_or(sc::SshGrammar::bare_keys);
    const std::string_view format = grammar == sc::SshGrammar::authorized_keys ? "ssh_authorized_keys"
                                    : grammar == sc::SshGrammar::known_hosts   ? "ssh_known_hosts"
                                                                                : "ssh_public_key";
    auto parsed = sc::parse_ssh_text(bytes, grammar, cd::kMaxCertsPerContainer);
    for (auto& o : parsed.objects) {
        cd::FileObject f = detail::object_of(o.blob, o.kind, o.offset, std::nullopt, format, false);
        for (auto& p : o.props)
            f.props.push_back(std::move(p));
        out.objects.push_back(std::move(f));
    }
    if (parsed.refused != 0 || parsed.oversized != 0)
        cd::detail::push_unique(out.gaps, {"partial", "unreadable_file"});
    if (parsed.unknown_type != 0)
        cd::detail::push_unique(out.gaps, {"partial", "format_unsupported"});
    if (parsed.capped)
        cd::detail::push_unique(out.gaps, {"partial", "walk_budget"});
    // a key file named for keys that holds prose: said, not skipped (bare keys are the only grammar with other text)
    if (by_name && out.objects.empty() && out.gaps.empty() && parsed.other_lines != 0)
        out.gaps.push_back({"unsupported", "format_unsupported"});
    return out;
}

/// `scratch` receives the de-armored bytes of the public blocks and is wiped when this function ends.
[[nodiscard]] inline cd::ParsedFile parse_openpgp_file(const std::string& bytes, bool by_name, std::string& scratch) {
    cd::ParsedFile out;
    const cd::WipeOnExit wipe_scratch{scratch};
    const bool binary = sc::openpgp_public_magic(bytes);
    std::vector<std::span<const unsigned char>> streams;
    if (binary) {
        streams.push_back(detail::bytes_of(bytes));
    } else {
        std::vector<sc::ArmorBlock> blocks;
        if (!sc::dearmor_public_blocks(bytes, scratch, blocks))
            cd::detail::push_unique(out.gaps, {"partial", "unreadable_file"}); // a block refused: no object from it
        for (const auto& b : blocks)
            if (!b.refused)
                streams.push_back(detail::bytes_of(scratch).subspan(b.begin, b.length));
    }
    // every stream is framed BEFORE any object is taken from any of them: a secret packet anywhere is no object at all
    std::vector<bool> whole;
    for (const auto s : streams) {
        const auto framing = sc::frame_openpgp_stream(s);
        if (framing.secret_seen) {
            cd::detail::push_unique(out.gaps, {"partial", "format_unsupported"});
            return out;
        }
        whole.push_back(framing.whole);
    }
    std::size_t index = 0;
    for (std::size_t i = 0; i < streams.size(); ++i) {
        if (!whole[i]) {
            cd::detail::push_unique(out.gaps, {"partial", "unreadable_file"});
            continue;
        }
        const auto split = sc::split_openpgp_keyring(streams[i], cd::kMaxCertsPerContainer - std::min(index, cd::kMaxCertsPerContainer));
        for (const auto& c : split.certs)
            out.objects.push_back(detail::object_of(c.bytes, sc::Kind::openpgp,
                                                    binary ? std::optional<std::uint64_t>(c.offset) : std::nullopt, index++,
                                                    "openpgp", true));
        if (split.refused != 0)
            cd::detail::push_unique(out.gaps, {"partial", "unreadable_file"});
        if (split.unsupported != 0)
            cd::detail::push_unique(out.gaps, {"partial", "format_unsupported"});
        if (split.capped)
            cd::detail::push_unique(out.gaps, {"partial", "walk_budget"});
    }
    if (by_name && out.objects.empty() && out.gaps.empty() && detail::has_content(bytes))
        out.gaps.push_back({"unsupported", "format_unsupported"});
    return out;
}

[[nodiscard]] inline cd::ParsedFile parse_keybox_file(const std::string& bytes, bool by_name) {
    cd::ParsedFile out;
    const auto split = sc::split_keybox(detail::bytes_of(bytes), cd::kMaxCertsPerContainer);
    if (split.secret_seen) {
        cd::detail::push_unique(out.gaps, {"partial", "format_unsupported"});
        return out;
    }
    for (const auto& c : split.certs)
        out.objects.push_back(detail::object_of(c.bytes, sc::Kind::openpgp, c.offset, c.blob, "gnupg_keybox", true));
    if (split.refused != 0)
        cd::detail::push_unique(out.gaps, {"partial", "unreadable_file"});
    if (split.unsupported != 0 || split.unsupported_x509 != 0)
        cd::detail::push_unique(out.gaps, {"partial", "format_unsupported"});
    if (split.capped)
        cd::detail::push_unique(out.gaps, {"partial", "walk_budget"});
    if (by_name && out.objects.empty() && out.gaps.empty() && detail::has_content(bytes))
        out.gaps.push_back({"unsupported", "format_unsupported"});
    return out;
}

/// The parser of a key file. The format is the caller's: it is never guessed from the name here.
[[nodiscard]] inline cd::ParsedFile parse_key_file(const std::string& name, std::string& bytes, KeyFormat format, bool by_name) {
    switch (format) {
    case KeyFormat::ssh:
        return parse_ssh_file(name, bytes, by_name);
    case KeyFormat::openpgp: {
        std::string scratch;
        return parse_openpgp_file(bytes, by_name, scratch);
    }
    case KeyFormat::keybox:
        return parse_keybox_file(bytes, by_name);
    }
    return {};
}

// ---- the per-user key directories: names only ----
//
// `~/.ssh` and `~/.gnupg` are read by NAME and by nothing else: only the files below are opened, so a private key file
// (`id_*` with no `.pub`, `private-keys-v1.d`, `secring.gpg`, `random_seed`, `trustdb.gpg`) is never opened and no
// sniff of one is made. Every other name is skipped.

[[nodiscard]] inline cd::Admit ssh_user_dir_admit(const std::string& name) {
    const std::string lower = detail::ascii_lower(name);
    return lower == "authorized_keys" || lower == "authorized_keys2" || lower == "known_hosts" ||
                   (lower.size() > 4 && lower.ends_with(".pub"))
               ? cd::Admit::read
               : cd::Admit::skip;
}

[[nodiscard]] inline cd::Admit gnupg_dir_admit(const std::string& name) {
    return name == "pubring.gpg" || name == "trustedkeys.gpg" || name == "pubring.kbx" || name == "trustedkeys.kbx"
               ? cd::Admit::read
               : cd::Admit::skip;
}

/// The parser of the key directories: the format of a file follows its name (an SSH name, a keybox, else an OpenPGP
/// keyring), and a file opened by name that holds no key and is not blank is `unsupported`.
[[nodiscard]] inline cd::FileParser key_dir_parser() {
    return [](const std::string& name, std::string& bytes) {
        const std::string lower = detail::ascii_lower(name);
        const KeyFormat format = ssh_grammar_of(lower) ? KeyFormat::ssh : lower.ends_with(".kbx") ? KeyFormat::keybox : KeyFormat::openpgp;
        return parse_key_file(name, bytes, format, true);
    };
}

/// The private-key file a public key file sits beside: `X.pub` and `X-cert.pub` name `X`; any other name, none.
[[nodiscard]] inline std::string ssh_key_sibling(const std::string& name) {
    const std::string lower = detail::ascii_lower(name);
    if (lower.ends_with("-cert.pub") && name.size() > 9)
        return name.substr(0, name.size() - 9);
    if (lower.ends_with(".pub") && name.size() > 4)
        return name.substr(0, name.size() - 4);
    return {};
}

} // namespace yuzu::certificates_ssh_openpgp
