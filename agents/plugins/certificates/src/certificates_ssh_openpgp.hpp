// certificates_ssh_openpgp.hpp -- SSH and OpenPGP in the certificates plugin: the one decode seam that picks the decoder
// of an object by its kind; the parsers that read one key file (SSH key lines, an OpenPGP keyring, a GnuPG keybox) into
// file objects and coverage gaps; the admit rules of the key directories; and the tables and source builders of
// discover's machine key directories. The decoders themselves are pure and live in agents/shared (cert_x509.hpp,
// cert_ssh.hpp over cert_ssh_blob.hpp, cert_openpgp.hpp, cert_keybox.hpp, cert_jwk.hpp for a JSON Web Key, and the
// relatives of the certificate: cert_revocation.hpp, cert_request.hpp, cert_cvc.hpp, cert_signed_relatives.hpp); this
// header adapts them to the slice driver
// (certificates_discover.hpp), which carries each object's kind from the source that found it to the decode.
//
// PRIVACY AND TOTALITY of what these kinds return are stated where they are decided: the decoders' header banners
// and ADR-3010 D4 and D9 (a key comment, an option value and a known_hosts host name never reach a row; a blob or a
// packet stream the decoder refuses is never an object).
#pragma once

#include "certificates_discover.hpp"

#include <cert_cvc.hpp>
#include <cert_jwk.hpp>
#include <cert_keybox.hpp>
#include <cert_openpgp.hpp>
#include <cert_request.hpp>
#include <cert_revocation.hpp>
#include <cert_signed_relatives.hpp>
#include <cert_ssh.hpp>
#include <cert_x509.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::certificates_ssh_openpgp {

namespace sc = ::yuzu::shared::cert;
namespace cd = ::yuzu::certificates_discover;

/// The decode of one object: the decoder of its kind. SHA-1 for an OpenPGP fingerprint is libcrypto's, injected. The
/// decoders of the relative kinds leave `kind` to the caller: it is stamped here, the one place a kind picks a decoder.
/// The two signed kinds read their SignedData under `budget`, the caller's: the slice driver's for one delivered object,
/// the file's for a sniff of its bytes. No decoder builds a budget.
[[nodiscard]] inline sc::ObjectRecord decode_object(sc::Kind kind, std::span<const unsigned char> bytes,
                                                    std::optional<std::int64_t> as_of, sc::Budget& budget) {
    const auto stamped = [kind](sc::ObjectRecord rec) {
        rec.kind = kind;
        return rec;
    };
    switch (kind) {
    case sc::Kind::x509:
        return ::yuzu::cert_x509::decode_x509(bytes, as_of);
    case sc::Kind::ssh_cert:
    case sc::Kind::ssh_key:
        return sc::decode_ssh(bytes);
    case sc::Kind::openpgp:
        return sc::decode_openpgp(bytes, [](std::span<const unsigned char> d) {
            return ::yuzu::cert_x509::digest_hex(EVP_sha1(), d);
        });
    case sc::Kind::crl:
        return stamped(sc::decode_crl(bytes));
    case sc::Kind::ctl:
        return stamped(sc::decode_ctl(bytes, budget));
    case sc::Kind::csr:
        return stamped(sc::decode_csr(bytes));
    case sc::Kind::attr_cert:
        return stamped(sc::decode_attr_cert(bytes));
    case sc::Kind::ocsp_response:
        return stamped(sc::decode_ocsp_response(bytes));
    case sc::Kind::timestamp_token:
        return stamped(sc::decode_timestamp_token(bytes, budget));
    case sc::Kind::cvc:
        return stamped(sc::decode_cvc(bytes));
    case sc::Kind::jwk: {
        sc::ObjectRecord rec = sc::jwk::decode_jwk(bytes); // leaves the kind to the caller
        rec.kind = sc::Kind::jwk;
        return rec;
    }
    }
    return {};
}

// ---- reading a key file ----
//
// A file of SSH public keys, an OpenPGP public keyring (binary or armored) or a GnuPG keybox, read in full, as the
// parser of a FileRoot. The file's text is read by the decoders' own grammars (cert_ssh.hpp, cert_openpgp.hpp,
// cert_keybox.hpp); this adapter only maps what they return onto file objects and coverage gaps:
//  - an object is a refused item NEVER: a line or packet the decoder refuses is counted, never delivered, and makes
//    the file `partial` (`unreadable_file` for a malformed one, `format_unsupported` for a key type this build does
//    not read). An OpenPGP certificate of a version or algorithm the decoder does not read is not refused: it is
//    delivered with decode `unsupported`, and it is no gap;
//  - a tag 5 or 7 packet in any stream of an OpenPGP file, and a secret blob of a keybox, means NO object from the
//    file (`partial` with `format_unsupported`);
//  - an OpenPGP or keybox object is marked `needs_whole_file`: it is delivered only from a read that covered the file
//    to its end (certificates_discover.hpp), so a cut read cannot hide a secret packet beyond the cut;
//  - the line text of an SSH file (comment, option values, host field) never reaches an object: the object's bytes are
//    the decoded blob and its properties are option names, a hashed flag and a host count.
// `by_name`: the file was opened because of its NAME (a dedicated key directory), so an SSH or OpenPGP file that holds no
// key and is not blank is `unsupported` with `format_unsupported`; a file reached by a content sniff that finds nothing
// says nothing. A keybox is read by its header: one that frames whole and holds no key blob (the file GnuPG writes on its
// first use) is a complete read with nothing in it, and says nothing either way.

enum class KeyFormat : std::uint8_t { ssh, openpgp, keybox };

inline constexpr std::string_view kContainerFormatKey = "container.format";

namespace detail {

[[nodiscard]] inline std::span<const unsigned char> bytes_of(std::string_view s) noexcept {
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}

[[nodiscard]] inline sc::Prop format_prop(std::string_view format) {
    return sc::Prop{std::string(kContainerFormatKey), sc::FieldType::text, std::string(format), format.size(), false};
}

[[nodiscard]] inline cd::FileObject object_of(std::string_view der, sc::Kind kind, std::optional<std::uint64_t> offset,
                                              std::optional<std::size_t> index, std::string_view format, bool whole_file) {
    cd::FileObject o;
    cd::assign_der(o, der);
    o.kind = kind;
    o.offset = offset;
    o.index = index;
    o.props.push_back(format_prop(format));
    o.needs_whole_file = whole_file;
    return o;
}

[[nodiscard]] inline bool has_content(std::string_view bytes) {
    return std::ranges::any_of(bytes, [](char c) { return c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '\0'; });
}

/// What a split of a key text, a keyring or a keybox leaves in the file's gaps, in one mapping: a key or block the
/// format refuses (or whose size is out of bound) is `unreadable_file`; a block that is no certificate this build reads
/// (an X.509 blob, a lead that is not a public key, a packet of another kind) is `format_unsupported`; a cap is the
/// budget's reason, or `walk_budget` when the cap is not the budget's (a keybox's blob cap).
inline void note_split(cd::ParsedFile& out, bool refused, bool unsupported, bool capped, const sc::Budget& budget) {
    if (refused)
        cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "unreadable_file"});
    if (unsupported)
        cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"});
    if (capped)
        cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, budget.stopped() == sc::BudgetStop::none
                                                                           ? cd::Reason{"walk_budget"}
                                                                           : cd::reason_of(budget.stopped())});
}

/// A file opened by NAME that gave no object and no gap yet has text a key file does not hold: said as
/// `format_unsupported`, never skipped.
inline void note_unread_text(cd::ParsedFile& out, bool by_name, bool has_text) {
    if (by_name && has_text && out.objects.empty() && out.gaps.empty())
        out.gaps.push_back({cd::CoverageState::partial, "format_unsupported"});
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

[[nodiscard]] inline cd::ParsedFile parse_ssh_file(const std::string& name, std::string_view bytes, bool by_name,
                                                   sc::Budget& budget) {
    cd::ParsedFile out;
    const sc::SshGrammar grammar = ssh_grammar_of(sc::ascii_lower(name)).value_or(sc::SshGrammar::bare_keys);
    const std::string_view format = grammar == sc::SshGrammar::authorized_keys ? "ssh_authorized_keys"
                                    : grammar == sc::SshGrammar::known_hosts   ? "ssh_known_hosts"
                                                                                : "ssh_public_key";
    auto parsed = sc::parse_ssh_text(bytes, grammar, budget);
    for (auto& o : parsed.objects) {
        cd::FileObject f = detail::object_of(o.blob.view(), o.kind, o.offset, std::nullopt, format, false);
        for (auto& p : o.props)
            f.props.push_back(std::move(p));
        out.objects.push_back(std::move(f));
    }
    // a cap keeps the lines read: a text of public keys has no secret to check for
    detail::note_split(out, parsed.refused != 0 || parsed.oversized != 0, parsed.unknown_type != 0, parsed.capped, budget);
    // a key file named for keys that holds prose: said, not skipped (bare keys are the only grammar with other text)
    detail::note_unread_text(out, by_name, parsed.other_lines != 0);
    return out;
}

/// `scratch` receives the de-armored bytes of the public blocks, in a wiping buffer. A budget that ends the de-armor
/// or the framing of any stream leaves the secret check unfinished: no object is delivered from the file and the gap
/// is the budget's reason, never `unreadable_file` (ADR-3010 D4).
[[nodiscard]] inline cd::ParsedFile parse_openpgp_file(std::string_view bytes, bool by_name, yuzu::shared::SecretBytes& scratch,
                                                       sc::Budget& budget) {
    cd::ParsedFile out;
    const auto cut = [&] { cd::detail::push_unique(out.gaps, cd::budget_gap(budget)); };
    const bool binary = sc::openpgp_public_magic(bytes);
    std::vector<std::span<const unsigned char>> streams;
    if (binary) {
        streams.push_back(detail::bytes_of(bytes));
    } else {
        std::vector<sc::ArmorBlock> blocks;
        if (!sc::dearmor_public_blocks(bytes, scratch, blocks, budget)) {
            if (budget.stopped() != sc::BudgetStop::none) {
                cut();
                return out;
            }
            cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "unreadable_file"}); // a block refused: no object from it
        }
        for (const auto& b : blocks)
            if (!b.refused)
                streams.push_back(detail::bytes_of(scratch.view()).subspan(b.begin, b.length));
    }
    // every stream is framed BEFORE any object is taken from any of them: a secret packet anywhere is no object at all
    std::vector<bool> whole;
    for (const auto s : streams) {
        const auto framing = sc::frame_openpgp_stream(s, budget);
        if (framing.secret_seen) {
            cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"});
            return out;
        }
        if (framing.stopped) {
            cut();
            return out;
        }
        whole.push_back(framing.whole);
    }
    std::size_t index = 0;
    for (std::size_t i = 0; i < streams.size(); ++i) {
        if (!whole[i]) {
            cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "unreadable_file"});
            continue;
        }
        const auto split = sc::split_openpgp_keyring(streams[i], budget);
        for (const auto& c : split.certs)
            out.objects.push_back(detail::object_of(c.bytes.view(), sc::Kind::openpgp,
                                                    binary ? std::optional<std::uint64_t>(c.offset) : std::nullopt, index++,
                                                    "openpgp", true));
        detail::note_split(out, split.refused != 0, split.unsupported != 0, split.capped, budget);
        if (split.capped)
            break; // the budget is spent: no further stream is split
    }
    detail::note_unread_text(out, by_name, detail::has_content(bytes));
    return out;
}

[[nodiscard]] inline cd::ParsedFile parse_keybox_file(std::string_view bytes, sc::Budget& budget) {
    cd::ParsedFile out;
    const auto split = sc::split_keybox(detail::bytes_of(bytes), budget);
    if (split.secret_seen) {
        cd::detail::push_unique(out.gaps, {cd::CoverageState::partial, "format_unsupported"});
        return out;
    }
    for (const auto& c : split.certs)
        out.objects.push_back(detail::object_of(c.bytes.view(), sc::Kind::openpgp, c.offset, c.blob, "gnupg_keybox", true));
    detail::note_split(out, split.refused != 0, split.unsupported != 0, split.capped, budget); // blobs past the blob cap are the only cap that is not the budget's
    return out;
}

/// The parser of a key file. The format is the caller's: it is never guessed from the name here.
[[nodiscard]] inline cd::ParsedFile parse_key_file(const std::string& name, std::string_view bytes, KeyFormat format, bool by_name,
                                                   sc::Budget& budget) {
    switch (format) {
    case KeyFormat::ssh:
        return parse_ssh_file(name, bytes, by_name, budget);
    case KeyFormat::openpgp: {
        yuzu::shared::SecretBytes scratch;
        return parse_openpgp_file(bytes, by_name, scratch, budget);
    }
    case KeyFormat::keybox:
        return parse_keybox_file(bytes, budget);
    }
    return {};
}

// ---- the per-user key directories: names only ----
//
// `~/.ssh` and `~/.gnupg` are read by NAME and by nothing else: only the files below are opened, so a private key file
// (`id_*` with no `.pub`, `private-keys-v1.d`, `secring.gpg`, `random_seed`, `trustdb.gpg`) is never opened by name and no
// sniff of one is made. Every other name is skipped.

[[nodiscard]] inline cd::Admit ssh_user_dir_admit(const std::string& name) {
    const std::string lower = sc::ascii_lower(name);
    return lower == "authorized_keys" || lower == "authorized_keys2" || lower == "known_hosts" ||
                   (lower.size() > 4 && lower.ends_with(".pub"))
               ? cd::Admit::read
               : cd::Admit::skip;
}

[[nodiscard]] inline cd::Admit gnupg_dir_admit(const std::string& name) {
    const std::string lower = sc::ascii_lower(name);
    return lower == "pubring.gpg" || lower == "trustedkeys.gpg" || lower == "pubring.kbx" || lower == "trustedkeys.kbx"
               ? cd::Admit::read
               : cd::Admit::skip;
}

/// The parser of the key directories: the format of a file follows its name (an SSH name, a keybox, else an OpenPGP
/// keyring), and a file opened by name that holds no key and is not blank is `unsupported`, except a keybox that frames
/// whole with no key blob (the file GnuPG writes on its first use), which says nothing.
[[nodiscard]] inline cd::FileParser key_dir_parser() {
    return [](const std::string& name, std::string_view bytes, ::yuzu::shared::cert::Budget& budget) {
        const std::string lower = sc::ascii_lower(name);
        const KeyFormat format = ssh_grammar_of(lower) ? KeyFormat::ssh : lower.ends_with(".kbx") ? KeyFormat::keybox : KeyFormat::openpgp;
        return parse_key_file(name, bytes, format, true, budget);
    };
}

/// The private-key file a public key file sits beside: `X.pub` and `X-cert.pub` name `X`; any other name, none.
[[nodiscard]] inline std::string ssh_key_sibling(const std::string& name) {
    const std::string lower = sc::ascii_lower(name);
    if (lower.ends_with("-cert.pub") && name.size() > 9)
        return name.substr(0, name.size() - 9);
    if (lower.ends_with(".pub") && name.size() > 4)
        return name.substr(0, name.size() - 4);
    return {};
}

// ---- discover: the machine's SSH directory and the system OpenPGP keyrings ----
//
// Machine scope only (a per-user file is `scan`'s, behind the owner and link rule above). Plain data, so every OS's
// table is checked on every OS: the Windows root is `<ProgramData>/ssh`, resolved by the shell. `/etc/apt` at depth 1
// also reaches `/etc/apt/keyrings` and `/etc/apt/trusted.gpg.d`, which is why neither is a root of its own. macOS has no
// system OpenPGP location and no keyring source; neither has Windows.

inline constexpr std::string_view kLinuxSshRoot = "/etc/ssh";
inline constexpr std::string_view kMacosSshRoot = "/private/etc/ssh"; // `/etc` is a link, and a link root is refused
inline constexpr std::array<std::string_view, 3> kLinuxKeyringRoots = {"/etc/apt", "/usr/share/keyrings", "/etc/pki/rpm-gpg"};
inline constexpr std::size_t kKeyDirDepth = 1;

/// The machine's SSH directory: the system known_hosts and the host PUBLIC keys. A host private key (`ssh_host_*_key`),
/// authorized_keys and sshd_config are skipped and never opened.
[[nodiscard]] inline cd::Admit ssh_machine_dir_admit(const std::string& name) {
    const std::string lower = sc::ascii_lower(name);
    return lower == "ssh_known_hosts" || (lower.size() > 4 && lower.ends_with(".pub")) ? cd::Admit::read : cd::Admit::skip;
}

/// A system keyring directory: the keyring extensions, the distribution key files (`RPM-GPG-KEY-*`) and a GnuPG keybox.
/// `secring.gpg` and every other name are skipped.
[[nodiscard]] inline cd::Admit keyring_dir_admit(const std::string& name) {
    const std::string lower = sc::ascii_lower(name);
    if (lower == "secring.gpg")
        return cd::Admit::skip;
    if (lower.ends_with(".gpg") || lower.ends_with(".pgp") || lower.ends_with(".asc") || lower.ends_with(".kbx") ||
        lower.starts_with("rpm-gpg-key"))
        return cd::Admit::read;
    return cd::Admit::skip;
}

/// The source of one machine key directory: a walk over the shared file source, read by name, with no owner rule (a
/// machine root) and the presence answer for an SSH directory's `.pub` files. A key file that is a link or a special file
/// is a `link_not_followed` gap, unless a root of its kind that also reads with the key directory parser (cd::Reader::keys)
/// in `read_roots` (the reading roots of the plan) reads the file its text names. The source adds its own root to
/// `read_roots`, so a root that walks is always on the list its links are judged by.
[[nodiscard]] inline cd::Source key_dir_source(std::string id, std::string kind, std::string root, std::size_t depth,
                                               std::function<cd::Admit(const std::string&)> admit, bool ssh,
                                               const cd::FileLeg& leg,
                                               std::shared_ptr<std::vector<cd::ReadRoot>> read_roots = nullptr) {
    cd::FileRoot fr;
    fr.id = id;
    fr.kind = kind;
    fr.root = root;
    fr.store_id = root;
    fr.parse = key_dir_parser();
    fr.depth = depth;
    fr.admit = std::move(admit);
    fr.verify_multi_chunk = true;
    fr.judge_key_names = true;
    fr.reader = cd::Reader::keys;
    if (ssh)
        fr.key_sibling = ssh_key_sibling;
    if (read_roots) {
        read_roots->push_back(cd::read_root_of(fr));
        fr.read_roots = std::move(read_roots);
    }
    cd::Source s;
    s.id = std::move(id);
    s.kind = std::move(kind);
    s.read = cd::file_reader(std::move(fr), leg);
    return s;
}

/// The source of one machine key directory when the shell may have no leg to read it with. A mount table that could not
/// be read (Linux, macOS) or a ProgramData lookup that failed (Windows) leaves none, and the source then keeps its id and
/// kind, answers `inaccessible` with `read_failed` and reads nothing: never "no such directory" (ADR-3010 D5). This is
/// the one place that decision is made; the three discover shells build every SSH and keyring source through it.
[[nodiscard]] inline cd::Source key_source(std::string id, std::string kind, std::string root, std::size_t depth,
                                           std::function<cd::Admit(const std::string&)> admit, bool ssh,
                                           const std::optional<cd::FileLeg>& leg,
                                           std::shared_ptr<std::vector<cd::ReadRoot>> read_roots = nullptr) {
    if (leg)
        return key_dir_source(std::move(id), std::move(kind), std::move(root), depth, std::move(admit), ssh, *leg,
                              std::move(read_roots));
    return cd::failed_source(std::move(id), std::move(kind));
}

} // namespace yuzu::certificates_ssh_openpgp
