// certificates_scan.hpp -- the pure decisions of the certificates `scan` action (ADR-3010): which files are
// candidates, how a candidate's first bytes are sniffed, the work budget that stands in front of every key
// derivation, and the one parser that reads a candidate by its magic. No OS call, no file, no process: the shells
// (certificates_scan_{linux,macos,win}.cpp) build the plan of likely locations and hand each root to the shared
// file source (certificates_discover.hpp, file_reader) with the rules below.
//
// CANDIDATES (no file is opened unless its name passes `candidate`). Tier 1 is read in full by name: the
// extensions in kTier1Extensions and the names in kTier1Names. Tier 2 is sniffed (the first kSniffBytes) and read in
// full only on a hit: a file with no extension or one of kTier2Extensions. A format that is recognised by name and
// never parsed is reported without a read (`unsupported|format_unsupported`). Every other name is not a candidate and
// is never opened: a private key file and anything unlisted included.
//
// SNIFF. A tier 2 file is a hit when its first bytes hold a PEM marker or one of the keystore magics. A hit is read
// again from offset 0 through the tier 1 path; the sniff bytes are wiped and never reach a parser, so every parse
// rests on the one read whose integrity the file source checks.
//
// KEY-DERIVATION WORK is bounded in total, not only per call (KdfBudget): the driver checks its deadline between two
// reads and then runs the parser synchronously, so a planted file holding many derivations, each within a per-call
// limit, could hold a worker far past the action's deadline.
#pragma once

#include "certificates_discover.hpp"
#include "certificates_keystore_pkcs.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::certificates_scan {

namespace cd = ::yuzu::certificates_discover;
namespace keystore = ::yuzu::certificates_keystore;

// ---- candidates ----

inline constexpr std::array<std::string_view, 16> kTier1Extensions = {
    ".pem", ".crt", ".cer", ".der", ".p7b", ".p7c", ".spc", ".sst",
    ".p12", ".pfx", ".jks", ".jceks", ".keystore", ".truststore", ".bks", ".ks",
};
inline constexpr std::array<std::string_view, 3> kTier1Names = {"cacerts", "jssecacerts", "cert9.db"};
inline constexpr std::array<std::string_view, 12> kTier2Extensions = {
    ".conf", ".cnf", ".cfg", ".config", ".ini", ".yaml", ".yml", ".json", ".xml", ".properties", ".ovpn", ".txt",
};
/// Recognised by name and reported without a read: no reader exists for them (D3).
inline constexpr std::array<std::string_view, 3> kUnsupportedExtensions = {".kdb", ".bcfks", ".uber"};
inline constexpr std::string_view kUnsupportedName = "cert8.db";

/// The extension of `lower` (its last dot and what follows), empty when it has none; a leading dot alone
/// (`.profile`) is not one.
[[nodiscard]] inline std::string_view extension_of(std::string_view lower) noexcept {
    const std::size_t dot = lower.rfind('.');
    return dot == std::string_view::npos || dot == 0 ? std::string_view{} : lower.substr(dot);
}

/// What the root does with a file named `name`: the whole candidate rule, from the name alone.
[[nodiscard]] inline cd::Admit candidate(const std::string& name) {
    std::string lower = name;
    for (char& c : lower)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    const auto in = [](const auto& table, std::string_view v) { return std::ranges::find(table, v) != table.end(); };
    if (in(kTier1Names, lower))
        return cd::Admit::read;
    if (lower == kUnsupportedName)
        return cd::Admit::unsupported;
    const std::string_view ext = extension_of(lower);
    if (in(kTier1Extensions, ext))
        return cd::Admit::read;
    if (in(kUnsupportedExtensions, ext))
        return cd::Admit::unsupported;
    if (ext.empty() || in(kTier2Extensions, ext))
        return cd::Admit::sniff;
    return cd::Admit::skip;
}

// ---- magic ----

inline constexpr std::string_view kPemMarker = "-----BEGIN ";
/// The property that names the format of the file a certificate came from (a key of cert_rows.hpp's kKeyTable).
inline constexpr std::string_view kContainerFormatKey = "container.format";

/// What the first bytes of a file are.
enum class Magic { none, pem, der, jks, jceks, sqlite };

[[nodiscard]] inline Magic sniff_magic(std::string_view b) noexcept {
    const auto starts = [&](std::string_view m) { return b.size() >= m.size() && b.substr(0, m.size()) == m; };
    if (starts("\xFE\xED\xFE\xED"))
        return Magic::jks;
    if (starts("\xCE\xCE\xCE\xCE"))
        return Magic::jceks;
    if (starts(std::string_view("SQLite format 3\0", 16)))
        return Magic::sqlite;
    if (b.size() >= 2 && static_cast<unsigned char>(b[0]) == 0x30 && (static_cast<unsigned char>(b[1]) & 0x80) != 0)
        return Magic::der; // a SEQUENCE with a long-form length: a certificate, a PKCS#7 or a PKCS#12
    return b.find(kPemMarker) != std::string_view::npos ? Magic::pem : Magic::none;
}

/// FileRoot::sniff_hit of the scan roots: a tier 2 file is read in full when its first bytes hold a magic.
[[nodiscard]] inline bool sniff_hit(std::string_view first_bytes) noexcept {
    return sniff_magic(first_bytes) != Magic::none;
}

// ---- the key-derivation work budget ----

/// One derivation at most this many iterations (every real-tool default is 2,000 to 100,000).
inline constexpr std::uint64_t kKdfMaxIterations = 1'000'000;
/// One file's derivations together at most this many iteration units.
inline constexpr std::uint64_t kKdfMaxTotalIterations = 3'000'000;
/// One file at most this many encrypted safes.
inline constexpr std::size_t kKdfMaxEncryptedSafes = 16;

/// Stands in front of EVERY derivation a reader of one file makes (a PKCS#12 MAC check, each decrypt, a BKS
/// integrity key). The reader reads the iteration count from the structure BEFORE the call and asks `admit`; a
/// scheme whose cost cannot be read that way is never run. The first refusal is final: every later `admit` of the
/// same file answers it again, so a reader that goes on after a refusal still derives nothing.
class KdfBudget {
public:
    enum class Verdict { ok, over_bound, stopped };
    enum class Use { check, safe }; ///< `safe` is a decrypt of one encrypted safe and counts against the safe limit

    explicit KdfBudget(std::function<bool()> stop = {}) : stop_(std::move(stop)) {}

    /// The checks, in this order: one derivation over the per-call limit, the file's running total, the
    /// encrypted-safe count, then the action's stop predicate. Only `ok` is charged.
    [[nodiscard]] Verdict admit(std::uint64_t iterations, Use use = Use::check) {
        if (refused_)
            return *refused_;
        if (iterations > kKdfMaxIterations || iterations > kKdfMaxTotalIterations - total_ ||
            (use == Use::safe && safes_ >= kKdfMaxEncryptedSafes))
            return refuse(Verdict::over_bound);
        if (stop_ && stop_())
            return refuse(Verdict::stopped);
        total_ += iterations;
        if (use == Use::safe)
            ++safes_;
        return Verdict::ok;
    }

    /// The refusal that ended this file's derivations, if one did.
    [[nodiscard]] std::optional<Verdict> refused() const noexcept { return refused_; }

private:
    Verdict refuse(Verdict v) {
        refused_ = v;
        return v;
    }

    std::function<bool()> stop_;
    std::uint64_t total_ = 0;
    std::size_t safes_ = 0;
    std::optional<Verdict> refused_;
};

// ---- the parser ----

/// A candidate read in full, by its magic: PEM (certificate blocks, and PKCS#7 blocks), a DER certificate, or a
/// DER PKCS#7. Every other format, and a file that is none of these, is `unsupported|format_unsupported`, never a
/// silent clean answer. The caller wipes `bytes` (cd::parse_and_wipe).
[[nodiscard]] inline cd::ParsedFile parse_scan_file(const std::string& name, std::string& bytes) {
    cd::ParsedFile out;
    const auto unsupported = [&] { cd::detail::push_unique(out.gaps, {"unsupported", "format_unsupported"}); };
    const auto format_of = [](cd::ParsedFile& file, std::string_view format) {
        for (cd::FileObject& o : file.objects)
            o.props.push_back({std::string(kContainerFormatKey), ::yuzu::shared::cert::FieldType::text,
                               std::string(format), format.size(), false});
    };
    switch (sniff_magic(bytes)) {
    case Magic::pem: {
        out = cd::parse_cert_file(name, bytes);
        format_of(out, "pem");
        cd::ParsedFile p7 = keystore::parse_pkcs7_pem(bytes);
        format_of(p7, "pkcs7");
        for (cd::FileObject& o : p7.objects)
            out.objects.push_back(std::move(o));
        for (cd::SourceStatus& g : p7.gaps)
            cd::detail::push_unique(out.gaps, std::move(g));
        return out;
    }
    case Magic::der: {
        out = cd::parse_cert_file(name, bytes);
        if (!out.objects.empty()) {
            format_of(out, "der");
            return out;
        }
        if (auto p7 = keystore::parse_pkcs7_der(bytes)) {
            format_of(*p7, "pkcs7");
            return std::move(*p7);
        }
        unsupported();
        return out;
    }
    case Magic::jks:
    case Magic::jceks:
    case Magic::sqlite:
    case Magic::none: unsupported(); return out;
    }
    unsupported();
    return out;
}

} // namespace yuzu::certificates_scan
