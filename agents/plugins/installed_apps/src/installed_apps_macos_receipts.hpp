#pragma once

#if defined(__APPLE__)

/**
 * installed_apps_macos_receipts.hpp — in-process macOS installer-receipt
 * (.plist) reads, REPLACING a `pkgutil --pkg-info <id>` subprocess spawn for
 * the common case (round-3 sync-speed fix, item 4). `pkgutil --pkgs` stays
 * the authoritative receipt-id ENUMERATION (one spawn, unchanged) — this
 * header only replaces the PER-ID lookup that follows it, which is the part
 * that fans out to dozens/hundreds of subprocess spawns on a real Mac.
 *
 * Every failure mode (missing file, undecodable plist, wrong value types,
 * missing keys) returns std::nullopt rather than a partial result — the
 * caller (installed_apps_plugin.cpp) falls back to the EXISTING `pkgutil
 * --pkg-info` spawn unconditionally on a miss, so the two paths are
 * guaranteed byte-identical from the caller's point of view: this is a speed
 * optimisation, never a second source of truth for the wire format.
 *
 * The plist decode itself (CFPropertyListCreateWithData over an in-memory
 * buffer) lives in agents/core/include/yuzu/agent/macos_receipt_plist.hpp.
 */

#include "installed_apps_parsers.hpp" // PkgutilInfo — reused verbatim so a receipt-plist
                                      // read and a pkgutil spawn are indistinguishable to
                                      // the caller.

#include <yuzu/agent/macos_receipt_plist.hpp>

#include <cstdint>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace yuzu::installed_apps::macos_receipts {

namespace detail {

// Whole-file read via plain stdio (no mmap needed — receipt plists are a few
// hundred bytes to a few KB). Returns an empty vector on any I/O failure.
inline std::vector<std::uint8_t> read_whole_file(const std::string& path) {
    // RAII-owned so a `bad_alloc` out of `out.insert` (or any future early return
    // added to this loop) can never unwind past an open `FILE*` (governance Gate 3
    // policy floor: manual fopen/fclose pairing here previously leaked on that path).
    std::unique_ptr<FILE, decltype(&std::fclose)> f(std::fopen(path.c_str(), "rb"),
                                                     &std::fclose);
    std::vector<std::uint8_t> out;
    if (!f)
        return out;
    std::uint8_t buf[8192];
    std::size_t n;
    while ((n = std::fread(buf, 1, sizeof(buf), f.get())) > 0)
        out.insert(out.end(), buf, buf + n);
    return out;
}

} // namespace detail

/// The two directories macOS stores installer receipts in — a package
/// installed by a first-party .pkg lands in the first; one delivered via
/// softwareupdated (e.g. Command Line Tools) lands in the second. Tried in
/// order; the first hit wins.
inline const char* const kReceiptDirs[] = {
    "/var/db/receipts/",
    "/Library/Apple/System/Library/Receipts/",
};

/// Parses an already-in-memory receipt .plist (bytes) into PackageVersion + InstallDate. An adapter
/// over the pure parser in agents/core (yuzu/agent/macos_receipt_plist.hpp), which holds the decode
/// rules and the identifier and install-prefix fields this caller does not use. Returns nullopt on
/// ANY decode failure: undecodable plist, wrong root type, missing/wrong-typed keys.
[[nodiscard]] inline std::optional<yuzu::installed_apps::parsers::PkgutilInfo>
parse_receipt_plist_bytes(const std::vector<std::uint8_t>& bytes) {
    const auto receipt = yuzu::agent::macos_receipt::parse_receipt_plist(bytes);
    if (!receipt)
        return std::nullopt;
    yuzu::installed_apps::parsers::PkgutilInfo info;
    info.version = receipt->version;
    info.install_time = receipt->install_time;
    return info;
}

/// Reads one receipt id's PackageVersion + InstallDate directly from its
/// .plist. `id` MUST already be validated by the caller the way
/// installed_apps_plugin.cpp already does before any pkgutil call (rejecting
/// an option-like id starting with '-') — this function additionally refuses
/// any id containing '/' or ".." so a corrupt `pkgutil --pkgs` listing can
/// never escape the two fixed receipt directories via a crafted id.
[[nodiscard]] inline std::optional<yuzu::installed_apps::parsers::PkgutilInfo>
read_receipt_plist(const std::string& id) {
    if (id.empty() || id.find('/') != std::string::npos || id.find("..") != std::string::npos)
        return std::nullopt;

    for (const char* dir : kReceiptDirs) {
        auto info = parse_receipt_plist_bytes(detail::read_whole_file(dir + id + ".plist"));
        if (info)
            return info;
    }
    return std::nullopt;
}

} // namespace yuzu::installed_apps::macos_receipts

#endif // __APPLE__
