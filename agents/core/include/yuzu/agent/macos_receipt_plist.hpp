#pragma once

#if defined(__APPLE__)

/**
 * macos_receipt_plist.hpp -- the pure parse of one macOS installer receipt (.plist bytes).
 *
 * Moved from agents/plugins/installed_apps/src/installed_apps_macos_receipts.hpp so a second plugin
 * can read a receipt without depending on installed_apps; that header keeps the receipt directories
 * and the file read and maps ReceiptInfo back to its PkgutilInfo. Pure over its input: no file I/O,
 * so a unit test feeds it a real captured receipt. It lives in agent-core, not agents/shared,
 * because it uses ScopedCFRef and CoreFoundation (agents/shared holds zero-dependency header-only
 * leaves only, docs/cpp-conventions.md). Returns nullopt on ANY decode failure
 * (undecodable plist, wrong root type, missing or wrong-typed required key), never a partial result.
 *
 * Required keys: PackageVersion (string, at most 511 bytes: a longer one is a miss, never truncated)
 * and InstallDate (date). Optional keys: PackageIdentifier and InstallPrefixPath (strings), kept only
 * when they fit 1,024 bytes and otherwise left empty, so a hostile receipt cannot make a row larger.
 *
 * CFPropertyListCreateWithData usage mirrors autoruns_macos.cpp's parse_plist_root; see its comment
 * for the ScopedCFRef contract this relies on.
 */

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <CoreFoundation/CoreFoundation.h>

#include <yuzu/agent/scoped_cfref.hpp>

namespace yuzu::agent::macos_receipt {

struct ReceiptInfo {
    std::string identifier;     ///< PackageIdentifier, or empty
    std::string version;        ///< PackageVersion
    std::string install_time;   ///< InstallDate as whole UNIX-epoch seconds (pkgutil's `install-time`)
    std::string install_prefix; ///< InstallPrefixPath, or empty
};

namespace detail {

// CFAbsoluteTime (seconds since 2001-01-01 UTC) -> pkgutil's own "install-time" string shape (whole
// UNIX-epoch seconds, no fractional part). TRUNCATES rather than rounds: verified against a real
// fixture, /Library/Apple/System/Library/Receipts/com.apple.pkg.CLTools_Executables.plist's
// InstallDate carries a sub-second fraction that `pkgutil --pkg-info` reports as install-time
// 1787153822, while llround() of that value gives 1787153823. `static_cast<long long>` truncates toward
// ZERO, not toward -infinity; the two diverge only for a pre-1970 value no real receipt can carry.
inline std::string cfdate_to_unix_epoch_string(CFDateRef date) {
    const CFAbsoluteTime abs_time = CFDateGetAbsoluteTime(date);
    const double unix_secs = abs_time + kCFAbsoluteTimeIntervalSince1970;
    return std::to_string(static_cast<long long>(unix_secs));
}

// An optional string value: empty when absent, of another type, or longer than `max_bytes`. A value that
// holds a NUL is kept up to the NUL, not refused (the buffer is cut to the C string's length). Receipts
// are written by the system installer under a root-owned directory and a NUL in an identifier or prefix
// is not a shape it produces; refusing one would need a different CoreFoundation call.
inline std::string optional_string(CFDictionaryRef dict, CFStringRef key, std::size_t max_bytes) {
    const auto v = static_cast<CFStringRef>(CFDictionaryGetValue(dict, key)); // Get Rule: borrowed
    if (!v || CFGetTypeID(v) != CFStringGetTypeID())
        return {};
    std::string buf(max_bytes + 1, '\0');
    if (!CFStringGetCString(v, buf.data(), static_cast<CFIndex>(buf.size()), kCFStringEncodingUTF8))
        return {};
    buf.resize(std::char_traits<char>::length(buf.c_str()));
    return buf;
}

} // namespace detail

[[nodiscard]] inline std::optional<ReceiptInfo> parse_receipt_plist(const std::vector<std::uint8_t>& bytes) {
    if (bytes.empty())
        return std::nullopt;

    ScopedCFRef<CFDataRef> data(
        CFDataCreate(kCFAllocatorDefault, bytes.data(), static_cast<CFIndex>(bytes.size())));
    if (!data)
        return std::nullopt;
    CFErrorRef raw_error = nullptr;
    ScopedCFRef<CFPropertyListRef> root(CFPropertyListCreateWithData(
        kCFAllocatorDefault, data.get(), kCFPropertyListImmutable, nullptr, &raw_error));
    ScopedCFRef<CFErrorRef> error(raw_error);
    if (!root || CFGetTypeID(root.get()) != CFDictionaryGetTypeID())
        return std::nullopt;
    const auto dict = static_cast<CFDictionaryRef>(root.get());

    const auto version_val =
        static_cast<CFStringRef>(CFDictionaryGetValue(dict, CFSTR("PackageVersion")));
    const auto date_val = static_cast<CFDateRef>(CFDictionaryGetValue(dict, CFSTR("InstallDate")));
    if (!version_val || CFGetTypeID(version_val) != CFStringGetTypeID())
        return std::nullopt;
    if (!date_val || CFGetTypeID(date_val) != CFDateGetTypeID())
        return std::nullopt;

    // Real package versions are short ASCII (e.g. "26.6.0.0.1781586589"); 512 bytes is generous. One
    // that does not fit is a miss (the caller falls back to the pkgutil spawn), never truncated.
    char version_buf[512];
    if (!CFStringGetCString(version_val, version_buf, sizeof(version_buf), kCFStringEncodingUTF8))
        return std::nullopt;

    ReceiptInfo info;
    info.version = version_buf;
    info.install_time = detail::cfdate_to_unix_epoch_string(date_val);
    info.identifier = detail::optional_string(dict, CFSTR("PackageIdentifier"), 1024);
    info.install_prefix = detail::optional_string(dict, CFSTR("InstallPrefixPath"), 1024);
    return info;
}

} // namespace yuzu::agent::macos_receipt

#endif // __APPLE__
