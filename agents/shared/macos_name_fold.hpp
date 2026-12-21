// macos_name_fold.hpp -- the macOS rule for when two names are one name: Unicode NFC normalisation plus
// case folding (the default APFS and HFS+ volumes are normalisation- and case-insensitive). The file search's
// name matching and the walker's refused-mount judgement compare names by this one rule.
//
// ASCII-only text takes the fast path (lower-casing A-Z) and needs no CoreFoundation. Text that is not
// well-formed UTF-8 is returned as it is: CoreFoundation refuses it, and it compares as the bytes it is.
// Apple only; header-only, no state. A target that includes this header and calls it links CoreFoundation.
#pragma once

#if defined(__APPLE__)

#include <network_fstype.hpp> // macos_mount_spelling
#include <yuzu/agent/scoped_cfref.hpp>

#include <CoreFoundation/CoreFoundation.h>

#include <algorithm>
#include <string>
#include <string_view>

namespace yuzu::shared {

[[nodiscard]] inline std::string macos_canonical_name(std::string_view name) {
    // The common case needs no CoreFoundation.
    if (std::ranges::all_of(name, [](unsigned char c) { return c < 0x80; })) {
        std::string out(name);
        for (auto& c : out)
            if (c >= 'A' && c <= 'Z')
                c = static_cast<char>(c - 'A' + 'a');
        return out;
    }
    using yuzu::agent::ScopedCFRef;
    // char to unsigned char: the aliasing every byte API permits; `name` outlives the call and CoreFoundation
    // copies the bytes.
    const ScopedCFRef<CFStringRef> text(CFStringCreateWithBytes(
        kCFAllocatorDefault, reinterpret_cast<const UInt8*>(name.data()), static_cast<CFIndex>(name.size()),
        kCFStringEncodingUTF8, false));
    if (!text)
        return std::string(name);
    ScopedCFRef<CFMutableStringRef> work(CFStringCreateMutableCopy(kCFAllocatorDefault, 0, text.get()));
    if (!work)
        return std::string(name);
    CFStringNormalize(work.get(), kCFStringNormalizationFormC);
    CFStringFold(work.get(), kCFCompareCaseInsensitive, nullptr);
    CFStringNormalize(work.get(), kCFStringNormalizationFormC); // folding can leave a sequence unnormalised
    const CFIndex room = CFStringGetMaximumSizeForEncoding(CFStringGetLength(work.get()), kCFStringEncodingUTF8) + 1;
    std::string out(static_cast<std::size_t>(room), '\0');
    if (CFStringGetCString(work.get(), out.data(), room, kCFStringEncodingUTF8) == 0)
        return std::string(name);
    out.resize(std::char_traits<char>::length(out.c_str()));
    return out;
}

/// THE one spelling a macOS mount path is compared in: trailing slashes dropped, then the name rule above.
[[nodiscard]] inline std::string macos_mount_fold(std::string_view path) {
    return macos_canonical_name(macos_mount_spelling(path));
}

} // namespace yuzu::shared

#endif // defined(__APPLE__)
