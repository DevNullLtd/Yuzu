/**
 * disk_actions_macos_plist.hpp -- `diskutil -plist` bytes into the neutral structs of
 * disk_actions_macos_parsers.hpp. Apple only; no I/O, no subprocess.
 *
 * Every member is type-checked before the cast. A document without its top-level array, an entry
 * that is not a dictionary, or a member of the wrong type (a negative size included) rejects the
 * whole document: `shape_unrecognised`. A member that is simply absent stays empty, and the pure
 * layer decides what that means. VolumeName and volume UUIDs are never read.
 */
#pragma once

#if defined(__APPLE__)

#include "disk_actions_macos_parsers.hpp"

#include <yuzu/agent/scoped_cfref.hpp>

#include <CoreFoundation/CoreFoundation.h>

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::disk_actions::macos {

/// CFString -> UTF-8. Returns empty on any non-string or conversion failure; the caller decides
/// what an absent value means, since "" and "-" are different facts at the row layer.
inline std::string cf_string(CFTypeRef v) {
    if (!v || CFGetTypeID(v) != CFStringGetTypeID()) return {};
    CFStringRef s = static_cast<CFStringRef>(v);
    // CFStringGetLength is in UTF-16 units; ask for the real UTF-8 bound.
    const CFIndex max =
        CFStringGetMaximumSizeForEncoding(CFStringGetLength(s), kCFStringEncodingUTF8) + 1;
    if (max <= 0) return {};
    std::string out(static_cast<std::size_t>(max), '\0');
    if (!CFStringGetCString(s, out.data(), max, kCFStringEncodingUTF8)) return {};
    out.resize(std::char_traits<char>::length(out.c_str()));
    return out;
}

namespace plist {

inline constexpr std::string_view kUnparseable = "plist_unparseable";
inline constexpr std::string_view kShape = "shape_unrecognised";

/// The document, or an empty ref when the bytes are not a property list.
[[nodiscard]] inline yuzu::agent::ScopedCFRef<CFTypeRef> parse(std::string_view bytes) {
    const yuzu::agent::ScopedCFRef<CFDataRef> data{
        CFDataCreate(kCFAllocatorDefault, reinterpret_cast<const UInt8*>(bytes.data()),
                     static_cast<CFIndex>(bytes.size()))};
    if (!data)
        return {};
    return yuzu::agent::ScopedCFRef<CFTypeRef>{CFPropertyListCreateWithData(
        kCFAllocatorDefault, data.get(), kCFPropertyListImmutable, nullptr, nullptr)};
}

[[nodiscard]] inline CFDictionaryRef as_dict(CFTypeRef v) {
    return v && CFGetTypeID(v) == CFDictionaryGetTypeID() ? static_cast<CFDictionaryRef>(v)
                                                          : nullptr;
}

[[nodiscard]] inline CFArrayRef as_array(CFTypeRef v) {
    return v && CFGetTypeID(v) == CFArrayGetTypeID() ? static_cast<CFArrayRef>(v) : nullptr;
}

/// Absent leaves `out` empty; present and not a string is false.
[[nodiscard]] inline bool read_string(CFDictionaryRef d, CFStringRef key, std::string& out) {
    const CFTypeRef v = CFDictionaryGetValue(d, key);
    if (!v)
        return true;
    if (CFGetTypeID(v) != CFStringGetTypeID())
        return false;
    out = cf_string(v);
    return true;
}

/// Absent leaves `out` empty; present and not a non-negative integer is false.
[[nodiscard]] inline bool read_u64(CFDictionaryRef d, CFStringRef key,
                                   std::optional<std::uint64_t>& out) {
    const CFTypeRef v = CFDictionaryGetValue(d, key);
    if (!v)
        return true;
    std::int64_t n = 0;
    if (CFGetTypeID(v) != CFNumberGetTypeID() ||
        !CFNumberGetValue(static_cast<CFNumberRef>(v), kCFNumberSInt64Type, &n) || n < 0)
        return false;
    out = static_cast<std::uint64_t>(n);
    return true;
}

/// `fn(dict)` for each element of `d[key]`. An absent array is fine unless `required`. False for
/// a wrong type anywhere, or when `fn` says so.
template <class Fn>
[[nodiscard]] bool each_dict(CFDictionaryRef d, CFStringRef key, bool required, Fn&& fn) {
    const CFTypeRef v = CFDictionaryGetValue(d, key);
    if (!v)
        return !required;
    const CFArrayRef list = as_array(v);
    if (!list)
        return false;
    for (CFIndex i = 0; i < CFArrayGetCount(list); ++i) {
        const CFDictionaryRef item = as_dict(CFArrayGetValueAtIndex(list, i));
        if (!item || !fn(item))
            return false;
    }
    return true;
}

} // namespace plist

/// `diskutil list -plist internal physical`.
[[nodiscard]] inline std::expected<std::vector<PhysicalDisk>, std::string_view>
parse_physical_disks(std::string_view bytes) {
    const auto doc = plist::parse(bytes);
    if (!doc)
        return std::unexpected(plist::kUnparseable);
    const CFDictionaryRef root = plist::as_dict(doc.get());
    std::vector<PhysicalDisk> disks;
    const bool ok =
        root && plist::each_dict(root, CFSTR("AllDisksAndPartitions"), true,
                                 [&](CFDictionaryRef d) {
            PhysicalDisk disk;
            if (!plist::read_string(d, CFSTR("DeviceIdentifier"), disk.id))
                return false;
            const bool parts_ok =
                plist::each_dict(d, CFSTR("Partitions"), false, [&](CFDictionaryRef p) {
                    Partition part;
                    if (!plist::read_string(p, CFSTR("DeviceIdentifier"), part.id) ||
                        !plist::read_string(p, CFSTR("Content"), part.content) ||
                        !plist::read_string(p, CFSTR("MountPoint"), part.mount_point) ||
                        !plist::read_u64(p, CFSTR("Size"), part.size))
                        return false;
                    disk.partitions.push_back(std::move(part));
                    return true;
                });
            if (parts_ok)
                disks.push_back(std::move(disk));
            return parts_ok;
        });
    if (!ok)
        return std::unexpected(plist::kShape);
    return disks;
}

/// `diskutil apfs list -plist`.
[[nodiscard]] inline std::expected<std::vector<ApfsContainer>, std::string_view>
parse_apfs_containers(std::string_view bytes) {
    const auto doc = plist::parse(bytes);
    if (!doc)
        return std::unexpected(plist::kUnparseable);
    const CFDictionaryRef root = plist::as_dict(doc.get());
    std::vector<ApfsContainer> containers;
    const bool ok =
        root && plist::each_dict(root, CFSTR("Containers"), true, [&](CFDictionaryRef c) {
            ApfsContainer container;
            if (!plist::read_string(c, CFSTR("ContainerReference"), container.reference) ||
                !plist::read_string(c, CFSTR("APFSContainerUUID"), container.uuid) ||
                !plist::each_dict(c, CFSTR("PhysicalStores"), false, [&](CFDictionaryRef s) {
                    std::string id;
                    if (!plist::read_string(s, CFSTR("DeviceIdentifier"), id))
                        return false;
                    container.stores.push_back(std::move(id));
                    return true;
                }))
                return false;
            containers.push_back(std::move(container));
            return true;
        });
    if (!ok)
        return std::unexpected(plist::kShape);
    return containers;
}

} // namespace yuzu::disk_actions::macos

#endif // defined(__APPLE__)
