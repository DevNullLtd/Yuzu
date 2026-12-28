#pragma once

/**
 * mapped_files_win.hpp -- the files one Windows process has mapped as images, over injected
 * queries. No Windows call or type: the agent-core reader binds them, and this text is tested with
 * fixtures on every host.
 *
 * A mapping has no file handle and no file id: the OS gives its name. An identity is therefore
 * recorded only between two equal reads of the mapping's kernel name around an attribute-only open
 * of that name. A row without one keeps its name with identity 0 and is never hashed. No identity is
 * carried between mappings or processes.
 */

#include <mapped_files.hpp>
#include <open_descriptors_hash.hpp> // detail::ascii_lower
#include <open_descriptors_win.hpp>  // WinLife, WinErrorLog, win_cause
#include <wtf8.hpp>                  // has_unpaired_surrogate

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::shared {

/// Whether `name` is `\Device\HarddiskVolume<digits>\...` (ASCII case ignored): a file on a local
/// disk volume. A network, pipe or any other device name is not, and is never opened.
[[nodiscard]] constexpr bool nt_name_on_local_disk(std::string_view name) noexcept {
    constexpr std::string_view kPrefix = "\\device\\harddiskvolume";
    if (name.size() <= kPrefix.size())
        return false;
    for (std::size_t i = 0; i < kPrefix.size(); ++i)
        if (detail::ascii_lower(name[i]) != kPrefix[i])
            return false;
    std::size_t i = kPrefix.size();
    while (i < name.size() && name[i] >= '0' && name[i] <= '9')
        ++i;
    return i > kPrefix.size() && i < name.size() && name[i] == '\\';
}

/// The name one GetMappedFileNameW call gave: `returned` units of `buffer`. Nothing for a failed
/// call (0), an answer that filled the buffer (the name may be cut) or does not fit it, an embedded
/// NUL or an unpaired surrogate. Never an empty name.
[[nodiscard]] inline std::optional<std::string> decode_mapped_name(std::u16string_view buffer,
                                                                   std::size_t returned) {
    if (returned == 0 || returned >= buffer.size())
        return std::nullopt;
    const std::u16string_view units = buffer.substr(0, returned);
    if (units.find(u'\0') != std::u16string_view::npos || wtf8::has_unpaired_surrogate(units))
        return std::nullopt;
    return binary_header::utf16_to_utf8(units);
}

} // namespace yuzu::shared
