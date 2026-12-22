#pragma once

/// @file hardware_derived_facts.hpp
/// PURE derivation of the hardware facts the server serves beside the stored scalars: device
/// type, CPU family and generation, and a marketing name. Every function here maps already
/// normalised strings to a table constant (or a constant plus one validated digit) and never
/// echoes agent input, so a derived cell is either exactly what a rule defines or null.
/// Nothing here reads a section, a verdict or a digest: derived cells are computed at read time
/// from the stored values and sit outside `content_hash` and `changed_at`.

#include "device_ci_kinds.hpp" // kDeviceCiMaxFieldLen

#include <array>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server {

/// The `*_source` value of every derived cell. The one place the wire word is spelled.
inline constexpr std::string_view kDerivedSource = "derived";

inline constexpr std::string_view kDeviceTypeLaptop = "laptop";
inline constexpr std::string_view kDeviceTypeDesktop = "desktop";
inline constexpr std::string_view kDeviceTypeServer = "server";
inline constexpr std::string_view kDeviceTypeTablet = "tablet";

/// An input longer than this is refused before any comparison or parse.
inline constexpr std::size_t kDerivationMaxInputBytes = kDeviceCiMaxFieldLen;

namespace derived_detail {

/// Chassis names as the agents write them (agents/shared/smbios_parsers.hpp
/// kChassisTypeNames); the server does not include agents/shared, so it keys on the strings.
/// A name absent from every list (Other, Unknown, Pizza Box, Hand Held, ...) derives nothing.
inline constexpr std::array<std::string_view, 8> kDesktopChassis{
    "Desktop", "Low Profile Desktop", "Mini Tower", "Tower",
    "All in One", "Space-saving", "Mini PC", "Stick PC"};
inline constexpr std::array<std::string_view, 6> kLaptopChassis{
    "Portable", "Laptop", "Notebook", "Sub Notebook", "Convertible", "Detachable"};
inline constexpr std::array<std::string_view, 3> kServerChassis{
    "Main Server Chassis", "Rack Mount Chassis", "Blade"};

template <std::size_t N>
constexpr bool contains(const std::array<std::string_view, N>& names, std::string_view s) noexcept {
    for (const auto n : names)
        if (n == s)
            return true;
    return false;
}

constexpr bool is_digit(char c) noexcept {
    return c >= '0' && c <= '9';
}

constexpr bool is_alpha(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/// True for 1 or 2 digits and nothing else.
constexpr bool is_one_or_two_digits(std::string_view s) noexcept {
    if (s.empty() || s.size() > 2)
        return false;
    for (const char c : s)
        if (!is_digit(c))
            return false;
    return true;
}

/// The model-identifier grammar `<letters><1-2 digits>,<1-2 digits>`, matched against the WHOLE
/// string. Returns the letters (the family prefix, e.g. "MacBookPro") or nullopt.
constexpr std::optional<std::string_view> identifier_prefix(std::string_view s) noexcept {
    const auto comma = s.find(',');
    if (comma == std::string_view::npos || !is_one_or_two_digits(s.substr(comma + 1)))
        return std::nullopt;
    const auto head = s.substr(0, comma);
    std::size_t digits = 0;
    while (digits < head.size() && is_digit(head[head.size() - 1 - digits]))
        ++digits;
    if (digits < 1 || digits > 2 || digits == head.size())
        return std::nullopt;
    const auto prefix = head.substr(0, head.size() - digits);
    for (const char c : prefix)
        if (!is_alpha(c))
            return std::nullopt;
    return prefix;
}

} // namespace derived_detail

/// One row of the model-identifier table: the identifier a Mac reports, its device type and the
/// product name the manufacturer publishes for it.
struct ModelIdentifierRow {
    std::string_view identifier;
    std::string_view device_type;
    std::string_view marketing_name;
};

// ponytail: static table of Apple silicon identifiers, each row transcribed from the
// manufacturer's identify-your-Mac pages. A bare `Mac<N>,<M>` identifier absent here derives
// nothing, and a family-prefixed one (`MacBookPro18,3`) absent here derives its device type from
// the prefix grammar and no marketing name. A reader for other models is the follow-up to this
// table, not part of it.
inline constexpr auto kModelIdentifiers = std::to_array<ModelIdentifierRow>({
    {"MacBookAir10,1", kDeviceTypeLaptop, "MacBook Air (M1, 2020)"},
    {"Mac14,2", kDeviceTypeLaptop, "MacBook Air (M2, 2022)"},
    {"Mac14,15", kDeviceTypeLaptop, "MacBook Air (15-inch, M2, 2023)"},
    {"Mac15,12", kDeviceTypeLaptop, "MacBook Air (13-inch, M3, 2024)"},
    {"Mac15,13", kDeviceTypeLaptop, "MacBook Air (15-inch, M3, 2024)"},
    {"Mac16,12", kDeviceTypeLaptop, "MacBook Air (13-inch, M4, 2025)"},
    {"Mac16,13", kDeviceTypeLaptop, "MacBook Air (15-inch, M4, 2025)"},
    {"Mac17,3", kDeviceTypeLaptop, "MacBook Air (13-inch, M5)"},
    {"Mac17,4", kDeviceTypeLaptop, "MacBook Air (15-inch, M5)"},
    {"MacBookPro17,1", kDeviceTypeLaptop, "MacBook Pro (13-inch, M1, 2020)"},
    {"MacBookPro18,3", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2021)"},
    {"MacBookPro18,4", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2021)"},
    {"MacBookPro18,1", kDeviceTypeLaptop, "MacBook Pro (16-inch, 2021)"},
    {"MacBookPro18,2", kDeviceTypeLaptop, "MacBook Pro (16-inch, 2021)"},
    {"Mac14,7", kDeviceTypeLaptop, "MacBook Pro (13-inch, M2, 2022)"},
    {"Mac14,5", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2023)"},
    {"Mac14,9", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2023)"},
    {"Mac14,6", kDeviceTypeLaptop, "MacBook Pro (16-inch, 2023)"},
    {"Mac14,10", kDeviceTypeLaptop, "MacBook Pro (16-inch, 2023)"},
    {"Mac15,3", kDeviceTypeLaptop, "MacBook Pro (14-inch, Nov 2023)"},
    {"Mac15,6", kDeviceTypeLaptop, "MacBook Pro (14-inch, Nov 2023)"},
    {"Mac15,8", kDeviceTypeLaptop, "MacBook Pro (14-inch, Nov 2023)"},
    {"Mac15,10", kDeviceTypeLaptop, "MacBook Pro (14-inch, Nov 2023)"},
    {"Mac15,7", kDeviceTypeLaptop, "MacBook Pro (16-inch, Nov 2023)"},
    {"Mac15,9", kDeviceTypeLaptop, "MacBook Pro (16-inch, Nov 2023)"},
    {"Mac15,11", kDeviceTypeLaptop, "MacBook Pro (16-inch, Nov 2023)"},
    {"Mac16,1", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2024)"},
    {"Mac16,6", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2024)"},
    {"Mac16,8", kDeviceTypeLaptop, "MacBook Pro (14-inch, 2024)"},
    {"Mac16,5", kDeviceTypeLaptop, "MacBook Pro (16-inch, 2024)"},
    {"Mac16,7", kDeviceTypeLaptop, "MacBook Pro (16-inch, 2024)"},
    {"Mac17,2", kDeviceTypeLaptop, "MacBook Pro (14-inch, M5)"},
    {"Mac17,7", kDeviceTypeLaptop, "MacBook Pro (14-inch, M5 Pro or M5 Max)"},
    {"Mac17,9", kDeviceTypeLaptop, "MacBook Pro (14-inch, M5 Pro or M5 Max)"},
    {"Mac17,6", kDeviceTypeLaptop, "MacBook Pro (16-inch, M5 Pro or M5 Max)"},
    {"Mac17,8", kDeviceTypeLaptop, "MacBook Pro (16-inch, M5 Pro or M5 Max)"},
    {"Mac17,11", kDeviceTypeLaptop, "MacBook Pro (14-inch PROLED XDR, M5 Pro or M5 Max)"},
    {"Mac17,13", kDeviceTypeLaptop, "MacBook Pro (14-inch PROLED XDR, M5 Pro or M5 Max)"},
    {"Mac17,10", kDeviceTypeLaptop, "MacBook Pro (16-inch PROLED XDR, M5 Pro or M5 Max)"},
    {"Mac17,12", kDeviceTypeLaptop, "MacBook Pro (16-inch PROLED XDR, M5 Pro or M5 Max)"},
    {"Mac18,1", kDeviceTypeLaptop, "MacBook Pro (14-inch, M6)"},
    {"iMac21,1", kDeviceTypeDesktop, "iMac (24-inch, M1, 2021)"},
    {"iMac21,2", kDeviceTypeDesktop, "iMac (24-inch, M1, 2021)"},
    {"Mac15,4", kDeviceTypeDesktop, "iMac (24-inch, 2023, Two ports)"},
    {"Mac15,5", kDeviceTypeDesktop, "iMac (24-inch, 2023, Four ports)"},
    {"Mac16,2", kDeviceTypeDesktop, "iMac (24-inch, 2024, Two ports)"},
    {"Mac16,3", kDeviceTypeDesktop, "iMac (24-inch, 2024, Four ports)"},
    {"Mac18,3", kDeviceTypeDesktop, "iMac (24-inch, M6, Two ports)"},
    {"Mac18,4", kDeviceTypeDesktop, "iMac (24-inch, M6, Four ports)"},
    {"Macmini9,1", kDeviceTypeDesktop, "Mac mini (M1, 2020)"},
    {"Mac14,3", kDeviceTypeDesktop, "Mac mini (2023)"},
    {"Mac14,12", kDeviceTypeDesktop, "Mac mini (2023)"},
    {"Mac16,10", kDeviceTypeDesktop, "Mac mini (2024)"},
    {"Mac16,11", kDeviceTypeDesktop, "Mac mini (2024)"},
    {"Mac17,16", kDeviceTypeDesktop, "Mac mini (M5 Pro)"},
    {"Mac18,5", kDeviceTypeDesktop, "Mac mini (M6)"},
    {"Mac13,1", kDeviceTypeDesktop, "Mac Studio (2022)"},
    {"Mac13,2", kDeviceTypeDesktop, "Mac Studio (2022)"},
    {"Mac14,13", kDeviceTypeDesktop, "Mac Studio (2023)"},
    {"Mac14,14", kDeviceTypeDesktop, "Mac Studio (2023)"},
    {"Mac15,14", kDeviceTypeDesktop, "Mac Studio (2025)"},
    {"Mac16,9", kDeviceTypeDesktop, "Mac Studio (2025)"},
    {"Mac17,14", kDeviceTypeDesktop, "Mac Studio (M5 Max)"},
    {"Mac17,15", kDeviceTypeDesktop, "Mac Studio (M5 Ultra)"},
    {"Mac14,8", kDeviceTypeDesktop, "Mac Pro (2023)"},
});

namespace derived_detail {

[[nodiscard]] constexpr const ModelIdentifierRow* find_model(std::string_view identifier) noexcept {
    for (const auto& row : kModelIdentifiers)
        if (row.identifier == identifier)
            return &row;
    return nullptr;
}

struct ModelFacts {
    std::optional<std::string_view> device_type;
    std::optional<std::string_view> marketing_name;
};

/// Both facts of an identifier from ONE table lookup. A table row gives both; any other identifier
/// gives a device type from the whole-string prefix grammar (`MacBookPro`, `MacBookAir`, `MacBook`
/// -> laptop; `iMacPro`, `iMac`, `Macmini`, `MacPro` -> desktop) and no name. An input over
/// `kDerivationMaxInputBytes` gives nothing.
[[nodiscard]] constexpr ModelFacts model_facts(std::string_view identifier) noexcept {
    if (identifier.size() > kDerivationMaxInputBytes)
        return {};
    if (const auto* row = find_model(identifier))
        return {row->device_type, row->marketing_name};
    const auto prefix = identifier_prefix(identifier);
    if (!prefix)
        return {};
    for (const std::string_view laptop : {"MacBookPro", "MacBookAir", "MacBook"})
        if (*prefix == laptop)
            return {kDeviceTypeLaptop, std::nullopt};
    for (const std::string_view desktop : {"iMacPro", "iMac", "Macmini", "MacPro"})
        if (*prefix == desktop)
            return {kDeviceTypeDesktop, std::nullopt};
    return {};
}

} // namespace derived_detail

/// The device type a stored chassis name maps to: exact, case-sensitive; nullopt for every
/// other name, for the empty string and for an input over `kDerivationMaxInputBytes`.
[[nodiscard]] constexpr std::optional<std::string_view>
device_type_from_chassis(std::string_view chassis) noexcept {
    if (chassis.size() > kDerivationMaxInputBytes)
        return std::nullopt;
    if (derived_detail::contains(derived_detail::kDesktopChassis, chassis))
        return kDeviceTypeDesktop;
    if (derived_detail::contains(derived_detail::kLaptopChassis, chassis))
        return kDeviceTypeLaptop;
    if (derived_detail::contains(derived_detail::kServerChassis, chassis))
        return kDeviceTypeServer;
    if (chassis == "Tablet")
        return kDeviceTypeTablet;
    return std::nullopt;
}

/// The marketing name for a model identifier: an exact table hit, else nullopt. An input over
/// `kDerivationMaxInputBytes` yields nothing.
[[nodiscard]] constexpr std::optional<std::string_view>
marketing_name_from_model_identifier(std::string_view identifier) noexcept {
    return derived_detail::model_facts(identifier).marketing_name;
}

/// The device type for a model identifier: the table row first, else the whole-string prefix
/// grammar (see `derived_detail::model_facts`). A bare `Mac<N>,<M>` resolves only through the
/// table.
[[nodiscard]] constexpr std::optional<std::string_view>
device_type_from_model_identifier(std::string_view identifier) noexcept {
    return derived_detail::model_facts(identifier).device_type;
}

/// A CPU model token is read only up to this many bytes.
inline constexpr std::size_t kCpuModelTokenMaxLen = 8;

/// The family a CPU model string names and, when the model number encodes one, its generation.
struct CpuLineage {
    std::string family;
    std::optional<int> generation;
};

namespace derived_detail {

constexpr bool is_upper(char c) noexcept {
    return c >= 'A' && c <= 'Z';
}

/// A well-formed model token: 1..kCpuModelTokenMaxLen bytes, every byte in [0-9A-Z]. `lead` is
/// the leading maximal digit run, `suffix` the rest (empty, or a letter then [0-9A-Z] bytes).
struct ModelToken {
    std::string_view lead;
    std::string_view suffix;
};

constexpr std::optional<ModelToken> parse_model_token(std::string_view t) noexcept {
    if (t.empty() || t.size() > kCpuModelTokenMaxLen)
        return std::nullopt;
    std::size_t digits = 0;
    for (const char c : t) {
        if (!is_digit(c) && !is_upper(c))
            return std::nullopt;
    }
    while (digits < t.size() && is_digit(t[digits]))
        ++digits;
    return ModelToken{t.substr(0, digits), t.substr(digits)};
}

constexpr int digit_at(std::string_view s, std::size_t i) noexcept {
    return s[i] - '0';
}

/// A Core or Ryzen tier: the single digit 3, 5, 7 or 9.
constexpr bool is_tier(std::string_view s) noexcept {
    return s.size() == 1 && (s[0] == '3' || s[0] == '5' || s[0] == '7' || s[0] == '9');
}

constexpr bool all_upper_letters(std::string_view s) noexcept {
    for (const char c : s)
        if (!is_upper(c))
            return false;
    return true;
}

/// `Apple M<d>` (d: 1-2 digits, first 1-9) with at most one ` Pro`, ` Max` or ` Ultra`.
inline std::optional<CpuLineage> apple_lineage(std::string_view raw) {
    constexpr std::string_view head = "Apple M";
    if (raw.substr(0, head.size()) != head)
        return std::nullopt;
    auto rest = raw.substr(head.size());
    std::size_t n = 0;
    while (n < rest.size() && is_digit(rest[n]))
        ++n;
    if (n < 1 || n > 2 || rest[0] == '0')
        return std::nullopt;
    const auto tail = rest.substr(n);
    if (!tail.empty() && tail != " Pro" && tail != " Max" && tail != " Ultra")
        return std::nullopt;
    const int gen = n == 1 ? digit_at(rest, 0) : digit_at(rest, 0) * 10 + digit_at(rest, 1);
    return CpuLineage{std::string(head) + std::string(rest.substr(0, n)), gen};
}

/// `i<3|5|7|9>-<model>`: the generation the model number encodes, when it encodes one.
inline std::optional<int> core_i_generation(const ModelToken& m) noexcept {
    if (m.suffix.size() > 3)
        return std::nullopt;
    const std::size_t len = m.lead.size();
    if (len != 4 && len != 5)
        return std::nullopt;
    const int first = digit_at(m.lead, 0);
    if (len == 4 && first >= 2)
        return first;
    const int pair = first * 10 + digit_at(m.lead, 1);
    return pair >= 10 && pair <= 14 ? std::optional<int>(pair) : std::nullopt;
}

inline std::optional<CpuLineage> core_lineage(const std::vector<std::string_view>& t,
                                              std::size_t at) {
    if (at + 1 >= t.size())
        return std::nullopt;
    const auto next = t[at + 1];
    if (next == "Ultra") {
        if (at + 2 >= t.size() || !is_tier(t[at + 2]))
            return std::nullopt;
        CpuLineage out{"Core Ultra " + std::string(t[at + 2]), std::nullopt};
        if (at + 3 >= t.size())
            return out;
        const auto m = parse_model_token(t[at + 3]);
        if (!m)
            return std::nullopt;
        if (m->lead.size() == 3 && m->lead[0] != '0' && m->suffix.size() <= 2 &&
            all_upper_letters(m->suffix))
            out.generation = digit_at(m->lead, 0);
        return out;
    }
    if (next.size() == 2 && next[0] == 'i' && is_tier(next.substr(1)))
        return CpuLineage{"Core " + std::string(next), std::nullopt};
    if (next.size() < 4 || next[0] != 'i' || next[2] != '-' || !is_tier(next.substr(1, 1)))
        return std::nullopt;
    const auto m = parse_model_token(next.substr(3));
    if (!m)
        return std::nullopt;
    return CpuLineage{"Core " + std::string(next.substr(0, 2)), core_i_generation(*m)};
}

inline std::optional<CpuLineage> ryzen_lineage(const std::vector<std::string_view>& t,
                                               std::size_t at) {
    if (at + 1 >= t.size())
        return std::nullopt;
    if (t[at + 1] == "Threadripper")
        return CpuLineage{"Ryzen Threadripper", std::nullopt};
    if (!is_tier(t[at + 1]))
        return std::nullopt;
    CpuLineage out{"Ryzen " + std::string(t[at + 1]), std::nullopt};
    std::size_t next = at + 2;
    if (next < t.size() && t[next] == "PRO")
        ++next;
    if (next >= t.size())
        return out;
    const auto m = parse_model_token(t[next]);
    if (!m)
        return std::nullopt;
    if (m->lead.size() == 4 && m->lead[0] != '0' && m->suffix.size() <= 4)
        out.generation = digit_at(m->lead, 0);
    return out;
}

} // namespace derived_detail

/// The CPU family and generation a model string names, under a closed whole-token grammar:
/// every comparison is exact and case-sensitive and nothing matches by prefix. A string no rule
/// covers, or one naming two families, derives nothing; a family whose model number encodes no
/// generation derives the family alone.
[[nodiscard]] inline std::optional<CpuLineage> cpu_lineage_from_model(std::string_view model) {
    if (model.size() > kDerivationMaxInputBytes)
        return std::nullopt;
    if (model.substr(0, 5) == "Apple")
        return derived_detail::apple_lineage(model);
    std::string clean;
    for (std::size_t i = 0; i < model.size();) {
        if (model.substr(i, 3) == "(R)")
            i += 3;
        else if (model.substr(i, 4) == "(TM)")
            i += 4;
        else
            clean += model[i++];
    }
    std::vector<std::string_view> tokens;
    for (std::size_t i = 0; i < clean.size();) {
        if (clean[i] == ' ') {
            ++i;
            continue;
        }
        const auto end = clean.find(' ', i);
        const auto stop = end == std::string::npos ? clean.size() : end;
        tokens.emplace_back(clean.data() + i, stop - i);
        i = stop;
    }
    constexpr std::array<std::string_view, 8> markers{"Core",    "Xeon",  "Pentium", "Celeron",
                                                      "Atom",    "Ryzen", "EPYC",    "Athlon"};
    std::size_t found = 0, at = 0;
    for (std::size_t i = 0; i < tokens.size(); ++i)
        if (derived_detail::contains(markers, tokens[i])) {
            ++found;
            at = i;
        }
    if (found != 1)
        return std::nullopt;
    const auto marker = tokens[at];
    if (marker == "Core")
        return derived_detail::core_lineage(tokens, at);
    if (marker == "Ryzen")
        return derived_detail::ryzen_lineage(tokens, at);
    return CpuLineage{std::string(marker), std::nullopt};
}

/// Every derived cell of one device; a member is empty when no rule or table row produced it.
struct DerivedDeviceFacts {
    std::optional<std::string> device_type;
    std::optional<std::string> cpu_family;
    std::optional<int> cpu_generation;
    std::optional<std::string> marketing_name;
};

/// Derives the cells from the stored scalars (each already normalised by the caller; an absent
/// scalar is nullopt). A stored chassis type decides the device type alone: an unmapped name
/// yields null and the model rung does not run. The model rung runs only when no chassis type is
/// stored.
[[nodiscard]] inline DerivedDeviceFacts
derive_device_facts(std::optional<std::string_view> chassis_type,
                    std::optional<std::string_view> model,
                    std::optional<std::string_view> cpu_model) {
    DerivedDeviceFacts out;
    derived_detail::ModelFacts from_model;
    if (model)
        from_model = derived_detail::model_facts(*model);
    auto type = from_model.device_type;
    if (chassis_type)
        type = device_type_from_chassis(*chassis_type);
    if (type)
        out.device_type = std::string(*type);
    if (from_model.marketing_name)
        out.marketing_name = std::string(*from_model.marketing_name);
    if (cpu_model)
        if (const auto lineage = cpu_lineage_from_model(*cpu_model)) {
            out.cpu_family = lineage->family;
            out.cpu_generation = lineage->generation;
        }
    return out;
}

} // namespace yuzu::server
