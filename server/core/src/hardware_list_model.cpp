/// @file hardware_list_model.cpp
/// See hardware_list_model.hpp.

#include "hardware_list_model.hpp"

#include "device_ci_section_digest.hpp" // the one digest function the store also writes with
#include "device_ci_kinds.hpp" // the section registry: kind order and declared columns (constexpr only)
#include "hardware_derived_facts.hpp" // read-time derived cells (pure; no store, no sections)
#include "software_list_model.hpp"    // kRowUnconfirmedAfterS
#include "tag_store.hpp" // TagStore::validate_key - the .cpp only; the header stays store-free (#6558)

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <limits>
#include <unordered_set>
#include <utility>

namespace yuzu::server {

namespace {

std::string to_lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return out;
}

bool is_blank_sentinel(const std::string& s) { return s.empty() || s == "unknown"; }

/// The blank sentinel PLUS the agent's literal `-` ("no value"): the v2 identifier scalars
/// (chassis, board, machine id) and list-row cells can carry it, and it must read as "not
/// reported" (JSON null, never a search term), exactly as the older fields' empty/`unknown` do.
bool is_ci_placeholder(const std::string& s) { return is_blank_sentinel(s) || s == "-"; }

// Local OS-token -> display-label mapping (this pure model must not pull in a UI
// translation unit just for it).
std::string os_label(const std::string& os) {
    const std::string lower = to_lower_ascii(os);
    if (lower == "windows" || lower == "win")
        return "Windows";
    if (lower == "linux" || lower == "lin")
        return "Linux";
    if (lower == "darwin" || lower == "macos" || lower == "mac")
        return "macOS";
    return os;
}

/// Numeric compare on a decimal-string field (e.g. ci_ram_bytes) that tolerates a
/// blank/non-numeric value by treating it as "smaller than any real value" — the
/// caller still applies the blanks-last-both-directions rule on top of this.
std::int64_t parse_i64_or_min(const std::string& s) {
    std::int64_t v = 0;
    auto res = std::from_chars(s.data(), s.data() + s.size(), v);
    if (res.ec != std::errc{} || res.ptr != s.data() + s.size())
        return std::numeric_limits<std::int64_t>::min();
    return v;
}

/// "major.minor.patch" -> {major, minor, patch}, ignoring a trailing "+build" suffix
/// (kFullVersionString = "@PROJECT_VERSION@+@YUZU_BUILD_NUMBER@"). At most 3 dotted
/// numeric components; missing trailing components read as 0. nullopt on anything
/// empty, non-numeric, or pre-release-tagged (e.g. "-rc1") — callers fail closed
/// (agent_supports_sync_now) or fall back to a lexicographic compare (the Version
/// sort column), never crash or silently misorder.
std::optional<std::array<int, 3>> parse_semver3(std::string_view agent_version) noexcept {
    const auto plus = agent_version.find('+');
    std::string_view v = plus == std::string_view::npos ? agent_version : agent_version.substr(0, plus);
    if (v.empty())
        return std::nullopt;
    std::array<int, 3> parts{0, 0, 0};
    std::size_t idx = 0;
    std::size_t start = 0;
    while (start <= v.size() && idx < 3) {
        const auto dot = v.find('.', start);
        const std::string_view comp = v.substr(start, dot == std::string_view::npos ? std::string_view::npos
                                                                                      : dot - start);
        if (comp.empty())
            return std::nullopt;
        int n = 0;
        const auto res = std::from_chars(comp.data(), comp.data() + comp.size(), n);
        if (res.ec != std::errc{} || res.ptr != comp.data() + comp.size() || n < 0)
            return std::nullopt; // non-numeric (incl. "-rc1") → fail closed
        parts[idx++] = n;
        if (dot == std::string_view::npos)
            break;
        start = dot + 1;
    }
    return parts;
}

int status_rank(const InventoryDeviceRow& row) {
    if (row.online)
        return 0;
    if (row.stale)
        return 2;
    return 1; // offline, not (yet) stale
}

std::string hw_search_haystack(const InventoryDeviceRow& row) {
    std::string h;
    h.reserve(128);
    auto add = [&h](const std::string& part) {
        if (is_blank_sentinel(part))
            return;
        h += to_lower_ascii(part);
        h += ' ';
    };
    add(row.hostname);
    add(row.agent_id);
    add(row.os);
    add(os_label(row.os));
    add(row.ci_serial);
    add(row.ci_model);
    add(row.ci_manufacturer);
    add(row.ci_cpu_model);
    add(row.ci_os_name);
    add(row.ci_os_version);
    add(row.ci_os_build);
    add(row.ci_domain);
    add(row.ci_arch);
    // v2 identifiers (H.7). These can hold the agent's `-` "nothing here" placeholder (an agent
    // that predates the v2 writer, or a plugin that has no value), which must never be a search
    // term: `q=-` would otherwise match every such device.
    for (const std::string* part : {&row.ci_chassis_asset_tag, &row.ci_chassis_serial, &row.ci_board_serial})
        if (!is_ci_placeholder(*part))
            add(*part);
    add(row.agent_version);
    add(row.arch);
    for (const auto& ip : row.ips) add(ip);
    for (const auto& [k, v] : row.tags) {
        add(k);
        if (!v.empty()) add(k + "=" + v);
    }
    return h;
}

// "key" or "key=value" -> {key, optional value}. Caller has already validated the
// key half (normalise_hardware_query); an empty key means "no filter".
std::pair<std::string_view, std::optional<std::string_view>> split_tag_filter(std::string_view tag) {
    if (tag.empty())
        return {{}, std::nullopt};
    const auto eq = tag.find('=');
    if (eq == std::string_view::npos)
        return {tag, std::nullopt};
    return {tag.substr(0, eq), tag.substr(eq + 1)};
}

bool tag_token_matches(const InventoryDeviceRow& row, std::string_view tag) {
    const auto [key, value] = split_tag_filter(tag);
    if (key.empty())
        return true;
    for (const auto& [k, v] : row.tags) {
        if (k != key)
            continue;
        if (!value || *value == v)
            return true;
    }
    return false;
}

bool os_token_matches(const InventoryDeviceRow& row, std::string_view os_token) {
    if (os_token == "all")
        return true;
    const std::string os = to_lower_ascii(row.os);
    if (os_token == "windows")
        return os == "windows" || os == "win";
    if (os_token == "linux")
        return os == "linux" || os == "lin";
    if (os_token == "macos")
        return os == "darwin" || os == "macos" || os == "mac";
    return false; // unreachable once normalise_hardware_query has validated os_token
}

bool status_token_matches(const InventoryDeviceRow& row, std::string_view status_token) {
    if (status_token == "all")
        return true;
    if (status_token == "online")
        return row.online;
    if (status_token == "offline")
        return !row.online; // offline includes stale — stale is a KPI facet, not a filter facet
    return false;
}

/// `nlohmann::json` null for a blank/"unknown" sentinel string field, else the value.
nlohmann::json ci_json(const std::string& s) {
    if (is_blank_sentinel(s))
        return nullptr;
    return s;
}

/// As `ci_json`, for the v2 scalars: the `-` placeholder is also "not reported".
nlohmann::json ci_json_ph(const std::string& s) {
    if (is_ci_placeholder(s))
        return nullptr;
    return s;
}

/// One list-row cell: empty or `-` is null. `unknown` is kept - for a row it is a value the
/// device reported (a DIMM type), not a missing one.
nlohmann::json ci_cell_json(const std::string& s) {
    if (s.empty() || s == "-")
        return nullptr;
    return s;
}

/// `ci_ram_bytes` etc. are decimal strings; render as a JSON integer when parseable,
/// else null — never a stringly-typed number for a well-formed row.
nlohmann::json ci_json_int(const std::string& s) {
    if (is_blank_sentinel(s))
        return nullptr;
    std::int64_t v = 0;
    auto res = std::from_chars(s.data(), s.data() + s.size(), v);
    if (res.ec != std::errc{} || res.ptr != s.data() + s.size())
        return nullptr;
    return v;
}

/// A served string scalar, or nullopt for a null (blank, `unknown`, `-`) or non-string value.
std::optional<std::string_view> served_string(const nlohmann::json& j, const char* key) {
    const auto it = j.find(key);
    if (it == j.end() || !it->is_string())
        return std::nullopt;
    return std::string_view{it->get_ref<const std::string&>()};
}

/// Adds the eight derived keys to the served scalars. The inputs are the already-normalised
/// served values, so the sentinel rules of `ci_json`/`ci_json_ph` apply to derivation by
/// construction. A `*_source` is the derived constant exactly when its value is non-null.
void add_derived_facts(nlohmann::json& j) {
    const auto facts = derive_device_facts(served_string(j, "chassis_type"),
                                           served_string(j, "model"), served_string(j, "cpu_model"));
    const auto put = [&j](const char* key, const char* source_key, const auto& value) {
        j[key] = value ? nlohmann::json(*value) : nlohmann::json(nullptr);
        j[source_key] = value ? nlohmann::json(std::string(kDerivedSource)) : nlohmann::json(nullptr);
    };
    put("device_type", "device_type_source", facts.device_type);
    put("cpu_family", "cpu_family_source", facts.cpu_family);
    put("cpu_generation", "cpu_generation_source", facts.cpu_generation);
    put("marketing_name", "marketing_name_source", facts.marketing_name);
}

} // namespace

std::optional<HwSortKey> parse_hw_sort_key(std::string_view token) {
    if (token == "name") return HwSortKey::Name;
    if (token == "os") return HwSortKey::Os;
    if (token == "status") return HwSortKey::Status;
    if (token == "last_seen") return HwSortKey::LastSeen;
    if (token == "manufacturer") return HwSortKey::Manufacturer;
    if (token == "model") return HwSortKey::Model;
    if (token == "serial") return HwSortKey::Serial;
    if (token == "cpu") return HwSortKey::Cpu;
    if (token == "ram") return HwSortKey::Ram;
    if (token == "os_version") return HwSortKey::OsVersion;
    if (token == "version") return HwSortKey::Version;
    if (token == "ip") return HwSortKey::Ip;
    return std::nullopt;
}

std::string_view hw_sort_token(HwSortKey key) {
    switch (key) {
        case HwSortKey::Name: return "name";
        case HwSortKey::Os: return "os";
        case HwSortKey::Status: return "status";
        case HwSortKey::LastSeen: return "last_seen";
        case HwSortKey::Manufacturer: return "manufacturer";
        case HwSortKey::Model: return "model";
        case HwSortKey::Serial: return "serial";
        case HwSortKey::Cpu: return "cpu";
        case HwSortKey::Ram: return "ram";
        case HwSortKey::OsVersion: return "os_version";
        case HwSortKey::Version: return "version";
        case HwSortKey::Ip: return "ip";
    }
    return "name"; // unreachable; silences -Wreturn-type on some compilers
}

std::optional<HardwareListQuery> normalise_hardware_query(HardwareListQuery raw) {
    HardwareListQuery q = std::move(raw);
    if (q.os.empty()) q.os = "all";
    if (q.status.empty()) q.status = "all";
    if (q.sort.empty()) q.sort = "name";
    q.os = to_lower_ascii(q.os);
    q.status = to_lower_ascii(q.status);
    q.sort = to_lower_ascii(q.sort);

    if (q.os != "all" && q.os != "windows" && q.os != "linux" && q.os != "macos")
        return std::nullopt;
    if (q.status != "all" && q.status != "online" && q.status != "offline")
        return std::nullopt;
    if (!parse_hw_sort_key(q.sort))
        return std::nullopt;
    if (!q.tag.empty()) {
        const auto [key, value] = split_tag_filter(q.tag);
        (void)value;
        if (!TagStore::validate_key(std::string(key)))
            return std::nullopt;
    }

    q.limit = std::clamp<std::size_t>(q.limit == 0 ? 50 : q.limit, 1, 200);
    // offset is clamped against the actual result size later, in build_hardware_list_page.
    return q;
}

namespace {

constexpr std::size_t kHwArgTextMax = 256; // q / tag, matching the MCP input schema maxLength

// A string-typed argument: absent leaves `out` untouched; a non-string, or one over `max_len`
// bytes, is a refusal.
bool take_string_arg(const nlohmann::json& args, const char* key, std::size_t max_len,
                     std::string& out, std::string* why) {
    const auto it = args.find(key);
    if (it == args.end())
        return true;
    if (!it->is_string() || it->get_ref<const std::string&>().size() > max_len) {
        if (why)
            *why = std::string(key) + " must be a string of at most " + std::to_string(max_len) + " bytes";
        return false;
    }
    out = it->get<std::string>();
    return true;
}

// An enum-typed argument: absent leaves `out` untouched; anything but exactly one of `allowed`
// (case-sensitive: the schema enum is lowercase) is a refusal.
template <std::size_t N>
bool take_enum_arg(const nlohmann::json& args, const char* key,
                   const std::array<std::string_view, N>& allowed, std::string& out, std::string* why) {
    const auto it = args.find(key);
    if (it == args.end())
        return true;
    if (it->is_string()) {
        const auto& v = it->get_ref<const std::string&>();
        if (std::find(allowed.begin(), allowed.end(), std::string_view(v)) != allowed.end()) {
            out = v;
            return true;
        }
    }
    if (why)
        *why = std::string(key) + " is not one of the documented values";
    return false;
}

// An integer-typed argument bounded to [lo, hi]. JSON integers only: "50", 50.0, true and null
// are refusals, as is anything outside the bounds (never clamped).
bool take_int_arg(const nlohmann::json& args, const char* key, std::uint64_t lo, std::uint64_t hi,
                  std::size_t& out, std::string* why) {
    const auto it = args.find(key);
    if (it == args.end())
        return true;
    bool ok = it->is_number_integer();
    std::uint64_t v = 0;
    if (ok) {
        if (it->is_number_unsigned()) {
            v = it->get<std::uint64_t>();
        } else {
            const auto signed_v = it->get<std::int64_t>();
            ok = signed_v >= 0;
            if (ok)
                v = static_cast<std::uint64_t>(signed_v);
        }
    }
    if (!ok || v < lo || v > hi) {
        if (why)
            *why = std::string(key) + " must be an integer from " + std::to_string(lo) + " to " +
                   std::to_string(hi);
        return false;
    }
    out = static_cast<std::size_t>(v);
    return true;
}

} // namespace

std::optional<HardwareListQuery> hardware_query_from_args(const nlohmann::json& args, std::string* why) {
    if (!args.is_object()) {
        if (why)
            *why = "arguments must be an object";
        return std::nullopt;
    }
    HardwareListQuery q;
    constexpr std::array<std::string_view, 4> kOs{"all", "windows", "linux", "macos"};
    constexpr std::array<std::string_view, 3> kStatus{"all", "online", "offline"};
    constexpr std::array<std::string_view, 12> kSort{"name",  "os",        "status", "last_seen",
                                                     "manufacturer", "model", "serial", "cpu",
                                                     "ram",   "os_version", "version", "ip"};
    constexpr std::array<std::string_view, 2> kDir{"asc", "desc"};
    std::string dir = "asc";
    if (!take_string_arg(args, "q", kHwArgTextMax, q.q, why) ||
        !take_enum_arg(args, "os", kOs, q.os, why) ||
        !take_enum_arg(args, "status", kStatus, q.status, why) ||
        !take_enum_arg(args, "sort", kSort, q.sort, why) ||
        !take_enum_arg(args, "dir", kDir, dir, why) ||
        !take_string_arg(args, "tag", kHwArgTextMax, q.tag, why) ||
        !take_int_arg(args, "offset", 0, std::numeric_limits<std::int64_t>::max(), q.offset, why) ||
        !take_int_arg(args, "limit", 1, 200, q.limit, why))
        return std::nullopt;
    q.desc = dir == "desc";
    return q;
}

std::pair<std::vector<InventoryDeviceRow>, std::size_t>
scoped_roster(const InventoryDevicesResult& all, const authz::VisibleSet& scope) {
    std::vector<InventoryDeviceRow> out;
    std::size_t dropped = 0;
    out.reserve(all.rows.size());
    for (const auto& row : all.rows) {
        if (!authz::in_scope(scope, row.agent_id)) { ++dropped; continue; }
        out.push_back(row);
    }
    return {std::move(out), dropped};
}

HardwareCiRead classify_hardware_ci_read(const HardwareCiDetail& detail) {
    const bool truly_absent = !detail.identity &&
                              (!detail.ci.has_value() ? false : !detail.ci->has_value()) &&
                              (!detail.software || detail.software->empty()) &&
                              (!detail.tags || detail.tags->empty());
    if (truly_absent && detail.identity_degraded)
        return HardwareCiRead::RosterUnreadable; // a failed roster read is never a 404 (#5531)
    if (truly_absent)
        return HardwareCiRead::NotFound;
    // Fourth arm, after NotFound by design (see the header: a failed sections read implies the
    // record read returned a record, so it is never "nothing known").
    if (hardware_ci_sections_unreadable(detail))
        return HardwareCiRead::SectionsUnreadable;
    return HardwareCiRead::Found;
}

std::vector<std::string> hw_search_tokens(std::string_view q) {
    std::vector<std::string> tokens;
    std::string cur;
    auto flush = [&] {
        if (!cur.empty()) {
            tokens.push_back(to_lower_ascii(cur));
            cur.clear();
        }
    };
    for (char c : q) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            flush();
        } else {
            cur.push_back(c);
        }
    }
    flush();
    if (tokens.size() > 8)
        tokens.resize(8);
    return tokens;
}

bool hw_row_matches(const InventoryDeviceRow& row, const std::vector<std::string>& tokens,
                    std::string_view os, std::string_view status, std::string_view tag) {
    if (!os_token_matches(row, os) || !status_token_matches(row, status))
        return false;
    if (!tag_token_matches(row, tag))
        return false;
    if (tokens.empty())
        return true;
    const std::string haystack = hw_search_haystack(row);
    for (const auto& tok : tokens)
        if (haystack.find(tok) == std::string::npos)
            return false;
    return true;
}

std::optional<double> median_ram_gb(const std::vector<InventoryDeviceRow>& rows,
                                    std::size_t* count) {
    std::vector<double> gb;
    for (const auto& r : rows) {
        const std::string& s = r.ci_ram_bytes;
        if (is_blank_sentinel(s) || s.size() > 18 ||
            !std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isdigit(c) != 0; }))
            continue;
        const double bytes = std::stod(s);
        if (bytes > 0)
            gb.push_back(bytes / (1024.0 * 1024.0 * 1024.0));
    }
    if (count)
        *count = gb.size();
    if (gb.empty())
        return std::nullopt;
    std::sort(gb.begin(), gb.end());
    const std::size_t mid = gb.size() / 2;
    return gb.size() % 2 ? gb[mid] : (gb[mid - 1] + gb[mid]) / 2.0;
}

std::vector<std::pair<std::string, std::size_t>>
count_by_manufacturer(const std::vector<InventoryDeviceRow>& rows, std::size_t top_n) {
    std::vector<std::pair<std::string, std::size_t>> counts; // folded key -> count; first spelling kept
    std::vector<std::string> keys;
    for (const auto& r : rows) {
        std::string m = r.ci_manufacturer;
        const auto b = m.find_first_not_of(" \t");
        if (b == std::string::npos)
            continue;
        m = m.substr(b, m.find_last_not_of(" \t") - b + 1);
        if (is_blank_sentinel(m))
            continue;
        const std::string key = to_lower_ascii(m);
        const auto it = std::find(keys.begin(), keys.end(), key);
        if (it == keys.end()) {
            keys.push_back(key);
            counts.emplace_back(m, 1);
        } else {
            ++counts[static_cast<std::size_t>(it - keys.begin())].second;
        }
    }
    std::stable_sort(counts.begin(), counts.end(), [](const auto& a, const auto& b) {
        return a.second != b.second ? a.second > b.second : a.first < b.first;
    });
    if (counts.size() > top_n) {
        std::size_t other = 0;
        for (std::size_t i = top_n; i < counts.size(); ++i)
            other += counts[i].second;
        counts.resize(top_n);
        counts.emplace_back("Other", other);
    }
    return counts;
}

HardwareKpis hardware_kpis(const std::vector<InventoryDeviceRow>& roster) {
    HardwareKpis k;
    k.total = roster.size();
    k.median_ram_gb = median_ram_gb(roster, &k.ram_devices);
    k.by_manufacturer = count_by_manufacturer(roster);
    for (const auto& row : roster) {
        if (row.online)
            ++k.online;
        else
            ++k.offline;
        if (row.stale)
            ++k.stale;
        if (!is_blank_sentinel(row.ci_serial) || !is_blank_sentinel(row.ci_model))
            ++k.with_ci;
    }
    return k;
}

HardwareListPage build_hardware_list_page(std::vector<InventoryDeviceRow> roster,
                                          const HardwareListQuery& normalised) {
    HardwareListPage page;
    page.kpis = hardware_kpis(roster);

    const std::vector<std::string> tokens = hw_search_tokens(normalised.q);
    std::vector<InventoryDeviceRow> matched;
    matched.reserve(roster.size());
    for (auto& row : roster)
        if (hw_row_matches(row, tokens, normalised.os, normalised.status, normalised.tag))
            matched.push_back(std::move(row));
    page.total_matching = matched.size();

    const auto key = parse_hw_sort_key(normalised.sort);
    const HwSortKey sort_key = key ? *key : HwSortKey::Name; // normalise_hardware_query guarantees valid

    auto name_of = [](const InventoryDeviceRow& r) -> const std::string& {
        return r.hostname.empty() ? r.agent_id : r.hostname;
    };
    auto fold = [](const std::string& s) { return to_lower_ascii(s); };

    std::stable_sort(matched.begin(), matched.end(),
                     [&](const InventoryDeviceRow& a, const InventoryDeviceRow& b) {
        bool lt = false;
        bool gt = false;
        switch (sort_key) {
            case HwSortKey::Name: {
                const std::string an = fold(name_of(a)), bn = fold(name_of(b));
                lt = an < bn; gt = an > bn;
                break;
            }
            case HwSortKey::Os: {
                const std::string ao = fold(os_label(a.os)), bo = fold(os_label(b.os));
                lt = ao < bo; gt = ao > bo;
                break;
            }
            case HwSortKey::Status: {
                const int ar = status_rank(a), br = status_rank(b);
                lt = ar < br; gt = ar > br;
                break;
            }
            case HwSortKey::LastSeen: {
                lt = a.last_seen_ms < b.last_seen_ms; gt = a.last_seen_ms > b.last_seen_ms;
                break;
            }
            case HwSortKey::Manufacturer: {
                const bool ab = is_blank_sentinel(a.ci_manufacturer), bb = is_blank_sentinel(b.ci_manufacturer);
                if (ab != bb) return !ab; // blanks sort last both directions — independent of desc
                const std::string am = fold(a.ci_manufacturer), bm = fold(b.ci_manufacturer);
                lt = am < bm; gt = am > bm;
                break;
            }
            case HwSortKey::Model: {
                const bool ab = is_blank_sentinel(a.ci_model), bb = is_blank_sentinel(b.ci_model);
                if (ab != bb) return !ab; // blanks sort last both directions — independent of desc
                const std::string am = fold(a.ci_model), bm = fold(b.ci_model);
                lt = am < bm; gt = am > bm;
                break;
            }
            case HwSortKey::Serial: {
                const bool ab = is_blank_sentinel(a.ci_serial), bb = is_blank_sentinel(b.ci_serial);
                if (ab != bb) return !ab; // blanks sort last both directions — independent of desc
                const std::string am = fold(a.ci_serial), bm = fold(b.ci_serial);
                lt = am < bm; gt = am > bm;
                break;
            }
            case HwSortKey::Cpu: {
                const bool ab = is_blank_sentinel(a.ci_cpu_model), bb = is_blank_sentinel(b.ci_cpu_model);
                if (ab != bb) return !ab; // blanks sort last both directions — independent of desc
                const std::string am = fold(a.ci_cpu_model), bm = fold(b.ci_cpu_model);
                lt = am < bm; gt = am > bm;
                break;
            }
            case HwSortKey::Ram: {
                const bool ab = is_blank_sentinel(a.ci_ram_bytes), bb = is_blank_sentinel(b.ci_ram_bytes);
                if (ab != bb) return !ab; // blanks sort last both directions — independent of desc
                const std::int64_t av = parse_i64_or_min(a.ci_ram_bytes), bv = parse_i64_or_min(b.ci_ram_bytes);
                lt = av < bv; gt = av > bv;
                break;
            }
            case HwSortKey::OsVersion: {
                const bool ab = is_blank_sentinel(a.ci_os_version), bb = is_blank_sentinel(b.ci_os_version);
                if (ab != bb) return !ab; // blanks sort last both directions — independent of desc
                const std::string am = fold(a.ci_os_version), bm = fold(b.ci_os_version);
                lt = am < bm; gt = am > bm;
                break;
            }
            case HwSortKey::Version: {
                const bool ab = a.agent_version.empty(), bb = b.agent_version.empty();
                if (ab != bb) return !ab; // blanks (offline, no report) sort last — independent of desc
                const auto av = parse_semver3(a.agent_version), bv = parse_semver3(b.agent_version);
                if (av && bv) { lt = *av < *bv; gt = *av > *bv; break; }
                // Unparsable version strings fall back to a lexicographic compare so
                // the column never silently drops a row from the ordering.
                const std::string am = fold(a.agent_version), bm = fold(b.agent_version);
                lt = am < bm; gt = am > bm;
                break;
            }
            case HwSortKey::Ip: {
                const bool ab = a.ips.empty(), bb = b.ips.empty();
                // Unlike the string-valued blank checks above, an empty `ips` makes
                // `.front()` UB below — a both-offline pair (`ab && bb`) is everyday
                // fleet data, not a crafted input (governance Gate 3, CRITICAL: this
                // used to fall through to `.front()` on that pair).
                if (ab != bb) return !ab; // no live claim sorts last — independent of desc
                if (!ab) {
                    // Both non-blank: only case where .front() is safe.
                    const std::string am = fold(a.ips.front()), bm = fold(b.ips.front());
                    lt = am < bm; gt = am > bm;
                }
                // Both blank: lt/gt stay false (initialized above) — falls through to
                // the shared name/agent_id tie-break below instead of a bare tie with
                // unspecified relative order (governance Gate 8 cpp-safety: every
                // other sort key's both-blank case reaches that same tie-break; this
                // one used to short-circuit past it).
                break;
            }
        }
        if (lt != gt)
            return normalised.desc ? gt : lt;
        // Stable tie-break: name asc, then agent_id asc — deterministic across renders
        // regardless of the primary sort direction.
        const std::string an = fold(name_of(a)), bn = fold(name_of(b));
        if (an != bn)
            return an < bn;
        return a.agent_id < b.agent_id;
    });

    const std::size_t total = matched.size();
    std::size_t offset = std::min(normalised.offset, total);
    const std::size_t end = std::min(offset + normalised.limit, total);
    page.rows.assign(std::make_move_iterator(matched.begin() + static_cast<std::ptrdiff_t>(offset)),
                     std::make_move_iterator(matched.begin() + static_cast<std::ptrdiff_t>(end)));

    page.query = normalised;
    page.query.offset = offset;
    return page;
}

std::string_view derive_device_status(std::int64_t last_seen_ms, std::int64_t now_ms) noexcept {
    const bool fresh =
        last_seen_ms > 0 && now_ms - last_seen_ms <= software_list::kRowUnconfirmedAfterS * 1000;
    return fresh ? "current" : "unconfirmed";
}

nlohmann::json hardware_row_json(const InventoryDeviceRow& row, std::int64_t now_ms) {
    return nlohmann::json{
        {"agent_id", row.agent_id},
        {"hostname", row.hostname.empty() ? row.agent_id : row.hostname},
        {"os", row.os},
        {"os_label", os_label(row.os)},
        {"online", row.online},
        {"stale", row.stale},
        {"last_seen", row.last_seen},
        {"last_seen_ms", row.last_seen_ms},
        {"status", derive_device_status(row.last_seen_ms, now_ms)},
        {"ci_present", !is_blank_sentinel(row.ci_serial) || !is_blank_sentinel(row.ci_model)},
        {"serial", ci_json(row.ci_serial)},
        {"model", ci_json(row.ci_model)},
        {"manufacturer", ci_json(row.ci_manufacturer)},
        {"cpu_model", ci_json(row.ci_cpu_model)},
        {"cpu_cores", ci_json_int(row.ci_cpu_cores)},
        {"cpu_threads", ci_json_int(row.ci_cpu_threads)},
        {"ram_bytes", ci_json_int(row.ci_ram_bytes)},
        {"os_name", ci_json(row.ci_os_name)},
        {"os_version", ci_json(row.ci_os_version)},
        {"os_build", ci_json(row.ci_os_build)},
        {"arch", row.arch.empty() ? ci_json(row.ci_arch) : nlohmann::json(row.arch)},
        {"domain", ci_json(row.ci_domain)},
        {"primary_mac", ci_json(row.ci_primary_mac)},
        {"agent_version",
         row.agent_version.empty() ? nlohmann::json(nullptr) : nlohmann::json(row.agent_version)},
        {"ips", row.ips.empty() ? nlohmann::json(nullptr) : nlohmann::json(row.ips)},
        {"tags",
         [&] {
             nlohmann::json t = nlohmann::json::array();
             for (const auto& [k, v] : row.tags)
                 t.push_back({{"key", k}, {"value", v}});
             return t;
         }()},
        {"dex_score", row.dex_score < 0 ? nlohmann::json(nullptr) : nlohmann::json(row.dex_score)},
    };
}

nlohmann::json hardware_list_json(const HardwareListPage& page, bool ci_degraded,
                                  std::size_t devices_omitted, bool tags_degraded,
                                  std::int64_t now_ms) {
    nlohmann::json rows = nlohmann::json::array();
    for (const auto& row : page.rows)
        rows.push_back(hardware_row_json(row, now_ms));
    return nlohmann::json{
        {"devices", std::move(rows)},
        {"count", page.rows.size()},
        {"total_matching", page.total_matching},
        {"devices_omitted", devices_omitted},
        {"ci_degraded", ci_degraded},
        {"tags_degraded", tags_degraded},
        // #5712: a typed partial. `total_matching`, `kpis.*` and the pagination total are then LOWER
        // BOUNDS and a search/filter miss is not proof of absence (use the CI record to confirm one).
        {"roster_truncated", page.roster_truncated},
        {"roster_cap", kOfflineRosterRowCap},
        {"kpis",
         {{"total", page.kpis.total},
          {"online", page.kpis.online},
          {"offline", page.kpis.offline},
          {"stale", page.kpis.stale},
          {"with_ci", ci_degraded ? nlohmann::json(nullptr) : nlohmann::json(page.kpis.with_ci)}}},
        {"query",
         {{"q", page.query.q},
          {"os", page.query.os},
          {"status", page.query.status},
          {"sort", page.query.sort},
          {"dir", page.query.desc ? "desc" : "asc"},
          {"limit", page.query.limit},
          {"offset", page.query.offset},
          {"tag", page.query.tag}}},
    };
}

bool agent_supports_sync_now(std::string_view agent_version) noexcept {
    const auto parts = parse_semver3(agent_version);
    return parts && *parts >= kSyncNowMinAgentVersion; // lexicographic on {major, minor, patch}
}

std::string_view derive_vm_role(std::string_view vm_flag, std::string_view model) {
    if (vm_flag == "no")
        return "physical";
    if (vm_flag != "yes")
        return "unknown";
    // The model names of cloud-hosted desktops, as the vendor's device-filter guide gives them.
    for (const std::string_view name : {"Cloud PC", "Windows 365"})
        if (model.find(name) != std::string_view::npos)
            return "cloud_pc";
    return "vm";
}

nlohmann::json hardware_ci_scalars_json(const DeviceCiRecord& ci) {
    nlohmann::json j{
        {"manufacturer", ci_json(ci.manufacturer)}, {"model", ci_json(ci.model)},
        {"serial", ci_json(ci.serial)},             {"system_uuid", ci_json(ci.system_uuid)},
        {"domain", ci_json(ci.domain)},             {"ou", ci_json(ci.ou)},
        {"bios_vendor", ci_json(ci.bios_vendor)},   {"bios_version", ci_json(ci.bios_version)},
        {"bios_date", ci_json(ci.bios_date)},       {"cpu_model", ci_json(ci.cpu_model)},
        {"cpu_cores", ci_json_int(ci.cpu_cores)},   {"cpu_threads", ci_json_int(ci.cpu_threads)},
        {"ram_bytes", ci_json_int(ci.ram_bytes)},   {"disks_summary", ci_json(ci.disks_summary)},
        {"primary_mac", ci_json(ci.primary_mac)},   {"macs_summary", ci_json(ci.macs_summary)},
        {"nic_count", ci_json_int(ci.nic_count)},   {"os_name", ci_json(ci.os_name)},
        {"os_version", ci_json(ci.os_version)},     {"os_build", ci_json(ci.os_build)},
        {"arch", ci_json(ci.arch)},                 {"first_seen", ci.first_seen},
        {"last_seen", ci.last_seen},
        // v2 identity scalars (H.7). Null on a v1 record and on a section the agent could not read.
        {"chassis_type", ci_json_ph(ci.chassis_type)},
        {"chassis_serial", ci_json_ph(ci.chassis_serial)},
        {"chassis_asset_tag", ci_json_ph(ci.chassis_asset_tag)},
        {"chassis_source", ci_json_ph(ci.chassis_source)},
        {"board_vendor", ci_json_ph(ci.board_vendor)},
        {"board_product", ci_json_ph(ci.board_product)},
        {"board_serial", ci_json_ph(ci.board_serial)},
        {"board_source", ci_json_ph(ci.board_source)},
        {"machine_id_hash", ci_json_ph(ci.machine_id_hash)},
        {"machine_id_algorithm", ci_json_ph(ci.machine_id_algorithm)},
        {"machine_id_source", ci_json_ph(ci.machine_id_source)},
        // OS and posture scalars (wire positions 33-42). Null when the agent sent no value.
        {"os_display_version", ci_json_ph(ci.os_display_version)},
        {"timezone", ci_json_ph(ci.timezone)},
        {"last_boot", ci_json_ph(ci.last_boot)},
        {"os_install_date", ci_json_ph(ci.os_install_date)},
        {"directory_site", ci_json_ph(ci.directory_site)},
        {"encryption_summary", ci_json_ph(ci.encryption_summary)},
        {"mdm_enrolled", ci_json_ph(ci.mdm_enrolled)},
        {"mdm_provider", ci_json_ph(ci.mdm_provider)},
        {"vm_flag", ci_json_ph(ci.vm_flag)},
        {"hypervisor", ci_json_ph(ci.hypervisor)},
        {"vm_role", derive_vm_role(ci.vm_flag, ci.model)},
    };
    add_derived_facts(j);
    return j;
}

std::vector<std::string_view> ci_columns(const DeviceCiSectionDef& def) {
    std::vector<std::string_view> out;
    std::string_view cols = def.columns;
    while (!cols.empty()) {
        const auto comma = cols.find(',');
        out.push_back(cols.substr(0, comma));
        if (comma == std::string_view::npos)
            break;
        cols.remove_prefix(comma + 1);
    }
    return out;
}

/// `ci.sections`: one entry per section the device reported, in registry order. `complete` is true
/// only for level `ok` after the row-count and content-digest checks (`verify_section_content`).
/// Rows are served only for `ok` and `constrained` (a constrained section is a bounded or partial
/// projection, so its `complete:false` is the whole point), and never for a section whose
/// server-side integrity check failed (row-count or content-digest mismatch, #7165). Every other
/// level - `unavailable`, `permission_denied`, or a level this server does not know - renders its
/// reason and no rows, even if rows were somehow stored. The whole decision is
/// `section_serves_rows`.
ServedCiSections served_ci_sections(const DeviceCiRecord& ci, const std::vector<DeviceCiSection>& sections,
                                    DigestFn digest) {
    ServedCiSections out;
    for (std::size_t i = 0; i < kDeviceCiSectionCount; ++i) {
        const DeviceCiSectionDef& def = kDeviceCiSections[i];
        const auto it = std::ranges::find(sections, std::string_view(def.section), &DeviceCiSection::kind);
        if (it == sections.end())
            continue; // not reported by this blob: absent from the array, never a fabricated empty section
        nlohmann::json source = nullptr;
        if (std::string_view(def.section) == "chassis")
            source = ci_json_ph(ci.chassis_source);
        else if (std::string_view(def.section) == "baseboard")
            source = ci_json_ph(ci.board_source);
        else if (std::string_view(def.section) == "machine_id")
            source = ci_json_ph(ci.machine_id_source);
        // The served level/reason: the stored status reconciled with the rows actually read
        // (count, then content digest). The verdict only ever lowers ok to constrained; the rows of
        // a section whose count or digest failed are then withheld below (#7165), decided from the
        // verdict's fault, never from the token text.
        const SectionVerdict verdict = served_section_verdict(*it, digest);
        nlohmann::json rows = nlohmann::json::array();
        if (section_serves_rows(def.table != nullptr, it->level, verdict.fault)) {
            const auto cols = ci_columns(def);
            for (const auto& r : it->rows) {
                nlohmann::json row = nlohmann::json::object();
                for (std::size_t c = 0; c < cols.size(); ++c)
                    row[std::string(cols[c])] = c < r.size() ? ci_cell_json(r[c]) : nlohmann::json(nullptr);
                rows.push_back(std::move(row));
            }
        }
        out.json.push_back({{"kind", def.section},
                            {"status", verdict.level.empty() ? nlohmann::json(nullptr) : nlohmann::json(verdict.level)},
                            {"reason", ci_json_ph(verdict.reason)},
                            {"source", std::move(source)},
                            {"complete", verdict.level == "ok"},
                            {"rows", std::move(rows)}});
        out.faults.push_back(verdict.fault);
    }
    return out;
}

nlohmann::json hardware_ci_sections_json(const DeviceCiRecord& ci, const std::vector<DeviceCiSection>& sections) {
    return served_ci_sections(ci, sections).json;
}

nlohmann::json hardware_ci_json(const HardwareCiDetail& detail, std::int64_t now_secs) {
    nlohmann::json out;
    if (detail.identity) {
        out["agent_id"] = detail.identity->agent_id;
        out["hostname"] = detail.identity->hostname.empty() ? detail.identity->agent_id
                                                             : detail.identity->hostname;
        out["os"] = detail.identity->os;
        out["online"] = detail.identity->online;
        out["last_seen"] = detail.identity->last_seen;
    } else {
        out["agent_id"] = nullptr;
        out["hostname"] = nullptr;
        out["os"] = nullptr;
        out["online"] = false;
        out["last_seen"] = nullptr;
    }
    out["status"] =
        derive_device_status(detail.identity ? detail.identity->last_seen_ms : -1, now_secs * 1000);

    out["identity_state"] = detail.identity ? "found" : detail.identity_degraded ? "degraded" : "absent";

    if (!detail.ci.has_value()) {
        out["ci"] = nullptr;
        out["ci_state"] = "degraded";
    } else if (!detail.ci->has_value()) {
        out["ci"] = nullptr;
        out["ci_state"] = "absent";
    } else {
        const DeviceCiRecord& ci = **detail.ci;
        out["ci"] = hardware_ci_scalars_json(ci);
        // [] = read and nothing stored. A failed sections read never reaches this serializer:
        // both surfaces answer their retryable error first (`SectionsUnreadable`), and the
        // two record-serving surfaces always read the sections, so ci.sections null (a failed
        // or a not-read state) is not emitted by REST or MCP today; the null arms only keep
        // the serializer total.
        out["ci"]["sections"] = detail.ci_sections && *detail.ci_sections
                                    ? hardware_ci_sections_json(ci, **detail.ci_sections)
                                    : nlohmann::json(nullptr);
        out["ci_state"] = "found";
    }

    // "degraded": the sections read failed, was never made (`ci_sections` is nullopt: the caller
    // asked for `CiRead::RecordOnly`), or `ci` itself could not be read. Never "absent" for a
    // not-read detail: "absent" claims the sections were read and none stored (#7162).
    // "absent": read, nothing stored (a v1 agent or no record) - NOT "the device has none".
    out["sections_state"] = !detail.ci.has_value() || !detail.ci_sections || !*detail.ci_sections
                                ? "degraded"
                            : (*detail.ci_sections)->empty() ? "absent"
                                                             : "found";

    if (!detail.software) {
        out["software"] = nullptr;
    } else {
        nlohmann::json sw = nlohmann::json::array();
        for (const auto& e : *detail.software)
            sw.push_back({{"name", e.name}, {"version", e.version}, {"publisher", e.publisher},
                          {"install_date", e.install_date}});
        out["software"] = std::move(sw);
    }
    out["software_truncated"] = detail.software_truncated;

    if (!detail.tags) {
        out["tags"] = nullptr;
    } else {
        nlohmann::json tags = nlohmann::json::array();
        for (const auto& t : *detail.tags)
            tags.push_back({{"key", t.key}, {"value", t.value}, {"source", t.source},
                            {"updated_at", t.updated_at}});
        out["tags"] = std::move(tags);
    }
    out["agent_version"] = detail.agent_version ? nlohmann::json(*detail.agent_version) : nullptr;
    out["sync_supported"] = detail.agent_version && agent_supports_sync_now(*detail.agent_version);
    out["software_last_seen"] =
        detail.software_last_seen ? nlohmann::json(*detail.software_last_seen) : nullptr;
    return out;
}

bool apply_roster_read(InventoryDevicesResult& result, const OfflineRosterRead& eps) {
    if (eps) {
        result.roster_truncated = eps->truncated; // a partial is served and flagged, never refused
        return true;
    }
    result.roster_degraded = true; // unread, not empty
    result.ci_degraded = true;
    result.tags_degraded = true;
    return false;
}

void apply_tag_read(InventoryDevicesResult& result,
                    const std::expected<std::vector<std::string>, TagReadError>& keys,
                    const TagValuesReader& read_values) {
    if (!keys) {
        result.tags_degraded = true; // unread keys, not "no keys"
        return;
    }
    const auto values = read_values(*keys);
    if (!values) {
        result.tags_degraded = true;
        return;
    }
    for (auto& r : result.rows)
        if (const auto it = values->find(r.agent_id); it != values->end())
            r.tags.assign(it->second.begin(), it->second.end());
}

bool roster_row_online(const OfflineEndpoint& e, const std::unordered_set<std::string>& local_ids) {
    return e.live || local_ids.count(e.agent_id) > 0;
}

std::expected<std::optional<InventoryDeviceRow>, PresenceReadError>
offline_identity_row(const OfflineEndpointRead& ep, std::int64_t now_ms,
                     std::string (*human_age)(std::int64_t)) {
    if (!ep)
        return std::unexpected(ep.error());
    if (!*ep)
        return std::optional<InventoryDeviceRow>{}; // confirmed absence from the window
    const OfflineEndpoint& e = **ep;
    InventoryDeviceRow r;
    r.agent_id = e.agent_id;
    r.hostname = e.hostname;
    r.os = e.os;
    r.agent_version = e.agent_version;
    r.arch = e.arch;
    // #7551: `live` is the database's answer (a non-blank session whose last_seen_at is inside the
    // presence TTL), so a device connected to ANOTHER replica reads online here instead of being
    // hard-coded offline. It is only set when the point read was given a TTL; a read without one
    // leaves it false, which this maps to offline exactly as before.
    r.online = e.live;
    const std::int64_t age_ms = now_ms - e.last_heartbeat_ms;
    r.stale = age_ms > kHardwareStaleAfterMs; // the same test the list applies
    r.last_seen = r.online ? std::string("now") : human_age(age_ms);
    r.last_seen_ms = r.online ? now_ms : e.last_heartbeat_ms;
    return std::optional<InventoryDeviceRow>{std::move(r)};
}

void apply_identity_read(HardwareCiDetail& detail,
                         std::expected<std::optional<InventoryDeviceRow>, PresenceReadError> ident) {
    if (ident)
        detail.identity = std::move(*ident);
    else
        detail.identity_degraded = true;
}

void apply_ci_with_sections_read(HardwareCiDetail& detail,
                                 std::expected<DeviceCiWithSections, CiReadError> read) {
    if (!read) {
        // The record read itself failed: `ci` is the error, and no sections read was made.
        detail.ci = std::unexpected(read.error());
        detail.ci_sections.reset(); // NOT READ
        return;
    }
    detail.ci = std::move(read->record);
    if (read->sections_failed) {
        // The record answered but its sections did not: keep the error (never flatten it to an
        // empty list), so the REST route 503s and the MCP twin answers the same retryable error.
        detail.ci_sections = std::unexpected(CiReadError::kDegraded);
        return;
    }
    detail.ci_sections = std::vector<DeviceCiSection>{};
    // Only a v2 record carries sections; a v1 record (or no record) leaves the empty list.
    if (*detail.ci && (*detail.ci)->blob_version >= 2) {
        detail.ci_sections = std::move((*detail.ci)->sections);
        (*detail.ci)->sections.clear(); // moved-from: the sections live in `ci_sections` alone
    }
}

namespace {

/// True iff the section carries a persisted count, serves rows, and the rows read disagree with it.
bool row_count_disagrees(const DeviceCiSection& section) {
    if (!section.row_count.has_value())
        return false; // not verifiable
    if (section.level != "ok" && section.level != "constrained")
        return false; // no rows by contract: nothing to reconcile
    return static_cast<long long>(section.rows.size()) != static_cast<long long>(*section.row_count);
}

/// ok -> constrained (constrained stays) and `token` appended after any existing reason, once.
void downgrade_with(SectionVerdict& v, std::string_view token) {
    v.level = "constrained";
    if (v.reason.find(token) == std::string::npos) {
        if (!v.reason.empty())
            v.reason += ';';
        v.reason += token;
    }
}

} // namespace

SectionVerdict verify_section_row_count(const DeviceCiSection& section) {
    SectionVerdict v{section.level, section.reason};
    if (row_count_disagrees(section)) {
        downgrade_with(v, kSectionRowCountMismatchReason);
        v.fault = SectionFault::RowCount;
    }
    return v;
}

std::string_view section_fault_token(SectionFault fault) noexcept {
    switch (fault) {
    case SectionFault::RowCount:
        return kSectionRowCountMismatchReason;
    case SectionFault::Content:
        return kSectionContentDigestMismatchReason;
    case SectionFault::Unverifiable:
        return kSectionContentDigestUnverifiableReason;
    case SectionFault::None:
        break;
    }
    return {};
}

std::string_view section_fault_label(SectionFault fault) noexcept {
    switch (fault) {
    case SectionFault::RowCount:
        return "row_count_mismatch";
    case SectionFault::Content:
        return "content_digest_mismatch";
    case SectionFault::Unverifiable:
        return "digest_unverifiable";
    case SectionFault::None:
        break;
    }
    return {};
}

SectionVerdict verify_section_content(const DeviceCiSection& section) {
    return verify_section_content(section, &sha256_hex);
}

SectionVerdict verify_section_content(const DeviceCiSection& section, DigestFn digest) {
    if (digest == nullptr)
        digest = &sha256_hex;
    SectionVerdict v = verify_section_row_count(section);
    if (row_count_disagrees(section))
        return v; // the count already reports the loss; a lost row always changes the digest too
    if (!section.content_digest.has_value())
        return v; // not compared: served as the count rule left it
    if (classify_stored_digest(*section.content_digest) == StoredDigestForm::kOtherLayout)
        return v; // a well-formed digest of another layout version: unchecked. Anything else that
                  // is not the current form falls through to the comparison and mismatches.
    if (section.level != "ok" && section.level != "constrained")
        return v; // no rows by contract: nothing to hash
    const auto idx = device_ci_section_index(section.kind);
    if (!idx || kDeviceCiSections[*idx].table == nullptr)
        return v; // not a table-backed registered kind: no digest to compare
    const auto computed = section_content_digest(kDeviceCiSections[*idx], section.rows, digest);
    if (computed.has_value() && *computed == *section.content_digest)
        return v;
    if (!computed.has_value()) {
        // The provider failed: a fault of this server, not of the rows (owner ruling 2026-11-09).
        downgrade_with(v, kSectionContentDigestUnverifiableReason);
        v.fault = SectionFault::Unverifiable;
        return v;
    }
    downgrade_with(v, kSectionContentDigestMismatchReason);
    v.fault = SectionFault::Content;
    return v;
}

SectionVerdict served_section_verdict(const DeviceCiSection& section, DigestFn digest) {
    const auto idx = device_ci_section_index(section.kind);
    if (!idx || kDeviceCiSections[*idx].table == nullptr)
        return SectionVerdict{section.level, section.reason}; // never compared: served as stored
    return verify_section_content(section, digest);
}

} // namespace yuzu::server
