#pragma once

/**
 * device_identity_linux.hpp -- the Linux `domain` decision, pure so every host tests it. The domain
 * is the directory domain the host is joined to, never a value from DNS configuration. The reads
 * (sssd's InfoPipe, `realm list`, /etc/sssd/sssd.conf) are the plugin's; each is handed in as text
 * or as an object-path list, with nullopt for a source that could not be read.
 */

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstddef>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <ini_parse.hpp>
#include <yuzu/string_utils.hpp>

namespace yuzu::device_identity::linux_dir {

/// A DNS name is at most 253 characters; a longer name is not a domain.
inline constexpr std::size_t kMaxDomainName = 253;

inline constexpr std::string_view kInfoPipeDomainsPrefix = "/org/freedesktop/sssd/infopipe/Domains/";

namespace detail {

inline bool is_name(std::string_view name) {
    return !name.empty() && name.size() <= kMaxDomainName &&
           name.find('\0') == std::string_view::npos;
}

} // namespace detail

/// The domain name an InfoPipe object path carries: `<prefix>example_2ecom` is `example.com`.
/// sd-bus escapes every byte that is not a letter or digit as `_` and two hex digits. A wrong
/// prefix, a character outside the escape grammar, a truncated or non-hex escape, a NUL and an
/// empty or over-long label are all refused.
inline std::optional<std::string> sssd_domain_from_object_path(std::string_view path) {
    if (!path.starts_with(kInfoPipeDomainsPrefix))
        return std::nullopt;
    const std::string_view label = path.substr(kInfoPipeDomainsPrefix.size());
    std::string name;
    for (std::size_t i = 0; i < label.size(); ++i) {
        const char c = label[i];
        if (c == '_') {
            if (i + 2 >= label.size())
                return std::nullopt; // truncated escape
            const char* hex = label.data() + i + 1;
            unsigned byte = 0;
            const auto [end, ec] = std::from_chars(hex, hex + 2, byte, 16);
            if (ec != std::errc{} || end != hex + 2)
                return std::nullopt; // not two hex digits
            name += static_cast<char>(byte);
            i += 2;
        } else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
            name += c;
        } else {
            return std::nullopt;
        }
    }
    return detail::is_name(name) ? std::optional<std::string>{std::move(name)} : std::nullopt;
}

/// The `domain-name:` of the first Active Directory realm in `realm list` output: an entry (a line
/// at column 0 and the indented lines under it) whose `server-software:` is `active-directory`.
/// CR, tabs and blanks around a value are dropped. A realm of another kind (FreeIPA) is not an AD
/// join, and no AD realm, or one with no non-empty `domain-name:`, is nullopt.
inline std::optional<std::string> parse_realm_list_domain(std::string_view output) {
    constexpr std::string_view name_key = "domain-name:";
    constexpr std::string_view software_key = "server-software:";
    std::string domain;
    bool active_directory = false;
    std::size_t pos = 0;
    while (pos < output.size()) {
        auto end = output.find('\n', pos);
        if (end == std::string_view::npos)
            end = output.size();
        const std::string_view raw = output.substr(pos, end - pos);
        pos = end + 1;
        const std::string line = yuzu::shared::ini_trim(raw);
        if (line.empty())
            continue;
        if (raw.front() != ' ' && raw.front() != '\t') { // a new realm entry
            if (active_directory && !domain.empty())
                return domain;
            domain.clear();
            active_directory = false;
        } else if (line.starts_with(name_key)) {
            const std::string value =
                yuzu::shared::ini_trim(std::string_view(line).substr(name_key.size()));
            if (domain.empty() && detail::is_name(value))
                domain = value;
        } else if (line.starts_with(software_key)) {
            active_directory =
                yuzu::shared::ini_trim(std::string_view(line).substr(software_key.size())) ==
                "active-directory";
        }
    }
    return active_directory && !domain.empty() ? std::optional<std::string>{domain} : std::nullopt;
}

/// The domain of the first `[domain/<name>]` section of sssd.conf that names one: its `ad_domain`,
/// else its own name when `id_provider = ad`. A section is considered by sssd.conf(5)'s rule: its
/// own `enabled = true` always counts and `enabled = false` never does; with `enabled` unset, only
/// the names `[sssd] domains=` lists (comma separated, blanks around a name dropped, names compared
/// exactly) count, and a file without that line considers every section. None is nullopt.
inline std::optional<std::string> parse_sssd_conf_domain(std::string_view text) {
    constexpr std::string_view prefix = "domain/";
    const auto doc = yuzu::shared::parse_ini(text);
    std::optional<std::set<std::string>> listed;
    if (const auto sssd = doc.sections.find("sssd"); sssd != doc.sections.end()) {
        if (const auto list = sssd->second.find("domains"); list != sssd->second.end()) {
            listed.emplace();
            std::size_t pos = 0;
            while (pos <= list->second.size()) {
                auto end = list->second.find(',', pos);
                if (end == std::string::npos)
                    end = list->second.size();
                if (auto name = yuzu::shared::ini_trim(std::string_view(list->second).substr(pos, end - pos));
                    !name.empty())
                    listed->insert(std::move(name));
                pos = end + 1;
            }
        }
    }
    for (const auto& section : doc.section_order) {
        if (!section.starts_with(prefix))
            continue;
        const auto& keys = doc.sections.at(section);
        const std::string name = section.substr(prefix.size());
        bool considered = !listed || listed->contains(name);
        if (const auto flag = keys.find("enabled"); flag != keys.end()) {
            std::string value = flag->second;
            std::ranges::transform(value, value.begin(), [](unsigned char c) { return std::tolower(c); });
            if (value == "true")
                considered = true;
            else if (value == "false")
                considered = false;
        }
        if (!considered)
            continue;
        if (const auto ad = keys.find("ad_domain"); ad != keys.end() && detail::is_name(ad->second))
            return ad->second;
        if (const auto provider = keys.find("id_provider");
            provider != keys.end() && provider->second == "ad" && detail::is_name(name))
            return name;
    }
    return std::nullopt;
}

/// A domain sssd's InfoPipe lists: its object path and its `provider` property.
struct InfoPipeDomain {
    std::string path;
    std::string provider;
};

/// sssd's `provider` of an Active Directory domain.
inline constexpr std::string_view kAdProvider = "ad";

struct DomainRows {
    std::vector<std::string> rows;
    int rc = 0;
};

/// The `domain` rows. Each source is a callable that reads it on demand and returns nullopt when it
/// could not be read: InfoPipe's domains, `realm list` output (a run that exited 0), sssd.conf text
/// (an absent file reads as ""). A later source is read only when the earlier ones did not settle
/// the answer. Only an Active Directory domain is a join: an InfoPipe domain of another provider
/// names nothing. sssd's answer of no domain at all is final: not joined. Otherwise the first
/// source that names a domain wins and the host is joined. A source that read cleanly and named no
/// domain answers "not joined"; an InfoPipe list whose AD domains do not decode answered nothing,
/// so it does not. When no source answered there are no rows and rc 1, so the daily sync skips the
/// cycle instead of storing "not joined" for a host it could not read.
template <typename InfoPipe, typename Realm, typename SssdConf>
inline DomainRows linux_domain_rows(InfoPipe&& infopipe_domains, Realm&& realm_output,
                                    SssdConf&& sssd_conf_text) {
    const auto joined = [](const std::string& name) {
        return DomainRows{{"domain|" + yuzu::util::safe_output_field(name), "joined|true"}, 0};
    };
    bool answered = false; // a source read cleanly and named no domain
    if (const auto domains = infopipe_domains()) {
        if (domains->empty())
            return {{"domain|N/A", "joined|false"}, 0}; // sssd answered: it has no domain
        bool undecoded = false;
        for (const auto& domain : *domains) {
            if (domain.provider != kAdProvider)
                continue;
            if (const auto name = sssd_domain_from_object_path(domain.path))
                return joined(*name);
            undecoded = true;
        }
        answered = !undecoded;
    }
    if (const auto realm = realm_output()) {
        if (const auto name = parse_realm_list_domain(*realm))
            return joined(*name);
        answered = true;
    }
    if (const auto conf = sssd_conf_text()) {
        if (const auto name = parse_sssd_conf_domain(*conf))
            return joined(*name);
        answered = true;
    }
    if (answered)
        return {{"domain|N/A", "joined|false"}, 0};
    return {{}, 1};
}

} // namespace yuzu::device_identity::linux_dir
