#pragma once

// mgmt_posture_parsers.hpp -- pure parsers and row formatters for the mgmt_posture
// plugin: which management plane controls the device. Header-only and portable so
// the unit tests run on every host; no file I/O, no subprocess, no OS header.
//
// Linux: SSSD active-domain classification (sssd.conf + conf.d merged view) and the
// IPA default.conf realm check. macOS: `profiles status -type enrollment`. Windows: the
// bounded registry reads (Entra tenant, MDM enrolment) and the join-status classifier.
// device_identity
// owns the domain / OU / joined rows and they are never re-emitted here.
//
// The `status|posture|...` row is NOT built here; the legs' report_posture owns it.

#include <ini_parse.hpp>
#include <yuzu/agent/win_registry_read.hpp>
#include <yuzu/string_utils.hpp>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::mgmt_posture {

enum class Plane { none, workgroup, ad, aad, hybrid, ipa, unknown };

/// `unknown` is emitted only on a refused read.
inline std::string_view plane_token(Plane p) {
    switch (p) {
    case Plane::none:
        return "none";
    case Plane::workgroup:
        return "workgroup";
    case Plane::ad:
        return "ad";
    case Plane::aad:
        return "aad";
    case Plane::hybrid:
        return "hybrid";
    case Plane::ipa:
        return "ipa";
    case Plane::unknown:
        return "unknown";
    }
    return "unknown";
}

namespace detail {

inline std::string trim(std::string_view s) {
    constexpr std::string_view ws = " \t\r\n";
    const auto b = s.find_first_not_of(ws);
    if (b == std::string_view::npos)
        return {};
    const auto e = s.find_last_not_of(ws);
    return std::string(s.substr(b, e - b + 1));
}

inline std::string lower(std::string_view s) {
    std::string out(s);
    std::ranges::transform(out, out.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

} // namespace detail

using yuzu::shared::IniDoc;
using yuzu::shared::parse_ini;

// ---------------------------------------------------------------------------
// SSSD
// ---------------------------------------------------------------------------

struct SssdFacts {
    std::vector<std::string> active_domains;                    ///< query order
    std::map<std::string, std::string> id_provider_by_domain;   ///< lowercased
    bool domains_key_present = false; ///< false -> caller reports linux:mgmt_posture:sssd_conf:no_domains_key
};

namespace detail {

inline const std::string* find_key(const IniDoc& doc, const std::string& section,
                                   const std::string& key) {
    const auto s = doc.sections.find(section);
    if (s == doc.sections.end())
        return nullptr;
    const auto k = s->second.find(key);
    return k == s->second.end() ? nullptr : &k->second;
}

} // namespace detail

/// Declared domains are the `[domain/<name>]` sections whose name has no `/`: sssd.conf(5)
/// forbids `/` in a domain name, so `[domain/parent/child]` (the trusted-subdomain section
/// shape) is not a top-level domain. ACTIVE domains, in order: the names in
/// `[sssd] domains = a, b` that have a declared section and are not `enabled = false`, then
/// any declared domain with `enabled = true` not already listed. With no `domains` key only
/// the `enabled = true` domains are active, in file order: sssd.conf(5) enables a domain
/// whose `enabled` is unset only if it is listed in `domains`. `id_provider` under `[sssd]`
/// is meaningless and ignored.
inline SssdFacts sssd_facts(const IniDoc& doc) {
    constexpr std::string_view prefix = "domain/";
    SssdFacts f;

    std::vector<std::string> declared;
    for (const auto& sec : doc.section_order) {
        if (sec.size() <= prefix.size() || sec.compare(0, prefix.size(), prefix) != 0)
            continue;
        const std::string name = sec.substr(prefix.size());
        if (name.find('/') != std::string::npos)
            continue;
        declared.push_back(name);
        if (const auto* p = detail::find_key(doc, sec, "id_provider"))
            f.id_provider_by_domain[name] = detail::lower(*p);
    }

    const auto enabled_of = [&](const std::string& name) -> std::optional<bool> {
        const auto* e = detail::find_key(doc, std::string(prefix) + name, "enabled");
        if (!e)
            return std::nullopt;
        const auto v = detail::lower(*e);
        if (v == "false")
            return false;
        if (v == "true")
            return true;
        return std::nullopt;
    };
    const std::set<std::string> declared_set(declared.begin(), declared.end());
    std::set<std::string> active_set;
    const auto is_declared = [&](const std::string& n) { return declared_set.contains(n); };
    const auto is_active = [&](const std::string& n) { return active_set.contains(n); };
    const auto activate = [&](const std::string& n) {
        active_set.insert(n);
        f.active_domains.push_back(n);
    };

    const auto* list = detail::find_key(doc, "sssd", "domains");
    f.domains_key_present = list != nullptr;
    if (!list) {
        for (const auto& n : declared)
            if (enabled_of(n) == true)
                activate(n);
        return f;
    }

    std::string tok;
    const auto flush = [&] {
        if (!tok.empty() && is_declared(tok) && enabled_of(tok) != false && !is_active(tok))
            activate(tok);
        tok.clear();
    };
    for (char c : *list) {
        if (c == ',' || c == ' ' || c == '\t')
            flush();
        else
            tok += c;
    }
    flush();
    for (const auto& n : declared)
        if (enabled_of(n) == true && !is_active(n))
            activate(n);
    return f;
}

/// True when `[global]` has a non-empty `realm` (ipa-client-install's default.conf).
inline bool parse_ipa_default_conf_has_realm(const IniDoc& doc) {
    const auto* r = detail::find_key(doc, "global", "realm");
    return r && !r->empty();
}

/// First active domain (SSSD query order) whose id_provider is ad or ipa decides;
/// otherwise an ipa default.conf means ipa; otherwise none.
inline Plane classify_linux(const std::optional<SssdFacts>& sssd,
                                          bool ipa_default_conf_present) {
    if (sssd) {
        for (const auto& dom : sssd->active_domains) {
            const auto it = sssd->id_provider_by_domain.find(dom);
            if (it == sssd->id_provider_by_domain.end())
                continue;
            if (it->second == "ad")
                return Plane::ad;
            if (it->second == "ipa")
                return Plane::ipa;
        }
    }
    return ipa_default_conf_present ? Plane::ipa : Plane::none;
}

/// conf.d entry selection, OS-free so the filter, byte order and cap are unit-tested.
/// A snippet is a regular-looking `*.conf` name that is not a dotfile.
inline bool is_snippet_name(std::string_view n) {
    return n.size() > 5 && n[0] != '.' && n.ends_with(".conf");
}

/// Sorts byte-wise (approximates SSSD's locale collation) and cuts to `cap`; cutting sets
/// `too_many` so the caller reports constrained instead of silently ignoring a snippet.
inline void finalize_snippets(std::vector<std::string>& names, std::size_t cap, bool& too_many) {
    std::sort(names.begin(), names.end());
    if (names.size() > cap) {
        names.resize(cap);
        too_many = true;
    }
}

// ---------------------------------------------------------------------------
// macOS `profiles status -type enrollment`
// ---------------------------------------------------------------------------

struct ProfilesEnrollment {
    std::optional<bool> dep_enrolled;
    std::optional<bool> mdm_enrolled;
    std::string mdm_server_host; ///< host component only, never the path (may hold a token)

    /// The MDM line is the one the posture rows report; a DEP-only text is not recognised.
    bool recognised() const { return mdm_enrolled.has_value(); }
};

namespace detail {

inline std::string url_host(std::string_view url) {
    if (const auto s = url.find("://"); s != std::string_view::npos)
        url.remove_prefix(s + 3);
    url = url.substr(0, url.find_first_of("/?#"));
    if (const auto at = url.rfind('@'); at != std::string_view::npos)
        url.remove_prefix(at + 1);
    if (!url.empty() && url.front() == '[') {
        const auto close = url.find(']');
        return std::string(url.substr(0, close == std::string_view::npos ? url.size() : close + 1));
    }
    return std::string(url.substr(0, url.find(':')));
}

} // namespace detail

inline ProfilesEnrollment parse_profiles_status(std::string_view text) {
    ProfilesEnrollment out;
    size_t pos = 0;
    while (pos <= text.size()) {
        auto nl = text.find('\n', pos);
        if (nl == std::string_view::npos)
            nl = text.size();
        const std::string_view line = text.substr(pos, nl - pos);
        pos = nl + 1;
        const auto colon = line.find(':');
        if (colon == std::string_view::npos)
            continue;
        const auto key = detail::lower(detail::trim(line.substr(0, colon)));
        const auto val = detail::trim(line.substr(colon + 1));
        const auto lv = detail::lower(val);
        // Whole leading word only: "Yes (User Approved)" is yes, "Yesterday"/"None" are not.
        std::optional<bool> yn;
        const auto first_word = std::string_view{lv}.substr(0, lv.find_first_of(" \t("));
        if (first_word == "yes")
            yn = true;
        else if (first_word == "no")
            yn = false;

        if (key == "enrolled via dep" || key == "mdm enrollment") {
            if (!yn)
                continue;
            (key == "mdm enrollment" ? out.mdm_enrolled : out.dep_enrolled) = yn;
        } else if (key == "mdm server") {
            out.mdm_server_host = detail::url_host(val);
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// Windows registry reads (pure over the bounded reader's result)
// ---------------------------------------------------------------------------

/// Why a value or child key could not be read: `refused` is an access denial (never
/// absence); otherwise `cause` is the token tail (win32_<n>, bad_value, too_many).
struct Fault {
    bool refused = false;
    std::string cause;
};

namespace detail {

constexpr std::uint32_t kRegSz = 1, kRegExpandSz = 2, kRegDword = 4, kRegQword = 11;

/// One requested value of one child: the reader reports a failed value on RegValue.win_error
/// while the root result stays clean, so every caller goes through this classifier.
struct ValueRead {
    enum class State { value, absent, refused, failed } state = State::failed;
    std::string text;
    std::uint64_t number = 0;
    std::string cause; ///< failed only
};

inline ValueRead read_value(const yuzu::agent::win::RegKeyValues& k, std::string_view name,
                            bool numeric) {
    using S = ValueRead::State;
    ValueRead out;
    const auto it = std::ranges::find_if(k.values, [&](const auto& v) { return v.name == name; });
    if (it == k.values.end()) { // the total cap ended the walk before this child's values
        out.cause = "too_many";
        return out;
    }
    if (!it->present) {
        if (it->win_error == 2)
            out.state = S::absent;
        else if (it->win_error == 5)
            out.state = S::refused;
        else
            out.cause = "win32_" + std::to_string(it->win_error);
        return out;
    }
    if (it->win_error != 0) {
        out.cause = "win32_" + std::to_string(it->win_error);
        return out;
    }
    const bool text_type = it->type == kRegSz || it->type == kRegExpandSz;
    const bool num_type = it->type == kRegDword || it->type == kRegQword;
    if (numeric ? !num_type : !text_type) {
        out.cause = "bad_value";
        return out;
    }
    out.state = S::value;
    out.text = it->text;
    out.number = it->number;
    return out;
}

/// A child that could not be opened: 2 or 3 is a key deleted since it was listed (silent),
/// 5 refused, any other code failed. Returns true when the child's values are usable.
inline bool child_usable(const yuzu::agent::win::RegKeyValues& k, bool& undetermined,
                         std::vector<Fault>& faults) {
    if (k.win_error == 0)
        return true;
    if (k.win_error == 2 || k.win_error == 3)
        return false;
    undetermined = true;
    faults.push_back(k.win_error == 5 ? Fault{true, {}}
                                      : Fault{false, "win32_" + std::to_string(k.win_error)});
    return false;
}

inline void note_fault(const ValueRead& v, bool& undetermined, std::vector<Fault>& faults) {
    undetermined = true;
    faults.push_back({v.state == ValueRead::State::refused, v.cause});
}

/// Children in key-name order.
inline std::vector<const yuzu::agent::win::RegKeyValues*>
sorted_children(const yuzu::agent::win::RegRead& r) {
    std::vector<const yuzu::agent::win::RegKeyValues*> out;
    for (const auto& k : r.keys)
        out.push_back(&k);
    std::ranges::sort(out, {}, &yuzu::agent::win::RegKeyValues::child);
    return out;
}

} // namespace detail

struct CloudJoin {
    std::vector<std::string> tenants; ///< sorted, de-duplicated, non-empty
    bool undetermined = false;        ///< a child or its TenantId was refused or failed
    std::vector<Fault> faults;
};

/// HKLM ...\CloudDomainJoin\JoinInfo, each child, value TenantId. A child whose TenantId is
/// absent or empty is not a join record.
inline CloudJoin parse_cloud_join(const yuzu::agent::win::RegRead& r) {
    using S = detail::ValueRead::State;
    CloudJoin out;
    std::set<std::string> tenants;
    for (const auto* k : detail::sorted_children(r)) {
        if (!detail::child_usable(*k, out.undetermined, out.faults))
            continue;
        const auto v = detail::read_value(*k, "TenantId", false);
        if (v.state == S::value && !v.text.empty())
            tenants.insert(v.text);
        else if (v.state == S::refused || v.state == S::failed)
            detail::note_fault(v, out.undetermined, out.faults);
    }
    out.tenants.assign(tenants.begin(), tenants.end());
    return out;
}

struct Enrolments {
    std::vector<std::string> enrolled; ///< one provider host per enrolled child, key-name order
    bool undetermined = false;         ///< a child, its URL or its state was refused or failed
    std::vector<Fault> faults;
};

/// HKLM SOFTWARE\Microsoft\Enrollments, each child, values DiscoveryServiceFullURL and
/// EnrollmentState. An enrolment is a child with a non-empty discovery URL and a state that is
/// absent or 1; the OS-internal children without a URL are not enrolments.
inline Enrolments parse_enrollments(const yuzu::agent::win::RegRead& r) {
    using S = detail::ValueRead::State;
    Enrolments out;
    for (const auto* k : detail::sorted_children(r)) {
        if (!detail::child_usable(*k, out.undetermined, out.faults))
            continue;
        const auto url = detail::read_value(*k, "DiscoveryServiceFullURL", false);
        if (url.state == S::refused || url.state == S::failed) {
            detail::note_fault(url, out.undetermined, out.faults);
            continue;
        }
        if (url.state == S::absent || url.text.empty())
            continue;
        const auto st = detail::read_value(*k, "EnrollmentState", true);
        if (st.state == S::refused || st.state == S::failed)
            detail::note_fault(st, out.undetermined, out.faults);
        else if (st.state == S::absent || st.number == 1)
            out.enrolled.push_back(detail::url_host(url.text));
    }
    return out;
}

/// Entra join answer: unknown when a read was refused or failed.
enum class Entra { yes, no, unknown };

/// NETSETUP_JOIN_STATUS (0 unknown, 1 unjoined, 2 workgroup, 3 domain) with the Entra answer.
/// An unknown Entra answer never reads as a plane that depends on it.
inline Plane classify_windows(std::uint32_t join_status, Entra entra) {
    if (entra == Entra::unknown || join_status == 0 || join_status > 3)
        return Plane::unknown;
    if (join_status == 3)
        return entra == Entra::yes ? Plane::hybrid : Plane::ad;
    if (entra == Entra::yes)
        return Plane::aad;
    return join_status == 2 ? Plane::workgroup : Plane::none;
}

// ---------------------------------------------------------------------------
// Row formatters (DATA rows only; no status row)
// ---------------------------------------------------------------------------

enum class Presence { present, absent, unknown };

inline std::string posture_row(std::string_view key, std::string_view value) {
    std::string r(key);
    r += '|';
    r += yuzu::util::safe_output_field(yuzu::util::sanitize_utf8(std::string{value}));
    return r;
}

namespace detail {
inline std::string_view bool_token(std::optional<bool> b) {
    return b ? (*b ? "true" : "false") : "-";
}
inline std::string_view or_dash(const std::string& s) { return s.empty() ? std::string_view("-") : std::string_view(s);
}
} // namespace detail

/// [plane, mdm_enrolled|-, mdm_provider|-, tenant_id|-, krb5_keytab]
inline std::vector<std::string> linux_rows(Plane plane, Presence keytab) {
    const std::string_view kt = keytab == Presence::present  ? "present"
                                : keytab == Presence::absent ? "absent"
                                                             : "-";
    return {posture_row("plane", plane_token(plane)), posture_row("mdm_enrolled", "-"),
            posture_row("mdm_provider", "-"), posture_row("tenant_id", "-"),
            posture_row("krb5_keytab", kt)};
}

/// [plane|-, mdm_enrolled, mdm_provider, tenant_id|-]. plane is `-` because AD binding
/// is device_identity's `domain` action and is never re-emitted here.
inline std::vector<std::string> macos_rows(const ProfilesEnrollment& p) {
    return {posture_row("plane", "-"),
            posture_row("mdm_enrolled", detail::bool_token(p.mdm_enrolled)),
            posture_row("mdm_provider", detail::or_dash(p.mdm_server_host)),
            posture_row("tenant_id", "-")};
}

/// [plane, mdm_enrolled|-, mdm_provider|-, tenant_id|-]. `mdm_enrolled` is `-` when undetermined.
inline std::vector<std::string> windows_rows(Plane plane, std::optional<bool> mdm_enrolled,
                                             const std::string& provider,
                                             const std::string& tenant) {
    return {posture_row("plane", plane_token(plane)),
            posture_row("mdm_enrolled", detail::bool_token(mdm_enrolled)),
            posture_row("mdm_provider", detail::or_dash(provider)),
            posture_row("tenant_id", detail::or_dash(tenant))};
}

} // namespace yuzu::mgmt_posture
