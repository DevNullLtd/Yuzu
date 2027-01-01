#include "sync_source_installed_software.hpp"

#include "installed_software_v3.hpp"
#include "local_dispatcher.hpp"
#include "sync_canonical.hpp" // sanitize_utf8_strict / clamp_field / sha256_hex

#include <inventory_status_row.hpp> // the status-row grammar shared with the producing plugins
#include <middleware_products.hpp>  // the middleware product table (title/vendor/ecosystem/kind)
#include <spdlog/spdlog.h>
#include <yuzu/install_row_attributes.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::agent {

namespace {

// The raw-row bound and the field clamp are the writer's caps (kV3MaxRows / kV3MaxFieldLen,
// installed_software_v3.hpp, which mirror server/core/src/inventory_blob_v3.hpp), so the
// server's parse neither truncates nor drops differently from what this source hashed. The
// blob and section byte caps live with the writer too.

// ── shared line/token splitters (installed_apps + the pkg/wof adapters) ──

// Calls `fn(line)` for every non-empty line (CRLF-tolerant) until it returns false.
template <class Fn> void for_each_line(const std::string& out, Fn&& fn) {
    std::size_t pos = 0;
    while (pos < out.size()) {
        std::size_t eol = out.find('\n', pos);
        if (eol == std::string::npos)
            eol = out.size();
        std::string_view line(out.data() + pos, eol - pos);
        while (!line.empty() && (line.back() == '\r'))
            line.remove_suffix(1);
        pos = eol + 1;
        if (line.empty())
            continue;
        if (!fn(line))
            return;
    }
}

// Split on '|' into at most `max` tokens; anything past the max-th token is dropped.
// `escaped` additionally treats `\|` as field text, not a separator (the wire form
// yuzu::util::safe_output_field gives a literal pipe). That is the `inv|` daily-sync row's own
// escape: it never emits a literal backslash (replaced by '/'). The `list` rows use the
// backslash-preserving yuzu::shared::row_field and are not parsed here. Tokens stay views of the raw line, so an escaped pipe keeps its `\`.
std::vector<std::string_view> split_tokens(std::string_view line, std::size_t max,
                                           bool escaped = false) {
    std::vector<std::string_view> tok;
    std::size_t fp = 0;
    while (tok.size() < max) {
        std::size_t bar = line.find('|', fp);
        while (escaped && bar != std::string_view::npos && bar > fp && line[bar - 1] == '\\')
            bar = line.find('|', bar + 1);
        if (bar == std::string_view::npos) {
            tok.push_back(line.substr(fp));
            break;
        }
        tok.push_back(line.substr(fp, bar - fp));
        fp = bar + 1;
    }
    return tok;
}

// Undo yuzu::util::safe_output_field's pipe escape (`\|` -> `|`) on a free-text token.
std::string unescape_pipes(std::string_view t) {
    std::string out;
    out.reserve(t.size());
    for (std::size_t i = 0; i < t.size(); ++i) {
        if (t[i] == '\\' && i + 1 < t.size() && t[i + 1] == '|')
            continue; // drop the escape, keep the pipe
        out += t[i];
    }
    return out;
}

AdaptedRows failed(std::string reason) {
    AdaptedRows r;
    r.status = AdaptedRows::Status::failed;
    r.reason = std::move(reason);
    return r;
}

// `pkg_inventory` grammar (pkg_inventory_parsers.hpp format_manager_row /
// format_package_row / format_store_row), shared by msi_packages.list_inventory
// (msi_packages_inventory.hpp): exactly one
// `status|<action>|<supported|constrained|unsupported>|<tokens or ->` row, plus
// data rows. The status row is read by yuzu::shared::parse_status_row
// (agents/shared/inventory_status_row.hpp, the helper both plugins format it
// with): it owns the field positions, the level vocabulary and the same-action
// rule, and returns field 4 at every level. Status decides success; malformed
// DATA rows are dropped. A status row answering a different action (or too short) is
// not counted; zero counted rows -> "bad status". A same-action row with an unknown
// level IS counted but carries no level, so it fails validation as "bad status" too
// (alone, or as the second row beside a valid one).
//
// A `constrained` level contributes no rows (Status::constrained, reason = field 4): the answer
// says the read was incomplete, so the collector reports a status-only section and the server
// keeps the facet's rows (they read as unconfirmed). Field 4 surfaces as `reason` under
// constrained only; supported and unsupported leave it empty.
template <class OnRow>
AdaptedRows adapt_pkg_inventory(const std::string& out, std::string_view action, OnRow on_row,
                                bool escaped = false, std::size_t max_tokens = 10) {
    AdaptedRows res;
    int status_rows = 0;
    std::optional<yuzu::shared::StatusLevel> level;
    std::string reason;
    for_each_line(out, [&](std::string_view line) {
        // Each caller passes its widest row plus one (store rows are nine tokens, driver rows ten,
        // Homebrew package rows eleven) so an over-wide row fails the `!= N` width checks instead
        // of being truncated to a valid width.
        const auto tok = split_tokens(line, max_tokens, escaped);
        if (yuzu::shared::is_status_line(tok)) {
            if (auto row = yuzu::shared::parse_status_row(tok, action)) {
                ++status_rows;
                level = row->level;
                reason = std::move(row->tokens);
            }
            return true;
        }
        on_row(tok, res.entries);
        return res.entries.size() <= kV3MaxRows;
    });
    if (status_rows != 1 || !level)
        return failed("bad status");
    if (*level == yuzu::shared::StatusLevel::constrained) {
        // A known-incomplete set is never published as rows.
        res.entries.clear();
        res.status = AdaptedRows::Status::constrained;
        res.reason = std::move(reason);
        return res;
    }
    if (*level == yuzu::shared::StatusLevel::unsupported) {
        res.entries.clear();
        res.status = AdaptedRows::Status::unsupported;
    }
    return res;
}

// Manager token (a `manager|<token>|...` row or a `package|<token>|...` row) -> ecosystem, as
// data. `package_action` names the ONE action whose package rows this manager's token maps in
// (so a snap row inside `packages`, or a homebrew row inside `store_packages`, stays unmapped);
// `presence_row` is whether a present `managers` row for it becomes an installed_software
// entry, and `presence_publisher` the constant vendor of that presence row (empty: the table
// declares none, so `vendor_or_origin` labels it `via:<ecosystem>`). A manager absent from this
// table maps to nothing. The ecosystem values are written as
// `.ecosystem = "..."` so tests/test_software_vocabulary_consistency.py still reads every
// ecosystem this file emits.
//
// The table maps names only: a new manager also needs its own row-shape arm in the adapter
// (store_packages branches on snap vs flatpak for the field layout). A row the table does not
// cover is counted differently per action: an unlisted manager's `packages` row is NOT seen,
// while its `store_packages` and present `managers` rows are seen but not mapped -- each
// adapter's row filter decides that; the `package_action` column only says where a listed
// manager maps.
constexpr std::string_view kActionManagers = "managers";
constexpr std::string_view kActionPackages = "packages";
constexpr std::string_view kActionStorePackages = "store_packages";

// The `packages` row widths and the Homebrew field positions (parse_pkg_inventory_packages_output
// holds the grammar): the five-token row every manager can emit, and the eleven-token Homebrew
// row that adds install_time|tap|on_request|scope|owner|prefix after the kind.
constexpr std::size_t kPkgRowTokens = 5;
constexpr std::size_t kHomebrewRowTokens = 11;
constexpr std::size_t kHomebrewInstallTimeTok = 5; // epoch seconds, or `-`
constexpr std::size_t kHomebrewScopeTok = 8;       // `machine` or `user`
constexpr std::size_t kHomebrewPrefixTok = 10;     // `/opt/homebrew`, `~/homebrew`, ...

struct ManagerEcosystem {
    std::string_view manager;
    std::string_view ecosystem;
    std::string_view package_action;
    bool presence_row{false};
    std::string_view presence_publisher{};
};

constexpr ManagerEcosystem kManagerEcosystems[] = {
    {.manager = "homebrew",
     .ecosystem = "brew",
     .package_action = kActionPackages,
     .presence_row = true,
     .presence_publisher = "Homebrew"},
    {.manager = "snap", .ecosystem = "snap", .package_action = kActionStorePackages},
    {.manager = "flatpak", .ecosystem = "flatpak", .package_action = kActionStorePackages},
    // Windows: Chocolatey packages (`pkg` rows) and its presence row; winget has presence only
    // (its packages are per-user and out of scope); the Appx roster rides store_packages.
    {.manager = "chocolatey",
     .ecosystem = "chocolatey",
     .package_action = kActionPackages,
     .presence_row = true},
    {.manager = "winget", .ecosystem = "winget", .package_action = "", .presence_row = true},
    {.manager = "appx", .ecosystem = "appx", .package_action = kActionStorePackages},
};

constexpr const ManagerEcosystem* find_manager(std::string_view manager) {
    for (const auto& m : kManagerEcosystems) {
        if (m.manager == manager)
            return &m;
    }
    return nullptr;
}

// One table row per inventory action. Adding an action = one row + one pure adapter. The facet
// (and the `source` of every row) is "<plugin>.<action>"; it must be a server kSoftwareSources
// value (tests/test_software_vocabulary_consistency.py reads this table, so the
// `{.plugin = "...", .action = ...}` literal shape is a contract).
struct InventoryAction {
    std::string_view plugin;
    std::string_view action;
    AdaptedRows (*adapt)(const std::string& captured);
    // How long the sync thread waits for this one action before it reports `timeout` and goes on
    // (the worker is abandoned, not killed: single-flight keeps it to one per plugin). The agent's
    // shutdown watchdog is 20 s, so a stop that lands inside a wait longer than that ends in the
    // watchdog's hard exit: the same outcome an unbounded in-process dispatch had before.
    std::chrono::seconds time_limit{60};
};

constexpr std::chrono::seconds kSlowActionLimit{120};

// UP-IN6 preserved per plugin: installed_apps always reports >= 1 application on a real
// endpoint, so an empty parse is a plugin hiccup, NOT "everything uninstalled": a `constrained`
// section (token `no_rows`), never a deleting `full`.
AdaptedRows adapt_installed_apps(const std::string& captured) {
    AdaptedRows r;
    r.entries = parse_installed_apps_output(captured);
    if (r.entries.empty())
        return failed("no_rows");
    return r;
}

// runtimes.python is bound through a wrapper that supplies the host's vendor-column rule (the
// collector runs on the agent's own OS), keeping the public adapter testable on any host.
AdaptedRows adapt_runtimes_python(const std::string& captured) {
    return parse_runtimes_python_output(captured, kPythonVendorColumnIsVendor);
}

// drivers_inventory: the ecosystem is the host's (Windows PnP driver, Linux kernel module).
#if defined(_WIN32)
constexpr bool kDriversAreKernelModules = false;
#else
constexpr bool kDriversAreKernelModules = true;
#endif
AdaptedRows adapt_hardware_drivers(const std::string& captured) {
    return parse_hardware_drivers_inventory_output(captured, kDriversAreKernelModules);
}

const InventoryAction kInventoryActions[] = {
    {.plugin = "installed_apps",
     .action = "list_inventory",
     .adapt = adapt_installed_apps,
     .time_limit = kSlowActionLimit},
    {.plugin = "pkg_inventory", .action = kActionManagers, .adapt = parse_pkg_inventory_managers_output},
    {.plugin = "pkg_inventory", .action = kActionPackages, .adapt = parse_pkg_inventory_packages_output},
    {.plugin = "pkg_inventory",
     .action = kActionStorePackages,
     .adapt = parse_pkg_inventory_store_packages_output},
    {.plugin = "windows_optional_features",
     .action = "list",
     .adapt = parse_windows_optional_features_output,
     .time_limit = kSlowActionLimit},
    {.plugin = "msi_packages",
     .action = "list_inventory",
     .adapt = parse_msi_packages_list_inventory_output},
    {.plugin = "runtimes", .action = "python", .adapt = adapt_runtimes_python},
    {.plugin = "middleware",
     .action = "ibm_mq",
     .adapt = [](const std::string& o) { return parse_middleware_output(o, "ibm_mq"); }},
    {.plugin = "runtimes", .action = "dotnet", .adapt = parse_runtimes_dotnet_output},
    {.plugin = "runtimes", .action = "jvm", .adapt = parse_runtimes_jvm_output},
    // LAST: the facet order is the order the sections are planned in, and a driver roster is the
    // one most likely to be large; the server's vocabulary table follows this order.
    {.plugin = "hardware",
     .action = "drivers_inventory",
     .adapt = adapt_hardware_drivers,
     .time_limit = kSlowActionLimit},
};

} // namespace

std::vector<SwEntry> parse_installed_apps_output(const std::string& out) {
    std::vector<SwEntry> entries;
    // Reads ONE PAST kV3MaxRows so the collector's per-action raw-count check can
    // see an over-cap host and report it oversize rather than hash a silently truncated
    // list.
    for_each_line(out, [&entries](std::string_view line) {
        // Split on '|' into up to 14 tokens (the `inv` prefix + 12 blob fields + install_location).
        // Anything past the 14th token is dropped — the same truncation the server's parse
        // applies past its last field, so fields can never shift.
        const auto tok = split_tokens(line, 14);
        if (tok.empty() || tok[0] != "inv")
            return true; // skip app|, user_app|, error|, found|, etc.
        if (tok.size() < 2 || tok[1].empty())
            return true; // malformed / empty name

        // Blob contract field order; missing trailing tokens → empty fields.
        SwEntry e;
        const auto field = [&tok](std::size_t i) -> std::string {
            return tok.size() > i ? clamp_field(tok[i], kV3MaxFieldLen) : std::string{};
        };
        e.name = field(1);
        e.version = field(2);
        e.publisher = field(3);
        e.install_date = field(4);
        e.kind = field(5);
        e.ecosystem = field(6);
        e.epoch = field(7);
        e.release = field(8);
        e.arch = field(9);
        e.signature_status = field(10);
        e.distro_id = field(11);
        e.distro_version = field(12);
        e.install_location = field(13);
        // Drop a name that became empty AFTER clamping (e.g. a separator-only
        // name). The server's parse drops empty-name rows, so the agent must too or
        // the two section hashes diverge → permanent always-full (governance UP-1).
        // Mirrors the server's `!e.name.empty()`.
        if (!e.name.empty())
            entries.push_back(std::move(e));
        return entries.size() <= kV3MaxRows;
    });
    return entries;
}

AdaptedRows parse_pkg_inventory_packages_output(const std::string& out) {
    // package|homebrew|<id>|<version>|<formula|cask>|<install_time or ->|<tap or ->|<on_request or ->|<machine|user>|<owner or ->|<prefix>
    // package|homebrew|<id>|<version>|<formula|cask>            (the five-token shape, kept: see below)
    // package|chocolatey|<id>|<version or ->|pkg
    // A row whose id carries an escaped `\|` splits wider than its grammar, fails the width
    // check below and is dropped (a gap, never a shifted row); this adapter does not unescape.
    // Only the EXISTING columns take the extended fields: install_time -> install_date and the
    // prefix -> install_location (still gated by machine_install_location in the v3 writer).
    // tap, installed_on_request and the owner have no column and are not mapped. A `user`-scope
    // row (or any scope other than `machine`) is seen and not mapped: a user's own prefix is
    // never machine software.
    // Five or eleven tokens are accepted for either manager ON PURPOSE: five is the width this
    // adapter has always accepted, kept as it was. A wrong-width row is dropped under a
    // `supported` status, and a supported answer with fewer rows is an authoritative section,
    // so narrowing the accepted widths would delete the device's stored Homebrew rows. A
    // five-token Homebrew row maps as it always did, with empty install_date and
    // install_location.
    return adapt_pkg_inventory(out, kActionPackages,
                               [](const std::vector<std::string_view>& tok,
                                  std::vector<SwEntry>& entries) {
        if (tok[0] != "package" ||
            (tok.size() != kPkgRowTokens && tok.size() != kHomebrewRowTokens))
            return false;
        const ManagerEcosystem* m = find_manager(tok[1]);
        if (!m || m->package_action != kActionPackages)
            return false;
        if (tok.size() == kHomebrewRowTokens && tok[kHomebrewScopeTok] != "machine")
            return true;
        SwEntry e;
        e.name = clamp_field(tok[2], kV3MaxFieldLen);
        if (e.name.empty())
            return true;
        if (tok[4] == "formula")
            e.kind = "pkg";
        else if (tok[4] == "cask")
            e.kind = "app";
        else if (tok[4] == "pkg")
            e.kind = "pkg"; // Chocolatey
        else
            return true;
        // `-` is the row grammar's empty-version sentinel (format_package_row), written for a
        // Chocolatey package whose nuspec was unreadable.
        e.version = tok[3] == "-" ? std::string{} : clamp_field(tok[3], kV3MaxFieldLen);
        e.ecosystem = std::string(m->ecosystem);
        if (tok.size() == kHomebrewRowTokens) {
            const auto digits = [](std::string_view v) {
                return !v.empty() && std::all_of(v.begin(), v.end(),
                                                 [](char c) { return c >= '0' && c <= '9'; });
            };
            if (digits(tok[kHomebrewInstallTimeTok]))
                e.install_date = clamp_field(tok[kHomebrewInstallTimeTok], kV3MaxFieldLen);
            if (tok[kHomebrewPrefixTok] != "-")
                e.install_location = clamp_field(tok[kHomebrewPrefixTok], kV3MaxFieldLen);
        }
        entries.push_back(std::move(e));
        return true;
    }, /*escaped=*/false, /*max_tokens=*/kHomebrewRowTokens + 1); // the widest row, plus one
}

AdaptedRows parse_pkg_inventory_store_packages_output(const std::string& out) {
    // package|<snap|flatpak|appx>|<id>|<version or ->|<kind>|<revision or ->|<arch or ->|<branch or ->|<state>
    // Appx: <id> is the PackageFullName (Name_Version_Arch_ResourceId_PublisherId); the entry's
    // name is the Name part, its version and arch come from tok[3] / tok[6] (`-` = unknown),
    // there is no release, and a `deprovisioned` row is seen but not mapped. A degraded appx
    // row whose registry key carries a '|' (an escaped `\|` on the wire; a parseable
    // PackageFullName never does) splits to ten tokens, fails the `!= 9` check below and is
    // dropped: a gap, never a shifted row. The split is not escape-aware because this adapter
    // is shared with snap/flatpak and never unescapes (it would store `Weird\|Key` as a name).
    // ACTIVE rows only: an inactive or unknown revision is on disk but is not
    // installed software. A degraded active row (version `-`, kind `unknown`) is
    // still collected (honest-empty version), never a reason to constrain the facet.
    // Flatpak `version` is deliberately empty: tok[7] is a branch (a ref such as
    // `stable`/`51`), not a version, and SwEntry has no field for it; the commit
    // rides in `release`.
    return adapt_pkg_inventory(out, kActionStorePackages,
                               [](const std::vector<std::string_view>& tok,
                                  std::vector<SwEntry>& entries) {
        if (tok[0] != "package" || tok.size() != 9)
            return false;
        const ManagerEcosystem* m = find_manager(tok[1]);
        if (tok[8] != "active" || !m || m->package_action != kActionStorePackages)
            return true; // seen, not mapped
        SwEntry e;
        e.name = clamp_field(tok[2], kV3MaxFieldLen);
        if (e.name.empty())
            return true;
        e.kind = tok[4] == "app" ? "app" : "pkg";
        e.ecosystem = std::string(m->ecosystem);
        if (m->manager == "appx") {
            // Name_Version_...: the entry is the package name, never the 5-part identity string.
            e.name = clamp_field(tok[2].substr(0, tok[2].find('_')), kV3MaxFieldLen);
            if (e.name.empty())
                return true;
            e.version = tok[3] == "-" ? std::string{} : clamp_field(tok[3], kV3MaxFieldLen);
            e.arch = tok[6] == "-" ? std::string{} : clamp_field(tok[6], kV3MaxFieldLen);
            entries.push_back(std::move(e));
            return true;
        }
        if (m->manager == "snap")
            e.version = tok[3] == "-" ? std::string{} : clamp_field(tok[3], kV3MaxFieldLen);
        else
            e.arch = tok[6] == "-" ? std::string{} : clamp_field(tok[6], kV3MaxFieldLen);
        e.release = tok[5] == "-" ? std::string{} : clamp_field(tok[5], kV3MaxFieldLen);
        entries.push_back(std::move(e));
        return true;
    });
}

AdaptedRows parse_pkg_inventory_managers_output(const std::string& out) {
    // manager|<name>|<present|unavailable>|<version or ->|<root>|<facts>|<reason>
    // A PRESENCE row only (the row has no field for the prefix, so two Homebrew
    // prefixes collapse to one row after dedup). Only a manager whose kManagerEcosystems row
    // has `presence_row` (homebrew, chocolatey, winget) becomes an entry; any other manager
    // (and any name absent from the table: dpkg/apt/rpm/dnf/pacman/apk) is dropped, so a
    // new managers leg needs a deliberate mapping, and manager facts belong to facet rows.
    return adapt_pkg_inventory(out, kActionManagers,
                               [](const std::vector<std::string_view>& tok,
                                  std::vector<SwEntry>& entries) {
        if (tok[0] != "manager" || tok.size() != 7 || tok[2] != "present")
            return false;
        // A present row that maps to nothing (a Linux dpkg/apt row) is dropped below.
        const ManagerEcosystem* m = find_manager(tok[1]);
        if (!m || !m->presence_row) {
            spdlog::debug("sync: pkg_inventory manager '{}' has no installed_software mapping — "
                          "dropped",
                          tok[1]);
            return true;
        }
        SwEntry e;
        e.name = std::string(m->manager);
        e.version = tok[3] == "-" ? std::string{} : clamp_field(tok[3], kV3MaxFieldLen);
        // The vendor the table declares for this presence row (middleware precedent), else
        // empty, which `vendor_or_origin` labels `via:<ecosystem>`.
        e.publisher = std::string(m->presence_publisher);
        e.kind = "app";
        e.ecosystem = std::string(m->ecosystem);
        entries.push_back(std::move(e));
        return true;
    });
}

AdaptedRows parse_msi_packages_list_inventory_output(const std::string& out) {
    // inv|<product_code>|<name>|<version>|<publisher>[|<upgrade_code>], machine-context MSI
    // products. The producer deletes '|', tab, CR, LF and NUL from the fields
    // (msi_packages_inventory.hpp strip_row_breakers), so no unescape is needed here and an
    // over-wide row can only be malformed. A constrained status (an enumeration error or a failed
    // property read) is a status-only `constrained` section: the stored msi rows are kept.
    // The optional sixth token is the product's UpgradeCode: a braced GUID in any case becomes the
    // `upgrade_code` attribute (upper-cased, the canonical spelling); anything else (empty,
    // malformed) is ignored and the row is kept without it.
    return adapt_pkg_inventory(out, "list_inventory",
                               [](const std::vector<std::string_view>& tok,
                                  std::vector<SwEntry>& entries) {
        if (tok[0] != "inv" || (tok.size() != 5 && tok.size() != 6))
            return false;
        SwEntry e;
        e.name = clamp_field(tok[2], kV3MaxFieldLen);
        if (e.name.empty())
            return true; // seen, not mapped: the server drops empty names (also the advertised-only shape)
        e.version = clamp_field(tok[3], kV3MaxFieldLen);
        e.publisher = clamp_field(tok[4], kV3MaxFieldLen);
        e.kind = "pkg";
        e.ecosystem = "msi";
        e.package_id = clamp_field(tok[1], kV3MaxFieldLen);
        if (tok.size() == 6) {
            std::string code(tok[5]);
            std::ranges::transform(code, code.begin(), [](char c) {
                return (c >= 'a' && c <= 'f') ? static_cast<char>(c - 'a' + 'A') : c;
            });
            const std::pair<std::string_view, std::string_view> kv[] = {{"upgrade_code", code}};
            e.attributes = yuzu::install_attrs::make_attributes(kv).value_or(std::string{});
        }
        entries.push_back(std::move(e));
        return true;
    });
}

AdaptedRows parse_runtimes_python_output(const std::string& out, bool vendor_column_is_vendor) {
    // python|<flavour>|<version or ->|<install_path or ->|<vendor or ->, one row per interpreter the
    // runtimes plugin found at the standard machine roots (agents/plugins/runtimes/src/
    // runtimes_python_parsers.hpp). The status row is the shared inventory grammar. Every row
    // becomes one {name Python, kind app, ecosystem python} entry whose version is the row's
    // (`-` = unknown -> empty; on Linux it is major.minor, the patch level is not available there).
    // The vendor rides in `publisher` (`-` = unknown) wherever the column is read as a vendor
    // (Windows PythonCore; the Linux producer always emits `-`); on macOS it is a
    // CFBundleIdentifier reverse-domain id, an identifier and not a vendor, so it is ignored
    // there (`vendor_column_is_vendor` false) and the collector labels the row `via:python`,
    // the same rule as macos_pkgutil. The flavour and path have no installed_software slot and
    // are dropped.
    // The producer escapes a literal pipe in the free-text fields (runtimes_parsers.hpp
    // field_or_dash -> safe_output_field gives `\|`), so the split is escape-aware: width stays
    // strict (five logical fields); the version is dotted digits by construction on every leg, and
    // the vendor is unescaped (`\|` -> `|`) before it is stored.
    return adapt_pkg_inventory(out, "python",
                               [vendor_column_is_vendor](const std::vector<std::string_view>& tok,
                                            std::vector<SwEntry>& entries) {
        if (tok[0] != "python" || tok.size() != 5)
            return false;
        SwEntry e;
        e.name = "Python";
        e.version = tok[2] == "-" ? std::string{} : clamp_field(tok[2], kV3MaxFieldLen);
        // The vendor column is free text (the producer escapes a literal pipe as `\|`), so it
        // is unescaped here; `-` = unknown, left empty for the collector's via:python label.
        if (vendor_column_is_vendor && tok[4] != "-")
            e.publisher = clamp_field(unescape_pipes(tok[4]), kV3MaxFieldLen);
        e.kind = "app";
        e.ecosystem = "python";
        entries.push_back(std::move(e));
        return true;
    }, /*escaped=*/true);
}

AdaptedRows parse_runtimes_dotnet_output(const std::string& out) {
    // dotnet|<flavour>|<version or ->|<install_path or ->|<vendor or -> (runtimes plugin: runtime
    // /sdk/netfx on Windows, core/sdk/unmodelled on Linux and macOS). Same shape and escape-aware
    // split as the python adapter; the vendor column is dropped, the publisher is always Microsoft.
    return adapt_pkg_inventory(out, "dotnet",
                               [](const std::vector<std::string_view>& tok,
                                  std::vector<SwEntry>& entries) {
        if (tok[0] != "dotnet" || tok.size() != 5)
            return false;
        SwEntry e;
        if (tok[1] == "runtime" || tok[1] == "core")
            e.name = ".NET Runtime";
        else if (tok[1] == "sdk")
            e.name = ".NET SDK";
        else if (tok[1] == "netfx")
            e.name = ".NET Framework";
        else
            e.name = ".NET";
        e.version = tok[2] == "-" ? std::string{} : clamp_field(tok[2], kV3MaxFieldLen);
        e.publisher = "Microsoft";
        e.kind = "app";
        e.ecosystem = "dotnet";
        entries.push_back(std::move(e));
        return true;
    }, /*escaped=*/true);
}

AdaptedRows parse_runtimes_jvm_output(const std::string& out) {
    // jvm|<flavour>|<version or ->|<install_path or ->|<vendor or ->. The vendor is the release
    // file's IMPLEMENTOR, free text the producer escapes, so the split is escape-aware; the vendor
    // is clamped and stored as the publisher.
    return adapt_pkg_inventory(out, "jvm",
                               [](const std::vector<std::string_view>& tok,
                                  std::vector<SwEntry>& entries) {
        if (tok[0] != "jvm" || tok.size() != 5)
            return false;
        SwEntry e;
        if (tok[1] == "jdk")
            e.name = "Java JDK";
        else if (tok[1] == "jre")
            e.name = "Java JRE";
        else
            e.name = "Java";
        e.version = tok[2] == "-" ? std::string{} : clamp_field(tok[2], kV3MaxFieldLen);
        e.publisher = tok[4] == "-" ? std::string{} : clamp_field(tok[4], kV3MaxFieldLen);
        e.kind = "app";
        e.ecosystem = "jvm";
        entries.push_back(std::move(e));
        return true;
    }, /*escaped=*/true);
}

AdaptedRows parse_middleware_output(const std::string& out, std::string_view action) {
    // <id>|<title>|<name>|<version or ->|<install_path>|<edition or ->  (install_path and
    // edition are not carried). Free-text fields arrive escape-aware (a path may hold `\|`), so
    // the split is too. Name, publisher, kind and ecosystem come from the plugin's own product
    // table, never from the row.
    const yuzu::middleware::Product* p = yuzu::middleware::find_product(action);
    if (p == nullptr)
        return failed("unknown middleware product");
    return adapt_pkg_inventory(out, action,
                               [p, action](const std::vector<std::string_view>& tok,
                                           std::vector<SwEntry>& entries) {
        if (tok[0] != action || tok.size() != 6)
            return false;
        // The title column is fixed vocabulary from the table: with no per-product title span a
        // row can only carry p->title, anything else is seen but not mapped (siblings kept). The
        // token keeps its wire escapes, so this raw compare is only exact because
        // products_well_formed() accepts only a title the wire form leaves unchanged: printable ASCII
        // without `|` or `\` (middleware_products.hpp).
        if (tok[1] == p->title) {
            SwEntry e;
            e.name = p->title;
            e.version = tok[3] == "-" ? std::string{} : clamp_field(tok[3], kV3MaxFieldLen);
            e.publisher = p->vendor;
            e.kind = p->kind;
            e.ecosystem = p->ecosystem;
            entries.push_back(std::move(e));
        }
        return true;
    }, /*escaped=*/true);
}

AdaptedRows parse_windows_optional_features_output(const std::string& out) {
    // windows_optional_features_parsers.hpp: `feature|<name>|<state>|<0/1>` per
    // feature (no status row in this grammar); sentinels are 3-token
    // `feature|unsupported|<token>` / `feature|unavailable|<token>`. The restart
    // flag is dropped (transient, no slot); the state token rides in `version`.
    AdaptedRows res;
    AdaptedRows sentinel; // status != ok once an unsupported/unavailable sentinel row is seen
    for_each_line(out, [&](std::string_view line) {
        const auto tok = split_tokens(line, 5);
        if (tok[0] != "feature")
            return true;
        if (tok.size() == 3 && tok[1] == "unsupported") {
            sentinel.status = AdaptedRows::Status::unsupported;
            return false;
        }
        if (tok.size() == 3 && tok[1] == "unavailable") {
            sentinel = failed(std::string(tok[2]));
            return false;
        }
        if (tok.size() != 4)
            return true;
        SwEntry e;
        e.name = clamp_field(tok[1], kV3MaxFieldLen);
        if (e.name.empty())
            return true;
        e.version = clamp_field(tok[2], kV3MaxFieldLen);
        e.publisher = "Microsoft"; // DISM features are Windows components: constant vendor
        e.kind = "feat";
        e.ecosystem = "optional_feature";
        res.entries.push_back(std::move(e));
        return res.entries.size() <= kV3MaxRows;
    });
    if (sentinel.status != AdaptedRows::Status::ok)
        return sentinel;
    if (res.entries.empty())
        return failed("no rows");
    return res;
}

AdaptedRows parse_hardware_drivers_inventory_output(const std::string& out,
                                                    bool kernel_module_leg) {
    // driver_inv|<name>|<version>|<date>|<provider>|<class>|<signer>|<signed>|<inf>|<hwid>
    // (hardware_drivers_inventory.hpp). Every absent value is `-`; free text is escaped by the
    // producer (`\|`), so the split is escape-aware and each text field is unescaped. The class,
    // INF and hardware id have no slot and are dropped. A row with no name is seen, not mapped
    // (the server drops nameless rows).
    const auto text = [](std::string_view t) {
        return t == "-" ? std::string{} : clamp_field(unescape_pipes(t), kV3MaxFieldLen);
    };
    return adapt_pkg_inventory(out, "drivers_inventory",
                               [kernel_module_leg, &text](const std::vector<std::string_view>& tok,
                                                          std::vector<SwEntry>& entries) {
        if (tok[0] != "driver_inv" || tok.size() != 10)
            return false;
        SwEntry e;
        e.name = text(tok[1]);
        if (e.name.empty())
            return true;
        e.version = text(tok[2]);
        e.install_date = text(tok[3]);
        // The Linux provider is the fixed literal `kernel`: a label for the source, not a vendor,
        // so it is not carried and the row reads `via:kernel_module`. Windows carries the
        // driver's provider, else its signer.
        if (!kernel_module_leg) {
            e.publisher = text(tok[4]);
            if (e.publisher.empty())
                e.publisher = text(tok[6]);
        }
        if (tok[7] == "signed" || tok[7] == "unsigned")
            e.signature_status = std::string(tok[7]);
        e.kind = "driver";
        if (kernel_module_leg)
            e.ecosystem = "kernel_module";
        else
            e.ecosystem = "windows";
        entries.push_back(std::move(e));
        return true;
    }, /*escaped=*/true, /*max_tokens=*/11);
}

std::vector<std::tuple<std::string_view, std::string_view, std::chrono::seconds>>
installed_software_actions() {
    std::vector<std::tuple<std::string_view, std::string_view, std::chrono::seconds>> out;
    for (const auto& row : kInventoryActions)
        out.emplace_back(row.plugin, row.action, row.time_limit);
    return out;
}

namespace {

// The component facet's one dispatch and its kind table (the `kinds` words, and the status-row
// action and switch suffix of each).
constexpr std::string_view kComponentPlugin = "components";
// The plugin-wide collection switch and the prefix of the per-kind switches (`<prefix><action>`).
constexpr std::string_view kComponentSwitch = "components";
constexpr std::string_view kComponentSwitchPrefix = "components_";
constexpr std::string_view kComponentSweep = "sweep";
// The hard stop of the sync thread for a sweep whose own budget is 45 s (ADR-0028).
constexpr std::chrono::seconds kComponentLimit{60};
// One collection is the slices of one pass, at most kComponentMaxSlices and this long, so a device's
// walk never holds the sync thread past them: a slice is not started with less than one slice limit of
// the time bound left. A pass still going at either bound ends unfinished.
constexpr std::chrono::minutes kComponentPassWall{6};
// The most parsed rows one collection holds before the planner cuts them to kV3MaxComponents: a
// slice's parse keeps at most one row past that cap.
static_assert(kComponentMaxSlices * (kV3MaxComponents + 1) == 160'008);
struct ComponentKind {
    std::string_view kind;
    std::string_view action;
};
constexpr ComponentKind kComponentKinds[] = {
    {"java", "java"}, {"python", "python"}, {"node", "node"}, {"native", "native"}};
static_assert(std::size(kComponentKinds) == kComponentKindCount);

// A size or mtime: digits only, else 0 (`-` and a negative number included).
std::int64_t component_count(std::string_view t) {
    std::int64_t v = 0;
    const auto [end, ec] = std::from_chars(t.data(), t.data() + t.size(), v);
    return ec == std::errc{} && end == t.data() + t.size() && v > 0 ? v : 0;
}

} // namespace

std::tuple<std::string_view, std::string_view, std::chrono::seconds> components_dispatch() {
    return {kComponentPlugin, kComponentSweep, kComponentLimit};
}

std::vector<std::pair<std::string_view, std::string_view>> components_kinds() {
    std::vector<std::pair<std::string_view, std::string_view>> out;
    for (const auto& k : kComponentKinds)
        out.emplace_back(k.kind, k.action);
    return out;
}

ComponentSweepRead parse_component_sweep_output(const std::string& captured,
                                                const ComponentKindSet& requested) {
    ComponentSweepRead read;
    const auto note = [](ComponentStatusRead& into, const yuzu::shared::StatusRow& row) {
        if (into.found++ == 0) {
            into.level = row.level;
            into.tokens = row.tokens;
        }
    };
    std::size_t kept = 0;
    std::size_t unattributed = 0; // dropped lines that name no requested kind
    for_each_line(captured, [&](std::string_view line) {
        // Ten, not nine: split_tokens drops what is past the max, so a ten-token row would
        // otherwise pass as nine.
        const auto tok = split_tokens(line, 10, /*escaped=*/true);
        if (const auto s = yuzu::shared::parse_status_row(tok, kComponentSweep)) {
            note(read.sweep, *s);
            return true;
        }
        for (std::size_t i = 0; i < kComponentKindCount; ++i) {
            if (const auto s = yuzu::shared::parse_status_row(tok, kComponentKinds[i].action)) {
                note(read.kinds[i].status, *s);
                return true;
            }
        }
        if (yuzu::shared::is_status_line(tok))
            return true; // another action's status row: never offered as a data row
        // The pass rows of a slice (component_cursor.hpp). One of another shape is an unattributed line.
        if (tok[0] == "gap" && tok.size() == 3) {
            ++read.gaps;
            return true;
        }
        if (tok[0] == "gaps_dropped" && tok.size() == 2) {
            read.gaps += static_cast<std::size_t>(component_count(tok[1]));
            return true;
        }
        if (tok[0] == "coverage" && tok.size() == 5 && (tok[1] == "complete" || tok[1] == "partial")) {
            if (read.coverage_rows++ == 0)
                read.coverage_complete = tok[1] == "complete";
            return true;
        }
        if (tok[0] == "cursor" && tok.size() == 2 && !tok[1].empty()) {
            if (read.cursor_rows++ == 0)
                read.cursor = std::string(tok[1]);
            return true;
        }
        // Only a comp row names a kind; any other line here is dropped as one that names none.
        std::optional<std::size_t> kind;
        for (std::size_t i = 0; tok[0] == "comp" && tok.size() > 1 && i < kComponentKindCount; ++i)
            if (tok[1] == kComponentKinds[i].kind)
                kind = i;
        // The writer's own clamp: it leaves out a name this empties, so that row is dropped here,
        // where it is counted.
        if (kind && requested[*kind] && tok.size() == 9 &&
            !clamp_field(unescape_pipes(tok[2]), kV3MaxFieldLen).empty()) {
            const auto text = [&tok](std::size_t i) { return unescape_pipes(tok[i]); };
            SwComponent c;
            c.kind = std::string(tok[1]);
            c.name = text(2);
            c.version = text(3);
            c.version_source = text(4);
            c.path = text(5);
            c.size = component_count(tok[6]);
            c.mtime = component_count(tok[7]);
            c.anchor_app = text(8);
            // One past the cap is enough for the planner to cut; a row past that is counted as
            // dropped, and the parse goes on, so a later kind's status row is still read.
            if (kept++ <= kV3MaxComponents)
                read.kinds[*kind].rows.push_back(std::move(c));
            else
                ++read.kinds[*kind].dropped;
            return true;
        }
        if (kind && requested[*kind])
            ++read.kinds[*kind].dropped;
        else
            ++unattributed;
        return true;
    });
    // Charged after the read, when every status row is known. A kind answered unsupported takes
    // none, so its count holds only the lines that name it.
    for (std::size_t i = 0; i < kComponentKindCount; ++i)
        if (requested[i] && read.kinds[i].status.level != yuzu::shared::StatusLevel::unsupported)
            read.kinds[i].dropped += unattributed;
    return read;
}

ComponentAnswer compose_component_answer(ComponentSweepRead read, const ComponentKindSet& requested,
                                         bool limited) {
    ComponentAnswer a;
    a.status = AdaptedRows::Status::ok;
    const auto mark = [&a](std::string_view kind, std::string_view what) {
        if (!a.token.empty())
            a.token += ',';
        a.token += kind;
        a.token += what;
    };
    for (std::size_t i = 0; i < kComponentKindCount; ++i) {
        ComponentKindRead& k = read.kinds[i];
        const std::string_view kind = kComponentKinds[i].kind;
        if (!requested[i]) {
            mark(kind, "=off");
        } else if (k.status.level == yuzu::shared::StatusLevel::unsupported) {
            mark(kind, "=na");
        } else {
            std::ranges::move(k.rows, std::back_inserter(a.rows));
            a.lost[i] = k.dropped != 0;
            if (k.status.level != yuzu::shared::StatusLevel::supported || k.dropped != 0 || k.part)
                mark(kind, "=part");
        }
    }
    if (limited) {
        if (!a.token.empty())
            a.token += ',';
        a.token += "lim=1";
    }
    return a;
}

std::string merge_component_loss(std::string_view token, const ComponentKindSet& lost) {
    const std::string marks = ',' + std::string(token) + ',';
    std::string out;
    const auto add = [&out](std::string_view text) {
        if (!out.empty())
            out += ',';
        out += text;
    };
    for (std::size_t i = 0; i < kComponentKindCount; ++i) {
        const std::string kind(kComponentKinds[i].kind);
        std::string_view mark = lost[i] ? "=part" : "";
        for (const std::string_view kept : {"=part", "=off", "=na"})
            if (marks.find(',' + kind + std::string(kept) + ',') != std::string::npos)
                mark = kept;
        if (!mark.empty())
            add(kind + std::string(mark));
    }
    if (marks.find(",lim=1,") != std::string::npos)
        add("lim=1");
    return out;
}

ComponentAnswer classify_component_sweep(const LocalDispatcher::Result& call,
                                         const ComponentKindSet& requested) {
    using Status = AdaptedRows::Status;
    using Level = yuzu::shared::StatusLevel;
    const auto status_only = [](Status s, std::string token) {
        ComponentAnswer a;
        a.status = s;
        a.token = std::move(token);
        return a;
    };
    if (call.rc != 0)
        return status_only(Status::constrained, "rc=" + std::to_string(call.rc));
    if (call.truncated)
        return status_only(Status::constrained, "truncated");

    ComponentSweepRead read = parse_component_sweep_output(call.captured, requested);
    // The text after the last colon of a sweep row's token (npos + 1 == 0).
    const auto cause_of = [](std::string_view tokens) { return tokens.substr(tokens.rfind(':') + 1); };
    // A refused slice is the sweep row alone: nothing was walked, so no kind answered.
    if (read.sweep.found == 1 && read.sweep.level == Level::constrained &&
        std::ranges::all_of(read.kinds, [](const ComponentKindRead& k) { return k.status.found == 0; })) {
        const std::string_view cause = cause_of(read.sweep.tokens);
        if (cause == kComponentWalkInProgress || cause == kComponentDeviceBusy || cause == kComponentBadCursor) {
            ComponentAnswer a = status_only(Status::constrained, std::string(cause));
            a.refused = true;
            return a;
        }
    }
    const auto unreadable = [](const ComponentStatusRead& s) { return s.found != 1 || !s.level; };
    bool malformed = unreadable(read.sweep) || read.sweep.level == Level::unsupported;
    for (std::size_t i = 0; i < kComponentKindCount; ++i) {
        const ComponentKindRead& k = read.kinds[i];
        // A kind answered unsupported has no row, kept or dropped: one that does contradicts
        // itself.
        const bool unsupported_with_rows =
            k.status.level == Level::unsupported && (!k.rows.empty() || k.dropped != 0);
        malformed = malformed || (requested[i] ? unreadable(k.status) || unsupported_with_rows
                                               : k.status.found != 0);
    }
    // Exactly one coverage row (an answer without one is not a whole answer) and at most one cursor row; a cursor is
    // the slice's own and goes with a pass that goes on.
    const bool continues = read.cursor_rows == 1;
    malformed = malformed || read.coverage_rows != 1 || read.cursor_rows > 1 ||
                (continues && read.coverage_rows == 1 && read.coverage_complete);
    if (malformed)
        return status_only(Status::constrained, "malformed");

    // The sweep row is constrained for a shared budget (rows kept, `lim=1`), for the end of a slice of a pass that
    // goes on (rows kept, the cursor handed back) or for another cause (the unreadable mount table: nothing was
    // walked), which keeps what the server holds. A slice end with no cursor row is a pass given up: a budget.
    const bool sweep_constrained = read.sweep.level == Level::constrained;
    bool limited = false;
    bool busy = false; // a slice the device's load ended, with its rows and cursor
    if (sweep_constrained) {
        const std::string_view cause = cause_of(read.sweep.tokens);
        limited = cause == kComponentBudgetTime || cause == kComponentBudgetEntries ||
                  (cause == kComponentSliceEnd && !continues);
        busy = cause == kComponentDeviceBusy && continues;
        if (!limited && !busy && !(cause == kComponentSliceEnd && continues))
            return status_only(Status::constrained,
                               cause.empty() || cause == "-" ? "constrained" : std::string(cause));
    } else if (continues) {
        return status_only(Status::constrained, "malformed"); // a cursor beside a pass that is over
    }

    bool any_leg = false;
    bool kind_constrained = false;
    for (std::size_t i = 0; i < kComponentKindCount; ++i) {
        if (!requested[i])
            continue;
        any_leg = any_leg || read.kinds[i].status.level != Level::unsupported;
        kind_constrained = kind_constrained || read.kinds[i].status.level == Level::constrained;
    }
    // A shared budget, or the end of a slice, ends the walk only while a kind still has work, and that kind is
    // constrained.
    if ((limited || continues) && !kind_constrained)
        return status_only(Status::constrained, "malformed");
    if (!any_leg) // the typed result (UNAVAILABLE, UNKNOWN) is not a failure and is not read
        return status_only(Status::unsupported, "unsupported");

    if (call.result_completeness == YUZU_RESULT_COMPLETENESS_UNKNOWN) {
        // Believed at neither level: a constrained component kind sends rows, so an answer that
        // declares nothing is not taken as the walk's.
        ComponentAnswer a = status_only(Status::constrained, "unknown");
        a.completeness_unknown = true;
        return a;
    }
    const bool typed_full = call.result_status == YUZU_RESULT_STATUS_OK &&
                            call.result_completeness == YUZU_RESULT_COMPLETENESS_FULL;
    const bool typed_partial = call.result_status == YUZU_RESULT_STATUS_CONSTRAINED &&
                               call.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL;
    if (!(kind_constrained ? typed_partial : typed_full)) // the rows and the typed result disagree
        return status_only(Status::constrained, "malformed");
    // A place the pass could not read, which no kind's status row owns: the answer does not say which kind lost
    // it, so none of the kinds it covers is whole.
    if (!kind_constrained && (read.gaps != 0 || (read.coverage_rows == 1 && !read.coverage_complete)))
        for (std::size_t i = 0; i < kComponentKindCount; ++i)
            read.kinds[i].part = requested[i] && read.kinds[i].status.level != Level::unsupported;
    std::string cursor = std::move(read.cursor);
    ComponentAnswer a = compose_component_answer(std::move(read), requested, limited);
    a.device_busy = busy;
    if (continues && !busy)
        a.cursor = std::move(cursor);
    return a;
}

void vendor_or_origin(SwEntry& e) {
    if (e.publisher.empty())
        e.publisher =
            std::string(kOriginLabelPrefix) + (e.ecosystem.empty() ? "unknown" : e.ecosystem);
}

namespace {

// One facet's answer for one pass: either rows (status full, not yet in normal form) or the reason
// it has none.
template <class Row>
struct CollectedOf {
    V3Status status{V3Status::not_collected};
    std::string token;
    std::vector<Row> rows;
    std::int64_t duration_ms{0};
    std::int64_t bytes_read{0};
};
using Collected = CollectedOf<SwEntry>;
using ComponentCollected = CollectedOf<SwComponent>;

struct FacetState {
    std::string source;
    std::string acked_key;
    std::string need_full_key;
    std::optional<AckedSet> acked;
    bool need_full{false};
    bool need_full_persisted{false};
    // What the last collect() put in the blob; committed by on_ack, dropped by the next collect.
    bool pending_rows{false};
    AckedSet pending;
    // A status-only section as the server last acknowledged it. While the facet keeps answering
    // the same {status, token} the section is left out (an unchanged section is omitted, so a
    // quiet host sends a hash-only report). Memory only: a restart costs one resend, which the
    // server's upsert makes harmless. Cleared by a nack, by a forced send and by a row-bearing
    // section being acknowledged.
    struct StatusKey {
        V3Status status{V3Status::not_collected};
        std::string token;
        bool operator==(const StatusKey&) const = default;
    };
    std::optional<StatusKey> last_status;
    // The status-only section this collect put in the blob (engaged = one was sent); committed
    // into last_status by on_ack, dropped by the next collect.
    std::optional<StatusKey> pending_status;
    // The cooldown cache (kPassCooldown).
    std::optional<Collected> cache;
    std::chrono::steady_clock::time_point cache_at{};
};

// The stored token is `k:<token>` while the server is known to hold it.
constexpr std::string_view kTokenKnownMark = "k:";

// The component facet: a FacetState of its own (held outside CollectorState::facets, which is
// parallel to kInventoryActions) plus what only it has.
struct ComponentFacet {
    FacetState f;
    std::string token_key;
    // The token the server is KNOWN to hold, mirrored in the KV as `k:<token>`; nullopt = not known
    // (the planner then never answers `unchanged`). token_stored is the value in the KV.
    std::optional<std::string> token_known;
    std::string token_stored;
    std::string pending_token; // the token of the row-bearing section this collect put in the blob
    std::optional<ComponentCollected> cache;
    std::chrono::steady_clock::time_point cache_at{};
    ComponentKindSet cache_kinds{};
    ComponentCollected transient; // the answer of a pass that is not cached (switched off, timeout)
    bool held{false};             // the first-cycle hold was applied and not yet released (logging)
};

// One bounded single-flight call as it ended; what that means for a section is the caller's.
using RawCall = CollectorCall;

// A call that ended without an answer is a status-only section: its status and token.
template <class Answer> bool ended_without_answer(const RawCall& call, Answer& a) {
    switch (call.outcome) {
    case RawCall::Outcome::not_loaded:
        a.token = "not_loaded";
        return true;
    case RawCall::Outcome::busy:
        a.status = V3Status::timeout;
        a.token = "busy";
        return true;
    case RawCall::Outcome::rejected:
        a.status = V3Status::timeout;
        a.token = "rejected";
        return true;
    case RawCall::Outcome::timed_out:
        a.status = V3Status::timeout;
        a.token = "timeout";
        return true;
    case RawCall::Outcome::completed:
        break;
    }
    return false;
}

// The token of a collection that ended with work left: every kind with a leg is partial, since the part of
// the walk that did not run is not said to hold none of them, the others as the last slice marked them
// (`=off`, `=na`), then `lim=1`.
std::string unfinished_token(std::string_view last, const ComponentKindSet& requested) {
    const std::string marks = ',' + std::string(last) + ',';
    std::string out;
    for (std::size_t i = 0; i < kComponentKindCount; ++i) {
        const std::string_view kind = kComponentKinds[i].kind;
        const bool na = marks.find(',' + std::string(kind) + "=na,") != std::string::npos;
        if (!out.empty())
            out += ',';
        out += kind;
        out += !requested[i] ? "=off" : na ? "=na" : "=part";
    }
    return out + ",lim=1";
}

struct CollectorState {
    SyncPluginMap plugins;
    SyncScheduler::KvGetFn kv_get;
    SyncScheduler::KvSetFn kv_set;
    std::shared_ptr<CollectorWorkers> workers;
    std::shared_ptr<CollectorEnabledSet> enabled; // null = every collector on
    std::function<bool()> stop;                    // true once the agent is stopping
    CollectorClock clock;
    std::chrono::milliseconds time_limit_override{0};
    CollectorRunner runner;
    std::vector<FacetState> facets; // parallel to kInventoryActions
    ComponentFacet component;       // NOT in `facets`: collect() indexes kInventoryActions by it
    // Answers that declared no completeness (UNKNOWN), counted over the agent's life and
    // published as the heartbeat tag yuzu.sync.installed_software.completeness_unknown_total.
    std::string unknown_total_key;
    std::uint64_t unknown_total{0};
    // Component sweep slices refused before anything was walked, and slices the device's load ended,
    // counted and published the same way (emit_sync_component_slice_tags).
    std::string refused_slices_key;
    std::uint64_t refused_slices{0};
    std::string busy_slices_key;
    std::uint64_t busy_slices{0};
    bool loaded{false};
    bool emitted{false}; // the last collect() put at least one section in the blob
    bool more{false};    // ...and left a row-bearing section for the next one
    bool section_acknowledged{false}; // on_ack committed a section in this process (the hold)

    // The table's facets, then the component facet.
    template <class Fn> void for_each_facet(Fn&& fn) {
        for (auto& f : facets)
            fn(f);
        fn(component.f);
    }

    void ensure_loaded() {
        if (loaded)
            return;
        loaded = true;
        for_each_facet([this](FacetState& f) {
            const std::string v = kv_get(f.acked_key);
            f.acked = acked_decode(v);
            if (!v.empty() && !f.acked)
                spdlog::warn("sync: installed_software '{}' acked state is unreadable — "
                             "that facet is sent in full",
                             f.source);
            f.need_full_persisted = kv_get(f.need_full_key) == "1";
            f.need_full = f.need_full_persisted;
        });
        // Only a value with the `k:` mark is a token the server is known to hold; an absent, empty
        // or unmarked one reads as not known.
        component.token_stored = kv_get(component.token_key);
        if (component.token_stored.starts_with(kTokenKnownMark))
            component.token_known = component.token_stored.substr(kTokenKnownMark.size());
        unknown_total = std::strtoull(kv_get(unknown_total_key).c_str(), nullptr, 10);
        refused_slices = std::strtoull(kv_get(refused_slices_key).c_str(), nullptr, 10);
        busy_slices = std::strtoull(kv_get(busy_slices_key).c_str(), nullptr, 10);
    }

    void set_need_full(FacetState& f, bool on) {
        f.need_full = on;
        if (on != f.need_full_persisted) {
            kv_set(f.need_full_key, on ? "1" : "0");
            f.need_full_persisted = on;
        }
    }

    // The bounded single-flight call every dispatch goes through: plugin lookup, then the shared
    // bounded_collector_call under `time_limit` (the test override replaces it).
    RawCall call_plugin(std::string_view plugin, std::string_view action,
                        std::vector<std::pair<std::string, std::string>> params,
                        std::chrono::seconds time_limit) {
        const auto it = plugins.find(plugin);
        if (it == plugins.end() || it->second == nullptr) {
            spdlog::warn("sync: {} plugin not loaded — {}.{} is reported not_collected", plugin,
                         plugin, action);
            return {};
        }
        const auto limit = time_limit_override.count() > 0
                               ? time_limit_override
                               : std::chrono::duration_cast<std::chrono::milliseconds>(time_limit);
        return bounded_collector_call(workers, plugin, it->second, action, std::move(params), limit,
                                      kInventoryCaptureCap, runner);
    }

    // Dispatch one action under its time limit and turn the answer into a Collected.
    Collected dispatch(std::size_t i) {
        const InventoryAction& row = kInventoryActions[i];
        const std::string& source = facets[i].source;
        Collected c;
        const RawCall call = call_plugin(row.plugin, row.action, {}, row.time_limit);
        c.duration_ms = call.duration_ms;
        if (ended_without_answer(call, c))
            return c;
        const LocalDispatcher::Result& r = call.result;
        c.bytes_read = static_cast<std::int64_t>(r.captured.size());
        if (r.rc != 0 || r.truncated) {
            // A truncated capture would be a partial roster and a hash that flip-flops: report it,
            // send no rows.
            spdlog::warn("sync: {} rc={}{} — reported constrained", source, r.rc,
                         r.truncated ? " (output truncated at the capture cap)" : "");
            c.status = V3Status::constrained;
            c.token = r.rc != 0 ? "rc=" + std::to_string(r.rc) : "truncated";
            return c;
        }
        AdaptedRows rows = row.adapt(r.captured);
        if (rows.entries.size() > kV3MaxRows) {
            // Every adapter stops reading at kV3MaxRows + 1 RAW rows, so the post-dedup count
            // cannot see the overflow once exact duplicates pull it back under the cap — a
            // truncated inventory would ship as complete.
            spdlog::warn("sync: {} read more than {} rows — reported oversize", source, kV3MaxRows);
            c.status = V3Status::oversize;
            c.token = "rows=" + std::to_string(rows.entries.size());
            return c;
        }
        const auto reason_or = [&rows](const char* fallback) {
            return (rows.reason.empty() || rows.reason == "-") ? std::string(fallback) : rows.reason;
        };
        switch (rows.status) {
        case AdaptedRows::Status::unsupported:
            spdlog::debug("sync: {} unsupported on this OS — reported not_collected", source);
            c.token = reason_or("unsupported");
            return c;
        case AdaptedRows::Status::failed:
            spdlog::warn("sync: {} failed: {} — reported constrained", source, rows.reason);
            c.status = V3Status::constrained;
            c.token = reason_or("failed");
            return c;
        case AdaptedRows::Status::constrained:
            spdlog::info("sync: {} constrained ({}) — reported constrained; its stored rows are "
                         "kept and read as unconfirmed",
                         source, rows.reason);
            c.status = V3Status::constrained;
            c.token = reason_or("constrained");
            return c;
        case AdaptedRows::Status::ok:
            break;
        }
        if (r.result_completeness != YUZU_RESULT_COMPLETENESS_FULL ||
            r.result_status != YUZU_RESULT_STATUS_OK) {
            // Only a plugin that declares OK and FULL is believed to have read everything. PARTIAL
            // overrides rows the plugin did hand over (a partial roster); an answer that declares
            // nothing (UNKNOWN) is not FULL either and is the one counted and persisted at once
            // (rare). A non-OK status paired with FULL (no in-tree sync-source action does it;
            // windows_optional_features `info` does, and is not one) is read as the status
            // says: constrained, under its provenance token.
            const bool partial = r.result_completeness != YUZU_RESULT_COMPLETENESS_UNKNOWN;
            if (partial) {
                spdlog::warn("sync: {} typed result {} — reported constrained", source,
                             r.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL
                                 ? "completeness PARTIAL"
                                 : "status not OK");
            } else {
                kv_set(unknown_total_key, std::to_string(++unknown_total));
                spdlog::warn("sync: {} declared no result completeness — reported constrained "
                             "(unknown), never read as full",
                             source);
            }
            c.status = V3Status::constrained;
            c.token = !partial                      ? "unknown"
                      : !r.result_provenance.empty() ? r.result_provenance
                      : r.result_completeness == YUZU_RESULT_COMPLETENESS_PARTIAL ? "partial"
                                                                                   : "status";
            return c;
        }
        for (auto& e : rows.entries)
            e.source = source;
        c.status = V3Status::full;
        c.rows = std::move(rows.entries);
        return c;
    }

    // ── the component facet ──

    // THE FIRST-CYCLE HOLD: a newly enrolled agent holds no settings document, so every switch reads
    // as on until its first heartbeat, and its first collection could walk native libraries where
    // `native` is off. No component dispatch until some installed-software section of this agent
    // has been acknowledged: a facet's acked set (persisted: a restarted agent whose acknowledged
    // sets are stored is not held) or an acknowledgement in this process of any section,
    // status-only included (memory only: a restarted status-only device is held one cycle). Both
    // are set only by on_ack, and neither is undone by Sync now or a nack.
    [[nodiscard]] bool awaiting_acknowledgement() const {
        const auto has_acked = [](const FacetState& f) { return f.acked.has_value(); };
        return !section_acknowledged && !std::ranges::any_of(facets, has_acked) &&
               !has_acked(component.f);
    }

    // One collection of `sweep` for the requested kinds: the slices of a pass, each resumed with the cursor the
    // last one handed back, their rows gathered and the last one's token (the pass's verdict so far) the
    // collection's. A cursor is held here between two calls only: never logged, cached or stored. A slice
    // that ended without an answer, or that is not an answer, ends the collection status-only, so the stored
    // rows are kept. A pass still going at the slice or time bound, whose next slice is refused (another
    // walk, a busy device), whose slice the device's load ended, or that the agent's stop ends before its next
    // slice, sends the rows it gathered with every kind that has a leg partial and `lim=1`. A refusal of the
    // first slice, or a stop before it, walked nothing and is status-only.
    ComponentCollected dispatch_components(const ComponentKindSet& requested) {
        ComponentCollected c;
        std::string kinds;
        for (std::size_t i = 0; i < kComponentKindCount; ++i) {
            if (!requested[i])
                continue;
            if (!kinds.empty())
                kinds += ',';
            kinds += kComponentKinds[i].kind;
        }
        const auto began = clock();
        std::vector<SwComponent> rows;
        ComponentKindSet lost{}; // the kinds a row was dropped against in any slice: the last slice's token cannot say
        std::string cursor;
        for (std::size_t slice = 1;; ++slice) {
            if (stop()) {
                spdlog::info("sync: components pass ended, the agent is stopping ({} slice(s) run)",
                             slice - 1);
                if (slice == 1) {
                    c.status = V3Status::constrained;
                    c.token = "stopped";
                    return c;
                }
                c.token = unfinished_token(c.token, requested);
                break;
            }
            std::vector<std::pair<std::string, std::string>> params;
            params.emplace_back("kinds", kinds);
            if (!cursor.empty())
                params.emplace_back("cursor", std::exchange(cursor, std::string{}));
            const RawCall call = call_plugin(kComponentPlugin, kComponentSweep, std::move(params),
                                             kComponentLimit);
            c.duration_ms += call.duration_ms;
            if (ended_without_answer(call, c))
                return c;
            c.bytes_read += static_cast<std::int64_t>(call.result.captured.size());
            ComponentAnswer a = classify_component_sweep(call.result, requested);
            if (a.completeness_unknown) {
                kv_set(unknown_total_key, std::to_string(++unknown_total));
                spdlog::warn("sync: components.sweep declared no result completeness — never "
                             "read as full");
            }
            if (a.refused)
                kv_set(refused_slices_key, std::to_string(++refused_slices));
            if (a.device_busy)
                kv_set(busy_slices_key, std::to_string(++busy_slices));
            const bool pass_refused = a.refused && slice > 1;
            if (a.status != AdaptedRows::Status::ok && !pass_refused) {
                c.token = std::move(a.token);
                if (a.status == AdaptedRows::Status::unsupported) {
                    spdlog::debug("sync: components unsupported on this OS — reported not_collected");
                } else {
                    spdlog::warn("sync: components.sweep reported constrained ({}) — its stored "
                                 "rows are kept and read as unconfirmed",
                                 c.token);
                    c.status = V3Status::constrained;
                }
                return c;
            }
            if (pass_refused) {
                spdlog::info("sync: components pass ended unfinished after {} slice(s): {}", slice - 1,
                             a.token);
                c.token = unfinished_token(c.token, requested);
                break;
            }
            std::ranges::move(a.rows, std::back_inserter(rows));
            for (std::size_t i = 0; i < kComponentKindCount; ++i)
                lost[i] = lost[i] || a.lost[i];
            c.token = std::move(a.token);
            if (a.device_busy) {
                spdlog::info("sync: components pass ended unfinished, the device was busy after {} slice(s)", slice);
                c.token = unfinished_token(c.token, requested);
                break;
            }
            cursor = std::move(a.cursor);
            if (cursor.empty())
                break;
            if (slice >= kComponentMaxSlices ||
                clock() - began > kComponentPassWall - kComponentLimit) {
                spdlog::info("sync: components pass ended unfinished at its slice or time bound "
                             "({} slice(s))",
                             slice);
                c.token = unfinished_token(c.token, requested);
                break;
            }
        }
        c.token = merge_component_loss(c.token, lost);
        c.status = V3Status::full;
        c.rows = std::move(rows);
        return c;
    }

    // The facet's answer for this pass, in this order: the plugin-wide switch, every kind off, the
    // cooldown cache, the first-cycle hold, the dispatch. A pass inside the cooldown rebuilds from
    // the answer already collected; a timeout is never cached, and the cache is dropped when the
    // set of enabled kinds changes (a settings document arriving is what the hold waits for).
    const ComponentCollected& component_answer(std::chrono::steady_clock::time_point now) {
        ComponentFacet& k = component;
        // One copy of the set decides every switch: a settings document applied between separate
        // reads could otherwise give a mix no document held (plugin on, one kind that is off on).
        const auto sw = enabled ? enabled->snapshot() : std::map<std::string, bool>{};
        ComponentKindSet requested{};
        for (std::size_t i = 0; i < kComponentKindCount; ++i)
            requested[i] = CollectorEnabledSet::is_on(
                sw, std::string(kComponentSwitchPrefix) + std::string(kComponentKinds[i].action));
        if (!CollectorEnabledSet::is_on(sw, kComponentSwitch) ||
            std::ranges::none_of(requested, std::identity{})) {
            // Nothing is dispatched or cached: a switch back on collects afresh.
            k.cache.reset();
            k.transient = {};
            k.transient.status = V3Status::disabled;
            k.transient.token = "switched_off";
            return k.transient;
        }
        if (k.cache && k.cache_kinds == requested && now - k.cache_at < kPassCooldown)
            return *k.cache;
        k.cache.reset();
        ComponentCollected c;
        if (awaiting_acknowledgement()) {
            if (!std::exchange(k.held, true))
                spdlog::info("sync: components is held until an installed-software section "
                             "is acknowledged — reported not_collected:awaiting_settings");
            c.token = "awaiting_settings";
        } else {
            if (std::exchange(k.held, false))
                spdlog::info("sync: components hold released — an installed-software "
                             "section was acknowledged");
            c = dispatch_components(requested);
        }
        if (c.status == V3Status::timeout) {
            k.transient = std::move(c);
            return k.transient;
        }
        k.cache = std::move(c);
        k.cache_at = now;
        k.cache_kinds = requested;
        return *k.cache;
    }

    // The component section for this pass: the planner's, with the token the server is known to
    // hold, or a status-only one.
    SectionPlan plan_component_facet(std::chrono::steady_clock::time_point now) {
        FacetState& f = component.f;
        // As for a table row: a section sent and never acknowledged proves nothing about the server.
        if (f.pending_rows || f.pending_status)
            f.last_status.reset();
        f.pending_rows = false;
        f.pending_status.reset();
        f.pending = AckedSet{};
        const ComponentCollected& c = component_answer(now);
        SectionPlan plan;
        if (c.status == V3Status::full) {
            ComponentPlan cp = plan_component_section(c.rows, f.acked, f.need_full, c.token,
                                                      component.token_known);
            if (cp.path_refused != 0)
                spdlog::info("sync: components dropped {} row(s) whose path is outside a "
                             "machine root",
                             cp.path_refused);
            if (cp.duplicate_path != 0)
                spdlog::warn("sync: components: {} row(s) shared a kind and path with "
                             "another row; the kind is marked partial",
                             cp.duplicate_path);
            plan = std::move(cp.plan);
        } else {
            plan = status_section(f.source, c.status, c.token);
            if (f.last_status && *f.last_status == FacetState::StatusKey{plan.status, plan.token})
                plan.unchanged = true;
        }
        plan.duration_ms = c.duration_ms;
        plan.bytes_read = c.bytes_read;
        return plan;
    }

    // A row-bearing component section is in the blob. What the server holds stops being KNOWN to be
    // the stored token as the section leaves (it may be applied and its acknowledgement lost, and
    // neither hash covers the token): erased here, rewritten by the acknowledgement. One write per
    // token change, none on a quiet host.
    void token_leaves_with(const SectionPlan& plan) {
        ComponentFacet& k = component;
        k.pending_token = plan.token;
        if (k.token_known && *k.token_known == plan.token)
            return;
        k.token_known.reset();
        if (k.token_stored.starts_with(kTokenKnownMark)) {
            kv_set(k.token_key, std::string{});
            k.token_stored.clear();
        }
    }

    // The acknowledgement of the component section: after a row-bearing one the token is known again
    // (the acked set was written first); after a status-only one the rows are cleared and so is the
    // token, so the next row-bearing section is a full.
    void token_acknowledged(bool row_bearing) {
        ComponentFacet& k = component;
        if (row_bearing) {
            const std::string stored = std::string(kTokenKnownMark) + k.pending_token;
            if (k.token_stored != stored) {
                kv_set(k.token_key, stored);
                k.token_stored = stored;
            }
            k.token_known = k.pending_token;
        } else {
            k.token_known.reset();
            if (!k.token_stored.empty()) {
                kv_set(k.token_key, std::string{});
                k.token_stored.clear();
            }
        }
    }
};

} // namespace

SyncSource make_installed_software_source(SyncPluginMap plugins, SyncScheduler::KvGetFn kv_get,
                                          SyncScheduler::KvSetFn kv_set,
                                          std::shared_ptr<CollectorWorkers> workers,
                                          std::function<bool()> stop, CollectorTuning tuning,
                                          std::shared_ptr<CollectorEnabledSet> enabled) {
    SyncSource src;
    src.name = "installed_software";
    src.interval = std::chrono::hours{24};
    // No weekly blanket resend: the server's per-section checks (a delta over a base that no
    // longer matches is refused, answered `installed_software:<facet>` and resent in full) heal a
    // diverged facet on their own.
    src.no_full_floor = true;
    // Nightly maintenance window, 01:00-05:00 machine-local time: the default until fleet
    // settings arrive (agent.cpp then sets interval and window from the stored pair before the
    // scheduler is published, and the scheduler's apply_settings changes them live). Each agent
    // keeps a stable moment inside the window.
    src.window = SyncWindow{60, 300};

    auto st = std::make_shared<CollectorState>();
    st->plugins = std::move(plugins);
    st->kv_get = std::move(kv_get);
    st->kv_set = std::move(kv_set);
    st->workers = std::move(workers);
    st->enabled = std::move(enabled);
    st->stop = std::move(stop);
    st->clock = tuning.clock ? std::move(tuning.clock)
                             : CollectorClock{[] { return std::chrono::steady_clock::now(); }};
    st->time_limit_override = tuning.time_limit;
    st->runner = std::move(tuning.runner);
    st->unknown_total_key =
        SyncScheduler::kv_key("installed_software", kCompletenessUnknownTotalKey);
    st->refused_slices_key =
        SyncScheduler::kv_key("installed_software", kComponentRefusedSlicesTotalKey);
    st->busy_slices_key =
        SyncScheduler::kv_key("installed_software", kComponentBusySlicesTotalKey);
    const auto make_facet = [](std::string source) {
        FacetState f;
        f.source = std::move(source);
        f.acked_key = SyncScheduler::kv_key("installed_software", (f.source + ".acked").c_str());
        f.need_full_key =
            SyncScheduler::kv_key("installed_software", (f.source + ".need_full").c_str());
        return f;
    };
    for (const auto& row : kInventoryActions)
        st->facets.push_back(make_facet(std::string(row.plugin) + '.' + std::string(row.action)));
    st->component.f = make_facet(std::string(kComponentFacet));
    st->component.token_key = SyncScheduler::kv_key(
        "installed_software", (st->component.f.source + ".token").c_str());

    src.on_force_full = [st] {
        st->ensure_loaded();
        st->for_each_facet([](FacetState& f) {
            f.need_full = true;    // this send is full for every facet; nothing to persist
            f.last_status.reset(); // ...and carries every status-only section again, so a forced
                                   // blob is never header-only (the server refuses one)
        });
    };

    src.wants_blob = [st] { return st->emitted; };
    src.has_more = [st] { return st->more; };

    src.on_ack = [st](const std::vector<std::string>& tokens) {
        st->ensure_loaded();
        constexpr std::string_view kName = "installed_software";
        bool whole = false;
        std::set<std::string, std::less<>> nacked;
        for (const auto& t : tokens) {
            // The scheduler passes only this source's tokens: `installed_software` or
            // `installed_software:<facet>`.
            if (t == kName)
                whole = true;
            else if (t.starts_with(kName) && t.size() > kName.size() + 1 &&
                     t[kName.size()] == ':') // the hook is public: a foreign token names no facet
                nacked.insert(t.substr(kName.size() + 1));
        }
        enum class Committed { nothing, rows, status };
        const auto settle = [&](FacetState& f) {
            Committed committed = Committed::nothing;
            const bool facet_nacked = whole || nacked.contains(f.source);
            if (facet_nacked) {
                // Nothing of this facet is committed: it is resent in full. A whole-source nack
                // commits nothing at all (the blob may not have been attributable).
                st->set_need_full(f, true);
                f.last_status.reset();
            } else if (f.pending_rows) {
                f.acked = f.pending;
                st->kv_set(f.acked_key, acked_encode(*f.acked)); // ONE value: hash and set together
                st->set_need_full(f, false);
                f.last_status.reset();
                committed = Committed::rows;
            } else if (f.pending_status) {
                // The server refuses a delta over any facet whose stored status is not full or
                // delta, so after a status-only section the next row-bearing one must be full.
                f.acked.reset();
                st->kv_set(f.acked_key, std::string{});
                st->set_need_full(f, false);
                f.last_status = f.pending_status;
                committed = Committed::status;
            }
            f.pending_rows = false;
            f.pending_status.reset();
            f.pending = AckedSet{};
            if (committed != Committed::nothing)
                st->section_acknowledged = true;
            return committed;
        };
        for (auto& f : st->facets)
            settle(f);
        // The component facet's token follows its acked set.
        if (const auto committed = settle(st->component.f); committed != Committed::nothing)
            st->token_acknowledged(committed == Committed::rows);
    };

    src.collect = [st]() -> std::optional<std::pair<std::string, std::string>> {
        st->ensure_loaded();
        const auto now = st->clock();
        std::vector<SectionPlan> plans;
        plans.reserve(st->facets.size() + 1);
        for (std::size_t i = 0; i < st->facets.size(); ++i) {
            FacetState& f = st->facets[i];
            // A section sent and never acknowledged (the response was lost) leaves the server's
            // state unknown, so what was last acknowledged proves nothing about it: after a lost
            // FULL the server may hold rows while the facet answers the status it last had
            // acknowledged, and that status must be sent again, not read as unchanged.
            if (f.pending_rows || f.pending_status)
                f.last_status.reset();
            f.pending_rows = false;
            f.pending_status.reset();
            f.pending = AckedSet{};
            // A pass inside the cooldown rebuilds from the rows already collected. Everything
            // else dispatches; a timeout is never cached (it must see the worker's state afresh).
            std::optional<Collected> local;
            const Collected* c = nullptr;
            if (st->enabled && !st->enabled->enabled(kInventoryActions[i].plugin)) {
                // Switched off by the fleet settings: nothing is dispatched, and nothing is
                // cached, so a switch back on collects afresh instead of serving old rows.
                f.cache.reset();
                local.emplace();
                local->status = V3Status::disabled;
                local->token = "switched_off";
                c = &*local;
            } else if (f.cache && now - f.cache_at < kPassCooldown) {
                c = &*f.cache;
            } else {
                local = st->dispatch(i);
                if (local->status != V3Status::timeout) {
                    f.cache = std::move(local);
                    f.cache_at = now;
                    c = &*f.cache;
                } else {
                    f.cache.reset();
                    c = &*local;
                }
            }
            SectionPlan plan = c->status == V3Status::full
                                   ? plan_section(f.source, c->rows, f.acked, f.need_full)
                                   : status_section(f.source, c->status, c->token);
            // A status-only answer the server already holds is not sent again.
            if (!v3_status_carries_rows(plan.status) && f.last_status &&
                *f.last_status == FacetState::StatusKey{plan.status, plan.token})
                plan.unchanged = true;
            plan.duration_ms = c->duration_ms;
            plan.bytes_read = c->bytes_read;
            plans.push_back(std::move(plan));
        }
        // LAST: after every table row, so the first-cycle hold reads the state they have just settled.
        plans.push_back(st->plan_component_facet(now));
        V3Blob out = write_v3_blob(plans);
        st->emitted = !out.sent.empty();
        st->more = !out.deferred.empty();
        std::vector<std::pair<std::string, std::string>> held;
        // Records what this call put in the blob for `f`; true when it was a row-bearing section.
        const auto record = [&](FacetState& f, const SectionPlan& plan) {
            const bool sent =
                std::find(out.sent.begin(), out.sent.end(), plan.facet) != out.sent.end();
            if (sent && v3_status_carries_rows(plan.status)) {
                f.pending_rows = true;
                f.pending = AckedSet{plan.section_hash, plan.row_hashes};
                held.emplace_back(f.source, plan.section_hash);
                return true;
            }
            if (sent) {
                // held no longer: the server drops it from its report hash
                f.pending_status = FacetState::StatusKey{plan.status, plan.token};
            } else if (f.acked) {
                held.emplace_back(f.source, f.acked->section_hash); // unchanged or deferred
            }
            return false;
        };
        for (std::size_t i = 0; i < st->facets.size(); ++i)
            record(st->facets[i], plans[i]);
        if (record(st->component.f, plans.back()))
            st->token_leaves_with(plans.back());
        std::string hash = v3_report_hash(std::move(held));
        return std::make_pair(std::move(out.blob), std::move(hash));
    };
    return src;
}

} // namespace yuzu::agent
