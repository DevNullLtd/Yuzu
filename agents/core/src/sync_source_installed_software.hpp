#pragma once

/// @file sync_source_installed_software.hpp
/// The `installed_software` daily-sync source (ADR-0016) — source #1 of the
/// agent sync framework. Collects the machine-wide installed-software inventory
/// by invoking the inventory actions in-process (`LocalDispatcher`) and writes
/// them as a sectioned blob contract v3 (installed_software_v3.hpp): ONE section per
/// plugin action (the table in the .cpp, whose columns are plugin, action, adapter and
/// time limit; a new inventory action adds one row + one pure adapter), rows plus a row-hash
/// delta when the action answered in full, a status-only section when it did not. Each
/// action runs under its own time limit, alone, so one plugin that hangs, fails or is
/// absent costs only its own section.
///   installed_apps.list_inventory           blob rows (the 12 original fields + install_location)
///   pkg_inventory.packages                  Homebrew formulae/casks and Chocolatey packages
///                                           (ecosystems `brew`, `chocolatey`); a Homebrew
///                                           machine row also fills install_date and
///                                           install_location, a user-scope row is not mapped
///   pkg_inventory.managers                  presence rows: `homebrew` (publisher `Homebrew`),
///                                           `chocolatey` and `winget` (labelled `via:`)
///   pkg_inventory.store_packages            active snaps/flatpaks and Appx packages
///                                           (ecosystems `snap`, `flatpak`, `appx`)
///   windows_optional_features.list          every DISM feature, state in `version`
///                                           (publisher `Microsoft`)
///   msi_packages.list_inventory             machine-context MSI products (ecosystem `msi`)
///   runtimes.python                         installed Python interpreters (ecosystem `python`;
///                                           publisher = the vendor column)
///   middleware.ibm_mq                       installed IBM MQ (ecosystem `ibm_mq`; name and publisher from the product table)
///   hardware.drivers_inventory              Windows PnP signed drivers (ecosystem `windows`) and
///                                           Linux loaded kernel modules (ecosystem `kernel_module`);
///                                           kind `driver`
/// Every row carries `source` = "<plugin>.<action>" and a non-empty publisher: the declared vendor
/// when the source has one, else the origin label `via:<ecosystem>` (pkg_inventory is
/// zero-subprocess, so brew/snap/flatpak rows are `via:brew` etc.). NO per-user data (machine
/// scope only: an install_location is kept only under a known machine root, any other value is
/// blanked) and no end-user PII; a package maintainer's name in a vendor or Maintainer field is
/// third-party metadata (ADR-0016 "PII scope note").

#include "sync_scheduler.hpp"

#include "bounded_collectors.hpp" // CollectorWorkers, CollectorRunner: the shared bounded-call seam
#include "local_dispatcher.hpp"

#include <inventory_status_row.hpp> // StatusLevel: a component status row's level
#include <yuzu/plugin.h>            // YuzuPluginDescriptor (C ABI) — typedef, so include not fwd-decl

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace yuzu::agent {

/// One machine-scope installed-software entry (mirror of the server's
/// SoftwareEntry; kept agent-local so this module needs no server headers).
/// Member order == the wire/hash field order (append-only). Fields an ecosystem does not
/// store stay EMPTY, never synthesised.
struct SwEntry {
    std::string name;
    std::string version; // upstream version, release/revision stripped; for ecosystem
                         // optional_feature, the DISM feature state (no real version)
    std::string publisher; // declared vendor (rpm VENDOR>PACKAGER / deb Maintainer / Windows
                           // Publisher / macOS signer / constant) or the origin label
                           // `via:<ecosystem>`; NEVER empty once the collector has run
                           // (vendor_or_origin)
    std::string install_date;
    std::string kind;      // "package" | "app" | "pkg" | "feat" | "driver"
    std::string ecosystem; // rpm|deb|apk|pacman|windows|macos|macos_pkgutil|brew|snap|flatpak|optional_feature|msi|python|ibm_mq|dotnet|jvm|chocolatey|winget|appx|kernel_module
    std::string epoch;
    std::string release;   // rpm RELEASE / deb revision / apk pkgrel
    std::string arch;
    std::string signature_status; // "signed"|"unsigned" (rpm stored tags, driver signature state)
    std::string distro_id;        // /etc/os-release ID
    std::string distro_version;   // /etc/os-release VERSION_ID
    // Wire slot 13. Machine-scope roots only: the v3 writer keeps a location only under a known
    // machine root (installed_software_v3.hpp machine_install_location). Inserted here, between
    // distro_version and package_id, so the member order stays the wire order.
    std::string install_location;
    // Wire slot 14: validated `key=value` attributes in the canonical form of
    // common/include/yuzu/install_row_attributes.hpp (SAM-46; the slot was the reserved
    // uninstall_string, #5186, always sent empty). Empty = none. The v3 writer keeps only a value
    // that is already canonical (v3_normal_form), so an adapter builds it with make_attributes.
    std::string attributes;
    std::string package_id;
    std::string source; // "<plugin>.<action>" that produced the row
};

/// One component row of the component facet. Member order == the wire/hash field order; the wire
/// form, the record and the hashes are in installed_software_v3.hpp.
struct SwComponent {
    std::string kind;
    std::string name;
    std::string version;
    std::string version_source; ///< filename|pom|manifest|metadata|package_json|pe|elf|macho|unreadable
    std::string path;
    std::int64_t size{0};
    std::int64_t mtime{0};
    std::string anchor_app;
};

/// Loaded plugins by `descriptor->name`, as the collector consumes them.
using SyncPluginMap = std::map<std::string, const YuzuPluginDescriptor*, std::less<>>;

/// Result of a pure action adapter. `ok` with zero entries is a legitimate
/// answer ("brew present, no formulae"): the facet is reported in full with no rows.
/// `unsupported` = the action answered "not on this OS" (a `not_collected` section);
/// `constrained` = the action said in-band it could not read everything (its status row), zero
/// entries, `reason` = the status tokens: a status-only `constrained` section, the server keeps
/// the facet's rows; `failed` = the output did not parse (bad status row, no rows from an anchor
/// that always has some), also a `constrained` section with `reason` as its token. There is no
/// partial roster: a degraded read never contributes rows, so it can never delete any.
struct AdaptedRows {
    enum class Status { ok, unsupported, failed, constrained };
    Status status{Status::ok};
    std::vector<SwEntry> entries;
    std::string reason; // failed/constrained: why
};

/// Parse `installed_apps` `list_inventory` output (pipe-delimited
/// `inv|name|version|publisher|install_date|kind|ecosystem|epoch|release|arch|
/// signature_status|distro_id|distro_version|install_location` lines) into machine-scope
/// entries. Rows with any other prefix (`app|`, `user_app|`, `error|`, ...) are
/// ignored; missing trailing tokens read as empty fields (tolerant; a plugin of the previous
/// 13-token layout reads as an empty install_location), tokens beyond the 14th are dropped
/// (fields never shift). Bounded at kV3MaxRows + 1 entries: the collector's per-action
/// raw-count check, not this parser, rejects an over-cap host.
YUZU_EXPORT std::vector<SwEntry> parse_installed_apps_output(const std::string& out);

/// The status-row adapters below (pkg_inventory managers / packages / store_packages,
/// msi_packages list_inventory, runtimes, middleware, hardware drivers_inventory) read the
/// shared status row (agents/shared/inventory_status_row.hpp). Whatever the answer's level, a
/// `constrained` one contributes no rows (Status::constrained, reason = the status tokens): the
/// collector reports it as a status-only section and the server keeps the facet's rows.
///
/// Adapt `pkg_inventory` `managers` output (`status|managers|<level>|...` plus
/// `manager|<name>|<present|unavailable>|<version or ->|...` rows). HOMEBREW
/// plus Windows chocolatey and winget: one presence row {name=homebrew, kind=app,
/// ecosystem=brew} per `present` homebrew row (the writer's dedup collapses a
/// dual-prefix Mac to one), and likewise {name=chocolatey|winget, kind=app,
/// ecosystem=chocolatey|winget}; any other manager name is dropped. The Linux
/// managers leg must add its own mapping deliberately (manager facts belong to
/// facet rows).
YUZU_EXPORT AdaptedRows parse_pkg_inventory_managers_output(const std::string& out);

/// Adapt `pkg_inventory` `packages` output (`status|packages|<level>|...` plus
/// `package|homebrew|<id>|<version>|<formula|cask>`, optionally widened to eleven tokens with
/// `|<install_time or ->|<tap or ->|<on_request or ->|<machine|user>|<owner or ->|<prefix>`):
/// formula -> kind `pkg`, cask -> kind `app`, ecosystem `brew`. An eleven-token `machine` row
/// maps its install_time (digits only) to install_date and its prefix to install_location (the
/// v3 writer still gates that to machine roots); tap, on_request and owner are not mapped, and a
/// `user` (or any non-`machine`) row is seen and not mapped. Windows Chocolatey rows
/// (`package|chocolatey|<id>|<version or ->|pkg`) -> kind `pkg`, ecosystem
/// `chocolatey`, version empty when `-`. A row of any other width is dropped.
YUZU_EXPORT AdaptedRows parse_pkg_inventory_packages_output(const std::string& out);

/// Adapt `pkg_inventory` `store_packages` output (`status|store_packages|<level>|...`
/// plus nine-token `package|<snap|flatpak>|<id>|<version or ->|<kind>|<revision or
/// ->|<arch or ->|<branch or ->|<state>`). ACTIVE rows only. snap -> ecosystem
/// `snap`, version from snap.yaml, release = revision; flatpak -> ecosystem
/// `flatpak`, version EMPTY (the branch is a ref, not a version), release =
/// commit, arch. kind `app` iff the row's kind is `app`, else `pkg`. Windows
/// `appx` -> ecosystem `appx`, kind `app`, name = the package name (the part of
/// the PackageFullName before the first `_`), version and arch from the row,
/// release empty; `deprovisioned` rows are seen but not mapped.
YUZU_EXPORT AdaptedRows parse_pkg_inventory_store_packages_output(const std::string& out);

/// Adapt `msi_packages` `list_inventory` output (`status|list_inventory|<level>|...` plus
/// five or six token `inv|<product_code>|<name>|<version>|<publisher>[|<upgrade_code>]`). Each
/// row becomes {kind=pkg, ecosystem=msi} with package_id = the product code exactly as registered
/// (no case normalisation); a sixth token that is a braced GUID is kept as the `upgrade_code`
/// attribute, any other sixth token is ignored. An empty name is seen-not-mapped. The producer
/// strips `|`, tab, CR, LF and NUL from the fields, so no unescape is needed.
YUZU_EXPORT AdaptedRows parse_msi_packages_list_inventory_output(const std::string& out);

/// Whether the `runtimes` `python` vendor column is read as a vendor on this host's OS: true on
/// Windows (the PythonCore tag) and on Linux (whose producer always emits `-`, so a Linux row is
/// labelled `via:python`), false on macOS where it is a CFBundleIdentifier id.
#if defined(__APPLE__)
inline constexpr bool kPythonVendorColumnIsVendor = false;
#else
inline constexpr bool kPythonVendorColumnIsVendor = true;
#endif

/// Adapt `runtimes` `python` output (`status|python|<level>|...` plus five-token
/// `python|<flavour>|<version or ->|<install_path or ->|<vendor or ->`). Each row becomes
/// {name=Python, kind=app, ecosystem=python}; `-` version -> empty, publisher = the vendor column
/// (`-` -> empty, labelled `via:python` by the writer), flavour/path dropped. With
/// `vendor_column_is_vendor` false (macOS: the column is a reverse-domain bundle id, an identifier
/// and not a vendor) the column is ignored and publisher is always empty (`via:python`).
/// On Linux the version is major.minor only (the patch level needs the interpreter).
YUZU_EXPORT AdaptedRows parse_runtimes_python_output(const std::string& out,
                                                     bool vendor_column_is_vendor);

/// Adapt `runtimes` `dotnet` output (`status|dotnet|<level>|...` plus five-token
/// `dotnet|<flavour>|<version or ->|<install_path or ->|<vendor or ->`). Each row becomes
/// {kind=app, ecosystem=dotnet, publisher=Microsoft}; name by flavour: `runtime` or `core` ->
/// `.NET Runtime`, `sdk` -> `.NET SDK`, `netfx` -> `.NET Framework`, anything else -> `.NET`.
/// `-` version -> empty; flavour, path and the row's vendor are dropped.
YUZU_EXPORT AdaptedRows parse_runtimes_dotnet_output(const std::string& out);

/// Adapt `runtimes` `jvm` output (same five-token shape, row tag `jvm`). Each row becomes
/// {kind=app, ecosystem=jvm}; name by flavour: `jdk` -> `Java JDK`, `jre` -> `Java JRE`, anything
/// else -> `Java`; publisher = the row's vendor (the build's self-reported IMPLEMENTOR; `-` ->
/// empty); `-` version -> empty; flavour and path dropped.
YUZU_EXPORT AdaptedRows parse_runtimes_jvm_output(const std::string& out);

/// Adapt `windows_optional_features` `list` output (`feature|<name>|<state>|<0/1>`):
/// EVERY feature becomes {kind=feat, ecosystem=optional_feature} with the DISM
/// state token verbatim in `version` (a labelled overload — a real state slot is
/// #5186 territory). `feature|unsupported|...` -> unsupported;
/// `feature|unavailable|<token>` or no feature rows at all -> failed.
YUZU_EXPORT AdaptedRows parse_windows_optional_features_output(const std::string& out);

/// Adapt `middleware` product output for the product table row `action` names (`status|<id>|<level>|...`
/// plus six-token `<id>|<title>|<name>|<version or ->|<install_path>|<edition or ->`). A row maps
/// to {name=title, publisher=vendor, kind, ecosystem} from agents/shared/middleware_products.hpp
/// ONLY when its title column equals the table title; any other row is dropped and counted, its
/// siblings kept. install_path and edition are not carried. An unknown `action` -> failed.
YUZU_EXPORT AdaptedRows parse_middleware_output(const std::string& out, std::string_view action);

/// Adapt `hardware` `drivers_inventory` output (`status|drivers_inventory|<level>|...` plus ten-token
/// `driver_inv|<name>|<version>|<date>|<provider>|<class>|<signer>|<signed>|<inf>|<hwid>`, every
/// absent value `-`). Each row with a name becomes {kind=driver} with `-` -> empty throughout:
/// version, install_date = the date, signature_status = signed|unsigned (anything else empty),
/// publisher = the provider, else the signer (else empty, labelled `via:<ecosystem>` by the
/// writer); class, INF and hardware id have no slot and are dropped. The ecosystem is `windows`
/// on the WMI leg and `kernel_module` on the Linux leg (`kernel_module_leg`, the host OS at
/// compile time in the collector's table): the Linux provider is the fixed literal `kernel`, not a
/// vendor, so it is blanked and a Linux module reads `via:kernel_module`. Drivers get no CPE
/// treatment (cpe_normalize.hpp). macOS answers `unsupported` with no rows.
YUZU_EXPORT AdaptedRows parse_hardware_drivers_inventory_output(const std::string& out,
                                                                bool kernel_module_leg);

/// The action table's (plugin, action, time limit) in table order, the names as views into static
/// literals — for the descriptor pin test (tests/unit/test_inventory_sync_action_table.cpp).
YUZU_EXPORT std::vector<std::tuple<std::string_view, std::string_view, std::chrono::seconds>>
installed_software_actions();

// ── The component facet (`components`) ──────────────────────────────────────────
// ONE more section beside the table's: built from ONE dispatch of the plugin's `sweep` action per
// collection, never from its scan / native / python / node actions. It is not a table row (its
// answer is a set of SwComponent rows, not SwEntry rows), so it has its own accessors below.

/// The component kinds the sweep walks, in wire order; each has a switch of its own.
inline constexpr std::size_t kComponentKindCount = 4;
/// Which of the kinds a sweep is asked for, indexed as components_kinds().
using ComponentKindSet = std::array<bool, kComponentKindCount>;

/// The single dispatch of the facet, (plugin, action, time limit) = (components, sweep,
/// 60 s): the hard stop of the sync thread for a walk whose own budget is 45 s. For the descriptor
/// pin test (test_inventory_sync_action_table.cpp).
YUZU_EXPORT std::tuple<std::string_view, std::string_view, std::chrono::seconds>
components_dispatch();

/// The kind table in order, (kind, action): `kind` is the `comp` row's kind column and the word in
/// the `kinds` parameter, `action` the kind's own status-row action and the suffix of its switch
/// (`components_<action>`). For the descriptor pin test.
YUZU_EXPORT std::vector<std::pair<std::string_view, std::string_view>> components_kinds();

/// The two causes of the sweep row that mean "the shared budget ended the walk": the rows it
/// reached are kept and the token carries `lim=1`. Pinned against the plugin's to_token(Stop).
inline constexpr std::string_view kComponentBudgetTime = "budget_time";
inline constexpr std::string_view kComponentBudgetEntries = "budget_entries";
/// The cause of a sweep row that is one slice of a pass that goes on (a `cursor` row follows). Pinned
/// against the plugin's to_token(Stop).
inline constexpr std::string_view kComponentSliceEnd = "slice_end";
/// The causes of a sweep row that refuses a slice before anything is walked, the row standing alone: another
/// walk holds the slot, the device is busy, the cursor is not believed. device_busy is also the cause of a slice
/// the device's load ended part-way (kind rows follow, and a cursor row while the pass goes on). Pinned against the
/// plugin's.
inline constexpr std::string_view kComponentWalkInProgress = "walk_in_progress";
inline constexpr std::string_view kComponentDeviceBusy = "device_busy";
inline constexpr std::string_view kComponentBadCursor = "bad_cursor";

/// A status row as read: how many rows of the action the answer held, and the first one's level
/// (nullopt: a level outside the vocabulary) and tokens.
struct ComponentStatusRead {
    std::size_t found{0};
    std::optional<yuzu::shared::StatusLevel> level;
    std::string tokens;
};
/// One kind as read: its status row, its rows, and the lines (a `comp` row, or one that is neither
/// a `comp` nor a status row) dropped against it.
struct ComponentKindRead {
    ComponentStatusRead status;
    std::vector<SwComponent> rows;
    std::size_t dropped{0};
    bool part{false}; ///< marked partial by something other than its own status row or a dropped row
};
/// A sweep answer as read; `kinds` is indexed as components_kinds(). A status row is
/// counted for every kind, requested or not.
struct ComponentSweepRead {
    ComponentStatusRead sweep;
    std::array<ComponentKindRead, kComponentKindCount> kinds;
    // The pass rows of a slice (component_cursor.hpp): how many of each the answer held, whether its
    // first coverage row says complete, how many places it could not read (gap rows, plus the count of
    // those past the plugin's list), and the first cursor row's token. A token is never logged.
    std::size_t coverage_rows{0};
    bool coverage_complete{false};
    std::size_t cursor_rows{0};
    std::size_t gaps{0};
    std::string cursor;
};

/// What one sweep answers: `ok` = rows (the token lists the kinds that are partial, switched off or
/// unsupported, then `lim=1`); `unsupported` = every requested kind has no leg on this OS
/// (`not_collected`); `constrained` = a status-only `constrained` section, `token` its reason.
struct ComponentAnswer {
    AdaptedRows::Status status{AdaptedRows::Status::constrained};
    std::string token;
    std::vector<SwComponent> rows; ///< ok only
    /// ok only: this is one slice of a pass that goes on, and the token to give the next call (the rows are
    /// this slice's, the token is not yet the collection's). Empty: the pass ends with this answer.
    std::string cursor;
    /// constrained only: the slice was refused before anything was walked (kComponentWalkInProgress,
    /// kComponentDeviceBusy, kComponentBadCursor); `token` is that cause.
    bool refused{false};
    /// ok only: the device's load ended this slice part-way (its sweep row says kComponentDeviceBusy beside
    /// kind rows). The rows are kept and no cursor is handed on: the collection ends unfinished and the next
    /// cycle starts the pass again.
    bool device_busy{false};
    /// ok only: the requested kinds a line was dropped against in this slice (a `comp` row of the wrong shape, one
    /// past the row bound, a line that names no kind). The slice's own token says so for itself, and the token of
    /// the last slice is the collection's, so the collection carries these across the slices (merge_component_loss).
    ComponentKindSet lost{};
    /// The answer declared no completeness: the collector counts it, as it does for a table row.
    bool completeness_unknown{false};
};

/// Parse a `sweep` answer. A `gap` row of three tokens, a `gaps_dropped` row of two (a count), a `coverage` row
/// of five (`complete` or `partial` first) and a `cursor` row of two are the pass rows of a slice: counted,
/// never offered as a data row and never charged as an unattributed line; one that does not have that shape is
/// an unattributed line. Every line is split with the pipe escape on at most ten tokens (a
/// ten-token row is never read as nine). The sweep's own status row and each kind's, whether the
/// kind was requested or not, are read with yuzu::shared::parse_status_row. A `comp` row of exactly
/// nine tokens, of a requested kind, with a name the field clamp leaves non-empty becomes an
/// SwComponent (`comp|kind|name|version|version_source|path|size|mtime|anchor_app`; a size or mtime
/// that is not a number, `-` included, reads 0). Any other `comp` row, and any line that is neither
/// a `comp` nor a status row, is dropped: it is counted against its kind when it is a `comp` row of
/// a requested one, else against every requested kind whose status level is not `unsupported`. A
/// status line is never counted. At most kV3MaxComponents + 1 rows are kept, so the planner sees an
/// over-cap host and cuts it; a row past that is counted as dropped against its kind. The read goes
/// on to the end of the capture, so a status row is read wherever it stands.
YUZU_EXPORT ComponentSweepRead parse_component_sweep_output(const std::string& captured,
                                                            const ComponentKindSet& requested);

/// The row-bearing answer of a read that has passed every check: rows are the complete and the
/// partial kinds' in table order; a kind is complete when its level is supported and no row was
/// dropped against it, else partial (`<kind>=part`, whatever its row count, none included: a kind
/// that reached a bound before any of its files must not block the others). The token lists, per
/// kind in table order, `=part`, `=off` (not requested) or `=na` (unsupported), then `lim=1` when
/// `limited`.
YUZU_EXPORT ComponentAnswer compose_component_answer(ComponentSweepRead read,
                                                     const ComponentKindSet& requested,
                                                     bool limited);

/// The token of a collection: the token of its last slice with `=part` added for every kind in `lost` that the token
/// does not already mark (`=part`, `=off` or `=na` stay as they are), the kinds in table order, then `lim=1` if the token
/// has it. A kind that lost a row to the parser in an earlier slice is partial whatever its last slice says.
[[nodiscard]] YUZU_EXPORT std::string merge_component_loss(std::string_view token, const ComponentKindSet& lost);

/// Classify a finished call, in this order: (b) rc not 0 -> `constrained`, `rc=<n>`; a truncated
/// capture -> `constrained`, `truncated`; (c) not exactly one sweep row, not exactly one status row
/// per requested kind, a status row for a kind not requested, an unknown level, a sweep row that is
/// `unsupported`, or a requested kind that is `unsupported` with a row, kept or dropped ->
/// `constrained`, `malformed`; more than one coverage row or cursor row, a cursor row beside a sweep row
/// that does not say kComponentSliceEnd or beside a coverage row that says complete, or a kComponentSliceEnd
/// sweep row with a cursor row and no constrained requested kind -> `constrained`, `malformed`; (d) the sweep
/// row constrained with a cause other than
/// kComponentBudgetTime / kComponentBudgetEntries (the text after the last colon of its token; the
/// unreadable mount table is one: nothing was walked) -> `constrained` with that cause, so the
/// server keeps what it holds, and a budget cause beside no constrained requested kind row ->
/// `constrained`, `malformed`; (e) every requested kind unsupported -> `unsupported` (the typed
/// result is not read); (f) completeness UNKNOWN -> `constrained`, `unknown`,
/// `completeness_unknown`; (g) a typed result other than CONSTRAINED and PARTIAL beside a
/// constrained sweep or kind row, or other than OK and FULL beside none -> `constrained`,
/// `malformed`; (h) compose_component_answer. Before (c), a sweep row alone (no kind row) that is constrained
/// with one of the three refusal causes is a refused slice: `constrained`, that cause, `refused`. A kComponentSliceEnd sweep row with a cursor row is a slice of
/// a pass that goes on: its answer is ok with the rows it holds and the cursor to hand the next call; one
/// without a cursor row is a pass given up, read as a shared budget (`lim=1`). A kComponentDeviceBusy sweep
/// row with kind rows, with or without a cursor row, is a slice the device ended: ok with the rows it holds,
/// `device_busy` set and no cursor to hand on; beside no constrained requested kind it is `constrained`,
/// `malformed`. A gap, or a coverage row that
/// says partial, beside requested kinds that are all supported marks every one of them part: the answer does
/// not say which kind it was. A busy, rejected or timed-out call never reaches here.
YUZU_EXPORT ComponentAnswer classify_component_sweep(const LocalDispatcher::Result& call,
                                                     const ComponentKindSet& requested);

/// The per-call capture cap of every dispatch: the 13-field rows (~200 B each raw) would saturate the
/// shared 2 MiB default around ~14k packages, turning a dense host into a permanently oversize facet.
/// 3.5 MiB re-aligns the capture ceiling with the 3 MiB blob cap (a ~17k-row facet is ~3 MiB; raw rows
/// are larger than their canonical form). The shared default stays 2 MiB. A facet whose rows fill this
/// is `truncated`, and one whose FULL section would exceed the blob is `oversize`. The sweep's own
/// row-text budget (3 MiB) plus its status rows stays under it (pinned in
/// test_inventory_sync_action_table.cpp).
inline constexpr std::size_t kInventoryCaptureCap = 3'670'016; // 3.5 MiB

/// The most slices one component collection runs.
inline constexpr std::size_t kComponentMaxSlices = 8;
/// The most captured sweep text one component collection reads, and so the most its rows are parsed
/// from: every slice's capture is cut at kInventoryCaptureCap.
inline constexpr std::size_t kComponentPassCaptureBytes = kComponentMaxSlices * kInventoryCaptureCap;
static_assert(kComponentPassCaptureBytes == 28 * 1024 * 1024);

/// Origin-label prefix of a publisher the source does not declare (`via:<ecosystem>`). MUST equal
/// the server's kOriginLabelPrefix (product_normalize.hpp), which treats it as "no vendor"; the
/// test_inventory_sync and test_product_normalize cases pin both to "via:".
inline constexpr std::string_view kOriginLabelPrefix = "via:";

/// The single fallback site: an entry with no declared publisher gets the origin
/// label `via:<ecosystem>` (`via:unknown` when the entry's ecosystem is empty, never the bare
/// `via:`). A declared vendor is left alone. The server's normalize_vendor treats
/// a raw `via:` prefix (case-sensitive, exact) as "no vendor". Applied by the v3 writer
/// (plan_section) to every row it plans, after the field step, so no `+` record has an empty
/// slot 3; the pure hash functions hash the publisher as given.
YUZU_EXPORT void vendor_or_origin(SwEntry& e);

/// The collector switches the fleet settings carry (`plugin.<name>=0|1`, collection_settings_agent.hpp):
/// ONE object owned by the agent for its whole life (like CollectorWorkers), written by the
/// command thread and read by the ticking thread once per collector row. A plugin with no entry
/// is on: the default before any settings arrive, and for a collector the document does not name
/// (the hardware driver facet has no switch).
class CollectorEnabledSet {
public:
    /// Replace the whole set.
    void set(std::map<std::string, bool> plugins) {
        std::lock_guard<std::mutex> lk(mu_);
        plugins_ = std::move(plugins);
    }
    [[nodiscard]] bool enabled(std::string_view plugin) const {
        std::lock_guard<std::mutex> lk(mu_);
        return is_on(plugins_, plugin);
    }
    /// The whole set under one lock: a reader that decides several switches together reads one
    /// document through it, never a mix of two.
    [[nodiscard]] std::map<std::string, bool> snapshot() const {
        std::lock_guard<std::mutex> lk(mu_);
        return plugins_;
    }
    /// A switch in a snapshot; a plugin with no entry is on.
    [[nodiscard]] static bool is_on(const std::map<std::string, bool>& set,
                                    std::string_view plugin) {
        const auto it = set.find(std::string{plugin});
        return it == set.end() || it->second;
    }

private:
    mutable std::mutex mu_;
    std::map<std::string, bool> plugins_;
};

/// How long a collected facet is reused before its plugin is dispatched again: a second pass
/// inside this window (`__sync__.now`, a first contact split over several calls, the resend after
/// a nack) rebuilds its blob from the rows already collected, against the current acked state.
inline constexpr std::chrono::minutes kPassCooldown{10};

/// Time source for the cooldown; tests inject a fake.
using CollectorClock = std::function<std::chrono::steady_clock::time_point()>;

/// Test seams of the collector; production passes none (every member defaulted).
struct CollectorTuning {
    CollectorClock clock;                    ///< empty = steady_clock::now
    std::chrono::milliseconds time_limit{0}; ///< non-zero replaces every table row's time limit
    CollectorRunner runner;                  ///< empty = yuzu::shared::bounded_call_ex
};

/// Build the `installed_software` SyncSource (blob contract v3). `plugins` maps
/// `descriptor->name` to the loaded descriptor; an absent key = plugin not loaded (it failed init,
/// was refused by the allowlist or signature check, or is not shipped in a trimmed install) ->
/// that facet is reported `not_collected`. Per facet the source writes ONE section:
///   - a plugin that answered in full: `full` (honest-empty included) the first time and after
///     any nack, a row-hash `delta` against the last acknowledged set otherwise, nothing at all
///     when nothing changed;
///   - anything else a status-only section naming why: `constrained` (`rc=<n>`, `truncated`, the
///     plugin's own status tokens, typed PARTIAL completeness, `unknown` for an answer that
///     declared no completeness at all, `no_rows` from installed_apps),
///     `timeout` (`timeout`, `busy` while an earlier worker of ANY action of that plugin is still
///     inside it, `rejected` when no worker could be started), `oversize` (`rows=<n>` / `bytes=<n>`),
///     `not_collected` (`not_loaded`, or the plugin's own `unsupported` answer, or
///     `awaiting_settings`, the component facet's first-cycle hold below).
/// A status-only section is sent when its {status, token} differs from the one the server last
/// acknowledged for that facet, and again after a forced send (Sync now), a nack, a reconnect or
/// restart, a send whose response was lost, and once the facet has carried rows; not while it stays
/// the same and acknowledged. The server keeps the rows of a facet it holds through any
/// status-only section.
///
/// Each action runs on a bounded detached worker (agents/shared/bounded_wait.hpp), dispatched
/// strictly in sequence, under its table time limit; a plugin whose earlier worker is still inside
/// it is not entered again (`busy`). `workers` is the agent-owned single-flight state above;
/// `kv_get`/`kv_set` are the `__sync__` accessors the per-facet acknowledged sets persist
/// through (`sync.installed_software.<facet>.acked` / `.need_full`). `stop` answers true once the
/// agent is stopping; it must own what it reads (the sync thread calls it) and is asked before each
/// component sweep slice. All four are required: a source built without the agent's workers would
/// hold private single-flight state. The source
/// answers the scheduler's hooks: on_force_full (every facet full next), wants_blob (a section
/// was emitted), on_ack (commit the acknowledged sections, mark nacked ones full), has_more (a
/// first contact larger than one call).
///
/// `enabled` (null = every collector on) is consulted per collector row on every collect(): a
/// collector switched off is not dispatched and not served from the cooldown cache, and writes the
/// status-only section `disabled` (token `switched_off`) in its place; switching it back on
/// collects afresh. A collector that is on but whose plugin is not loaded still reports
/// `not_collected`.
///
/// The component facet (`components`) is one more section beside the table's, with its own
/// state (`components.acked` / `.need_full` / `.token` beside the table's). It is built from
/// ONE dispatch of the plugin's `sweep` action with the parameter `kinds` (the kinds whose switch
/// `components_<java|python|node|native>` is on; an absent switch reads as on), never from
/// the four kind actions. Its answer is classified in this order: busy / rejected / timed out
/// (`timeout`); rc not 0 or a truncated capture, an answer that is not exactly one sweep row and one
/// status row per requested kind, a sweep row constrained for any cause but the shared budget (an
/// unreadable mount table is one), a typed completeness of UNKNOWN (counted, as for a table row) or
/// a typed result that contradicts the status rows (`constrained`); every requested kind unsupported
/// (`not_collected`, `unsupported`). Each of those is a status-only section and deletes nothing: the
/// server keeps its rows. Anything else is a row-bearing section: a kind that was walked in full
/// sends what it found, and a kind the walk did not finish sends what it reached and is marked
/// `<kind>=part` in the token, whatever its row count; the rows of a partial kind that the walk no
/// longer reaches are deleted (the agent holds acknowledged hashes only and cannot vouch for a row
/// it did not read), and the server reads the device's components as unconfirmed. The token also
/// lists `<kind>=off` (switched off) and `<kind>=na` (no leg on this OS), then `lim=1` when the
/// shared time or entry budget ended the walk. `components=0` writes `disabled`
/// (`switched_off`) and dispatches nothing, as does every kind being off. The planner
/// (plan_component_section) compares the token as well as the rows; the token the server holds is
/// kept in `components.token` as `k:<token>` only while it is KNOWN, and is erased as a
/// section with a different token leaves, so an acknowledgement lost over a token-only change is
/// repaired by an empty delta on the next cycle, across a restart too.
///
/// FIRST-CYCLE HOLD: a newly enrolled agent holds no settings document, so an absent switch reads as
/// on and its first collection could walk native libraries on an endpoint where `native` is off. The
/// component facet therefore dispatches nothing until some installed-software section of this agent
/// has been acknowledged (a facet has an acknowledged set, or a section was acknowledged in this
/// process, a status-only one included; Sync now and a nack do not undo it): it sends
/// `not_collected`, `awaiting_settings`, cached like any answer for kPassCooldown, so the
/// components arrive at the device's SECOND cycle. LIMIT: that covers the window only when one
/// heartbeat reaches a healthy server between the first acknowledgement and the second cycle; the
/// root fix (the switches delivered at registration) is a protocol change, #9054. The
/// plugin-wide switch and an all-kinds-off state come before the hold.
YUZU_EXPORT SyncSource make_installed_software_source(
    SyncPluginMap plugins, SyncScheduler::KvGetFn kv_get, SyncScheduler::KvSetFn kv_set,
    std::shared_ptr<CollectorWorkers> workers, std::function<bool()> stop,
    CollectorTuning tuning = {},
    std::shared_ptr<CollectorEnabledSet> enabled = nullptr);

} // namespace yuzu::agent
