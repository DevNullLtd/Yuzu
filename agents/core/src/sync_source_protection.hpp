#pragma once

/// @file sync_source_protection.hpp
/// The `protection` daily-sync source (ADR-0016): endpoint protection and disk encryption state,
/// read from the `antivirus` (`products`, `status`) and `bitlocker` (`state`) plugins, and the
/// running state of the admin's watched services, read from `services` (`list`); stored by the
/// server in `ProtectionStore`. The row schema v2 is in agents/shared/protection_row_schema.hpp;
/// this file turns one plugin answer into one section of the report and the four sections into the
/// report blob.
///
/// A section is `{level, reason, rows}`. Rows travel only at level `ok`, so a section that could
/// not be read in full is status-only and the server keeps the rows it already holds.

#include "bounded_collectors.hpp"
#include "local_dispatcher.hpp"
#include "sync_scheduler.hpp"
#include "sync_source_installed_software.hpp" // CollectorEnabledSet

#include <protection_row_schema.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

/// One section of the report. `rows` holds validated field vectors (av_product: name, state;
/// av_status: realtime, definitions date or `-`; encryption: volume, state, method; service: name,
/// state) and is empty
/// at every level but `ok`. `reason` is empty when there is none.
struct ProtectionSection {
    std::string level{"unavailable"};
    std::string reason;
    std::vector<std::vector<std::string>> rows;
};

/// The server's cap on one report (the shared schema header names it). The
/// blob is a `cfg` record, then per section a `st` status record and, at level `ok`, one record per
/// row: unit separator (0x1F) between fields, record separator (0x1E) after each record.
inline constexpr std::size_t kProtectionMaxBlobBytes = yuzu::shared::kProtectionMaxBlobBytes;

/// The largest blob the schema's own caps allow: `cfg|schema|2`, four status records with a full
/// section name, level and reason, 16 products and 64 volumes at their widest, one av_status row
/// and 16 watched services. Each record is its fields plus a separator after every field.
inline constexpr std::size_t kProtectionWorstCaseBlobBytes =
    (3 + 1 + 6 + 1 + 1 + 1) +
    yuzu::shared::kProtectionSections.size() *
        (2 + 1 + 10 + 1 + 17 + 1 + yuzu::shared::kProtectionMaxReasonBytes + 1) +
    yuzu::shared::kProtectionMaxAvProducts *
        (10 + 1 + yuzu::shared::kProtectionMaxNameBytes + 1 + 9 + 1) +
    (9 + 1 + 8 + 1 + 10 + 1) +
    yuzu::shared::kProtectionMaxVolumes * (10 + 1 + yuzu::shared::kProtectionMaxVolumeBytes + 1 +
                                           13 + 1 + yuzu::shared::kProtectionMaxMethodBytes + 1) +
    yuzu::shared::kProtectionMaxWatchedServices *
        (7 + 1 + yuzu::shared::kProtectionMaxServiceNameBytes + 1 + 9 + 1);
static_assert(kProtectionWorstCaseBlobBytes * 10 <= kProtectionMaxBlobBytes * 8,
              "the schema's worst-case report must stay within 80 % of the blob cap");

/// Parse one plugin answer (`text`, the captured output of `action`) into the schema rows of
/// `section`. The answer must carry exactly one `status|<action>|...` row: none gives
/// `unavailable|agent:no_status_row`; two, an unknown level or a status row of any width but four
/// give `unavailable|agent:bad_status`; a `constrained` or `unsupported` row gives a status-only
/// section carrying the row's tokens; only `supported` reads the rows. A row out of vocabulary or
/// shape, a key seen twice and a second av_status row are dropped and the section becomes
/// `unavailable|agent:rows_dropped=<n>`; more rows than the section's cap gives
/// `unavailable|agent:row_cap`. Rows of any other kind are not part of the schema and are skipped.
/// Pure.
YUZU_EXPORT ProtectionSection parse_protection_rows(std::string_view section,
                                                     std::string_view action,
                                                     std::string_view text);

/// One section from one bounded plugin call. The plugin's typed result outranks its text, in this
/// order: switched off (`disabled|switched_off`), plugin absent (`unavailable|agent:plugin_not_loaded`),
/// rc != 0 (`agent:action_absent` for an `unknown action` answer, else `agent:rc=<n>`), a truncated
/// capture (`agent:truncated`), a typed UNAVAILABLE / PERMISSION_DENIED / CONSTRAINED, completeness
/// PARTIAL (`constrained`), an UNDECLARED status or UNKNOWN completeness
/// (`unavailable|agent:result_undeclared`), and only then the text status row
/// (parse_protection_rows). Rows reach the section only when the plugin declared OK with FULL
/// completeness and its status row says `supported`. A typed reason is the plugin's provenance.
/// Pure.
YUZU_EXPORT ProtectionSection protection_section_of(bool loaded, bool enabled,
                                                    const LocalDispatcher::Result& result,
                                                    std::string_view section,
                                                    std::string_view action);

/// Which `services.list` row format a text is in (the services plugin writes one per OS).
enum class ServiceListOs { windows, systemd, launchd };

/// The `service` section from the text of `services.list`: exactly one `{name as watched, state}`
/// row per watched name, in `watched` order, with state `running`, `stopped` or `not_found`.
///   windows  `svc|<name>|<display name>|<status>|<startup>`: the name compares ignoring ASCII
///            case and the status is the second-to-last cell
///   systemd  `svc|<unit>|<sub state>|<description>`: the unit is the watched name, or the watched
///            name plus `.service`, or the unit an `alias|<name>|<unit>` row gives for either
///   launchd  `svc|<label>|<pid or ->|<last exit>|<startup>`: a pid means running
/// The launchd `svc|__truncated__|-|<total>|-` sentinel gives `constrained|agent:truncated`; a `svc` row, or a
/// systemd `alias` row, of the wrong width gives `unavailable|agent:rows_dropped=<n>`; a list with
/// no `svc` row gives `unavailable|agent:empty_list`: a list of no services is not read as every
/// watched service missing. None of those carries rows. An empty `watched` is `ok` with no rows.
/// Pure.
YUZU_EXPORT ProtectionSection watched_service_rows(ServiceListOs os, std::string_view text,
                                                   std::span<const std::string> watched);

/// The four sections in schema order (av_product, av_status, encryption, service) as the report
/// blob:
/// a `cfg` record, then per section a `st` record (`st|<section>|<level>|<reason or ->`) and, at
/// level `ok` only, its rows sorted by key. Every reason goes through sanitize_skip_reason. Equal
/// sections give equal bytes whatever order their rows arrived in, so the raw-byte hash is stable.
/// Debug-logs the reason token of each section that is not `ok`.
YUZU_EXPORT std::string render_protection_blob(const std::array<ProtectionSection, 4>& sections);

/// The limit of one plugin call of the source. The four actions run one after another, so a report
/// whose calls each answer just inside it takes up to four times this on the sync thread.
inline constexpr std::chrono::seconds kProtectionActionLimit{60};

/// The three plugins the source reads. A descriptor whose name is not the plugin's own counts as
/// not loaded, so two swapped arguments dispatch nothing.
struct ProtectionPlugins {
    const YuzuPluginDescriptor* antivirus{nullptr};
    const YuzuPluginDescriptor* bitlocker{nullptr};
    const YuzuPluginDescriptor* services{nullptr};
};

/// The watched service names now applied (ascending, each once), read once per cycle; nullopt
/// while no settings document has been applied.
using WatchedServices = std::function<std::optional<std::vector<std::string>>()>;

/// Build the `protection` SyncSource (24 h). Each of `antivirus.products`, `antivirus.status`,
/// `bitlocker.state` and, only while `watched` names a service, `services.list` (given the watched
/// names as `resolve`) runs on a detached worker under kProtectionActionLimit through `workers` (the
/// agent-lifetime CollectorWorkers every collector shares: one single-flight flag per plugin), and
/// answers one section: the first three
/// through protection_section_of, `services.list` through watched_service_rows. All four read
/// rows only from an answer declared OK with FULL completeness; switched off, not loaded, rc != 0,
/// a typed failure, PARTIAL and an undeclared result are status-only as protection_section_of
/// documents, and a truncated `services.list` capture is `constrained|agent:truncated`. With no
/// watched name the service section is `ok` with no rows, which clears the stored ones. While
/// `watched` answers nullopt the section is `unavailable|agent:awaiting_settings` with no rows and
/// `services.list` is not called, so the stored rows stand. A plugin the fleet settings switch off
/// (`enabled`, keyed by plugin name; absent = on) is not dispatched and reads `disabled`; a plugin
/// that is not loaded reads `unavailable|agent:plugin_not_loaded`, so a host without those plugins
/// still sends a status-only report. An antivirus or bitlocker call that gets no answer, or whose
/// own bounded read did not complete, sends nothing (collect() returns nullopt and skip_reason
/// names the call); the same from `services.list` makes the service section
/// `unavailable|agent:no_answer` and the report is sent. `runner`, when set, replaces the real bounded call (a test
/// seam). `workers`, `enabled` and `watched` must be non-null.
YUZU_EXPORT SyncSource make_protection_source(ProtectionPlugins plugins,
                                              std::shared_ptr<CollectorWorkers> workers,
                                              std::shared_ptr<CollectorEnabledSet> enabled,
                                              WatchedServices watched, CollectorRunner runner = {});

} // namespace yuzu::agent
