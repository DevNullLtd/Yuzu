#pragma once

#include <array>
#include <span>

#include "../authz_model.hpp"
#include "../command_capability.hpp"

/// @file plugin_action_catalogue_certificates.hpp
/// One fragment of the command capability catalogue: the `certificates` plugin's actions
/// (`agents/plugins/certificates/src/certificates_plugin.cpp`). Classified by reading the
/// implementation. The plugin's rows lived in `plugin_action_catalogue_c.hpp` until the plugin
/// gained its own fragment.
///
/// `discover` reads every store, keychain and trust
/// directory of the device (ADR-3010); `login_keychain` reads the calling user's own login keychain, in that user's
/// session (ADR-3003); `protocols` reads the protocol and certificate-binding configuration of
/// the device (ADR-3010); `scan` reads the files and keystores at the places a certificate is
/// likely to be left (ADR-3010), and is gated, as `walk` below is: it opens many files an operator never
/// named, so a dispatch needs an administrator or an approval; it takes one keystore password by reference
/// (`keystore_secret_ref`, ADR-3011), and a dispatch that names the reference is judged under PluginSecret:Read;
/// `walk` reads every local disk after those places (ADR-3010 D12), gated the same way, takes no secret, and is the
/// one row here that declares a continuation parameter, so one approval covers the slices of one walk; `delete`
/// removes the one certificate a `discover` row names by its occurrence id, found again in the same call.
///
/// STORED-ROW read tier: EVERY row is `StoredRowTier::ForensicsRead`. A certificate's subject,
/// issuer, thumbprint and store are device inventory a non-administrator has no need to read
/// back, and the response store records the plugin, not the action, so the tier is per plugin:
/// `derive_forensics_plugin_set` refuses a plugin whose rows disagree. The results of every
/// certificates action are withheld from a reader without a global `Forensics:Read`, exactly
/// like the stored rows of a plugin on the `Forensics` securable (the same set, the same SQL
/// exclusion, the same `response.forensics.read` audit row). The tier of a stored row is decided
/// when it is read, by the plugin that wrote it. Dispatch is judged on the row's own securable, parameter escalation
/// and gate, so none of this changes who can launch an action. There is no second read tier and no second permission
/// check; `tests/test_stored_row_tier_tripwire.py` pins the flag to this fragment.
namespace yuzu::server::capdecls {

namespace detail {

inline constexpr std::array<CommandCapability, 6> kPluginActionCatalogueCertificates{{
    {
        .plugin = "certificates",
        .action = "discover",
        // Reads the OS certificate stores of the device that runs it (and the trust directories and keychains
        // of that OS) and reports every certificate with every decoded data point. It writes nothing and
        // opens no key. It declares NO continuation_param (only `walk` does here): its sealed `cursor` is
        // agent-issued and checked by the agent, the server never retains the `cursor` request parameter, and
        // the action is an ordinary read at `Security:Read`.
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Security",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .execute_gate = ExecuteGate::None,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
    {
        .plugin = "certificates",
        .action = "protocols",
        // Reads the protocol configuration of the device that runs it (OpenSSL, crypto-policies, SCHANNEL, sshd,
        // nginx, IPsec, VPN and the like) and the certificate each service names, and reports what it is
        // configured to speak and present. It writes nothing, decodes no block labelled as a key (a key body
        // under a CERTIFICATE label reaches the certificate decoder and is rejected) and never follows a link. Like
        // `discover` it declares NO continuation_param: its sealed `cursor` is agent-issued and checked by the
        // agent, the server never retains the `cursor` request parameter, and the action is an ordinary read at
        // `Security:Read`.
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Security",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .execute_gate = ExecuteGate::None,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
    {
        .plugin = "certificates",
        .action = "scan",
        // Reads files and keystores (PEM, DER, PKCS#7, PKCS#12, JKS, JCEKS, BKS, NSS cert9) at fixed locations
        // of the device that runs it, and reports the certificates in them with every decoded data point. It
        // writes nothing and never parses or returns a private key. ADR-3011: the one keystore password a scan
        // takes is a delivered secret, named by the parameter `keystore_secret_ref` (a reference, never a value) and
        // tried first on every keystore file in a machine directory (never in a user directory: a home wherever it
        // sits, a service account's included, and every directory when /etc/passwd is not read in full), then none,
        // empty and Java's default. The row declares `secret_param`, the approval gate and the PluginSecret escalation on
        // that same parameter (`secret_row_well_formed`): a dispatch that names a secret is judged under PluginSecret:Read, one that does not stays Security:Read.
        // Gated AdminOrApproval because it opens files nobody named, unlike `discover`'s fixed OS stores. Like
        // `discover` it declares NO continuation_param (the one row of this plugin that does is `walk`, below): its
        // sealed `cursor` is agent-issued, the server never
        // retains the `cursor` request parameter, and an approval ticket is spent by one dispatch. A resumed slice
        // is a new dispatch that names the reference again, is gated again and is delivered the secret again.
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Security",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Medium,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .stored_rows = StoredRowTier::ForensicsRead,
        .param_escalation_key = "keystore_secret_ref",
        .param_escalation_securable = "PluginSecret",
        .secret_param = "keystore_secret_ref",
    },
    {
        .plugin = "certificates",
        .action = "walk",
        // Reads `discover`'s stores and `scan`'s locations first, then every local disk, for certificate files and
        // keystores (ADR-3010 D12), and reports the certificates in them. It writes nothing, never parses or
        // returns a private key and fetches no secret. Gated AdminOrApproval like `scan`, at High risk: it opens
        // files on every local disk nobody named. It declares `cursor` as its continuation parameter, like
        // `files.search`: the sealed cursor is agent-issued and checked by the agent (a sealed token under
        // the walk's own label, bound to this walk's request and plan), the server never retains it
        // (`kUnretainedInstructionParamKeys`), so one approval covers the slices of one walk for the cover
        // window and no approval record holds a resume token.
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Security",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::High,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .stored_rows = StoredRowTier::ForensicsRead,
        .continuation_param = "cursor",
    },
    {
        .plugin = "certificates",
        .action = "delete",
        // Removes the one certificate the `occurrence` parameter names (the `occ_id` column of a `discover` row), found
        // again in this call, from a system store, a keychain or a trust directory file that holds that certificate
        // alone; this plugin has no "restore" action and does not retain the deleted cert's bytes anywhere, so a
        // deletion cannot be undone through it.
        .dispatch_class = DispatchClass::Destructive,
        .mutability = Mutability::Irreversible,
        .securable = "Security",
        .operation = authz::Operation::Delete,
        .risk_tier = authz::RiskTier::High,
        .execute_gate = ExecuteGate::AdminOrApproval,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
    {
        .plugin = "certificates",
        .action = "login_keychain",
        // Reads the calling user's own login keychain (macOS only), in that user's session through the session
        // helper (ADR-3003), and reports its certificates with `discover`'s rows, filters and cursor. It writes
        // nothing and opens no key. Like `discover` it declares NO continuation_param: its sealed `cursor` is
        // agent-issued, the server never retains the `cursor` request parameter, and the action is an ordinary read
        // at `Security:Read`.
        .dispatch_class = DispatchClass::ReadOnly,
        .mutability = Mutability::None,
        .securable = "Security",
        .operation = authz::Operation::Read,
        .risk_tier = authz::RiskTier::Low,
        .execute_gate = ExecuteGate::None,
        .stored_rows = StoredRowTier::ForensicsRead,
    },
}};

// Every row must author .execute_gate -- an omission would value-initialize to
// ExecuteGate::Unspecified (the zero enumerator), a compile failure here rather than a
// silent runtime gap. See ExecuteGate's doc comment in command_capability.hpp.
static_assert(::yuzu::server::detail::all_gates_specified(kPluginActionCatalogueCertificates),
              "every row in kPluginActionCatalogueCertificates must author .execute_gate");

// One tier for the whole plugin: a row that drops the flag would put that action's stored output
// in the ordinary tier while the plugin sits in the Forensics set, and the boot derivation would
// refuse the catalogue. Failing here names the row before any server runs.
[[nodiscard]] constexpr bool
all_rows_forensics_read(std::span<const CommandCapability> rows) noexcept {
    for (const auto& row : rows) {
        if (row.stored_rows != StoredRowTier::ForensicsRead)
            return false;
    }
    return true;
}
static_assert(all_rows_forensics_read(kPluginActionCatalogueCertificates),
              "every certificates row must carry .stored_rows = StoredRowTier::ForensicsRead");

// The one approval that covers a whole multi-slice walk rides on this declaration (a security decision, pinned by
// test_capability_catalogue.cpp); `discover`, `protocols` and `scan` declare none.
static_assert(kPluginActionCatalogueCertificates[3].action == "walk" &&
                  kPluginActionCatalogueCertificates[3].continuation_param == "cursor",
              "the walk row must declare its resume parameter (.continuation_param = \"cursor\")");
static_assert(kPluginActionCatalogueCertificates[0].continuation_param.empty() &&
                  kPluginActionCatalogueCertificates[1].continuation_param.empty() &&
                  kPluginActionCatalogueCertificates[2].continuation_param.empty() &&
                  kPluginActionCatalogueCertificates[4].continuation_param.empty() &&
                  kPluginActionCatalogueCertificates[5].continuation_param.empty(),
              "the discover, protocols, scan, delete and login_keychain rows must declare no continuation parameter");

} // namespace detail

/// A `std::span` view over the fixed catalogue above -- one of the several sources a
/// `CommandCapabilityRegistry` is composed from. Inline function over file-scope `constexpr`
/// storage: this header only DECLARES rows, it never aggregates or singleton-owns a registry.
[[nodiscard]] inline std::span<const CommandCapability>
plugin_action_catalogue_certificates() noexcept {
    return detail::kPluginActionCatalogueCertificates;
}

} // namespace yuzu::server::capdecls
