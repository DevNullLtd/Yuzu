# installed_apps

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Inventories installed applications and queries by name |
| **Version** | 1.2.0 |
| **Kind** | Collector · read-only · gathered (crossplatform.software.inventory, crossplatform.software.query, crossplatform.software.per_user_inventory) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `list` (definition `crossplatform.software.inventory`) · `list_inventory` · `list_per_user` (definition `crossplatform.software.per_user_inventory`) · `query` (definition `crossplatform.software.query`) |
| **Security** | `list`: securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None; `query`: securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None; `list_per_user`: securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate AdminOrApproval; `list_inventory`: securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: `list`: endpoint-admin, endpoint-operator; `query`: endpoint-admin, endpoint-operator; `list_per_user`: endpoint-admin · author: content-author |
<!-- END GENERATED -->

## How it works

`installed_apps` answers "what software is on this device" from the operating system's own records and never installs, removes or verifies anything. Four actions share one set of OS readers. `list` returns one `app|` row per application: Windows reads the Uninstall registry keys (64-bit and 32-bit machine keys, plus the agent account's own user key); Linux reads the package database in-process and read-only, choosing by the database file it finds (the dpkg status file and `status.d`, else the rpm database in whichever of its three formats the host uses, sqlite, ndb or Berkeley DB), and runs `pacman` only when neither holds a package; macOS runs `system_profiler SPApplicationsDataType` for GUI applications and then reads each bundle's identifier in one bounded pass. `query` takes the same collection and returns the rows whose name contains the given text (case-insensitive), preceded by `found|true` or followed by only `found|false`. `list_per_user` is the per-person view: on Windows it walks every local profile's registry hive; on Linux and macOS it returns the same system-wide set tagged `system` (Homebrew formulae are no longer listed here: use `pkg_inventory.packages`; the macOS agent is root and must not run a user-owned `brew`). `list_inventory` is a separate, richer collector for the daily sync: it has no instruction definition, so it is not offered to operators; the agent's daily sync runs it.

If the OS reader fails part-way (a tool is killed, times out, exits non-zero or is truncated, a Linux package database is locked (a writer holds it: an rpm transaction, a pending dpkg update journal), damaged, over a limit or changes while it is read, or a Windows Uninstall key cannot be read to the end), `list`, `query` and `list_inventory` return an `error|` row (or nothing, for `list_inventory`) and rc 1 instead of a short list, so a partial result is never mistaken for a complete one. A genuinely empty `list` is a single `app|No applications found` row.

```mermaid
flowchart LR
  OP["Operator, workflow or daily sync"] --> EX["installed_apps action"]
  EX --> WIN["Windows: Uninstall registry keys"]
  EX --> MAC["macOS: system_profiler, pkgutil, bundle reads"]
  EX --> LIN["Linux: dpkg and rpm databases read in-process; pacman, apk run"]
  WIN --> OUT["app, user_app or inv rows"]
  MAC --> OUT
  LIN --> OUT
  OUT --> RS["ResponseStore, for list, query and list_per_user"]
  OUT --> SYNC["Typed inventory store, for list_inventory"]
```

### What you can decide with it

| Question | Action | Notes |
|---|---|---|
| Is product X installed, and which version? | `query name=X` | Substring match on the display name. `found\|false` is trustworthy only when there is no `error|` row, because a failed read withholds the result instead of answering false. |
| What is installed on this device? | `list` | Windows: machine-wide installs (plus the agent account's own). Linux: every package of the detected manager; publisher is the maintainer (dpkg) or vendor (rpm), and `-` on pacman. macOS: GUI applications only, no installer receipts or Homebrew formulae. |
| What has each user installed for themselves? | `list_per_user` | Windows only gives real per-profile data (apps registered in each user's own hive, which `list` does not show). On Linux and macOS it repeats the system set, so do not read the `system` rows as per-user. |
| What feeds the central software inventory? | `list_inventory` | Not run by hand. The agent runs it every 24 hours and the server serves it fleet-wide at `GET /api/v1/inventory/software`. It adds package ecosystem, architecture, a signed or unsigned flag and (Linux) distribution identity, and on macOS also installer receipts. |

What a result does and does not prove:

- **Machine scope only, except `list_per_user`.** On Windows an app installed just for one user is not in `list`, `query` or `list_inventory`; it appears only in `list_per_user`, and only if that profile's hive could be read.
- **Names and versions are what the installer registered.** They are not verified against the files on disk, and a signature flag in `list_inventory` means a signature is present, not that it is valid.
- **Not a vulnerability or licence verdict.** Use `vuln_scan` for CVE matching and `license_scan` for licence state.

### Diagrams

#### macOS `list`

```mermaid
sequenceDiagram
  participant Op as Operator
  participant Pl as installed_apps
  participant SP as system_profiler
  participant Core as agent-core bundle pass
  Op->>Pl: list
  Pl->>SP: SPApplicationsDataType, 20 s deadline
  SP-->>Pl: application list
  alt tool failed or listed nothing
    Pl-->>Op: error row, rc 1, CONSTRAINED acquisition_degraded
  else healthy
    Pl->>Core: read bundle ids, at most 5000 apps, 30 s
    Core-->>Pl: ids, or timeout, busy, rejected, capped
    Pl-->>Op: optional warning bundle_id row first, then app rows
  end
```

The application list comes from one `system_profiler` call. The bundle-identifier read runs once, with its own 30-second deadline and a 5,000-app limit, and any shortfall is reported by a leading `warning|bundle_id_*` row and a `CONSTRAINED` status while the rows it could not read carry `-`.

#### Windows `list_per_user` hive ladder

```mermaid
flowchart TD
  P["For each local profile"] --> L{"Hive already loaded under HKU?"}
  L -- "yes" --> R["Read its Uninstall key"]
  L -- "no" --> PR{"Backup and restore privileges enabled?"}
  PR -- "no" --> PM["Counted for the privilege_missing warning"]
  PR -- "yes" --> G{"Hive file passes the guard?"}
  G -- "no" --> HF["warning hive_file_refused for that profile"]
  G -- "yes" --> M["Mount the hive file, read, unload"]
  M --> R
  R --> RD{"Uninstall key readable?"}
  RD -- "no" --> HR["Counted for the hive_read_failed warning"]
  RD -- "yes" --> OK["user_app rows for that profile"]
```

A logged-in user's loaded hive is read with no privilege. A logged-out profile needs an offline mount, which needs the backup and restore privileges and a hive file that passes the ownership and path guard. A profile that cannot be read adds a warning row and the others still return their rows.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `list` | ✅ supported · rung 1 · Reg*W enumeration of the Uninstall key(s) | ✅ supported · rung 2 · system_profiler via bounded argv runner + native CFBundle enrichment | ✅ supported · rung 2 · dpkg status and rpm database (sqlite, ndb, bdb) read in-process; pacman via bounded argv runner |
| `list_inventory` | ✅ supported · rung 1 · Reg*W enumeration of the Uninstall key(s) | ✅ supported · rung 2 · system_profiler + pkgutil via bounded argv runner + native SecCode/CFBundle enrichment | ✅ supported · rung 2 · dpkg status and rpm database (sqlite, ndb, bdb) read in-process; pacman/apk via bounded argv runner |
| `list_per_user` | ✅ supported · rung 1 · Reg*W enumeration of HKU\\<SID>'s Uninstall key, mounting NTUSER.DAT via RegLoadKeyW when not already loaded | ✅ supported · rung 2 · system_profiler via bounded argv runner | ✅ supported · rung 2 · dpkg status and rpm database (sqlite, ndb, bdb) read in-process; pacman via bounded argv runner |
| `query` | ✅ supported · rung 1 · Reg*W enumeration of the Uninstall key(s) | ✅ supported · rung 2 · system_profiler via bounded argv runner | ✅ supported · rung 2 · dpkg status and rpm database (sqlite, ndb, bdb) read in-process; pacman via bounded argv runner |
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | Agent service account, LocalSystem today, not the intended virtual service account (`docs/agent-privilege-model.md` Correction). | **None** for `list`, `query` and `list_inventory`: `Reg*W` reads only. `list_per_user`'s offline `NTUSER.DAT` mount for a logged-out profile uses `SeBackupPrivilege` and `SeRestorePrivilege`, which the agent account already holds. | Bare-metal Windows (10.0.26200) as `LocalSystem`, 2026-09-21. The capture predates the typed hive-read status and the default-on hive-file guard, so neither shows in it. | `list_per_user` writes `warning\|privilege_missing: ...` naming how many logged-out profiles could not be read, `warning\|hive_file_refused` per refused hive and `warning\|hive_read_failed` for unreadable Uninstall keys; machine-scope actions are unaffected. An unreadable profile list is `error\|profile_list_unreadable` with rc 1; a failed or unstable `HKEY_USERS` listing (re-read until two consecutive walks agree, at most four walks) is `error\|hku_list_incomplete` with rc 1, never a list built as if no hive were loaded. |
| macOS | Agent daemon, **root** today (the LaunchDaemon has no `UserName` key, `docs/agent-privilege-model.md`). | **None.** No keychain, TCC or Location Services grant is touched. A missing Security framework at build time turns the signature enrichment into a no-op (empty `publisher` and `signature_status`) rather than an error. | Bare-metal macOS 26.6.2 as an ordinary user (euid 501), 2026-09-21, not the daemon's root identity. That capture predates the removal of the `brew` subprocess from `list_per_user`. | No privilege is required, so there is no refusal path; a failed tool is reported as a degraded acquisition (`error\|` row, rc 1). |
| Linux | Agent daemon, an unprivileged account by design. | **None** for the dpkg status file, the rpm database, rpm's `.rpm.lock` file (opened read-only and only asked about, never locked) and the names in `/var/lib/dpkg/updates/` (listed, never opened), which are expected to be world-readable. The pacman and apk databases are read by those tools, so the same expectation applies to them (inferred). | rpm sqlite read as `nobody` on one AlmaLinux 9 container, 2026-11-19: `rpm -qa` failed there when the WAL sidecars were missing (the account cannot create the shared-memory file), while the in-process read of the same file returned all 159 rows. That is **one image**; the dpkg, ndb and Berkeley DB legs, the lock-file and update-journal checks, and every other account and distribution, were measured only as root or not at all, and the unprivileged case is inferred. | No privilege is required. A package database that exists but cannot be read is a degraded acquisition with a named reason (`rpmdb:unreadable`, `rpm_sqlite:unreadable`, `dpkg_status:unreadable` ...), never an empty list. If neither a dpkg nor an rpm database holds a package and no `pacman` or `apk` binary is found at its fixed path, the collection is empty (not degraded). |

Subprocesses: Linux runs `pacman` and (`list_inventory` only) `apk`, found at fixed absolute paths and run without a shell through the bounded runner (20 s deadline each); it runs **no** `dpkg-query` or `rpm` process, because those two databases are read in-process (the files are opened without following symlinks and read-only, and the whole read is bounded to 20 s, 50,000 packages (for dpkg, stanzas), 32 MiB of dpkg text in total (the status file and `status.d` share it: one file over it is `oversized`, the sum over it is `byte_cap`), 32 MiB per rpm header, 1 GiB of rpm headers read in total and 8 MiB of text kept from them in total, which is `byte_cap` too: one stored string can be named by several fields of a hostile header, so the copies are charged apart from the bytes read). macOS runs `system_profiler` and `pkgutil` (`list_inventory`) the same way. This plugin never runs Homebrew's `brew`: it is a script owned by the installing user, and the macOS agent is root (WP13/F19); the `vuln_scan` plugin does not enumerate Homebrew either. Homebrew formulae and casks are listed by `pkg_inventory.packages`, which reads the Cellar/Caskroom directories without a subprocess; `list_per_user` therefore reports the system apps only on macOS. Windows spawns nothing. No network use on any OS.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
| Definition | Parameter | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|---|
| `crossplatform.software.query` | `name` | string | yes | - | minLength 1 · maxLength 256 | Case-insensitive substring to match against installed application names. All apps whose name contains this string are returned. |
<!-- END GENERATED -->

### Outputs

Pipe-delimited rows, one per application, written via `write_output()`. Every field of the `query` and `user_app` rows (all OS legs, including the macOS `brew` rows) goes through the same per-field escape as `list`: `|` becomes `\|`, CR and LF become a space, interior backslashes are kept and a trailing backslash becomes `/` (so it cannot glue onto the delimiter), so a registry or package string cannot forge columns or rows. `list`/`query`/`list_per_user` emit the stable `app`/`app`/`user_app`-tagged wire format `content/definitions/installed_apps.yaml` documents; `-` marks a field the OS reported empty or one that does not apply on that OS (`install_location`/`bundle_id` on Linux, `bundle_id` on Windows). `list_inventory` emits a separate, extended `inv`-tagged 14-token row (the 12 blob fields of ADR-0016 plus `install_location`: the Windows `InstallLocation`, the macOS `.app` path, empty on Linux; a `|` in it becomes U+FFFD) where a field an ecosystem does not store stays *honestly empty* — never a `-` placeholder. The agent core keeps the `inv|` row's `install_location` only under a known machine root (Windows `Program Files`, `Program Files (x86)`, `ProgramData`, `Windows`; macOS `/Applications`, `/Library`, `/System/Applications`, `/Developer`; `/opt`, `/usr`; Linux `/snap`, `/var/lib/flatpak`, `/nix`, `/app`), canonicalised, and blanks every other value before it hashes or sends it (the inventory manual has the rule). Every `list` field is escape-aware (`format_app_row`): interior `\` is kept and a trailing `\` folds to `/`, `|` becomes `\|`, CR/LF become a space, an interior NUL cuts the field, a field over 4 KiB is cut; `query`/`list_per_user` rows are built by `format_query_row`/`format_user_app_row`, which apply the same per-field escape and the same 4 KiB bound to every field, and every registry-sourced field is also cut at 4 KiB at read (Windows), so a hostile registry string can neither forge columns or rows nor inflate them.

**Server rendering.** `installed_apps` is one of the server's key/value plugins (`kKeyValuePlugins`, `server/core/src/result_parsing.hpp`), so the dashboard results table, its detail drawer, sort and facets split every row at the first pipe only — `app` plus one remainder cell — whatever columns the definition declares; `install_location` and `bundle_id`, like `version`/`publisher`/`install_date` before them, are not separately rendered, sortable or filterable there. `GET /api/v1/responses/{id}` (and its export) and MCP `query_responses` return the raw seven-token row in `output`, which is where automation should read the columns. The server splits these rows at the first pipe only; a definition-aware splitter does not exist yet.

**Parsing `list` rows.** `app|name|version|publisher|install_date|install_location|bundle_id` — seven escape-aware tokens. Split `output` on newlines first (one response can carry many rows); split each line on `|` not preceded by `\`, then decode `\|` to `|`; `\` never otherwise appears (folded to `/`, which makes a UNC path `//srv/share` and is not reversible), CR/LF are folded to a space, and the raw value is cut at 4 KiB before escaping, so an emitted field can be up to 8 KiB. `-` means empty or not applicable. A macOS `list` may lead with a `warning|bundle_id_*` row; ignore lines whose first token is not `app`. Agents older than plugin 1.2.0 emit five tokens and do not escape `|`, so a row from one can split into any count: accept a row only when it has exactly 5 or exactly 7 tokens under the escape-aware split, reject any other count, and read the sixth/seventh columns only for agents known to be on plugin >= 1.2.0. REST and MCP return this text verbatim; only the dashboard decodes `\|`, inside its merged cell.

**Install dates in `list_inventory` rows.** The date is `YYYY-MM-DD` or empty. Windows converts the Uninstall key's `InstallDate` (eight digits; anything else is empty). A Linux rpm row, a macOS installer receipt and a Homebrew row give the UTC date of the recorded install time. A macOS application row gives the UTC date the bundle was added to its folder (the filesystem's added time, read without following a link), not the date `system_profiler` reports as Last Modified. A volume that stores no added time gives an empty date and a complete collection; a failed read, or one pass over all applications that does not finish within 10 seconds, degrades the collection. dpkg, pacman and apk rows carry no date. The agent's daily-sync writer and the server both blank a date that is not in this form before they hash or store it. `list`, `query` and `list_per_user` keep the rpm formatted time on rpm-based Linux and the `system_profiler` Last Modified date on macOS.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.software.inventory` — `name|version|publisher|install_date|install_location|bundle_id`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `name` | string | - | Windows, Linux, macOS | `7-Zip 26.02 (x64)` | The application's display name as read from the OS-native registry or package database. Values: free text. |
| `version` | string | - | Windows, Linux, macOS | `26.02` | The installed version string, or "-" when the source reports none. Values: free text or "-". |
| `publisher` | string | - | Windows, Linux | `Igor Pavlov` | The vendor or maintainer name; always "-" on macOS, since system_profiler's mini detail carries no publisher field. Values: free text or "-". |
| `install_date` | string | - | Windows, macOS | `2026-06-17` | Install date. Windows: the registry InstallDate as YYYY-MM-DD, "-" when the value is not a date. rpm-based Linux: rpm's formatted install time. macOS: the date system_profiler reports as Last Modified. "-" when the source reports none, which dpkg-based Linux hosts always do. Values: free text or "-". |
| `install_location` | string | - | Windows, macOS | `C:\Program Files\7-Zip/` | Where the application lives on disk, as the OS reports it. Windows: the Uninstall key's InstallLocation value, returned raw — a REG_EXPAND_SZ value such as %ProgramFiles%\Vendor is NOT expanded — or "-" when the value is absent (many MSI-registered products, SDK/runtime component packages and NSIS/portable installers write none — 182 of 241 rows on one developer workstation), longer than 64 KiB (the registry reader's bound; a value between 4 KiB and 64 KiB is cut to 4 KiB at a character boundary), or not a string type. Applications installed only into a logged-in user's own hive are not listed by this machine-scope action at all (use list_per_user); entries in the agent service account's own HKCU Uninstall key keep their InstallLocation. Where the same product is registered in more than one hive the smallest populated value wins. Backslashes are kept as the OS reports them (a UNC path reads \\srv\share); only a TRAILING backslash is emitted as "/" so it cannot glue onto the field delimiter, so C:\Program Files\7-Zip\ reads C:\Program Files\7-Zip/. macOS: the location system_profiler reports, normally the .app bundle path and occasionally a non-bundle directory; this can lie under a user's home (/Users/<account>/...). Always "-" on Linux by design: a package installs files to many prefixes, so there is no single install location. Values: path or "-". The value is as reported by the OS: untrusted and non-canonical. |
| `bundle_id` | string | - | macOS | `com.apple.ActivityMonitor` | The macOS CFBundleIdentifier read in-process from the bundle at install_location (reverse-DNS form). Always "-" on Windows and Linux, which have no bundle identifier concept; "-" on macOS when the location is not a bundle or carries no identifier, and for rows the bounded bundle-id pass did not reach (30 s deadline, at most 5000 applications submitted, one pass in flight per agent process (one per device)) -- a cut-short or capped pass is reported by a leading warning\|bundle_id_* row and a CONSTRAINED / PARTIAL status, never silently. An identifier is cut at 4 KiB at read. The value is as reported by the OS: untrusted, as reported by the local bundle — a local user can plant a bundle whose identifier is any string. Values: bundle identifier or "-". |

**`crossplatform.software.per_user_inventory` — `username|name|version|publisher|install_date`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `username` | string | - | Windows, Linux, macOS | `jsmith` | The resolved local profile name on Windows (never the SID), the literal "system" for the machine-scope Linux/macOS leg, or "-". Values: profile name, "system", or "-". |
| `name` | string | - | Windows, Linux, macOS | `Signal 8.18.0` | The application's display name. Values: free text. |
| `version` | string | - | Windows, Linux, macOS | `8.18.0` | The installed version string, or "-" when the source reports none. Values: free text or "-". |
| `publisher` | string | - | Windows, Linux | `Signal Messenger, LLC` | The vendor or maintainer name; always "-" on macOS. Values: free text or "-". |
| `install_date` | string | - | Windows, macOS | `2026-07-14` | Install date. Windows: the registry InstallDate as YYYY-MM-DD, "-" when the value is not a date. rpm-based Linux: rpm's formatted install time. macOS: the date system_profiler reports as Last Modified. "-" when the source reports none, which dpkg-based Linux hosts always do. Values: free text or "-". |

**`crossplatform.software.query` — `found|name|version|publisher`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `found` | bool | - | Windows, Linux, macOS | `true` | Whether at least one installed application matched the search string. Values: true, false. |
| `name` | string | - | Windows, Linux, macOS | `Microsoft Edge` | The matching application's display name. Values: free text. |
| `version` | string | - | Windows, Linux, macOS | `152.0.4191.66` | The matching application's installed version string, or "-" when the source reports none. Values: free text or "-". |
| `publisher` | string | - | Windows, Linux | `Microsoft Corporation` | The vendor or maintainer name; always "-" on macOS, since system_profiler's mini detail carries no publisher field. Values: free text or "-". |
<!-- END GENERATED -->

**Empty-result convention.** `list` with nothing to report returns a single `app` row named `No applications found`. `list_inventory` drops a row outright if `name` is empty and has no sentinel row, so an empty collection is empty output at rc 0. A *degraded* collection instead returns rc 1 and the daily sync reports the source `constrained` (a status-only section; the server keeps the stored rows) rather than committing a partial inventory as authoritative. On Windows a failed read of the agent identity's own `HKCU` Uninstall key does not degrade the collection (that hive's entries may be missing from a section sent as complete until the next clean read), and a missing `WOW6432Node` Uninstall key does on a 64-bit OS, so a 64-bit host that has no WOW6432Node Uninstall key at all (a stripped or WoW64-less image) reports `list_inventory` constrained on every cycle.

### Result status

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `CONSTRAINED` | PARTIAL | `installed_apps:acquisition_degraded` | a degraded acquisition (Linux pacman or apk, and macOS: a subprocess that failed to start, exited nonzero, was killed, timed out or was truncated; Windows: an Uninstall root that could not be opened or enumerated to the end, or an application subkey whose open failed): `list`, `query` and `list_inventory` return rc 1, and so does `list_per_user` on Linux and macOS |
| `CONSTRAINED` | PARTIAL | `installed_apps:<source>:<cause>` | a Linux dpkg or rpm database read that failed; the typed status and the `error\|` row name the same token, `list`, `query` and `list_inventory` return rc 1 and `list_per_user` too, with no rows. `<source>` is `dpkg_status` (the status file), `dpkg_status_d` (the `status.d` directory), `dpkg_updates` (the update-journal directory), `rpm_sqlite`, `rpm_ndb`, `rpm_bdb`, `rpmdb` (the directory, or an LMDB `data.mdb` this reader does not decode) or `pkgdb` (the whole bounded read). `<cause>` is `unreadable`, `symlink_refused`, `not_regular`, `oversized`, `corrupt`, `truncated`, `unsupported_format`, `locked` (a writer holds the database: sqlite write-locked past 2 s, an rpm transaction running on an ndb or Berkeley DB host, or a pending dpkg update journal), `changed_during_read` (its size or times moved during the read), `row_cap`, `byte_cap` (bytes read or kept), `timeout` or `busy` (the bounded-call ceiling refused the read). The daily sync still reports the section with its generic constrained token until the follow-up that carries the reason end to end |
| `CONSTRAINED` | PARTIAL | `installed_apps:added_time:<cause>` | macOS `list_inventory`: the read of the applications' added dates did not finish (`deadline_exceeded`, `call_in_progress`, `abandoned_call_pending`) or failed for an application (`read_failed`); no rows, rc 1 |
| `CONSTRAINED` | PARTIAL | `installed_apps:acquisition_degraded` | Windows `list_per_user`: one or more profiles' Uninstall key could not be read (a trailing `warning\|hive_read_failed` row counts the profiles), or a profile's hive file was refused by the offline guard (a trailing `warning\|hive_file_refused` row names the SID and the guard's token); the rows already read stay, rc 0 |
| `CONSTRAINED` | PARTIAL | `installed_apps:bundle_id_timeout` | macOS `list`: the 30 s bundle-id pass deadline hit; a leading `warning\|bundle_id_timeout` row, unread rows carry `-`, rc 0 |
| `CONSTRAINED` | PARTIAL | `installed_apps:bundle_id_busy` | macOS `list`: another bundle-id pass is in flight on this device (a concurrent `list` or an earlier abandoned pass); all rows carry `-`, rc 0 |
| `CONSTRAINED` | PARTIAL | `installed_apps:bundle_id_rejected` | macOS `list`: the bounded-call ceiling refused the pass or its admission allocation failed; all rows carry `-`, rc 0 |
| `CONSTRAINED` | PARTIAL | `installed_apps:bundle_id_capped` | macOS `list`: more than 5000 located apps, only the first 5000 submitted; the rest carry `-`, rc 0; a timed-out, busy or rejected pass outranks this warning and status |
| `OK` | FULL | - | a complete macOS `list`, and a clean `list_inventory` on every OS |
| `UNDECLARED` | - | - | every other run, healthy or not: the wire stays `UNDECLARED` and the agent log derives `OK` from rc 0. This includes Windows `list_per_user` runs that end with only a `warning\|privilege_missing`, a profile-list truncation warning or a hive-unload warning (row text only, rc 0), and the `error\|profile_list_unreadable` and `error\|hku_list_incomplete` failures (rc 1) |

Provenance and completeness are agent-log only (the wire carries the status enum, `agent.proto` `plugin_result_status`); the durable signals are the status and the in-band `warning|` and `error|` row text.

### Where the data goes

- **Instruction result.** `list`/`query`/`list_per_user` rows travel over the agent's mTLS gRPC channel as the command response and land in the ResponseStore (operator-configurable retention, 90-day default), queryable at `/api/v1/responses/{id}`.
- **Daily-sync typed store.** `list_inventory` is never dispatched through `execute_instruction` — it has no definition. The agent's own `SyncSource` (`make_installed_software_source` in `sync_source_installed_software.cpp`) runs it every 24 hours as one section of the sectioned (v3) installed-software report (the first report in full, then a row-hash delta, then nothing while unchanged) and pushes it to the server's typed `SoftwareInventoryStore` (ADR-0016), served fleet-wide at `GET /api/v1/inventory/software` gated on `Inventory:Read`.
- **Publisher derivation in `list_inventory` rows.** rpm: the package's `VENDOR` tag, falling back to `PACKAGER` (a person or a build-system address) only when the vendor is unset; deb: `Maintainer`; a tab, pipe or newline inside one of these free-text fields neither truncates the value nor splits or drops the row (the separators are stripped from an `inv` row, or escaped in a `list` row, when it is formatted); Windows: the Uninstall key's `Publisher`; macOS apps: the signing certificate's leaf common name; pacman, apk and macOS installer receipts: none (`pacman -Q` and `apk info -v` list no vendor, and a receipt's reverse-domain id is an identifier, not a vendor). Where the row carries none, the daily sync writes the origin label `via:<ecosystem>` (`via:deb`, `via:pacman`, `via:apk`, `via:windows`, `via:macos`, `via:macos_pkgutil`, `via:rpm`), which the server treats as no vendor. The `list`, `query` and `list_per_user` rows carry `-` for a missing publisher. The Linux rows come from the dpkg and rpm databases directly, so no field can shift between columns whatever bytes a package carries.
- **Not consumed by** Echo, DEX, or metrics — no reference to `installed_apps`/`crossplatform.software.*` was found in the Echo or DEX collector sources.
- **Sensitivity.** `list_per_user`/`list_inventory` rows carry per-account software names/versions/publishers, and `list_per_user`'s `username` field is a resolved local account name (not a raw SID) — a per-person installed-software inventory; `list`/`query`/`list_inventory` alone already name specific installed software (`name`/`version`/`publisher`) even at machine scope. `list`'s `install_location` (and the raw fourteenth token of a `list_inventory` row dispatched directly as a command, which only the daily-sync writer minimises) names a user's home directory when an application is installed under it (`/Users/<account>/Applications/…`, `/Users/<account>/Library/…` — 4 of 323 rows in the macOS capture), or `C:/Users/<name>/...` on Windows; the macOS count is from an unprivileged capture — the root daemon may list every account's `~/Applications`; the committed sample redacts the account to `jsmith`.
- **Siblings:** `msi_packages.*` (Windows-only MSI package detail) and `license_scan.list` (software-licence/entitlement detection) — grouped alongside `installed_apps` in the privilege model's read-only row (`docs/agent-privilege-model.md`).
- **MCP / REST.** Discover: `discover_plugins` (summary) → `yuzu://plugin-docs` (this page as data) → `discover_instructions` / `get_definition("crossplatform.software.inventory")`. Run: `execute_instruction {definition_id, parameters}`. Read: `/api/v1/responses/{id}` for `list`/`query`/`list_per_user`; `list_inventory`'s daily-sync output instead lands at `GET /api/v1/inventory/software`, since it carries no definition and is never dispatched through `execute_instruction`.

## Sample output

> **Capture predates a row-format change.** The Windows sample below was captured before `list` stopped folding every backslash to `/`: current agents keep interior backslashes (`C:\Program Files\7-Zip/` for an install location ending in a backslash). The sample shows `/` and awaits a Windows recapture.

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26200 x86_64 · bare-metal · 2026-09-21 · LocalSystem (elevated; profile name redacted to jsmith) · leg-hash 41d3c7502afe

```
== action=list
app|7-Zip 26.02 (x64)|26.02|Igor Pavlov|-|C:/Program Files/7-Zip/|-
app|Age of Empires II: Definitive Edition|-|Forgotten Empires|-|D:/SteamLibrary/steamapps/common/AoE2DE|-
app|Application Verifier x64 External Package (DesktopEditions)|10.1.26100.7705|Microsoft|20260617|-|-
app|Application Verifier x64 External Package (OnecoreUAP)|10.1.26100.7705|Microsoft|20260617|-|-
app|BCD and Boot|10.1.22621.5337|Microsoft|20260908|-|-
app|Baldur's Gate 3|-|Larian Studios|-|D:/SteamLibrary/steamapps/common/Baldurs Gate 3|-
app|Battle.net|-|Blizzard Entertainment|-|C:/Program Files (x86)/Battle.net|-
app|CCleaner 7|7.11.1522.1958|Piriform|-|C:/Program Files/Piriform/CCleaner 7|-
app|CMake|4.3.3|Kitware|20260617|C:/Program Files/CMake/|-
app|Cities: Skylines II|-|Colossal Order Ltd.|-|D:/SteamLibrary/steamapps/common/Cities Skylines II|-
app|Crusader Kings III|-|Paradox Development Studio|-|D:/SteamLibrary/steamapps/common/Crusader Kings III|-
app|DayZ|-|Bohemia Interactive|-|D:/SteamLibrary/steamapps/common/DayZ|-
… 12 of 241 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=query name=Microsoft
found|true
app|Microsoft .NET Host - 6.0.11 (x64)|48.47.50420|Microsoft Corporation
app|Microsoft .NET Host - 6.0.20 (x86)|48.83.63169|Microsoft Corporation
app|Microsoft .NET Host - 8.0.28 (x64)|64.112.53549|Microsoft Corporation
app|Microsoft .NET Host - 8.0.28 (x86)|64.112.53549|Microsoft Corporation
app|Microsoft .NET Host FX Resolver - 6.0.11 (x64)|48.47.50420|Microsoft Corporation
app|Microsoft .NET Host FX Resolver - 6.0.20 (x86)|48.83.63169|Microsoft Corporation
app|Microsoft .NET Host FX Resolver - 8.0.28 (x64)|64.112.53549|Microsoft Corporation
app|Microsoft .NET Host FX Resolver - 8.0.28 (x86)|64.112.53549|Microsoft Corporation
app|Microsoft .NET Runtime - 6.0.11 (x64)|48.47.50420|Microsoft Corporation
app|Microsoft .NET Runtime - 6.0.20 (x86)|48.83.63169|Microsoft Corporation
app|Microsoft .NET Runtime - 8.0.28 (x64)|64.112.53549|Microsoft Corporation
… 12 of 57 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=list_per_user
user_app|jsmith|Signal 8.18.0|8.18.0|Signal Messenger, LLC|-
user_app|jsmith|Discord|1.0.9255|Discord Inc.|20212118
user_app|jsmith|NordPass|7.9.5|NordPass Team|-
user_app|jsmith|Inno Setup version 6.7.3|6.7.3|jrsoftware.org|20260714
user_app|jsmith|ninja|1.13.2|ninja-build|20260617
user_app|jsmith|Node.js (LTS)|24.16.0|Node.js Foundation|20260617
user_app|jsmith|Microsoft Visual Studio Code (User)|1.128.1|Microsoft Corporation|20260715
user_app|jsmith|Python 3.12.10 (64-bit)|3.12.10150.0|Python Software Foundation|-
user_app|jsmith|MSYS2|20260611|The MSYS2 Developers|Wed Jun 17 17:28:18 2026
user_app|jsmith|Paradox Launcher v2|1.0.0.0|Paradox Interactive|-
[result_status] UNDECLARED / UNKNOWN

== action=list_inventory
inv|7-Zip 26.02 (x64)|26.02|Igor Pavlov||app|windows||||||
inv|Age of Empires II: Definitive Edition||Forgotten Empires||app|windows||||||
inv|Application Verifier x64 External Package (DesktopEditions)|10.1.26100.7705|Microsoft|20260617|app|windows||||||
inv|Application Verifier x64 External Package (OnecoreUAP)|10.1.26100.7705|Microsoft|20260617|app|windows||||||
inv|BCD and Boot|10.1.22621.5337|Microsoft|20260908|app|windows||||||
inv|Baldur's Gate 3||Larian Studios||app|windows||||||
inv|Battle.net||Blizzard Entertainment||app|windows||||||
inv|CCleaner 7|7.11.1522.1958|Piriform||app|windows||||||
inv|CMake|4.3.3|Kitware|20260617|app|windows||||||
inv|Cities: Skylines II||Colossal Order Ltd.||app|windows||||||
inv|Crusader Kings III||Paradox Development Studio||app|windows||||||
inv|DayZ||Bohemia Interactive||app|windows||||||
… 12 of 241 rows shown
[result_status] UNDECLARED / UNKNOWN
```

**macOS** — captured: macos macOS 26.6.2 arm64 · bare-metal · 2026-09-21 · euid 501 (account redacted to jsmith; user-profile paths redacted) · leg-hash 41d3c7502afe

```
== action=list
app|50onPaletteServer|1.1.0|-|13/08/2026, 03:51|/System/Library/Input Methods/50onPaletteServer.app|com.apple.50onPaletteIM
app|ABAssistantService|14.0|-|13/08/2026, 03:51|/System/Library/Frameworks/AddressBook.framework/Versions/A/Helpers/ABAssistantService.app|com.apple.ABAssistantService
app|AMSEngagementViewService|1.0|-|13/08/2026, 03:51|/System/Library/PrivateFrameworks/AppleMediaServicesUI.framework/Versions/A/Resources/AMSEngagementViewService.app|com.apple.AMSEngagementViewService
app|AOSAlertManager|1.07|-|13/08/2026, 03:51|/System/Library/PrivateFrameworks/AOSKit.framework/Versions/A/Helpers/AOSAlertManager.app|com.apple.AOSAlertManager
app|AOSHeartbeat|1.07|-|13/08/2026, 03:51|/System/Library/PrivateFrameworks/AOSKit.framework/Versions/A/Helpers/AOSHeartbeat.app|com.apple.AOSHeartbeat
app|AOSPushRelay|1.07|-|13/08/2026, 03:51|/System/Library/PrivateFrameworks/AOSKit.framework/Versions/A/Helpers/AOSPushRelay.app|com.apple.AOSPushRelay
app|AOSUIPrefPaneLauncher|1.0|-|13/08/2026, 03:51|/System/Library/CoreServices/AOSUIPrefPaneLauncher.app|com.apple.AOSUIPrefPaneLauncher
app|ARDAgent|3.9.8|-|13/08/2026, 03:51|/System/Library/CoreServices/RemoteManagement/ARDAgent.app|com.apple.RemoteDesktopAgent
app|AVB Configuration|1440.7|-|13/08/2026, 03:51|/System/Library/CoreServices/AVB Configuration.app|com.apple.AVB-Audio-Configuration
app|AXVisualSupportAgent|1.0|-|13/08/2026, 03:51|/System/Library/PrivateFrameworks/UniversalAccess.framework/Versions/A/Resources/AXVisualSupportAgent.app|com.apple.accessibility.AXVisualSupportAgent
app|About This Mac|1.0|-|13/08/2026, 03:51|/System/Library/CoreServices/Applications/About This Mac.app|com.apple.AboutThisMacLauncher
app|Accessibility Reader|1.0|-|13/08/2026, 03:51|/System/Library/CoreServices/Accessibility Reader.app|com.apple.accessibility.AccessibilityReader
… 12 of 323 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=query name=bash
found|false
[result_status] UNDECLARED / UNKNOWN

== action=list_per_user
user_app|system|50onPaletteServer|1.1.0|-|13/08/2026, 03:51
user_app|system|ABAssistantService|14.0|-|13/08/2026, 03:51
user_app|system|AMSEngagementViewService|1.0|-|13/08/2026, 03:51
user_app|system|AOSAlertManager|1.07|-|13/08/2026, 03:51
user_app|system|AOSHeartbeat|1.07|-|13/08/2026, 03:51
user_app|system|AOSPushRelay|1.07|-|13/08/2026, 03:51
user_app|system|AOSUIPrefPaneLauncher|1.0|-|13/08/2026, 03:51
user_app|system|ARDAgent|3.9.8|-|13/08/2026, 03:51
user_app|system|AVB Configuration|1440.7|-|13/08/2026, 03:51
user_app|system|AXVisualSupportAgent|1.0|-|13/08/2026, 03:51
user_app|system|About This Mac|1.0|-|13/08/2026, 03:51
user_app|system|Accessibility Reader|1.0|-|13/08/2026, 03:51
… 12 of 324 rows shown
[result_status] UNDECLARED / UNKNOWN
[rc] 1

== action=list_inventory
inv|Time Machine|1.3|macOS Software Signing|13/08/2026, 03:51|app|macos||||signed||
inv|Tips|26.6|macOS Software Signing|13/08/2026, 03:51|app|macos||||signed||
inv|Activity Monitor|10.14|macOS Software Signing|13/08/2026, 03:51|app|macos||||signed||
inv|AirPort Utility|6.3.9|macOS Software Signing|13/08/2026, 03:51|app|macos||||signed||
inv|Audio MIDI Setup|3.8|macOS Software Signing|13/08/2026, 03:51|app|macos||||signed||
inv|Bluetooth File Exchange|9.0|macOS Software Signing|13/08/2026, 03:51|app|macos||||signed||
inv|Boot Camp Assistant|6.1.0|macOS Software Signing|13/08/2026, 03:51|app|macos||||signed||
inv|ColorSync Utility|12.2.0|macOS Software Signing|13/08/2026, 03:51|app|macos||||signed||
inv|Console|1.1|macOS Software Signing|13/08/2026, 03:51|app|macos||||signed||
inv|Digital Colour Meter|6.11|macOS Software Signing|13/08/2026, 03:51|app|macos||||signed||
inv|Disk Utility|22.7|macOS Software Signing|13/08/2026, 03:51|app|macos||||signed||
inv|Grapher|2.8|macOS Software Signing|13/08/2026, 03:51|app|macos||||signed||
… 12 of 393 rows shown
[result_status] UNDECLARED / UNKNOWN
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS x86_64 · container · 2026-11-20 · euid 0 (maintainer e-mail redacted to user@example.com) · leg-hash 41d3c7502afe

```
== action=list
app|apt|3.2.1ubuntu0.1|APT Development Team <deity@lists.debian.org>|-|-|-
app|base-files|14ubuntu6.3|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-|-|-
app|base-passwd|3.6.8|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-|-|-
app|bash|5.3-2ubuntu1|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-|-|-
app|bsdutils|1:2.41.3-3ubuntu2.2|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-|-|-
app|coreutils|9.5-1ubuntu2+0.0.0~ubuntu25|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-|-|-
app|coreutils-from-uutils|0.0.0~ubuntu25|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-|-|-
app|dash|0.5.12-12ubuntu3|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-|-|-
app|debconf|1.5.92|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-|-|-
app|debianutils|5.23.2build1|Ileana Dumitrescu <user@example.com>|-|-|-
app|diffutils|1:3.12-1ubuntu0.1|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-|-|-
app|dpkg|1.23.7ubuntu1|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-|-|-
… 12 of 87 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=query name=bash
found|true
app|bash|5.3-2ubuntu1|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
[result_status] UNDECLARED / UNKNOWN

== action=list_per_user
user_app|system|apt|3.2.1ubuntu0.1|APT Development Team <deity@lists.debian.org>|-
user_app|system|base-files|14ubuntu6.3|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-
user_app|system|base-passwd|3.6.8|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-
user_app|system|bash|5.3-2ubuntu1|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-
user_app|system|bsdutils|1:2.41.3-3ubuntu2.2|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-
user_app|system|coreutils|9.5-1ubuntu2+0.0.0~ubuntu25|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-
user_app|system|coreutils-from-uutils|0.0.0~ubuntu25|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-
user_app|system|dash|0.5.12-12ubuntu3|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-
user_app|system|debconf|1.5.92|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-
user_app|system|debianutils|5.23.2build1|Ileana Dumitrescu <user@example.com>|-
user_app|system|diffutils|1:3.12-1ubuntu0.1|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-
user_app|system|dpkg|1.23.7ubuntu1|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>|-
… 12 of 87 rows shown
[result_status] UNDECLARED / UNKNOWN

== action=list_inventory
inv|apt|3.2.1ubuntu0.1|APT Development Team <deity@lists.debian.org>||package|deb|||amd64||ubuntu|26.04|
inv|base-files|14ubuntu6.3|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>||package|deb|||amd64||ubuntu|26.04|
inv|base-passwd|3.6.8|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>||package|deb|||amd64||ubuntu|26.04|
inv|bash|5.3|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>||package|deb||2ubuntu1|amd64||ubuntu|26.04|
inv|bsdutils|2.41.3|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>||package|deb|1|3ubuntu2.2|amd64||ubuntu|26.04|
inv|coreutils|9.5|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>||package|deb||1ubuntu2+0.0.0~ubuntu25|all||ubuntu|26.04|
inv|coreutils-from-uutils|0.0.0~ubuntu25|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>||package|deb|||all||ubuntu|26.04|
inv|dash|0.5.12|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>||package|deb||12ubuntu3|amd64||ubuntu|26.04|
inv|debconf|1.5.92|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>||package|deb|||all||ubuntu|26.04|
inv|debianutils|5.23.2build1|Ileana Dumitrescu <user@example.com>||package|deb|||amd64||ubuntu|26.04|
inv|diffutils|3.12|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>||package|deb|1|1ubuntu0.1|amd64||ubuntu|26.04|
inv|dpkg|1.23.7ubuntu1|Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>||package|deb|||amd64||ubuntu|26.04|
… 12 of 87 rows shown
[result_status] OK / FULL
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **Windows: per-user installs appear only in `list_per_user`, and hive reads degrade loudly.** `list`, `query` and `list_inventory` read the machine keys and the agent account's own user key, so an application installed for one user is not in them. In `list_per_user`, a missing privilege, a truncated profile list or a hive that fails to unload is reported by a warning row only, with the typed status still `UNDECLARED`, so check the rows and not just the status. A missing user or 32-bit Uninstall key is normal and ignored; any other open or enumeration failure, an over-long subkey name or an application key whose open fails marks the walk degraded while the apps already read are kept. A `DisplayName` that is not a string, or is over 64 KiB, is read as empty and that entry is skipped without a degraded mark, and a subkey deleted during enumeration can hide a sibling.
2. **macOS `signature_status` is presence, not validity.** The enrichment reads the code-signing information only and never checks the signature, so a bundle with its `_CodeSignature` removed or with bytes appended still reads `signed`, and `publisher` is then unverified attribution. Deep verification is deliberately not performed.
3. **A failed read is withheld, and macOS `list_inventory` is cached.** A killed, timed-out, truncated or non-zero-exit tool, or a Linux dpkg or rpm database that is locked, damaged, over a limit or changed while it was read, makes the action emit an `error|` row and return rc 1 rather than a partial list, and the daily sync then reports a status-only `installed_apps.list_inventory` section: the server keeps the stored application rows, shown as unconfirmed, and every other source is still sent. macOS `list_inventory` reuses its `system_profiler` scan for 10 minutes unless the Applications or receipt directories change, and a degraded or empty scan is never cached. On Linux the same holds for the whole database: one unreadable record (a damaged rpm header, a malformed dpkg stanza, or a `Status` outside the form described in caveat 5) makes the read `corrupt` and that host's package rows stay frozen until the database is repaired, so a partial roster is never published (except a Berkeley DB hash page that is zeroed or retyped to free or overflow, or whose item count and item-area start are both damaged, which has no checksum: #8545). Detection is by the database file, not the tool binary: the dpkg status file wins when at least one of its stanzas is `installed`, and one with none (empty, or only config-files, half-installed and other non-installed states) falls through to rpm; the rpm locations are tried in the order `/usr/lib/sysimage/rpm`, `/var/lib/rpm`, `/usr/share/rpm` (a symlinked directory is never followed and is skipped, since on current Fedora, RHEL and SUSE `/var/lib/rpm` links to the first, which is read directly), and the first of `rpmdb.sqlite`, `Packages.db` and `Packages` in a location that holds one is read; an rpm database that was read and holds no package does not end detection (the next location is tried, and when none yields a package the `pacman` leg runs, and for `list_inventory` (the daily sync) the `apk` leg too, so a host with an empty rpm database and no other manager reports an empty collection, not a degraded one); a lone `data.mdb` is `rpmdb:unsupported_format`. A skipped link with a database file behind it (checked by `stat`; nothing is opened through it) is `rpmdb:symlink_refused` (and a link whose target the agent cannot search is `rpmdb:unreadable`, never taken for no database), never an empty list and never the roster of a different, populated directory read after it (decided when a database is about to be accepted, and once more when none was found; a link on a candidate later than the accepted directory is not examined, #8574), unless it resolves to a directory whose database this reader read itself (an empty one counts: `/var/lib/rpm` linking to the sysimage directory just read, or on the older layout the sysimage link to `/var/lib/rpm`). A regular file where an rpm database directory belongs is `rpmdb:not_regular`, not an absent database.
4. **`install_location` and `bundle_id` are untrusted.** Both are as the local bundle or installer reports them, so a local user can plant a bundle whose identifier is any string, and `install_location` can sit under a user's home. On Windows a product registered in more than one hive keeps the first record's fields and the smallest populated `InstallLocation`; on Linux both columns are always `-`.
5. **Linux database reader: proven layouts, `status.d`, and the sqlite open.** The Berkeley DB reader was verified on 4096-byte pages and hash version 9, little-endian (arm64) and big-endian (s390x); other page sizes are accepted by construction, any other hash version answers `unsupported_format`, so does an unsorted hash page (type 2), which an in-place upgrade of an older file can leave inside a version 9 file and which holds records this reader does not decode (a shorter list is never reported as complete), a page of any other type than hash, free or overflow is `corrupt`, not skipped (a hash page has no checksum, so a type byte damaged into free or overflow, or a zeroed page, is not seen and the roster is shorter without a failure: #8545; a damaged item count that disagrees with the item-area start the page header records is seen; damage to both is not), and RHEL 7 itself was not captured. The ndb reader was verified on two openSUSE releases and does not verify the stored Adler-32 (the exact-length checks, the before and after change stamp and the transaction-lock check below catch a torn read, and a checksum adds nothing against a hostile file). rpm rewrites the ndb and Berkeley DB files in place under its transaction lock (an fcntl write lock on `.rpm.lock` in the database directory), which `rpm -qa` was isolated from, so those two are read only when no rpm transaction holds it: the reader asks `fcntl(F_GETLK)` after the first change stamp and before the first read, never takes a lock, and answers `locked` with no rows while one is held; a missing lock file means no transaction has run there, a link or a non-regular file is refused by name, a lock file the agent account cannot open is `rpm_ndb:unreadable` or `rpm_bdb:unreadable` on every read (no rows, the stored rows kept; rpm creates the file with mode 0644, as read from its source and not measured as an unprivileged account, so this needs a later chmod, an ACL or a mandatory-access rule), and a lock path moved out of the database directory (`%_rpmlock_path`) is not seen. The before and after change stamp that backs the lock check is the file's size and its modification and change times, so it has the filesystem's timestamp granularity: an in-place rewrite that keeps the size, begins after the lock check and lands in the same timestamp tick as the first stamp is not detected. A pending dpkg update journal (a file named with digits only in `/var/lib/dpkg/updates`, where `dpkg-query` replayed the records over the status file before it answered) answers `dpkg_updates:locked` with no rows and no fall-through to rpm; the directory is listed by name only, and `dpkg --configure -a`, when no dpkg run is in progress, completes an interrupted one. The check runs on any host with such a file, including an rpm host that carries a stale dpkg tree, where there is no dpkg to run: the leftover record is removed by hand. A symlink at the status file, `status.d` or the rpm database file is refused where the tools followed it. `/var/lib/dpkg/status.d/`, the layout minimal images with no shell and no package manager use, is read although `dpkg-query` never read it. It holds one control file per package, named for the package, and a `<package>.md5sums` sibling that is skipped. A directory listing that fails part-way fails the read (`dpkg_status_d:unreadable`) and is never a shorter list, and the listing is bounded to twice the package limit in entries (`dpkg_status_d:row_cap` over it) and checks the deadline on every entry, skipped or not. A real control file there has no `Status` field (proven on a captured image), so a package whose file is present is reported as installed; a file that does carry a `Status` is held to the same rule as the status file, and the status file itself still requires one. A `Status` is accepted only as dpkg writes it (dpkg's own words, lowercase, one space between the three), so a file hand-edited to mixed case or repeated blanks, which `dpkg-query` read, is `dpkg_status:corrupt` (no rows, the stored rows kept) until dpkg next rewrites it. A package in both places keeps the status-file entry, two control files that name the same package and architecture are `dpkg_status_d:corrupt` (the first would hide the other), a symlink in the directory fails the read, and a host whose packages live only there newly reports them. The converse is also new: a host with a healthy status file and one `status.d` control file that does not hold exactly one stanza, and that one in the installed state (a `not-installed` stanza beside it is ignored; unparseable, zero-byte and comment-only files are refused, and so is a second stanza of any other kind, or a single one in another state such as config-files or half-installed) answers `dpkg_status_d:corrupt` where `dpkg-query` ignored the directory, and the packages of the status file are withheld with it (a roster without the `status.d`-only packages must not be published as complete). Restore the file (from the image, or by reinstalling the package that owns it) rather than delete it; for two files that claim one package, restore the one that holds the other package's record: a deleted control file drops its package from a roster then read as complete, and a leading dot, which is skipped, costs the same. Remove or hide a file only once it is verified extraneous. The sqlite file is opened without following symlinks and then reopened by path (sqlite needs the path to find its `-wal` and `-shm`), accepted because the directories are root-owned; a WAL-mode database whose `-wal` is absent or empty is read immutable, a rollback-journal one is read under a shared lock exactly as `rpm -qa` did (an owner holding it write-locked past 2 s gives `locked`; a transaction that commits during that read waits for it, at most the 20 s bound, while a WAL database, which is what rpm itself creates, is never blocked by the read), and a size or time change during the read is `changed_during_read`.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/installed_apps/src/installed_apps_bundle_ids.hpp` · `agents/plugins/installed_apps/src/installed_apps_inventory.hpp` · `agents/plugins/installed_apps/src/installed_apps_macos_enrich.hpp` · `agents/plugins/installed_apps/src/installed_apps_macos_receipts.hpp` · `agents/plugins/installed_apps/src/installed_apps_parsers.hpp` · `agents/plugins/installed_apps/src/installed_apps_pkgdb_read.hpp` · `agents/plugins/installed_apps/src/installed_apps_plugin.cpp` · `agents/plugins/installed_apps/src/installed_apps_registry_utf8.hpp` · `agents/plugins/installed_apps/src/installed_apps_registry_walk.hpp`
- Definitions: `content/definitions/installed_apps.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_b.hpp`
- Tests: `tests/test_installed_apps_no_brew_lexical.py` · `tests/test_installed_apps_pkgdb_wiring_lexical.py` · `tests/unit/test_installed_apps_actions.cpp` · `tests/unit/test_installed_apps_bundle_ids.cpp` · `tests/unit/test_installed_apps_inventory.cpp` · `tests/unit/test_installed_apps_macos_enrich.cpp` · `tests/unit/test_installed_apps_macos_receipts.cpp` · `tests/unit/test_installed_apps_parsers.cpp` · `tests/unit/test_installed_apps_pkgdb.cpp` · `tests/unit/test_installed_apps_registry_utf8.cpp` · `tests/unit/test_installed_apps_registry_walk.cpp` · `tests/unit/test_installed_apps_win_actions.cpp`
- Privilege row: `docs/agent-privilege-model.md`
<!-- END GENERATED -->
