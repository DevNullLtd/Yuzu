# pkg_inventory

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Package-manager inventory (managers, packages and store_packages); macOS packages include Homebrew install receipts and user-owned Homebrew prefixes; other per-user package stores are out of scope, deferred to the user-session helper |
| **Version** | 1.0.0 |
| **Kind** | Collector · read-only · gathered (crossplatform.software.package_managers, crossplatform.software.package_manager_packages, crossplatform.software.store_packages) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `managers` (definition `crossplatform.software.package_managers`) · `packages` (definition `crossplatform.software.package_manager_packages`) · `store_packages` (definition `crossplatform.software.store_packages`) |
| **Security** | securable `Inventory` · operation Read · risk Low · dispatch ReadOnly · approval gate None |
| **Roles** | execute: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

`pkg_inventory` reports which third-party package managers a machine has and what they installed, by reading their directories (and, on Windows, the registry) on disk. No package-manager command is ever run (no `brew`, `dpkg`, `rpm`, `pacman`, `apk`, `snap`, `flatpak`, `choco` or `winget`), so it cannot change anything and cannot be fooled by a broken tool. Every action writes a `status` row first and then data rows.

- `managers` says which managers are present. On Windows it reports Chocolatey (its `C:\ProgramData\chocolatey\lib` directory is listable; the directory count is a fact) and winget (the App Installer package is registered in the Appx roster; its version is the version in the package key name). On macOS it looks at the two machine Homebrew prefixes (`/opt/homebrew` on Apple silicon, `/usr/local` on Intel) and counts taps, formulae and casks from directory names; it does not look at user-owned prefixes (only `packages` does). On Linux it checks for eight tools (dpkg, apt, rpm, dnf, pacman, apk, snap, flatpak) under `/usr/bin`, `/usr/sbin`, `/bin` and `/sbin`, and adds the counts it can read without running anything: apt source files, snap files, flatpak apps and runtimes.
- `packages` lists Homebrew formulae and casks on macOS, one row per version directory in `Cellar` and `Caskroom`, under the two machine prefixes and under a Homebrew a user installed in their own home (`~/homebrew` or `~/.homebrew` in each real `/Users` home). Each row names its prefix. A formula row under a machine prefix also carries the install time, tap and whether the user asked for it, read from the formula's `INSTALL_RECEIPT.json` without running Homebrew; a row under a user-owned prefix carries `-` in those three fields, because no receipt under a user-owned prefix is opened. It also lists Chocolatey packages on Windows, one row per `lib\<id>` directory that holds a loose `<id>.nuspec` (the version is the nuspec's `<version>`, found by a bounded tag scan; no XML library is linked).
- `store_packages` lists snaps and flatpaks on Linux, and the Appx (Store and inbox) packages on Windows: one row per subkey of `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\{Applications, InboxApplications, Deprovisioned}`, whose names are the package full names (`Name_Version_Arch_ResourceId_PublisherId`). The version and architecture come from that name; a `Deprovisioned` row carries the state `deprovisioned` and the sync does not collect it. The `WindowsApps` folder is not listed (its ACL denies the agent's service account the listing) and `AppxManifest.xml` is not read, so there is no publisher column. A snap is joined from its `.snap` file, its `/snap/<name>/current` link and one bounded read of `snap.yaml`; a flatpak comes from the `app` and `runtime` trees, with the `active` link giving the commit.
- Linux distro packages (dpkg, rpm and the rest) and the macOS application list are deliberately not here: `installed_apps` owns them.

The final component of every directory path is opened without following a link (parent directories such as `/var/lib` are trusted, and `/Users` and the machine prefix roots are opened by fixed path with a no-follow final component; below those, on the user-prefix walk, every hop is opened from the previous open descriptor) and every walk is bounded in names, rows, bytes, entries and time, so a hostile or huge tree degrades to a clearly marked partial answer rather than hanging the agent. An absent manager or store is a complete, empty answer; a location that exists but cannot be read makes the answer `constrained` with a token that names it. Each walk takes an injected root (production passes `/`) so the unit suite runs it over a committed fixture tree.

```mermaid
flowchart LR
  OP["Operator or workflow"] --> SRV["Server: Inventory Read"]
  SRV -->|"gRPC mTLS"| EX["pkg_inventory.execute"]
  EX --> WIN["Windows: Appx roster in the registry, Chocolatey lib nuspecs, winget presence"]
  EX --> MAC["macOS: Homebrew Taps, Cellar, Caskroom directory names, install receipts, user-owned prefixes"]
  EX --> LIN["Linux: tool presence, snap and flatpak stores"]
  WIN --> ROWS["status row, then data rows"]
  MAC --> ROWS
  LIN --> ROWS
  ROWS --> RS[("ResponseStore")] --> API["REST /api/responses"]
  ROWS -.->|"all three actions, 24 h"| SYNC["installed-software daily sync"]
```

### What you can decide with it

| Action | Windows | macOS | Linux | Question it answers |
|---|---|---|---|---|
| `managers` | Are Chocolatey and winget present (Chocolatey's lib directory count; winget's App Installer version)? | Is Homebrew installed, under which prefix, and with how many taps, formulae and casks? | Which of the eight package tools exist, and how many apt sources, snap files, flatpak apps and runtimes? | "Which package ecosystems can software arrive through on this host?" |
| `packages` | Every Chocolatey package that has a loose nuspec, with its nuspec version. | Every Homebrew formula and cask with its version directory, under the machine prefixes and any user-owned prefix; a machine-prefix formula also has its install time, tap and whether it was requested (`-` on a user row). | `unsupported`: `installed_apps` owns distro packages. | "Which Homebrew software is present, at what version, in whose prefix and, for a machine-prefix formula, installed when and from which tap?" |
| `store_packages` | Every Appx package registered for all users (Store and inbox apps), with version, architecture and state. | `unsupported`: `installed_apps` owns applications. | Every snap revision and flatpak branch, with active or inactive state. | "Which snaps and flatpaks are installed, and which revision is live?" |

A clean answer proves the listed locations were read as asked; it does not prove nothing else is installed. Software installed outside these directories (a Homebrew in a custom prefix other than `~/homebrew` or `~/.homebrew`, a Chocolatey outside `C:\ProgramData\chocolatey`, other per-user installs, tarballs, language-level packages such as pip or npm) is invisible. Manager versions are never reported on macOS and Linux (they are always `-`; on Windows only winget's version is, from the App Installer package key), because reading one would mean running the tool, and flatpak versions are `-` because a branch is a ref, not a version. For "what is installed on this Linux host overall" use `installed_apps`; use this plugin for the snap and flatpak stores and for knowing which managers exist.

### Diagrams

#### Inside one bounded walk

```mermaid
flowchart TD
  S["Action dispatched"] --> B{"Another walk of this action still running?"}
  B -->|"yes"| BUSY["constrained: busy, no rows, retry later"]
  B -->|"no"| O["Open each directory without following links"]
  O --> R{"Location readable?"}
  R -->|"absent"| E["zero rows, still supported"]
  R -->|"refused, symlink, error"| T["constrained token: permission_denied, not_a_directory, io_error"]
  R -->|"yes"| W["Read names, bounded by entry, row, byte and time caps"]
  W --> C{"A cap hit?"}
  C -->|"yes"| P["constrained token: entry_cap, row_cap, byte_cap or walk_budget; rows so far kept"]
  C -->|"no"| I["Per-item read of a snap or flatpak fails: row kept with version dash, status stays supported"]
```

Constrained means the list itself may be incomplete, and that is the only thing a token is used for. A single snap or flatpak whose own metadata cannot be read still appears, with `-` or `unknown` fields, and does not constrain the action; that choice keeps one odd package from stopping the whole daily inventory.

#### What the daily sync takes

```mermaid
flowchart LR
  M["managers rows"] --> M1["homebrew, chocolatey and winget presence rows; other managers read, not stored"]
  P["packages rows"] --> P1["ecosystem brew: formula as pkg, cask as app; ecosystem chocolatey: pkg"]
  X["store_packages rows"] --> X1["active rows only: snap, flatpak and appx"]
  M1 --> G{"Answer constrained?"}
  P1 --> G
  X1 --> G
  G -->|"no"| K["rows sent as the source's section"]
  G -->|"yes, on any of the three"| Q["status-only section: stored rows kept, shown as unconfirmed"]
```

A partial roster would delete stored rows, so a constrained `packages` or `store_packages` answer is sent as a status-only section for that source instead of a short list: the server keeps the source's stored rows, shown as unconfirmed, and no other source is affected.

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `managers` | ✅ supported · rung 1 · C:\\ProgramData\\chocolatey\\lib directory listing (presence + directory count); winget presence and version from the HKLM Appx roster (AppxAllUserStore\\Applications\\Microsoft.DesktopAppInstaller_* key name) | ✅ supported · rung 1 · Homebrew prefix layout: Library/Taps, Cellar, Caskroom | ✅ supported · rung 1 · tool presence by fstatat(AT_SYMLINK_NOFOLLOW) under /usr/bin, /usr/sbin, /bin, /sbin; facts: /etc/apt/sources.list.d *.list/*.sources count, /var/lib/snapd/snaps file count, /var/lib/flatpak/{app,runtime} counts |
| `packages` | ✅ supported · rung 1 · chocolatey lib\\<id>\\<id>.nuspec, one bounded read per package, <version> by a bounded tag scan (no libxml2) | ✅ supported · rung 1 · Cellar/<formula>/<version>, Caskroom/<cask>/<version> directory names under the machine prefixes and the user-owned ~/homebrew and ~/.homebrew prefixes (owner must equal the home's); one bounded INSTALL_RECEIPT.json read per machine-prefix formula version (tap, install time, installed-on-request); no receipt under a user-owned prefix is opened | ⛔ unsupported |
| `store_packages` | ✅ supported · rung 1 · HKLM Appx\\AppxAllUserStore {Applications, InboxApplications, Deprovisioned} subkey names (one per PackageFullName); the WindowsApps folder is not listed and no manifest is read | ⛔ unsupported | ✅ supported · rung 1 · /var/lib/snapd/snaps/<name>_<rev>.snap + /snap/<name>/current readlink + <rev>/meta/snap.yaml; /var/lib/flatpak/{app,runtime}/<id>/<arch>/<branch> + active readlink |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`managers` / Windows** — measured as an NT SERVICE virtual service account (not an administrator) and, for the mechanisms, as the interactive admin user; NT SERVICE\\YuzuAgent itself was not used; chocolatey is found only at C:\\ProgramData\\chocolatey (ChocolateyInstall is not consulted); its own version is not read (the bootstrap package has no loose nuspec and bin\\choco.exe is a shim), so its version column is `-`
- **`managers` / macOS** — cask rows, non-zero tap counts and the Intel prefix are exercised by synthetic in-code layouts only, never a real capture
- **`packages` / Windows** — measured as an NT SERVICE virtual service account (not an administrator) and, for the mechanisms, as the interactive admin user; NT SERVICE\\YuzuAgent itself was not used; chocolatey is found only at C:\\ProgramData\\chocolatey (ChocolateyInstall is not consulted); a directory without a loose nuspec (the chocolatey bootstrap package) is not listed; an unreadable nuspec gives a row with an empty version
- **`packages` / macOS** — cask rows, the Intel prefix and user-prefix rows are covered by in-code layouts and none is in the committed capture
- **`packages` / Linux** — installed_apps.list_inventory owns the Linux package roster
- **`store_packages` / Windows** — measured as an NT SERVICE virtual service account (not an administrator) and, for the mechanisms, as the interactive admin user; NT SERVICE\\YuzuAgent itself was not used; per-user packages are not enumerated and Deprovisioned rows are not collected as software
- **`store_packages` / macOS** — installed_apps owns the macOS application list
<!-- END GENERATED -->

The capability-matrix rows for this plugin in `docs/os-capability-matrix.md` are rendered from the plugin's own `kActionDescriptors` (`pkg_inventory_plugin.cpp`); the three Windows legs are declared `supported` with the service-account measurement caveat in their notes, and a leg that is unsupported by design (Linux `packages`, macOS `store_packages`) is declared rung 0 with no mechanism.

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | agent service account (LocalSystem today, #1442; `NT SERVICE\YuzuAgent` in the packaged install) | None expected — the Appx roster keys under `HKLM` are readable by authenticated users, and `C:\ProgramData\chocolatey\lib` is world-readable under Chocolatey's default install | Measured on a Windows 11 build host, 2026-11-05, as a non-admin NT SERVICE virtual service account (the same account class as `NT SERVICE\YuzuAgent`; `docs/samples/windows.txt` is that capture, see caveat 5), and the mechanisms were also hand-captured as the interactive administrator on 2026-11-04. **`NT SERVICE\YuzuAgent` itself was not used,** so a hardened ACL on the Appx roster keys or the Chocolatey `lib` tree on a fleet host is not excluded, and the package folders under `C:\Program Files\WindowsApps` (which this plugin does not list) are known to deny some accounts | A roster key or the Chocolatey `lib` directory that exists but cannot be opened or listed makes the status row `constrained` with `windows:pkg_inventory:<source>:access_denied`, never an empty `supported`; an absent key (a roster key that does not exist reads as no rows) or an absent Chocolatey is zero rows and `supported` |
| macOS | agent daemon, root today (LaunchDaemon carries no `UserName` key — `docs/agent-privilege-model.md` TL;DR); this plugin's own reads need no elevation beyond that default, but as root it opens trees an ordinary account can write (see Caveat 1) | None documented — Homebrew's `Cellar`, `Caskroom`, `Library/Taps` and each machine-prefix formula's `INSTALL_RECEIPT.json` are ordinary files. A home under `/Users` is readable by root, by its owner, or by whoever its mode and ACL admit (a group-readable home is readable by that group); that was not measured as a non-root daemon, so the user-prefix walk presupposes the root daemon (caveats 1 and 4) | Measured unprivileged (euid 501) on an Apple-silicon Mac, 2026-11-20 (`docs/samples/macos.txt`, machine rows only; the walk tests use a real formulae-only capture, `tests/unit/fixtures/wave10/pkg_inventory/macos/provenance.txt`); not yet measured under the root LaunchDaemon identity; the user-prefix walk (homes, prefix, Cellar) was run once, unprivileged, against a throwaway `~/homebrew` in the capturing user's own home, at a build that still read user receipts (its row carries the account name, so it is not committed); that a user row's receipt fields are `-` is proven by the unit suite only | A location that exists but cannot be opened or listed makes the status row `constrained` with `macos:<source>:permission_denied` (or another detail token); a missing prefix is zero rows and `supported`, never a failure. A non-root agent that cannot open another account's home gets `macos:user_homes:permission_denied` and the whole `packages` answer is constrained (caveat 1) |
| Linux | agent daemon, default (the packaged unit runs as the unprivileged `yuzu-agent` user, `docs/agent-privilege-model.md`) | None documented — `/usr/bin`, `/etc/apt/sources.list.d`, `/var/lib/snapd/snaps`, `/snap/<name>/current` and `/var/lib/flatpak/{app,runtime}` are expected to be world-readable under snapd's and flatpak's default install modes (0755), as are snap's squashfs mounts (inferred, not measured); not measured as the unprivileged user on a live snapd or flatpak host | Measured as euid 0 AND as uid 1000 in a Debian container, 2026-10-14 (`docs/samples/linux.txt`; that container has neither snapd nor flatpak, so the real snap and flatpak rows are proven by the committed capture tree from a WSL2 Ubuntu 26.04.1 host, `tests/unit/fixtures/wave10/pkg_inventory/linux/provenance.txt`). An unprivileged read of a squashfuse-mounted `/snap/<name>/<rev>` under LXD is UNMEASURED | A directory that exists but cannot be opened or listed makes `store_packages` `constrained` with `linux:<source>:permission_denied`; a snap or flatpak whose own metadata cannot be read (an unreadable `snap.yaml`, a mount the agent cannot enter) is still reported, with version `-` and kind or state `unknown`, and the status stays `supported` (caveat 3). `packages` reports `status\|packages\|unsupported\|linux:owned_by_installed_apps` |

Binaries/subprocesses: none — every read is an in-process filesystem read. Network: none.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
No action takes parameters.
<!-- END GENERATED -->

### Outputs

Pipe-delimited rows written via `write_output()`, two shapes per stream discriminated by field 0: exactly one `status|<action>|<supported\|constrained\|unsupported>|<failure tokens or ->` row first, then zero or more data rows — `manager|<name>|<present\|unavailable>|<version or ->|<root_path or ->|<facts k=v;... or ->|<reason or ->` for `managers`, `package|homebrew|<id>|<version>|<formula\|cask>|<install_time or ->|<tap or ->|<true\|false\|->|<machine\|user>|<owner or ->|<prefix>` (eleven fields, the first five unchanged) for macOS `packages` and `package|chocolatey|<id>|<version or ->|pkg` for Windows `packages`, and the nine-column `package|<snap\|flatpak>|<id>|<version or ->|<kind>|<revision or ->|<arch or ->|<branch or ->|<active\|inactive\|unknown>` for `store_packages`. A genuinely absent manager, prefix or store is `supported` with zero data rows; an unreadable location is `constrained` with a token, never an empty success. `root_path` is the logical path (`/opt/homebrew`, `/usr/local`, `/etc/apt`, `/var/lib/snapd`, `/var/lib/flatpak`), never an injected test root; a manager row's `version` is always `-` in this release (no `brew --version` or `dpkg --version` is run), while a Homebrew package row's `version` is the real version directory name. A snap row carries the `snap.yaml` `version` (or `-`), the `type` as a closed kind token (`app`, `gadget`, `kernel`, `base`, `snapd`, `os`; `other` for anything else, `unknown` when `snap.yaml` could not be read) and the revision; a flatpak row carries the ref id, kind `app` or `runtime`, the commit as its revision, the architecture and the branch, and always a `-` version (the branch is a ref, not a version, and `metadata` is not read). Linux never reports a manager as `unavailable`: presence is the binary, and a fact whose source could not be read is omitted with its token. A formula or cask present under several Homebrew prefixes yields one `package|` row per prefix, and each row's last field names its prefix: `/opt/homebrew` or `/usr/local` on a machine row (owner `-`), the literal `~/homebrew` or `~/.homebrew` on a user row, whose owner field is the home directory's name (never an absolute home path). `install_time` (epoch seconds), `tap` (`<org>/<repo>`) and `installed_on_request` come from the `INSTALL_RECEIPT.json` of a formula under a machine prefix, are `-` when there is no receipt or the value is out of shape, and are the installing account's own claim, not a verified fact; they are always `-` on a user row (no receipt under a user-owned prefix is opened) and on a cask (casks have no receipt). Every OS-supplied field goes through the shared escaper `yuzu::util::safe_output_field`; directory names that are dot-prefixed, over 255 bytes, or contain a pipe, backslash, control or non-ASCII character are skipped without a token (Homebrew and flatpak never create them), so they never reach a row. This plugin is not in the server's `kKeyValuePlugins` set, so the server does not decode its rows as two-cell `key|rest`; the columns below are the definition's own.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`crossplatform.software.package_manager_packages` — `row_kind|manager|id|version|kind|install_time|tap|on_request|scope|owner|prefix`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `package` | Windows, Linux, macOS | `package` | Row shape discriminator. Values: status (exactly one per result, always first), package (one per installed formula or cask version directory). |
| `manager` | string | - | Windows, Linux, macOS | `homebrew` | Package rows: the owning package manager, homebrew on macOS, chocolatey on Windows. Status rows: the action name, always packages. |
| `id` | string | - | Windows, Linux, macOS | `openssl@3` | Package rows: the formula or cask directory name (e.g. openssl@3). Status rows: the completeness level. Values: supported, constrained (at least one read failed or the row cap or walk budget was hit), unsupported (Linux by design). |
| `version` | string | - | Windows, Linux, macOS | `3.4.1` | Package rows: the version directory name under the formula or cask (cask versions may carry commas or colons). Status rows: the comma-joined failure tokens, or "-" when none. Tokens read <os>:<source>:<detail> (e.g. macos:homebrew_cellar:row_cap, macos:homebrew_cellar:byte_cap, macos:homebrew_caskroom:walk_budget or macos:packages:busy), linux:owned_by_installed_apps, windows:pkg_inventory:<source>:<cause> or pkg_inventory:exception (a leg threw). |
| `kind` | string | `formula` `cask` | macOS | `formula` | Package rows only: whether the directory came from the Cellar or the Caskroom. Values: formula, cask. |
| `install_time` | string | - | macOS | `1767225600` | Homebrew formula rows under a machine prefix: the install time, epoch seconds, from the formula's INSTALL_RECEIPT.json. "-" when there is no receipt, it is not owned by the version directory's owner, or the value is out of shape. A claim the installing account wrote: user-writable, never verified. Always "-" on a user row (no receipt under a user-owned prefix is opened) and on a cask (casks have no receipt). |
| `tap` | string | - | macOS | `homebrew/core` | Homebrew formula rows under a machine prefix: the tap the formula came from, <org>/<repo> (e.g. homebrew/core), from the receipt. "-" when unknown or out of shape, and always "-" on a user row. User-writable, never verified. |
| `on_request` | string | `true` `false` `-` | macOS | `true` | Homebrew formula rows under a machine prefix: whether the user asked for the formula (true) or it was pulled in as a dependency (false), from the receipt. "-" when unknown, and always "-" on a user row. User-writable, never verified. |
| `scope` | string | `machine` `user` | macOS | `machine` | Homebrew rows: whose prefix the row came from. machine = /opt/homebrew or /usr/local; user = a Homebrew inside a user home. |
| `owner` | string | - | macOS | `-` | Homebrew user rows: the name of the home directory the prefix sits in (a directory name, not a directory-service lookup). "-" on a machine row. |
| `prefix` | string | - | macOS | `/opt/homebrew` | Homebrew rows: the logical prefix: /opt/homebrew or /usr/local for a machine row, the literal ~/homebrew or ~/.homebrew for a user row (never an absolute home path). |

**`crossplatform.software.package_managers` — `row_kind|name|state|version|root_path|facts|reason`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `manager` | Windows, Linux, macOS | `manager` | Row shape discriminator. Values: status (exactly one per result, always first), manager (one per package manager detected). |
| `name` | string | - | Windows, Linux, macOS | `homebrew` | Manager rows: the package manager. Values: dpkg, apt, rpm, dnf, pacman, apk, homebrew, snap, flatpak, chocolatey, winget. Linux emits one row per tool found; macOS emits homebrew; Windows emits chocolatey and winget when present. Status rows: the action name, always managers. |
| `state` | string | `present` `unavailable` `supported` `constrained` `unsupported` | Windows, Linux, macOS | `present` | Manager rows: present means at least one Homebrew marker directory (Library/Taps, Cellar, Caskroom) under the prefix was readable; unavailable means a marker exists but none could be read (see reason); a prefix root that cannot be opened counts as Homebrew only for /opt/homebrew, since /usr/local exists on every Mac and there the status tokens appear with no manager row. Status rows: the completeness level. Values: supported, constrained (at least one read failed). |
| `version` | string | - | Windows, Linux, macOS | `-` | Manager rows: the manager version, or "-" (read only for winget, from the App Installer package key name; all other managers are "-"). Status rows: the comma-joined failure tokens, or "-" when none. Tokens read <os>:<source>:<detail> (e.g. macos:homebrew_cellar:permission_denied, macos:homebrew_taps:walk_budget, macos:managers:busy, linux:apt_sources_d:permission_denied, linux:tool_dir:permission_denied or linux:managers:busy), windows:pkg_inventory:<source>:<cause> or pkg_inventory:exception (a leg threw). |
| `root_path` | string | - | Linux, macOS | `/opt/homebrew` | Manager rows only: the logical root the facts were read from (e.g. /opt/homebrew, /usr/local, /etc/apt, /var/lib/snapd, /var/lib/flatpak), never an injected test root; "-" when the manager has no single root (Linux dpkg, rpm, dnf, pacman, apk). |
| `facts` | string | - | Linux, macOS | `taps=0;formulae=66;casks=0` | Manager rows only: semicolon-separated key=value manager-level facts, or "-". Keys by manager: apt sources_d_files (the *.list and *.sources files under /etc/apt/sources.list.d); snap snap_files; flatpak apps, runtimes; homebrew taps, formulae, casks. dpkg, rpm, dnf, pacman and apk carry no facts in this release. A key is omitted when its source could not be read completely (unreadable, truncated at the entry cap, or out of walk budget). |
| `reason` | string | - | macOS | `-` | Manager rows only: failure tokens for an unavailable manager (macOS only; Linux never reports unavailable), or "-". |

**`crossplatform.software.store_packages` — `row_kind|manager|id|version|kind|revision|arch|branch|state`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `row_kind` | string | `status` `package` | Windows, Linux, macOS | `package` | Row shape discriminator. Values: status (exactly one per result, always first), package (one per installed snap revision or flatpak branch). |
| `manager` | string | `snap` `flatpak` `appx` `store_packages` | Windows, Linux, macOS | `snap` | Package rows: the store, snap, flatpak or appx. Status rows: the action name, always store_packages. |
| `id` | string | - | Windows, Linux, macOS | `btop` | Package rows: the snap name (the /snap mount directory name, including a parallel-instance key) or the flatpak ref id (e.g. org.gnome.Platform). Status rows: the completeness level. Values: supported, constrained (the list may be incomplete), unsupported (macOS by design). |
| `version` | string | - | Windows, Linux, macOS | `1.4.7` | Snap rows: the snap.yaml `version`, or "-" when the revision is not mounted or readable or the value is not a plain one-line scalar that passes snapd's version grammar. Flatpak rows: always "-" (the appdata version is not read; the branch is a ref, not a version). Status rows: the comma-joined failure tokens, or "-" when none. Tokens read <os>:<source>:<detail>: linux:snapd_snaps:*, linux:flatpak_app:* and linux:flatpak_runtime:* (an unlistable directory, entry_cap or walk_budget), linux:store_packages:row_cap, linux:store_packages:byte_cap, linux:store_packages:busy, macos:owned_by_installed_apps, windows:pkg_inventory:<source>:<cause> or pkg_inventory:exception (a leg threw). |
| `kind` | string | `app` `gadget` `kernel` `base` `snapd` `os` `other` `unknown` `runtime` | Windows, Linux | `app` | Package rows only. Snap: the snap.yaml `type` (app is the default when absent; application reads as app), or unknown when snap.yaml could not be read, or other for an unrecognised type. Flatpak: app or runtime. Appx: app. Status rows: "-". |
| `revision` | string | - | Linux | `1073` | Package rows only: the snap revision, or the flatpak commit (64 hex digits); "-" when a flatpak branch has no readable `active` link. |
| `arch` | string | - | Windows, Linux | `x86_64` | Package rows only: the flatpak or Appx architecture (e.g. x86_64); "-" for snaps or when the Appx name carries none. |
| `branch` | string | - | Linux | `stable` | Package rows only: the flatpak ref branch (e.g. stable, 51, 26.08-extra); "-" for snaps. A branch is a ref, not a version. |
| `state` | string | `active` `inactive` `unknown` `deprovisioned` | Windows, Linux | `active` | Package rows only: active (the snap `current` link or the flatpak `active` link points at this revision), inactive (present but not current), unknown (the link could not be read). Appx: active, or deprovisioned for a package under the Deprovisioned key. Status rows: "-". |
<!-- END GENERATED -->

### Result status

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `OK` | `FULL` | — | The read completed: managers, packages or store packages were found, or none were (an absent manager, prefix or store is a complete answer, not a degradation). A per-item degradation (below) is also `OK`. |
| `CONSTRAINED` | `PARTIAL` | `<os>:<source>:<detail>` | At least one location could not be read completely, so the LIST may be incomplete. `<os>` is `macos`, `linux` or `windows`; `<source>` names the location (Windows tokens read `windows:pkg_inventory:<source>:<cause>` with `<source>` one of `appx_applications`, `appx_inbox`, `appx_deprovisioned`, `chocolatey_lib` and `<cause>` one of `access_denied`, `open_failed`, `entry_cap` (4,096 roster keys or 2,048 Chocolatey directories), `enum_failed`, `row_cap` or `byte_cap`; `homebrew_taps`, `homebrew_cellar`, `homebrew_caskroom`; macOS user prefixes `user_homes`, `homebrew_user_prefix`, `homebrew_user_cellar`, `homebrew_user_caskroom` (with `<detail>` also `network_mount`, `mounts_unreadable`, `owner_mismatch` or `owner_name_unsupported`, which name no user and no path); Linux `tool_dir`, `<tool>_bin`, `apt_sources_d`, `snapd_snaps`, `flatpak_app`, `flatpak_runtime`, and `store_packages` for the row caps); `<detail>` is `permission_denied`, `not_a_directory` (also what a symlink reads as: the kernel answers ENOTDIR to a no-follow directory open of a link), `symlink_refused` (a symlink loop in the path), `io_error`, `entry_cap` (4,096 names per directory) or `enumeration_error` (directory listing truncated or errored: its count fact is omitted, never reported as a lower bound), `row_cap` (20,000 rows), `byte_cap` (1 MiB of rows) or `walk_budget` (200,000 entries or 10 s per action; the locations not yet read are skipped and the rows already found are kept). The wall clock is cooperative: it is checked per directory and per listed entry and cannot interrupt a filesystem call that blocks on a stalled mount inside the tree (a very large listing of non-directory entries can overshoot it by the cost of its stat calls), so `<os>:<source>:busy` (source is the action name) means another dispatch of this action is still walking: nothing was read, there are no rows, retry later (at most one walk per action runs at a time). A symlinked Homebrew prefix, marker directory or store directory is refused, never followed. A failed read of a user-owned prefix constrains the whole `packages` answer (see caveat 1). Several tokens are comma-joined. |
| `OK` | `FULL` | — | **Per-item degradation is not a constraint.** On Linux `store_packages`, a single snap or flatpak whose own fields cannot be read is still emitted: an unreadable, oversized, symlinked or non-regular `snap.yaml`, a missing or unmounted revision, a `version:` that is not a plain one-line scalar passing snapd's version grammar, a broken `current` or `active` link, or an absent or unopenable `/snap` mount directory give version `-`, kind `unknown` or state `unknown` or `inactive` on the data row, and no token. The status stays `supported` because the list is complete, and the installed-software collector fails any constrained `store_packages` answer (a partial roster would delete stored rows), so a persistent per-item anomaly must never constrain the action. `linux:*` tokens therefore mean list incompleteness only. The same rule holds on Windows: a Chocolatey `nuspec` that is missing a version, unreadable, a reparse point or oversized gives a row with version `-`, and an Appx key whose name does not parse as a package full name gives a row with version and arch `-`, in both cases with no token; a Chocolatey directory with no loose nuspec is not a package row at all. `windows:*` tokens mean list incompleteness only. |
| `UNAVAILABLE` | `PARTIAL` | `linux:owned_by_installed_apps` | Linux `packages`: unsupported by design; `installed_apps.list_inventory` owns the Linux package roster. |
| `UNAVAILABLE` | `PARTIAL` | `macos:owned_by_installed_apps` | macOS `store_packages`: unsupported by design; `installed_apps` owns the macOS application list. |
| `UNAVAILABLE` | `PARTIAL` | `windows:planned` | Retired: no leg emits it now that the Windows legs ship. The constant stays in `pkg_inventory_parsers.hpp` only because the token-grammar tests still pin it; a host or tool that still sees it is running an older agent. |
| `UNAVAILABLE` | `PARTIAL` | `pkg_inventory:exception` | Any action, any OS: a leg threw during a read. `execute()` catches it, writes `status\|<action>\|constrained\|pkg_inventory:exception` (the one row whose level is `constrained` while the typed status is UNAVAILABLE: the command failed, rc 1) with this fixed token, never the exception's own text, and never lets the exception cross the plugin ABI. |

### Where the data goes

- **Instruction result AND daily-sync inventory.** Rows travel over the agent's mTLS gRPC channel as the command response and land in the ResponseStore, queryable at `/api/responses/{id}`. The three actions are gathered definitions (`crossplatform.software.package_managers`, `crossplatform.software.package_manager_packages` and `crossplatform.software.store_packages`, 300s TTL).
- **Also consumed by** the `installed_software` daily-sync source (`agents/core/src/sync_source_installed_software.cpp`), which calls all three actions in-process on the agent's 24 h schedule: `packages` rows become `pkg` (formula) / `app` (cask) rows with ecosystem `brew`, a machine formula row filling the existing `install_date` column (the UTC date of the receipt's install time, `YYYY-MM-DD`) and a machine formula or cask row the `install_location` column (the machine prefix), while `user`-scope rows are never collected and the tap, requested flag and owner have no column; `managers` becomes one `homebrew` presence row, and `chocolatey` and `winget` presence rows on Windows (every other manager name, including the Linux ones, is read but not mapped); Windows `packages` rows map to ecosystem `chocolatey`, kind `pkg`, and Windows `store_packages` rows (ACTIVE only) to ecosystem `appx`, kind `app`, named by the package name with the version and arch from the row (`deprovisioned` rows are not collected); `store_packages` maps ACTIVE rows only, to ecosystem `snap` (kind `app` when the snap type is app, else `pkg`; version from `snap.yaml`; release = the revision) and ecosystem `flatpak` (kind `app` for apps, `pkg` for runtimes; version EMPTY because the branch is a ref and not a version; release = the commit; arch). An inactive or unknown revision is on the wire but is not installed software and never reaches the catalogue. A constrained answer from any of the three actions (`managers`, `packages` or `store_packages`) is a status-only section for that source and contributes no rows, not even the manager rows it did see: the server keeps that source's stored rows, shown as unconfirmed, and no other source is affected. Not consumed by Echo, DEX, or metrics.
- **Sensitivity.** Rows name installed software (Homebrew formula and cask names and versions, snap and flatpak ids, versions, revisions and commits) and the package managers and Homebrew prefixes present on the host with their counts — a software inventory by another route. A user-owned Homebrew row carries the package, its version, the name of the home directory it sits in as its owner field and the literal `~/` prefix, and nothing else (an owner decision of 2026-11-18, with no receipt field by the decision of 2026-11-20): never an absolute home path, and its install time, tap and requested flag are `-`. The owner name is visible to whoever can dispatch the action and, for the stored rows, to every `Response:Read` holder. These rows are command output held in the response store for the response retention window (`response_retention_days`, 90 days by default) with no per-user erasure: "never sent to the installed-software inventory" does not mean never stored. No other row carries a username, account name or user-profile path. Receipt values (machine-prefix formulae only) are user-writable claims.
- **Siblings:** `installed_apps` (owns the Linux distro-package roster and the macOS application list; it never runs Homebrew either — see caveat 4 for the overlap) and `software_actions` (installs and removes software; this plugin only reads).

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26200 x86_64 · bare-metal · 2026-11-05 · NT SERVICE virtual service account (not an administrator; NT SERVICE\YuzuAgent itself not used) · leg-hash dddc222f4652

```
== action=managers
status|managers|supported|-
manager|chocolatey|present|-|C:/ProgramData/chocolatey|lib_dirs=19|-
manager|winget|present|2026.917.151.0|C:/Program Files/WindowsApps/Microsoft.DesktopAppInstaller_2026.917.151.0_neutral_~_8wekyb3d8bbwe|-|-
[result_status] OK / FULL

== action=packages
status|packages|supported|-
package|chocolatey|7zip|26.5.0|pkg
package|chocolatey|7zip.install|26.5.0|pkg
package|chocolatey|KB2919355|1.0.20160915|pkg
package|chocolatey|KB2919442|1.0.20160915|pkg
package|chocolatey|KB2999226|1.0.20181019|pkg
package|chocolatey|KB3033929|1.0.5|pkg
package|chocolatey|KB3035131|1.0.3|pkg
package|chocolatey|Temurin21|21.0.13|pkg
package|chocolatey|chocolatey-compatibility.extension|1.0.0|pkg
package|chocolatey|chocolatey-core.extension|1.4.0|pkg
package|chocolatey|chocolatey-windowsupdate.extension|1.0.5|pkg
… 12 of 19 rows shown
[result_status] OK / FULL

== action=store_packages
status|store_packages|supported|-
package|appx|AdvancedMicroDevicesInc-RSXCM_22.10.0.0_x64__v2es6h43hjn86|22.10.0.0|app|-|x64|-|active
package|appx|Clipchamp.Clipchamp_4.7.10220.0_neutral_~_yxz26nhyzhsrt|4.7.10220.0|app|-|neutral|-|active
package|appx|MSTeams_26260.1701.5139.3736_x64__8wekyb3d8bbwe|26260.1701.5139.3736|app|-|x64|-|active
package|appx|Microsoft.AV1VideoExtension_2.0.35.0_neutral_~_8wekyb3d8bbwe|2.0.35.0|app|-|neutral|-|active
package|appx|Microsoft.AVCEncoderVideoExtension_1.1.47.0_neutral_~_8wekyb3d8bbwe|1.1.47.0|app|-|neutral|-|active
package|appx|Microsoft.ApplicationCompatibilityEnhancements_1.2511.9.0_neutral_~_8wekyb3d8bbwe|1.2511.9.0|app|-|neutral|-|active
package|appx|Microsoft.BingNews_4.1.24002.0_neutral_~_8wekyb3d8bbwe|4.1.24002.0|app|-|neutral|-|active
package|appx|Microsoft.BingSearch_2022.1.43.0_neutral_~_8wekyb3d8bbwe|2022.1.43.0|app|-|neutral|-|active
package|appx|Microsoft.BingWeather_4.54.63045.0_neutral_~_8wekyb3d8bbwe|4.54.63045.0|app|-|neutral|-|active
package|appx|Microsoft.DesktopAppInstaller_2026.917.151.0_neutral_~_8wekyb3d8bbwe|2026.917.151.0|app|-|neutral|-|active
package|appx|Microsoft.GamingApp_2611.1001.10.0_neutral_~_8wekyb3d8bbwe|2611.1001.10.0|app|-|neutral|-|active
… 12 of 120 rows shown
[result_status] OK / FULL
```

**macOS** — captured: macos macOS 26.6.2 arm64 · bare-metal · 2026-11-20 · euid 501 · leg-hash dddc222f4652

```
== action=managers
status|managers|supported|-
manager|homebrew|present|-|/opt/homebrew|taps=0;formulae=69;casks=0|-
[result_status] OK / FULL

== action=packages
status|packages|supported|-
package|homebrew|actionlint|1.7.12|formula|1788251650|homebrew/core|true|machine|-|/opt/homebrew
package|homebrew|ada-url|4.0.0|formula|1787233787|homebrew/core|false|machine|-|/opt/homebrew
package|homebrew|autoconf|2.73|formula|1787233836|homebrew/core|true|machine|-|/opt/homebrew
package|homebrew|automake|1.18.1_1|formula|1787233836|homebrew/core|true|machine|-|/opt/homebrew
package|homebrew|bash|5.3.15|formula|1787233836|homebrew/core|true|machine|-|/opt/homebrew
package|homebrew|blake3|1.8.7|formula|1787233798|homebrew/core|false|machine|-|/opt/homebrew
package|homebrew|brotli|1.2.0|formula|1787233787|homebrew/core|false|machine|-|/opt/homebrew
package|homebrew|c-ares|1.34.8|formula|1787233787|homebrew/core|false|machine|-|/opt/homebrew
package|homebrew|ca-certificates|2026-08-13|formula|1787233787|homebrew/core|false|machine|-|/opt/homebrew
package|homebrew|ccache|4.13.6_1|formula|1787233798|homebrew/core|true|machine|-|/opt/homebrew
package|homebrew|cmake|4.4.2|formula|1787233798|homebrew/core|true|machine|-|/opt/homebrew
… 12 of 70 rows shown
[result_status] OK / FULL

== action=store_packages
status|store_packages|unsupported|macos:owned_by_installed_apps
[result_status] UNAVAILABLE / PARTIAL / macos:owned_by_installed_apps
```

**Linux** — captured: linux Debian GNU/Linux 13 (trixie) aarch64 · container · 2026-10-14 · euid 0 · leg-hash dddc222f4652

```
== action=managers
status|managers|supported|-
manager|dpkg|present|-|-|-|-
manager|apt|present|-|/etc/apt|sources_d_files=1|-
[result_status] OK / FULL

== action=packages
status|packages|unsupported|linux:owned_by_installed_apps
[result_status] UNAVAILABLE / PARTIAL / linux:owned_by_installed_apps

== action=store_packages
status|store_packages|supported|-
[result_status] OK / FULL
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **Fixed prefixes, point in time, and a user prefix can constrain the answer.** On macOS `packages` probes the two machine prefixes and, in each real `/Users` home (uid 500 or above, not a link), the two candidates `~/homebrew` and `~/.homebrew`; a Homebrew in any other custom prefix is invisible, a symlink or plain file at a candidate is skipped as "no prefix here", and an entry removed during a walk is skipped rather than reported. Other per-user package stores (pip user installs, npm, cargo) are out of scope and deferred to the user-session helper (ADR-3003); `managers` reports the machine prefixes only. A failed read of a user-owned prefix (a refused symlinked Cellar, a permission failure, a network mount, a prefix not owned by the home's owner) constrains the whole `packages` answer with a named token, so any local account can hold the device's Homebrew section at "unconfirmed" in the installed-software inventory: visible, named, and the same rule as every other failed read here. **Ownership is the trust rule for a user prefix, and the owner is a directory name.** The agent runs as root over trees any local account can write, so a user prefix is read only when the candidate directory is owned by the same account as the home directory (checked on the open descriptors, not on a path); another account cannot plant a prefix in a home it does not own (`macos:homebrew_user_prefix:owner_mismatch`). Nothing below a verified prefix is owner-checked: a `user` row means "found under a prefix owned by this home's owner" and is only as trustworthy as that prefix's own permissions, so if the owner lets another account write to the prefix, its `Cellar` or `Caskroom`, or a package directory (by mode or ACL), a directory that account adds is reported as the owner's (with `-` in every receipt field, because no receipt under a user-owned prefix is opened); such rows are never collected into the installed-software inventory. **The user walk presupposes the root daemon.** A non-root agent cannot open another account's `750` home (unless its group or an ACL admits it): it gets `macos:user_homes:permission_denied`, and the whole `packages` answer is constrained, so the device's Homebrew section stays at "unconfirmed" until the agent runs as root. The owner field is the home directory's name, with no directory-service lookup, so it is the account's short name only when the two agree; a name that cannot be a wire field (a non-ASCII or control character) is refused with `macos:homebrew_user_prefix:owner_name_unsupported` and that home is skipped. `~/.homebrew` is also Homebrew's own state directory: without a `Cellar` or `Caskroom` it yields no rows and no token.
2. **A stalled mount can pin a worker, and the sync waits behind it.** The walk deadline is cooperative: it cannot interrupt a filesystem call blocked on a dead mount, so that dispatch holds one agent worker and later dispatches of the action report `busy`; the daily-sync thread waits a bounded time per action (60 s by default), reports `timeout` and abandons the worker, so a stuck walk costs its own section only. On macOS the `/Users` walk can block on a home mounted after the run-start mount snapshot, or on a network filesystem type the guard does not list. A persistent SELinux or AppArmor denial on `/var/lib/snapd/snaps` or `/var/lib/flatpak/{app,runtime}` makes `store_packages` constrained, so the daily sync reports a status-only `store_packages` section (the stored snap and flatpak rows are kept, shown as unconfirmed) until the agent's domain is granted read access.
3. **Linux reports presence and counts, and a per-item failure stays `supported`.** Manager versions and the dpkg, rpm, dnf, pacman and apk facts are not read. A snap with an unmounted, unreadable or hostile `snap.yaml` is still a row with version `-` and kind `unknown`, a `snap disable`d snap is `inactive`, and `.Locale` and `.Debug` flatpak runtimes appear although `flatpak list` hides them; only the system flatpak installation and the default snap roots are read, and the Linux sample comes from a container with neither store, so real rows are proven by a WSL2 capture tree only.
4. **Homebrew rows overlap `installed_apps` on macOS, and cask, non-zero tap count, Intel-prefix and user-prefix rows are unexercised against a committed real capture.** Casks install `.app` bundles that `installed_apps` also reports, so this is a no-subprocess view of the same store and not a disjoint one. The real-capture host had a populated machine `Cellar` only (three receipts are committed in the walk fixture), so tap, cask, Intel-prefix and user-prefix paths are covered by synthetic layouts built from Homebrew's own scripts. The user-prefix walk (homes, prefix, Cellar) was also run once through the real plugin against a throwaway `~/homebrew` in the capturing user's home, at a build that still read user receipts; that capture is not committed because its row carries the account name, and the `-` receipt fields of a user row are proven by the unit suite only. **Receipt values are the owner's own claim (machine prefixes only), and the owner check gates parsing, not reading.** `install_time`, `tap` and `installed_on_request` come from a flat first-key scan of `INSTALL_RECEIPT.json` (not a JSON parser) and are validated for shape only: an install time of exactly ten digits between 2009 and 2100, a tap of the form `<org>/<repo>` over a closed alphabet, and a bare `true` or `false`. A receipt is opened only under a machine prefix, which is owned by the installing admin account while the agent is root, and is parsed only when its owner equals its version directory's owner, so a hard-linked file of another account yields `-`; but the shared bounded reader returns the owner after it has read the bytes, so up to 64 KiB of such a file passes through agent memory and is dropped unparsed. None of it reaches a row, a log or a token. A missing, symlinked, non-regular, oversized, foreign or malformed receipt is `-` in the row and never a token or a failed row (a receipt is never a reason to constrain the answer: a constrained `packages` answer is a status-only section, and the server keeps the stored rows, shown as unconfirmed). A future Homebrew that nests an earlier `time` or `tap` key could be misread, but the value is still validated.
5. **Windows: what was measured, and what was not.** `docs/samples/windows.txt` is a real `plugin-capture` run of the three actions through the agent's `LocalDispatcher`, taken on a Windows 11 (10.0.26200) host on 2026-11-05 as an NT SERVICE virtual service account (not an administrator, started by the Service Control Manager), the same account class as `NT SERVICE\YuzuAgent`. The three actions answered `OK / FULL`, and the Appx roster keys and the Chocolatey `lib` folder read as that account (119 Appx rows, 118 active and 1 deprovisioned, and 18 Chocolatey packages on the capture host). **`NT SERVICE\YuzuAgent` itself was not used**, so a hardened ACL on those keys or that folder on a fleet host is not excluded (see Privileges). The registry and filesystem code (`RealOps`) compiles only on Windows; its reads, including the refusal of a hard-linked or redirected package file, are exercised there by scratch-tree unit cases. **Windows reports roster and presence, with gaps by design.** Chocolatey's own version is not read: its bootstrap package has no loose nuspec and `bin\choco.exe` is a shim that reports the shim's version (0.12.1 against Chocolatey 2.7.5 on the capture host), so the `chocolatey` manager row's version is `-`. Chocolatey is found only at `C:\ProgramData\chocolatey` (a relocated `ChocolateyInstall` reads as absent). winget is reported as present when the App Installer package is registered for all users, which is not proof that a usable `winget.exe` exists for any user (the per-user alias is outside machine scope). Appx rows cover packages registered for all users only: per-user packages are not enumerated, and a package in the `Deprovisioned` list is emitted with that state and not collected as software. Framework and resource packages (VC runtimes, language packs) are rows like any other. There is no publisher column and no install date. **A refused Windows read costs only that source's section.** An Appx roster key or the Chocolatey `lib` directory that is denied, over the row or byte cap or cannot be listed makes `packages` or `store_packages` `constrained`, and the daily sync reports a constrained answer from either of those two actions as a status-only section for that source: the previously stored roster is kept and shown as unconfirmed, every other source is still sent, and the section's token names the cause. The former skip-the-whole-cycle policy, shared with snap and flatpak and tracked in #6093, is retired.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/pkg_inventory/src/pkg_inventory_legs.hpp` · `agents/plugins/pkg_inventory/src/pkg_inventory_linux.cpp` · `agents/plugins/pkg_inventory/src/pkg_inventory_linux_parsers.hpp` · `agents/plugins/pkg_inventory/src/pkg_inventory_macos.cpp` · `agents/plugins/pkg_inventory/src/pkg_inventory_macos_parsers.hpp` · `agents/plugins/pkg_inventory/src/pkg_inventory_parsers.hpp` · `agents/plugins/pkg_inventory/src/pkg_inventory_plugin.cpp` · `agents/plugins/pkg_inventory/src/pkg_inventory_win.cpp` · `agents/plugins/pkg_inventory/src/pkg_inventory_win_parsers.hpp`
- Definitions: `content/definitions/pkg_inventory.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_pkg_inventory.hpp`
- Tests: `tests/test_pkg_inventory_no_brew_lexical.py` · `tests/unit/test_pkg_inventory_linux_parsers.cpp` · `tests/unit/test_pkg_inventory_local_dispatcher.cpp` · `tests/unit/test_pkg_inventory_macos_parsers.cpp` · `tests/unit/test_pkg_inventory_parsers.cpp` · `tests/unit/test_pkg_inventory_win_parsers.cpp`
- Privilege row: `docs/agent-privilege-model.md`
<!-- END GENERATED -->
