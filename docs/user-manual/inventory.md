# Installed-software inventory

Yuzu collects each endpoint's **installed-software inventory** and syncs it to the
central server's PostgreSQL database on a **daily** cadence, so you can answer
fleet-wide questions like "which devices have package X at version < Y" for asset
management and vulnerability relevance. This is the first source of the agent's
**daily-sync framework** (ADR-0016); more data types will follow on their own
cadences.

## What is collected

- **Machine-wide installed software** (blob contract v3): name, version,
  publisher, install date, plus the package-manager fields below and
  `install_location`. The daily sync calls eleven inventory actions in-process,
  one at a time, and reports each as its own section (see "The per-source
  report (blob v3)" below): `installed_apps` `list_inventory` (Windows: `HKLM`
  plus the agent service account's own `HKCU`; Linux: the `dpkg` and `rpm` databases read in-process, `pacman`/`apk` run as tools;
  macOS: `system_profiler`), `pkg_inventory` `packages` and `managers` (Homebrew;
  Chocolatey and winget on Windows) and `store_packages` (Linux snaps and
  flatpaks; the Windows Appx roster), and
  `windows_optional_features` `list` and `msi_packages` `list_inventory`
  (Windows machine-context MSI products), `runtimes` `python`, `dotnet` and `jvm` (installed
  Python, .NET and Java runtimes), `middleware` `ibm_mq` (IBM MQ
  installations; Linux and Windows) and `hardware` `drivers_inventory` (Windows PnP signed drivers; Linux
  loaded kernel modules). Each action runs on its own bounded worker, 120 seconds for
  `installed_apps`, `windows_optional_features` and `hardware`, 60 for the rest. **A source that
  cannot answer costs only its own section, never the report.** A plugin that is not loaded, or
  that answers "unsupported on this OS", is reported `not_collected` (tokens `not_loaded` and
  `unsupported`). An action that fails (a non-zero exit, `rc=<n>`; truncated output, `truncated`; a
  `constrained` or malformed status row or an `unavailable` answer, the status tokens; a typed result
  completeness of `PARTIAL`, the plugin's provenance token, or none declared at all, `unknown`
  (never read as complete; counted in the heartbeat tag
  `yuzu.sync.installed_software.completeness_unknown_total`, a per-device heartbeat tag which no
  server page, API or fleet gauge returns yet); no feature rows from
  `windows_optional_features`; or no applications at all from `installed_apps`, `no_rows`) is
  reported `constrained` with that token and contributes **no rows**: the server keeps the source's
  last confirmed rows and shows them as unconfirmed until a later `full` section confirms them, so a
  degraded read never deletes anything. This holds for every source, including `runtimes` `python`,
  `dotnet` and `jvm`, `middleware` `ibm_mq` and `pkg_inventory` `managers`, whose constrained answers
  once kept some rows or removed all of them; a clean read that finds nothing (`supported` with zero
  rows) is a `full` section with no rows and does retire the source's stored rows. While a worker of
  any action of a plugin is still running from an earlier day, every source of that plugin is reported
  `timeout` with token `busy` and none is started again; the worker can be one that the daily device
  inventory started, because the per-plugin flag is shared by both sources; when a
  worker cannot be started the token is `rejected`; a source whose rows exceed 20,000, or whose full
  section cannot fit in one report, is `oversize` (`rows=<n>`, `bytes=<n>`) and sends no rows. A
  status-only section is sent when its status or token changes, and again after Sync now, a server
  request for the source, or a restart or reconnect of the agent (the last acknowledged status is held
  in memory only), not every day it persists: a host with sources its OS cannot collect still
  sends the report hash alone on a quiet day. The
  source no longer skips a report, so it no longer publishes the
  `yuzu.sync.installed_software.skip_streak` and `yuzu.sync.installed_software.last_skip` heartbeat
  tags; a failing source is its section's status and token instead. It was the only source that set a
  skip reason, and the agent publishes the skip tags only with one, so no source publishes them on this
  build (the gauge below reads 0). Every row's
  `source` names the
  producing action (`installed_apps.list_inventory`, `pkg_inventory.packages`,
  `pkg_inventory.managers`, `pkg_inventory.store_packages`,
  `windows_optional_features.list`, `msi_packages.list_inventory`,
  `runtimes.python`, `runtimes.dotnet`, `runtimes.jvm`, `middleware.ibm_mq`,
  `hardware.drivers_inventory`); `package_id`
  is empty for these producers except `msi_packages.list_inventory`, where it is
  the MSI product code. The operator-facing `list` action keeps its
  original four columns (`name`, `version`, `publisher`, `install_date`) in
  the same order and appends two trailing columns, `install_location` and
  `bundle_id` (ADR-0028). A response's raw `output` holds many rows joined by
  newlines: split `output` on newlines first, then each row is seven
  escape-aware tokens: split on `|` not preceded by `\`, decode `\|` to `|`;
  every field is escaped the same way (`\`
  folds to `/`, CR/LF to a space, a field over 4 KiB is cut), so a literal `|` in
  a name never shifts a column on an agent running plugin 1.2.0 or later.
  Agents older than 1.2.0 emit five tokens and do not escape `|`, so a row from
  one of them can split into any count: accept a row only when it has exactly 5
  or exactly 7 tokens under the escape-aware split, reject any other count, and
  read the sixth/seventh columns only for agents known to be on plugin >= 1.2.0.
  The dashboard results table renders `installed_apps` rows
  as key/value (`app` plus one remainder cell — a pre-existing server-side limit
  shared by the four original columns), so the new columns are not separately
  sortable or filterable there; read them from the raw `output` on
  `GET /api/v1/responses/{id}` or MCP `query_responses`. A macOS `list` payload
  is about three times larger than before (14 KB to 42 KB for 323 applications);
  `bundle_id` is `-` for rows the bounded bundle-id pass (30 s, at most 5000
  applications, one pass in flight) did not reach; that run leads with a
  `warning|bundle_id_*` row and reports CONSTRAINED -- never silently.
  A degraded acquisition on any OS (Linux pacman/apk and macOS: timeout, kill, spawn failure,
  truncation, or a nonzero exit; Linux dpkg/rpm: an unreadable, locked, damaged
  or over-limit package database; Windows: an unreadable Uninstall root or
  application subkey) now emits a single `error|installed_apps: acquisition
  degraded (...)` row and a nonzero result instead of an empty or partial
  `app|` list; on macOS a `list` may begin with a `warning|bundle_id_*` row --
  key on the first token `app`. See "degraded collections are reported, not
  published" below.
  Automation that only parses `app|` rows and ignores `error|` is
  unaffected; automation that assumed `list` always succeeds needs an
  update. See `docs/user-manual/agent-plugins.md`'s `installed_apps`/
  `msi_packages` entries for the exact per-action wording.
- **The honest-empty contract:** a field the ecosystem does not store is the
  empty string, **never synthesised** (no `-` placeholders, no guessed `0`
  epoch), except `publisher`, which is never empty: see below. Per-ecosystem availability:

  | Field | rpm | deb | apk | pacman | Windows | macOS apps | macOS pkgutil | Homebrew formula | Homebrew cask | Windows feature | Snap | Flatpak | MSI product | Python | IBM MQ | .NET | Java | Chocolatey | winget | Appx package | Device driver |
  |---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
  | `kind` | `package` | `package` | `package` | `package` | `app` | `app` | `pkg` | `pkg` | `app` | `feat` | `app` or `pkg` | `app` or `pkg` | `pkg` | `app` | `app` | `app` | `app` | `pkg` | `app` | `app` | `driver` |
  | `ecosystem` | `rpm` | `deb` | `apk` | `pacman` | `windows` | `macos` | `macos_pkgutil` | `brew` | `brew` | `optional_feature` | `snap` | `flatpak` | `msi` | `python` | `ibm_mq` | `dotnet` | `jvm` | `chocolatey` | `winget` | `appx` | `windows` (WMI) or `kernel_module` (Linux) |
  | `name` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ (receipt id) | ✓ | ✓ | ✓ | ✓ (snap name) | ✓ (ref id) | ✓ (product name) | ✓ (`Python`) | ✓ (`IBM MQ`) | ✓ (`.NET Runtime`, `.NET SDK`, `.NET Framework`) | ✓ (`Java JDK`, `Java JRE`) | ✓ (package id) | ✓ (`winget`) | ✓ (package name) | ✓ (driver or module name) |
  | `version` (upstream, release stripped) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | DISM state | ✓ (`snap.yaml`; empty if unreadable) | — (the branch is a ref, not a version) | ✓ (`VersionString`; empty if the product has none) | ✓ (Windows and macOS: x.y.z; Linux: major.minor only) | ✓ | ✓ (empty if the install records none) | ✓ (empty if the build has no `release` file) | ✓ (nuspec `<version>`; empty if unreadable) | ✓ (App Installer package version) | ✓ (from the package full name) | ✓ (driver version; a Linux module's `version` file, else empty) |
  | `epoch` | ✓ (empty if none) | ✓ (empty if none) | — | ✓ (empty if none) | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
  | `release` | ✓ | ✓ (empty for native pkgs) | ✓ (pkgrel) | ✓ | — | — | — | — | — | — | revision | commit | — | — | — | — | — | — | — | — | — |
  | `arch` | ✓ | ✓ | — | — | — | — | — | — | — | — | — | ✓ | — | — | — | — | — | — | — | ✓ | — |
  | `publisher` | VENDOR, else PACKAGER, else `via:rpm` | Maintainer, else `via:deb` | `via:apk` | `via:pacman` | Publisher, else `via:windows` | signing leaf CN, else `via:macos` | `via:macos_pkgutil` | `via:brew` | `via:brew` | `Microsoft` | `via:snap` | `via:flatpak` | `Publisher`, else `via:msi` | the `PythonCore` registry tag (Windows), else `via:python` (always on Linux and macOS) | `IBM` | `Microsoft` | the build's self-reported `IMPLEMENTOR`, else `via:jvm` | `via:chocolatey` | `via:winget` | `via:appx` | provider, else signer, else `via:windows`; Linux `via:kernel_module` |
  | `install_date` | ✓ | — | — | — | ✓ | — | ✓ (receipt's install time) | ✓ (receipt's install time; formulae only) | — | — | — | — | — | — | — | — | — | — | — | — | ✓ (Windows driver date, real and from 1970 on) |
  | `signature_status` | `signed`/`unsigned` (stored header tags) | — | — | — | — | `signed`/`unsigned`; empty = not read | — | — | — | — | — | — | — | — | — | — | — | — | — | — | `signed`/`unsigned`; empty = unknown |
  | `distro_id` / `distro_version` | ✓ | ✓ | ✓ | ✓ | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |

  **`install_date` is `YYYY-MM-DD` or empty.** Windows converts the Uninstall key's
  `InstallDate` (eight digits). An rpm row, a macOS installer receipt and a Homebrew formula
  row give the UTC date of the recorded install time, so an install near midnight can read a
  day earlier or later than the device's local calendar. A device driver row gives the
  driver date when it is a real date from 1970 on, otherwise empty. Every other row is empty,
  macOS application, dpkg, apk and pacman rows among them. The agent sends a value that is not
  such a date as empty, and the server refuses a section that carries one
  (`bad_install_date`). A macOS application row is empty because
  `system_profiler`'s Last Modified is a modification time, not an install time.

  **`publisher` is never empty.** It is the vendor the source itself declares; when a
  source declares none, it is the label `via:<ecosystem>` (`via:brew`, `via:snap`,
  `via:deb` and so on), which names where the row came from, not who made the software.
  A label is a fixed, lower-case, exact `via:` prefix: Homebrew formulae and casks, Snaps
  and Flatpaks are read without starting a process, so they carry no vendor and always read
  `via:brew`, `via:snap` and `via:flatpak`; Chocolatey packages, the Chocolatey and winget
  presence rows and Appx packages carry none either (`via:chocolatey`, `via:winget`,
  `via:appx`), and of the `pkg_inventory` sources only the Homebrew presence row, `homebrew`,
  carries a constant publisher, `Homebrew`; `pacman` and `apk` have no vendor field in their package
  list; a macOS installer receipt id is an identifier, not a vendor. A row with no
  ecosystem is labelled `via:unknown`, never the bare `via:`. The catalogue treats a
  label as no vendor: it does not count towards the publisher total, never wins as a
  title's representative publisher over a declared one, and does not take part in title
  matching (a title from `via:snap` matches the same title with no publisher). There is
  no `publisher` filter parameter; the catalogue search matches the publisher text
  literally, so searching `via:` lists the titles whose representative publisher is a
  label. The rpm vendor is read from the
  package's `VENDOR` tag; the `PACKAGER` tag, which is usually a person or a build-system
  address, is the fallback when a package has no vendor.

  Notes: rpm `signature_status` reflects the **stored** signature header tags in
  the rpmdb (is a signature recorded), never a live `rpm -K` cryptographic
  verification. `distro_id`/`distro_version` are host-level (`/etc/os-release`
  `ID`/`VERSION_ID`), stamped on every Linux row. deb rows include **held**
  packages (they are installed). Machine-prefix Homebrew
  is collected through `pkg_inventory` with `ecosystem` `brew`: each formula is
  `kind` `pkg`, each cask `kind` `app` (`source` `pkg_inventory.packages`), plus
  one `kind` `app` row named `homebrew` (`publisher` `Homebrew`) with `source`
  `pkg_inventory.managers` that records Homebrew itself is present — one row however many prefixes
  exist (`/opt/homebrew` and `/usr/local` on one Mac collapse to one). The formula and cask rows
  are one per prefix, so a formula under both prefixes is two rows, each with its own
  `install_location`; a formula row's `install_date` is the UTC date of its receipt's install time (a claim the
  installing account wrote). A Homebrew a user installed in their own home (`~/homebrew`,
  `~/.homebrew`) is listed by `pkg_inventory.packages` as a `user`-scope row that the sync never
  collects: the sync is machine-scope. A user row carries the package, its version, the home
  directory's name as its owner and the `~/` prefix only: its install time, tap and requested
  flag are always `-`, because the agent opens no receipt under a user-owned prefix. The owner name
  is command output: whoever can dispatch the action sees it, and every `Response:Read` holder sees
  the stored rows for the response retention window, with no per-user erasure. Only Homebrew,
  Chocolatey and winget are mapped from `managers`: the Linux manager rows (dpkg,
  apt, rpm, dnf, pacman, apk, snap, flatpak) are read but not collected as
  software, and a
  constrained `managers` answer is a status-only section that contributes no rows
  (the server keeps the source's stored rows, shown as unconfirmed).

  Linux snaps and flatpaks are collected through `pkg_inventory`
  `store_packages` (`source` `pkg_inventory.store_packages`), active
  revisions only. A snap is `ecosystem` `snap`, `kind` `app` when its
  `snap.yaml` type is `app` (the default) and `pkg` for any other type (base,
  core, kernel, gadget, snapd), with `version` from `snap.yaml` and `release` the
  snap revision; an active snap whose `snap.yaml` cannot be read is collected
  with an empty version and kind `pkg`. A flatpak is `ecosystem` `flatpak`, `kind` `app` for an application
  and `pkg` for a runtime, with `release` the 64-digit commit and `arch` set;
  `version` is empty because a flatpak branch (`stable`, `51`) is a ref, not a
  version. An inactive revision is not installed software and is not
  collected, and an incomplete listing (for example an unreadable flatpak
  directory) is reported `constrained` and contributes no rows rather than a partial roster.

  **Windows package managers and Store apps** are collected through
  `pkg_inventory` (`source` `pkg_inventory.packages`, `pkg_inventory.managers`
  and `pkg_inventory.store_packages`). Chocolatey packages are `ecosystem`
  `chocolatey`, `kind` `pkg`, one per `C:\ProgramData\chocolatey\lib\<id>`
  directory that holds a loose `<id>.nuspec`, with `version` from the nuspec
  (empty if it cannot be read); the `chocolatey` bootstrap package has no loose
  nuspec and is not listed as a package. Presence of Chocolatey and of winget is
  one `kind` `app` row each (named `chocolatey` / `winget`, `source`
  `pkg_inventory.managers`); winget is present when the App Installer package is
  registered, and its `version` is that package's version, while Chocolatey's own
  version is not read (empty). Store and system apps are `ecosystem` `appx`,
  `kind` `app`, one row per package registered for all users (the `Applications`
  and `InboxApplications` roster keys), with `name` the package name, `version`
  and `arch` taken from the package full name (`neutral` for an
  architecture-neutral package); a package in the `Deprovisioned` list and a
  package installed for one user only are not collected. A host where Chocolatey
  is absent has no Chocolatey rows, which means none was found at the standard
  location, not that none exists elsewhere. Only winget's presence is collected,
  not what winget installed; Scoop, portable apps and the contents of the
  `WindowsApps` folder are not covered. These reads were measured as a non-admin
  virtual service account (the same account class as `NT SERVICE\YuzuAgent`);
  `NT SERVICE\YuzuAgent` itself was not used, so a hardened ACL on the roster keys
  or the Chocolatey `lib` directory on a given host is not excluded. If
  `C:\ProgramData\chocolatey` or its `lib` folder is a junction or symlink, every
  Chocolatey package is listed with an empty version and the status stays supported. A roster key or `lib`
  directory that is denied (`constrained`, reason
  `windows:pkg_inventory:<source>:access_denied`), over the row or byte cap or
  cannot be listed makes that one source `constrained` for the day: its previously
  stored roster is kept and shown as unconfirmed, the other sources are still reported
  and the agent logs a warning.

  **Windows optional features** are collected with `ecosystem`
  `optional_feature` and `kind` `feat`, every feature the host knows, enabled or
  not. For these rows `version` carries the DISM feature state verbatim
  (`enabled`, `disabled`, `pending_enable`, `pending_disable`, `superseded`,
  `partially_installed`, `unknown`) because a feature has no version of its own;
  `publisher` is the constant `Microsoft` (DISM features are Windows components). A host with a disabled feature therefore still lists
  it, so the `/software` catalogue count (grouped by name) counts a host with a
  DISABLED feature as having it — read `version` to tell them apart.

  **MSI products** are collected through `msi_packages` `list_inventory`
  (Windows only; `source` `msi_packages.list_inventory`) with `ecosystem` `msi`,
  `kind` `pkg`, `name`/`version`/`publisher` from Windows Installer's
  `InstalledProductName`/`VersionString`/`Publisher`, and `package_id` the MSI
  product code exactly as the product registers it (no case normalisation).
  Only the machine install context is enumerated: a product installed for one
  user is never listed by this source. A property the product does not have is
  empty, except `publisher`, which becomes `via:msi`; a product with no name (for example one that is advertised but not
  installed) is dropped. A property read that fails for any other reason makes
  the whole roster constrained, so the source is reported `constrained` (its stored rows kept)
  rather than a product silently disappearing. The same product normally also has an `app`/`windows`
  row from `installed_apps`' registry walk, so a Windows host normally carries
  two rows per MSI product. The `msi` row adds the product code (stored as
  `package_id`, which the REST and MCP software routes return on each row)
  and the machine-context guarantee. An `msi` row's `install_location` (wire slot
  13) is empty, no uninstall string is read, sent or stored, and slot 14 is the
  `attributes` field described below. If the
  enumeration itself fails the source is reported `constrained` (see Troubleshooting).

  **Python interpreters** are collected through `runtimes` `python` (all three OSes;
  `source` `runtimes.python`) as one `app` row per interpreter, `name` `Python`,
  `ecosystem` `python`, `version` the interpreter version, `publisher` the `PythonCore`
  registry tag on Windows (`via:python` when it is absent), and always `via:python` on Linux,
  where the install tree names no vendor, and on macOS, where the metadata names only a bundle
  identifier, not a vendor; the other
  package fields are empty. No process is started: each OS answers from install
  metadata. Windows reads the PEP 514 `HKLM\SOFTWARE\Python\PythonCore` keys in both
  registry views (python.org installs; per-user installs and other PEP 514
  publishers are not listed) and reports the full `x.y.z`. macOS reads the
  python.org framework under `/Library/Frameworks/Python.framework/Versions` and
  reports the full `x.y.z` from each version's `Info.plist`. Linux lists
  `python3.<minor>` files in `/usr/bin`, `/usr/local/bin` and `/var/usrlocal/bin` (the
  last exists only on rpm-ostree hosts such as Fedora CoreOS and RHEL Edge, where
  `/usr/local` links to `../var/usrlocal`) and reports **major.minor only** (for
  example `3.11`): the patch level is not stored anywhere without running the
  interpreter, so it is not guessed.
  Homebrew, pyenv, conda, virtual environments and Xcode's Python are not walked. A
  read that cannot be completed (an unreadable or network-mounted root, a cap, an
  access-denied registry key) reports only the `python` source `constrained` (the status-only
  section carries the tokens) and every other source is still sent; the server keeps the stored
  `python` rows and shows them as unconfirmed until a read succeeds again (see Troubleshooting). A
  missing or unreadable version file never does this, the row reports the version it could
  determine.

  **.NET runtimes** are collected through `runtimes` `dotnet` (all three OSes; `source`
  `runtimes.dotnet`) as one `app` row per installed runtime, SDK or Framework version, `ecosystem`
  `dotnet`, `publisher` `Microsoft`, `version` the install's version, and `name` `.NET Runtime`,
  `.NET SDK` or `.NET Framework` (any other shared framework reads `.NET`). No process is started.
  Windows reads the .NET installer registry keys in both registry views (the shared frameworks are
  registered in the 32-bit view) and the .NET Framework release key (no directory is read, so only a registered install is found; a
  zip or `dotnet-install` copy is not); Linux and macOS list the `shared/<framework>/<version>` and `sdk/<version>` directory names
  under the standard machine roots (`/usr/share/dotnet`, `/usr/lib/dotnet`, `/usr/lib64/dotnet`; macOS
  `/usr/local/share/dotnet`). Homebrew, `dotnet-install` and per-user installs are not walked.
  A constrained read (a home or root that could not be fully read) reports the `dotnet` source
  `constrained` and sends none of the rows it did find; the stored `dotnet` rows stay, shown as
  unconfirmed.

  **Java runtimes** are collected through `runtimes` `jvm` (all three OSes; `source`
  `runtimes.jvm`) as one `app` row per JVM home, `ecosystem` `jvm`, `name` `Java JDK`, `Java JRE`
  or `Java` (when the build does not say; on Linux the `release` file's `IMAGE_TYPE` decides and,
  where it has none, the home's `bin/javac` and java entries do), `version` from the home's `release` file (when the home has
  none: empty on Linux, the bundle's `Info.plist` version on macOS, the registry's version key on
  Windows) and `publisher` the file's `IMPLEMENTOR` (on macOS, a bundle with an openable `Contents` and no `release` file
  under `Contents/Home` reports its `Info.plist` `JVMVendor`), else `via:jvm` (the home reports no vendor, or it is a
  Windows home known only by its registry key). The publisher is self-reported by the
  build and is never inferred from the registry key that registered it: a non-Oracle JDK also writes
  the Oracle JavaSoft key. No process is started and `JAVA_HOME` is not consulted. Windows reads the
  JavaSoft, Eclipse Adoptium, Microsoft and Azul Zulu registry keys and then each home's `release` file; Linux
  walks `/usr/lib/jvm`, `/opt/java`, `/usr/lib64/jvm` and `/var/opt/java`; macOS walks
  `/Library/Java/JavaVirtualMachines`. Version managers and Homebrew JDKs are not walked. On Windows
  only a JDK that registered itself under one of those keys is found (a zip or tarball install is not),
  and a home on a removable, optical, remote or otherwise non-fixed drive keeps its row but its
  `release` file is not read (`windows:runtimes:jvm:release_unreadable`); `supported` with no rows
  means none was found at the standard roots, not that none is installed. A
  constrained read reports the `jvm` source `constrained` and sends none of the rows it did find; the
  stored `jvm` rows stay, shown as unconfirmed. The macOS Java leg is verified against fixture
  trees built from the documented bundle layout, not a real JDK install.

  **IBM MQ** is collected through the `middleware` plugin's `ibm_mq` action (Linux and Windows;
  `source` `middleware.ibm_mq`) with `kind` `app`, `ecosystem` `ibm_mq`, `name` `IBM MQ` and `publisher`
  `IBM`, taken from the plugin's product table. On Linux `version` is VRM
  (version.release.modification, for example `9.4.5`) and the fix-pack level is not carried; on
  Windows it is the `VRMF` registry value as the installer wrote it. The install path and edition
  are shown by the `middleware` definition, not carried into installed software. This is a
  metadata-only read with no subprocess: on Linux `mqinst.ini` and the
  swidtag file names, on Windows the `HKLM\SOFTWARE\IBM\WebSphere MQ\Installation` subkeys in
  both registry views (`FilePath` and `VRMF` values). The key and both Windows value names were
  confirmed on one real IBM MQ 9.4.5.0 install, so that leg is declared `supported`; an installation key whose `FilePath` is missing or not text shows as
  `windows:middleware:installation_key:malformed` when none has one, a `FilePath` the registry
  refuses shows as `windows:middleware:installation_key:permission_denied` (one that failed to
  read in any other way as `windows:middleware:installation_key:unreadable`), and a `VRMF` value
  missing on every installation shows as `windows:middleware:vrmf:malformed` with the rows kept at
  version `-`: each is a status token, never a quietly shorter list. A key that is present with no
  subkey is `supported` with no rows. The Linux read is
  readable by an unprivileged account (measured as a throwaway
  unprivileged uid on one IBM MQ 9.4.5.0 Ubuntu-debs install; not measured as the packaged
  `yuzu-agent` account or on another version or distribution; the Windows read is measured on one real 9.4.5.0 install in an elevated administrator session, not as a standard (non-administrator) user, as the service account, on another version, on a 32-bit-only registration or with several installations). If the answer is `constrained`
  (an access or walk fault such as a refused read or a cap; an unusable `mqinst.ini` stanza
  beside a usable one is only logged) the collector reports this source `constrained` with the
  tokens, logs a warning, and carries on with every other source. The stored IBM MQ rows are
  kept (shown as unconfirmed) until a later read confirms them; a `constrained` section is the
  signal the server holds, and it cannot by itself tell a device with no IBM MQ from one whose
  read keeps failing: run the `ibm_mq` action on the device and read its status row. macOS
  answers `unsupported` (planned) and is reported `not_collected`.

  **macOS `app` rows** carry `publisher` and `signature_status` read natively
  through CoreFoundation + Security.framework (`CFBundleCreate`,
  `SecStaticCodeCreateWithPath`, `SecCodeCopySigningInformation`) — no
  `codesign` subprocess, and no deep `SecStaticCodeCheckValidity` verify. Like
  rpm's, the field records that a signature is **present**, not that it is
  valid. `signed` means signing metadata was found; it does **not** mean the
  signature verifies. An ad-hoc or self-signed bundle reads `signed`, and so
  does a bundle whose signature has since been **broken** — deleting a bundle's
  `_CodeSignature` directory or modifying its executable leaves the recorded
  identifier and certificates in place, so such a bundle still reads `signed`
  and still reports the original vendor's Common Name as `publisher`. Treat
  `publisher` as unverified attribution, never proof of origin, and do **not**
  use `signature_status` as tamper detection or as a Gatekeeper/notarization
  result. (Deep verification — `SecStaticCodeCheckValidity` — is not performed;
  adding it would turn this into a validity verdict and need a third state, an
  open contract decision.) `publisher` is `via:macos` for ad-hoc-signed and unsigned
  apps. Enrichment covers up to 5000 located apps per collection; that guard is
  a runaway bound rather than a routine limit, and reaching it makes the agent
  report the collection degraded (see below) instead of publishing rows whose
  signature fields silently went blank.

  **macOS `pkg` rows** are `pkgutil` receipts — system installer packages
  (Command Line Tools, XProtect payloads, vendor `.pkg` installs) that never
  appear in `system_profiler`'s GUI-app enumeration. `name` is the receipt's
  reverse-domain identifier (`com.apple.pkg.CLTools_Executables`), not a
  display name. `install_date` is the UTC date of the receipt's install time. Bounded at 5000 receipts per collection,
  again a runaway guard rather than a routine limit.

  **On every OS, degraded collections are reported, not published.** If
  any acquisition step does not complete on its own terms — a timeout, a spawn
  failure, a killed child, a capture truncation, a nonzero exit from a
  top-level enumerator, exhaustion of the 120-second whole-collection budget
  mid-enrichment or mid-receipt-walk, either runaway guard above, or (macOS
  only) `system_profiler` or `pkgutil` running successfully and reporting
  nothing at all — the agent reports the whole collection as degraded (return code 1,
  result `CONSTRAINED`/`PARTIAL`, no rows) and the daily sync reports the
  `installed_apps` source `constrained` with a status-only section. The server's previous
  rows for it are retained. This is
  deliberate: an incomplete snapshot is indistinguishable from a complete one
  once it reaches the server, so the omissions would be read as uninstalls. A
  stale inventory is recoverable; a confidently wrong one is not. Degraded
  cycles are logged as warnings, and a host that degrades every day will stop
  updating this source — treat repeated warnings as actionable. A clean pass declares
  result `OK`/`FULL` on every OS, the signal the sync reads before it publishes rows. On Windows the
  degraded conditions are the registry ones described below.

  The "ran but reported nothing" trigger is macOS-only by design: every Mac has
  GUI applications and installer receipts, so zero means the tool failed. On
  Linux an empty result is often honest — a host may legitimately have `rpm`
  installed and no rpm packages — so that check is not applied there.

  **Linux dpkg and rpm rows come from an in-process database read.** This plugin
  no longer runs `dpkg-query` or `rpm` (other plugins still run their own tools):
  it reads the dpkg status file (and the `/var/lib/dpkg/status.d/` directory
  minimal images use) and the rpm database (sqlite, ndb or Berkeley DB, whichever
  the host uses) itself, read-only and without following a symlink at the file,
  within 20 seconds, 50,000 packages (for dpkg, stanzas) and fixed byte limits
  (32 MiB of dpkg text in total, 32 MiB per rpm header, 1 GiB of rpm headers and
  8 MiB of retained text across them). The rows, and therefore the section hash,
  are byte-for-byte what the tools produced on every host measured, so a fleet
  upgrade resends nothing, with one exception: a host that carries a tab, pipe or
  newline inside a maintainer or vendor sends those rows once more, with the full
  value the tools used to truncate. What else is different from the tools:

  - **`status.d`.** A host whose packages live only there (minimal images with no
    shell) now reports them, as new install rows; and a host with a healthy status
    file and one `status.d` control file that does not hold exactly one stanza, and that one in the installed state (a `not-installed` stanza beside it is ignored; unparseable, zero-byte and comment-only files are refused, and so is a second stanza of any other kind, or a single one in another state such as config-files or half-installed) is degraded
    (`dpkg_status_d:corrupt`, no rows, the server keeps its stored ones) where
    `dpkg-query` ignored the directory. The token does not name the file: list
    `/var/lib/dpkg/status.d` and look for a zero-byte, comment-only or hand-edited
    one, one holding two stanzas, one whose `Status` is not installed, or two files that name the same package. Restore it (reinstall the package
    that owns it) rather than delete it: a deleted control file drops its package
    from the roster, which is then read as complete. A name with a leading dot is
    skipped, which costs the same as deleting it.
  - **Which manager is read.** It is chosen by its database file, not its binary.
    A dpkg status with no installed package (empty, or only config-files and
    half-installed stanzas) falls through to rpm, and an rpm database that holds no
    package falls through to `pacman` (and, for `list_inventory`, the daily sync,
    `apk`); a host with such an empty database and no other manager reports an
    empty collection, not a degraded one.
  - **dpkg `Status`.** A `Status` is accepted only as dpkg writes it (dpkg's own
    words, lowercase, one space between them). A status file hand-edited to mixed
    case or repeated blanks, which `dpkg-query` read, is `dpkg_status:corrupt` (no
    rows, the server keeps its stored ones) until dpkg next rewrites it.
  - **Symlinks.** A symlinked status file, `status.d` directory or rpm database
    file is refused (`symlink_refused`) where the tools followed the link. A
    symlinked rpm directory is skipped, never followed; when a database file sits
    behind such a link in a directory this reader did not read, the read is
    `rpmdb:symlink_refused` rather than an empty list, and so is a populated
    directory read after such a link that hides a different database (a link on
    a later candidate is not examined). The current Fedora, RHEL and SUSE layout,
    where `/var/lib/rpm` links to the directory that is read, is unaffected. A
    regular file where an rpm database directory belongs is `rpmdb:not_regular`.
  - **A writer is running.** On a host that keeps an ndb or Berkeley DB rpm
    database, a running rpm transaction answers `locked` (the reader asks whether
    rpm's transaction lock is held and never takes it); and on any host with a
    pending update journal (a file named with digits only in
    `/var/lib/dpkg/updates`, left by a dpkg run in progress or an interrupted one),
    including an rpm host that carries a stale dpkg tree, the read answers
    `dpkg_updates:locked`, where `dpkg-query` printed the merged view. Both
    keep the server's stored rows. The rpm one clears when the transaction ends;
    the dpkg one when dpkg next completes a run, and after an interrupted run
    `dpkg --configure -a` (when no dpkg run is in progress) completes the journal
    and clears it; on an rpm host there is no dpkg to run, so the leftover record
    is removed by hand. An rpm lock file moved out of the database directory is not
    seen.
  - **Unprivileged read.** An rpm sqlite database without its WAL sidecars is
    readable by an unprivileged account (measured on one AlmaLinux 9 image, where
    `rpm -qa` failed as `nobody`); other accounts and images were not measured.

  When the read fails, the collection is degraded exactly as above, with no rows and
  a named reason in the agent log, the `list`/`query` error row and the result's
  provenance (`installed_apps:<source>:<cause>`, source one of `dpkg_status`,
  `dpkg_status_d`, `dpkg_updates`, `rpm_sqlite`, `rpm_ndb`, `rpm_bdb`, `rpmdb` or
  `pkgdb`): `locked` (a writer holds the database: sqlite write-locked past its
  timeout, an rpm transaction running on ndb or Berkeley DB, or a pending dpkg
  update journal), `changed_during_read` (a transaction rewrote the rpm database
  during the read), `corrupt` or `truncated` (a damaged database or record: one
  bad rpm header fails the whole read rather than publishing a shorter list),
  `unsupported_format` (a database layout the reader does not decode, for example
  an LMDB rpm database or a Berkeley DB hash version other than 9),
  `oversized`, `row_cap`, `byte_cap`, `timeout` and `busy` (a limit was reached),
  `symlink_refused` and `not_regular` (the database, its directory or its
  `.rpm.lock` is a link, or not a regular file or directory), and `unreadable` (a permission or I/O error).
  The read of one package's file lists (`files`' `package_files` action,
  which writes the token as its `search` row's reason, with no
  `installed_apps:` prefix) uses the same sources and causes, and two more
  cases. It also reads each dpkg package's list file under
  `/var/lib/dpkg/info`, source `dpkg_list`: `unreadable` (a missing list
  included), `symlink_refused`, `not_regular`, `corrupt`, `oversized`,
  `unsupported_format` (an info layout it does not know, or one being
  upgraded), `row_cap` (more files than the bound), `byte_cap` and `timeout`.
  And it compares the dpkg roster before and after those reads, so a dpkg run
  during them answers `dpkg_updates:locked`,
  `dpkg_status:changed_during_read` or
  `dpkg_status_d:changed_during_read`, with no file list. The daily sync's own
  constrained token does not carry the reason yet; read it from the agent log
  (where that is, `--log-file` or the console and your service manager, is under
  "Where the lines go" in the Guardian `T_*` log-lines entry of
  [server-admin.md](server-admin.md)). A degraded Linux host keeps its last-known
  rows, shown as unconfirmed, until the database is readable again.

  **Windows degrades the same way (#4711).** The registry walk is native, so the
  subprocess cases above do not apply, but an Uninstall root that cannot be
  opened or enumerated to the end, or an application subkey whose open fails
  (access denied above all), marks the collection degraded: `list_inventory`
  emits no rows and returns rc 1 (the daily sync reports the source `constrained`; see the
  troubleshooting entry), and `list`/`query` return one
  `error|installed_apps: acquisition degraded (...)` row with rc 1 instead of a
  partial list; `list_per_user` keeps the rows it read and appends
  `warning|hive_read_failed`. A missing HKCU Uninstall key is normal, and a failed read of the
  agent identity's own HKCU never degrades the machine inventory: `list_inventory` does read that
  hive, so entries from it may be missing from a section sent as complete until the next clean
  read restores them; a missing WoW6432Node Uninstall key is normal only on a 32-bit OS and
  degrades the collection on a 64-bit one, so a 64-bit host that has no WOW6432Node Uninstall
  key at all (a stripped or WoW64-less image) reports `installed_apps` constrained on every
  cycle. A value-level failure (a non-REG_SZ or over-64 KiB
  DisplayName) is not distinguished from an absent value (plugin README caveat
  1).
- **rpm fields:** `publisher` is the rpm **VENDOR** tag, else the **PACKAGER**
  tag (a person or a build-system address), else `via:rpm`; `version` is the
  upstream version only and the release is its own `release` column.
- **No end-user profiles / personal data in the daily sync.** We do **not** use
  the plugin's per-user enumeration (`list_per_user`), so no logged-in-user
  profiles and no usernames are collected by the sync — no end-user PII. The
  operator `list` action is different: its `install_location` can name an
  account's home directory (`/Users/<account>/...` on macOS,
  `C:/Users/<name>/...` on Windows) and is stored as an ordinary Response (90-day
  default retention, no per-subject erasure), outside this sync and outside
  `--inventory-disable`. The same holds for `list_inventory` dispatched directly
  as a command (it has no instruction definition, but the catalogue admits it at
  `Inventory:Read`): its fourteenth token is the raw location, minimised only by
  the daily-sync writer, and the Response store keeps it as sent. The sync blob also has two
  trailing slots, 13 and 14: `install_location` and the `attributes` field (slot 14 was
  reserved for an uninstall string until 2026-11-21 and never carried one). In the v2 blob the server stores neither,
  and an agent that fills them gets a full-resend request every cycle. The sectioned v3 blob
  stores both (see "Install type, scope and location, and the sectioned report" below, where
  the `attributes` bullet lives). This build's agent sends `install_location` (the Windows
  `InstallLocation`, the macOS `.app` path, a Homebrew machine prefix) and, in slot 14, only a
  validated attribute field, never an uninstall string; since a path under a
  user's profile names an account, the location is an allowlist: the agent canonicalises the
  value (quotes, padding, doubled separators, `.` and `..` segments, the `\\?\` prefix and the
  macOS `/System/Volumes/Data` spelling) and keeps it, in one spelling (case is kept), only when it sits under a
  known machine root (Windows `Program Files`, `Program Files (x86)`, `ProgramData` and `Windows`
  on any drive; macOS `/Applications`, `/Library`, `/System/Applications`, `/Developer`; `/opt` and
  `/usr`; Linux `/snap`, `/var/lib/flatpak`, `/nix`, `/app`). A location outside those roots, and
  any spelling the agent cannot resolve (a UNC path, an unexpanded `%ProgramFiles%`, an 8.3 name,
  a drive-relative or NT-namespace path), is blanked before it is hashed or sent; the row's name,
  version, publisher and hash are still reported. So the stored value and the change
  history name paths under a machine-scope root only (ADR-0016 §8, #5186); the rule is lexical,
  so a kept path is not checked below its root, nor for links or junctions, and is accepted as
  machine-scope whatever it names. (The only `HKCU`
  read is the agent's own service-account hive, which is benign: the agent runs outside any
  interactive login session, so `HKCU` is that service account's profile. Note
  the account is **LocalSystem** today, not the intended `NT SERVICE\YuzuAgent`
  — a tracked deviation, #1442. The conclusion is unaffected; LocalSystem's
  profile is no more an end user's than the virtual account's would be.) It carries **lower behavioral
  sensitivity** than the process/performance tiers (no run-time, no resource
  attribution). **Note for works-council jurisdictions:** the data is still
  device-attributable, and on personally-assigned devices installed-software
  enumeration may be co-determination-relevant under national law (e.g. BetrVG
  §87(1)(6)) — co-determination is triggered by the *capability to monitor*, not
  by username presence. Use the opt-out below where an agreement requires it.
- **Disabling it.** Pass **`--inventory-disable`** (or set
  `YUZU_AGENT_INVENTORY_DISABLE`) on the agent to collect and push **no**
  installed-software inventory. Deploy-time opt-out; not a server-side runtime
  toggle. It does not gate the operator `list`/`query`/`list_per_user` actions.

### Java components (`components`)

The `components` plugin's `java` action (instruction `crossplatform.components.java`) lists
software that no package manager owns: Java archives (`.jar`, `.war`, `.ear`) found in application
trees, and the libraries nested one level inside them (`BOOT-INF/lib/`, `WEB-INF/lib/` or `lib/`).
It reads the archive files themselves in-process; no process is started and no nested archive is
unpacked (the archive's directory and, when needed, two small entries are read).

- **Where.** Linux, macOS and Windows, in machine-wide locations only, walked in this order. Linux:
  `/usr/lib/jvm`, `/usr/share/java`, `/usr/share/maven`, `/usr/local/lib`, `/usr/local/share` and
  `/opt`. macOS: `/Library/Java`, `/usr/local`, `/opt/homebrew` and `/Applications`. Windows: the
  `Program Files` directory, then `Program Files (x86)`, named by the shell's known-folder lookup
  (never an environment variable), on fixed local drives only; the `WindowsApps` directory directly
  under each is not entered, and no reparse point (a junction, a symbolic link, a mount point) is ever
  followed. The Windows leg is declared `supported` in the capability matrix on the measured scope: one
  host, Windows 11 build 26200, an elevated administrator session; it answers `constrained` when a directory is refused or a bound is reached. The root list holds no per-user location, so
  an archive under a home directory is not looked for (a property of the list: an archive found under
  a root is read wherever it sits). Python distributions and Node packages are listed by the
  `python` and `node` actions, described below; neither has a Windows leg yet and each answers one
  `unsupported` status row (`windows:planned`).
- **What a row holds.** Kind (`java`), name, version, where the version came from (`filename`,
  `pom`, `manifest`, or `unreadable` when no source gives one), path (a nested library is
  `<archive path>!<entry>`), size, modification time and the application folder it sits under.
- **How the version is read.** From the file name: a pre-release or build qualifier stays in it
  (`my-app-1.0.0-rc1.jar` reads `1.0.0-rc1`, `spring-core-6.0.0-M1.jar` reads `6.0.0-M1`), while
  other trailing words are classifiers (`netty-...-4.1.77.Final-linux-x86_64.jar` reads
  `4.1.77.Final`; `guava-31.1-jre.jar` reads `31.1` from the name alone). When the name gave no
  version, or is ambiguous (a word follows the version that is not one of the qualifiers above, such
  as a classifier, or the name holds more than one version-like part), the scan asks the archive:
  its `pom.properties`, then its manifest. An
  archive value replaces the name's split only when the file name carries it (`guava-31.1-jre.jar`
  with a pom version `31.1-jre` reads `31.1-jre`, source `pom`). A `pom` version is read from the
  archive's only `pom.properties` or, when it holds several, the one named for the archive. An
  archive with no pom of its own that bundles exactly one dependency's reads that dependency's
  version, when its file name has no version (`app.jar`, `ROOT.war`); a name that carries a version
  keeps it (`myapp-2.0.jar` is not affected) unless the archive's value sits in the name.
  A nested row, and an archive with no pom or manifest, take the file name's word.
- **Bounds.** One call is one slice. It walks depth first with the shared ordered walker, so the
  same tree always gives the same order, and it stops at 2,000,000 directory entries or 43 seconds
  of walking in a 45 second slice. It reads at most 32 directory levels, 50,000 names a page of a
  directory listing, 3,000 rows per application folder under each root, 20,000 rows and 8 MiB of
  row text in all, and at most a 16 MiB archive directory and 64 KiB per version entry.
- **Carrying on and narrowing.** A slice that stops at its time or entry bound ends at its position:
  the status row reads `constrained` with `slice_end` and a `cursor|<token>` row follows. Send that
  token back as the `cursor` parameter and the next call continues from the same place (a token
  is bound to the call that issued it and to this agent process, and a refused one answers
  `bad_cursor` before any directory is listed or file opened). The optional `root` parameter names one directory to walk
  in place of the standard roots; a refused root answers one cause (`root_invalid`, `root_refused`,
  `root_link`, `root_not_found`, `root_not_directory` or `root_unreadable`) with no rows. A `root` reaches
  any directory the agent can read, per-user install locations included, and the answer discloses what
  it names: a `gap` row names a directory that could not be read, and the refusal causes show whether
  a path exists, is a directory and is readable. One walk
  runs on a device at a time (`walk_in_progress`), and a busy device answers `device_busy`. A slice
  the device's load ends after it began keeps its rows and answers `device_busy` beside them, with a
  `cursor|<token>` row to send back. The
  places the walk could not read are listed as `gap|<path>|<cause>` rows, followed by a
  `coverage|<complete|partial>|...` row. The plugin README ("The walk", "The operator root",
  "Slices and the cursor") gives the rows and tokens in full.
- **When the list may be incomplete.** The status row reads `constrained` when any bound was
  reached (`slice_end`, `device_busy`, `budget_time`, `section_rows`, `anchor_rows`, `depth`,
  `budget_row_bytes`), a directory could not be listed (`dir_unreadable`), was cut at its cap
  (`dir_truncated`), was too large for the walk's memory bound (`memory_cap`), was replaced while it
  was read (`dir_changed`) or lies on another device than an operator root (`other_device`), an archive could
  not be enumerated or changed while it was read (`archive_unenumerated`, `archive_changed`), or the
  mount table could not be read so nothing was walked (`mount_table_unreadable`; on Windows, where
  there is no mount table, a Program Files location could not be named or is not a walkable
  directory, or a drive's type could not be told). Each token is
  prefixed `<os>:components:`. The rows already read are still returned, but when time
  runs out archives not yet read give no rows, and a walk that used the whole budget returns none.
  Only `supported` means the scan finished: no bound was reached and every directory and archive
  it opened was read in full.
- **Reading `slice_end`.** The 2,000,000-entry budget and the 43 seconds are shared by every root
  in one slice, which is why the roots are walked cheapest first. A host whose early roots use the
  slice (a Mac with many large applications under `/Applications`, which is walked last on macOS)
  answers `constrained` with `slice_end` and a `cursor` row, and the later roots wait for the next
  call. Read a list without its last slice as the part of the host reached, not as everything.
  `budget_time` is a pass that was given up (a slice that moved nothing, a directory replaced on
  every slice, or a position too long for a token); start it again later.
- **Reported without blocking the answer.** On a `supported` answer, a root dropped because it is a
  link (`root_link_skipped`), a link met inside a tree (`link_skipped`: the scan follows no link, so
  the link is neither entered nor listed), a root or directory on a network mount that was passed
  over (`network_fs_skipped`; on Windows, a root on a UNC path or on a drive that is not a fixed local
  disk), a package-owned tree that was not entered (`package_tree_skipped`: `WindowsApps` on Windows)
  and a row with no readable version (`version_unreadable`) ride the status row as information. On
  Windows a file the OS stores behind a reparse point (a cloud placeholder, a file compressed with the
  Windows Overlay Filter) is counted in `link_skipped` and not read. A `constrained` answer names its one cause only. A missing root is
  skipped silently on Linux and macOS. On Windows the answer is `constrained`: `mount_table_unreadable`
  when the Program Files directories cannot be named, `dir_unreadable` when a named root cannot be listed.
- **What to do about a token.** Terminal (a repeat gives the same answer):
  `section_rows`, `anchor_rows`, `depth`, `dir_truncated`, and `archive_unenumerated` for that
  archive. Continue: `slice_end`, or `device_busy` when a `cursor` row comes with it (send the `cursor` row back). Retryable: `budget_time` (run again
  off-peak), `archive_changed`, `dir_changed`, `mount_table_unreadable`, `dir_unreadable` (after
  checking what the agent account may read), `walk_in_progress`, `device_busy` and `internal_error`
  (retry once, then report). Fix the call: `bad_cursor` (start without a cursor) and the `root_*`
  causes. Narrow the call: `memory_cap`, `budget_row_bytes` (name a smaller `root`), `other_device`.
  The informational tokens need no action.
- **Who can run it, and what it costs.** The roles that may run instructions on a device
  (`endpoint-admin`, `endpoint-operator`) with the `Inventory` read grant; the result is an
  ordinary instruction result, read over the responses API like any other. A scan is a live read
  made when the instruction runs, and one slice can take up to 45 seconds and 2,000,000 directory
  entries on one device. It cannot be cancelled once started: the budget is checked between directories and
  between archives, so one blocked read is not interrupted. On the packaged Linux unit the agent
  holds `CAP_DAC_READ_SEARCH`, so permission-restricted directories are readable there and
  `dir_unreadable` is rare.
- **Switching it off.** The kill switch (`PUT /api/v1/plugin-config/components/kill-switch?action=java`)
  turns the action off, and with it Java archives in the daily
  collection. The plugin-wide switch, or a switch on the `sweep` action, stops the whole daily
  component collection on every device; see "How to opt out" in
  [The Daily Sync](daily-sync.md#how-to-opt-out).
- **What the rows reveal.** Names, versions, paths and application folder names as they appear on
  disk, which is a detailed software inventory for the device; the names of nested libraries can
  reveal a customer's internal dependency names.
- **When it runs.** On demand, as an instruction, and with the daily sync: the rows are sent with
  the daily software sync, one walk for all kinds, and appear in the software inventory views
  (`GET /api/v1/inventory/software/components`). See [The Daily Sync](daily-sync.md#components-in-the-daily-sync).
- **When the walk stops at a limit.** The daily collection holds its bounds per collection, for all
  kinds together: the sync collects over at most 8 slices and 6 minutes, each slice of at most 45
  seconds and 2,000,000 directory entries. When a pass stops before it reached everything, the rows it did not reach this time are **removed** from that device's list (all of a
  kind's rows when it reached none), and they return when a later walk reaches them. One shared
  budget for all kinds makes this more frequent on large hosts. The device reads `unconfirmed`,
  never `current`, and is listed by the coverage filter of the hosts route; absence from a
  component search is not proof for it.

### Native libraries (`components`, `native`)

The `components` plugin's `native` action (instruction `crossplatform.components.native`)
lists the versioned shared libraries shipped inside applications: ELF `.so` files on Linux,
Mach-O `.dylib` files on macOS and PE `.dll` files on Windows. It reads each library's header in-process;
no process is started.
**It is on by default**, on demand and in the daily collection, and an operator can switch it off
(below).

- **Switching it off.** `PUT /api/v1/plugin-config/components/kill-switch?action=native`
  with `enabled` false in the body refuses the action and stops native libraries in the daily
  collection: the kind is not walked and its rows leave each device's list at its next report. The
  row is separate from `java`, which stays on. No `components.native` row exists unless an
  operator sets one, and a switch an operator set is kept (see [Upgrading](upgrading.md)).
- **Where.** Linux: `/opt` and `/usr/local/lib`. macOS: `/Applications`, `/usr/local` and
  `/opt/homebrew`. Windows: `Program Files` and `Program Files (x86)` on fixed local drives, the same
  roots as `java` (declared `supported` on the measured scope, one host, Windows 11 build 26200, an elevated administrator session; it answers `constrained` at the 5,000-row cap or when a directory is refused). The
  package manager's own trees are not read: on Linux `/usr/lib` and the other system library
  directories are not roots, on macOS the Homebrew Cellar trees (`/usr/local/Cellar`,
  `/opt/homebrew/Cellar`) are not entered, and on Windows `WindowsApps` under each root is not
  entered. Extension-less macOS framework binaries are not listed.
- **What a row holds.** Kind (`native`), name (the SONAME on Linux or the install name on macOS,
  without its suffix and version; on Windows the file name without `.dll`), version, where the
  version came from (`filename`, `elf`, `macho`, `pe` or `unreadable`), path, size, modification
  time and the application folder it sits under.
- **How the version is read.** On Linux, from the file name's `.so.<version>` suffix
  (`libssl.so.3.0.13` reads `3.0.13`), else from the SONAME's suffix. On macOS, from the library's
  Mach-O `current_version` when it is not `0.0.0`, else from the file name's version
  (`libfoo.1.2.dylib` reads `1.2`). On Windows, from the fixed file version of the PE's version
  resource (source `pe`; `.dll` and `.DLL` are both read, `.dll.mui` is not; a file whose PE
  header is read and does not set `IMAGE_FILE_DLL` is not listed, some .NET application entry
  assemblies such as `pwsh.dll` included); a DLL with no version
  resource, or one whose fixed version is `0.0.0.0`, is listed with `version_source` `unreadable`. A
  library whose header cannot be read inside the fixed
  bounds, or that names no version, is still listed from its file name with `version_source`
  `unreadable`; that is a gap in one row and does not make the scan incomplete. A file whose name
  looks like a library but whose header says it is not one is not listed, even when the rest of it
  is damaged.
- **Bounds.** The slice bounds of `java` (2,000,000 directory entries, 43 seconds of walking in a
  45 second slice, 8 MiB of row text, 32 levels, 50,000 names a page, 3,000 rows per application
  folder) with 5,000 rows in all. `native` takes the same `root` and `cursor` parameters. A file that matches by name
  counts toward those row caps even when it gives no row. Per library, at most 128
  ELF program headers, 4,096 dynamic entries, a 255-byte name, 16 fat slices and 1,024 load
  commands in 512 KiB, and for a PE 96 sections, 4,096 resource directory entries, 256 KiB of
  version data and 512 version nodes; a count past one of those makes that library `unreadable`,
  never a partial answer. A universal Mach-O file is read through its first slice that has no error and is a
  dynamic library.
- **When the list may be incomplete.** The status row reads `constrained` for the same causes as
  `java` (`slice_end`, `device_busy`, `budget_time`, `section_rows`, `anchor_rows`, `depth`, `dir_unreadable`,
  `dir_truncated`, `memory_cap`, `dir_changed`, `other_device`, `mount_table_unreadable`), and `archive_changed` when a library changed or
  vanished while it was read. On a `supported` answer, the package-owned trees the scan did not
  enter (the Homebrew Cellar trees on macOS, `WindowsApps` on Windows) are named by the informational
  token `package_tree_skipped`, beside the `java` tokens.
  A Mac with very large application bundles can use a whole slice in `/Applications`, so
  read a `slice_end` or `device_busy` answer as the part of the host reached and send its `cursor` row back.
- **What it costs, and who can run it.** The same roles and `Inventory` read grant as `java`; a live
  read of up to 45 seconds a slice on one device that cannot be cancelled once started. `native` publishes
  no heartbeat cost counters.
- **When it runs.** On demand, as an instruction, and with the daily sync (one walk for all
  kinds, see [The Daily Sync](daily-sync.md#components-in-the-daily-sync)). A native walk that
  stops at a limit removes the rows it did not reach, as described for Java above.

### Python distributions and Node packages (`components`, `python` and `node`)

The `components` plugin's `python` action (instruction `crossplatform.components.python`)
lists installed Python distributions, and its `node` action (instruction
`crossplatform.components.node`) lists installed Node packages. Both read each package's metadata
file in-process; no process is started, no `python` or `node` is run and no script is run. Unlike
`native`, **both are switched on from the start**: there is no kill-switch row to lift.

- **Switching it off.** Either action can be turned off with the kill switch:
  `PUT /api/v1/plugin-config/components/kill-switch?action=python` (or `?action=node`)
  with the JSON body `{"enabled": false}` and an optional `reason`. The row is separate for each
  action and from `java` and `native`.
- **Where.** Linux and macOS only, in machine-wide locations only, walked in this order. `python`
  on Linux: each `python3` or `python3.<digits>` directory in `/usr/local/lib`, then `/opt`; on
  macOS: `/Library/Frameworks/Python.framework/Versions`, then each `python3.<digits>` directory in
  `/opt/homebrew/lib` and `/usr/local/lib`. `/usr/lib` is not a root on Linux: the package manager
  owns the interpreters under it and their distributions are already package rows. `node` on Linux:
  `/usr/lib/node_modules`, `/usr/local/lib/node_modules` and `/opt`; on macOS:
  `/opt/homebrew/lib/node_modules`, `/usr/local/lib/node_modules` and `/Applications`. Per-user
  installs (home directories, `~/.local`, `~/.nvm`), custom prefixes and packages packed into an
  Electron `asar` archive are not looked for. Windows is not read yet (planned, #8440): each action answers one
  `unsupported` status row (`windows:planned`).
- **What a row holds.** Kind (`python` or `node`), name, version, where the version came from
  (`version_source`), path of the metadata file, size, modification time and the application folder
  it sits under. For `python` the value is `metadata`, `filename` or `unreadable`; for `node` it is
  `package_json` or `unreadable`.
- **How the version is read.** For `python`, from the first 16 KiB of a `METADATA` file (in a
  `.dist-info` directory), a `PKG-INFO` file (in an `.egg-info` directory) or a single-file
  `.egg-info`. A row with `version_source` `filename` means the metadata file could not be read or
  parsed and the version came from the directory name; such a row is not counted by the
  informational `version_unreadable` token. For `node`, from the first 64 KiB of the `package.json`
  of a package directly under `node_modules` (or `node_modules/@scope`); a file larger than that, or
  one that is not a JSON object or nests too deeply, is still listed from its directory name with
  `version_source` `unreadable`. An unreadable metadata file is a gap in one row and does not make
  the scan incomplete.
- **Bounds.** The slice bounds of `java` (2,000,000 directory entries, 43 seconds of walking in a
  45 second slice, 8 MiB of row text, 3,000 rows per application folder) with 20,000 rows in all;
  both take the same `root` and `cursor` parameters. `python` walks to a depth of 8; `node` nests at most 8 levels of
  `node_modules`. Inside `site-packages` and `dist-packages` only the `.dist-info` and `.egg-info`
  directories are listed, and for `node` nothing below a package other than its own `node_modules`
  is listed, so an installed package's source tree is never walked; that is by design, not a gap,
  and the count of directories passed over is logged by the plugin at info level, not put on the
  status row.
- **When the list may be incomplete.** The status row reads `constrained` and names one cause: a
  bound that was reached (`slice_end`, `device_busy`, `budget_time`, `section_rows`, `anchor_rows`, `depth`,
  `budget_row_bytes`, `dir_truncated`, `memory_cap`), a directory or the mount table that could not
  be read (`dir_unreadable`, `dir_changed`, `other_device`, `mount_table_unreadable`), `archive_changed` when a metadata file's size or modification time
  changed while it was read, or `internal_error`. `supported` with no rows means none was found at
  those roots, not that none is installed.
- **What it costs, and who can run it.** The same roles and `Inventory` read grant as `java`; a live
  read of up to 45 seconds a slice on one device that cannot be cancelled once started. `python` and `node`
  publish no heartbeat cost counters.
- **When it runs.** On demand, as an instruction, and with the daily sync (one walk for all kinds,
  see [The Daily Sync](daily-sync.md#components-in-the-daily-sync)); the rows appear in the
  software inventory views. On Windows neither kind is collected yet: such a device's section
  carries `python=na,node=na` and is listed by the coverage filter for those kinds. A walk that
  stops at a limit removes the rows it did not reach, as described for Java above.

### Install type, scope and location, and the sectioned report

Each stored software row carries five more attributes. They are read-side facts today: the
fleet query, catalogue and device pages do not return them yet, so they are visible only in the
database.

- **`install_type`** says how the software got onto the machine. The server derives it from the
  producing collector (the row's `source`), and from the ecosystem when a row has no source:
  `installer` (`installed_apps.list_inventory`, except that its Linux packages, whose ecosystem is
  `deb`, `rpm`, `apk` or `pacman`, read `package_manager`, as they do from an agent that sends no
  source), `msi` (`msi_packages.list_inventory`),
  `package_manager` (`pkg_inventory.packages` and `pkg_inventory.managers`, which is the
  Homebrew presence row), `store` (`pkg_inventory.store_packages`), `optional_feature`
  (`windows_optional_features.list`), `runtime` (`runtimes.python`) and `middleware`
  (`middleware.ibm_mq`), and `driver` (`hardware.drivers_inventory`). `component` is reserved. A row whose source and ecosystem are both
  unrecognised reads an empty `install_type`.
- **`install_scope`** is `machine` or `user`. The sync collects machine scope only, so every row
  reads `machine`.
- **`install_location`** is the folder the software was installed into, when the collector reports
  one. It is stored only from the v3 blob (the v2 blob's slot is ignored), so a device that has not
  yet sent a v3 report has none. The agent fills it for Windows applications (the registry's
  `InstallLocation`), macOS applications (the `.app` path) and Homebrew formulae and casks (the
  machine prefix, `/opt/homebrew` or `/usr/local`); Linux packages, MSI products, store
  packages and the other sources have no single install folder, so it is empty for them. Only a
  folder under a known machine root is sent (the allowlist above); a location outside those roots
  is blanked, and the row is still reported with its name, version and publisher.
- **`purl`** is the row's Package URL (for example
  `pkg:deb/debian/curl@7.88.1-10?arch=amd64&distro=debian-12`), composed by the server from the
  row's name, version, release, epoch, architecture and distribution. Linux package rows
  (`deb`, `rpm`, `apk`, `pacman`, which the Package-URL specification calls `alpm`) and Homebrew
  formulae and casks carry one; the other ecosystems have no registered Package-URL type, so
  their `purl` is empty, and so is the Homebrew presence row. The server stores it only from the
  v3 blob: a row from a v2 report has an empty `purl` until its device's first v3 report. The
  value is indexed, and the store can look up the devices carrying exactly one `purl`; the REST
  installs lookup returns it and filters on it, and the dashboard and the MCP tool do not yet.
- **`attributes`** is a validated `key=value` field a collector can attach to a row (wire slot 14),
  empty for a row that has none: pairs joined by `;`, keys in ascending order, each at most once.
  One key exists today, `upgrade_code`: the MSI UpgradeCode of a Windows product, which is the same
  for every version of that product, written as a braced GUID in upper-case hex, for example
  `upgrade_code={12345678-90AB-CDEF-1234-567890ABCDEF}`. The server stores it only from the v3 blob
  (the v2 blob's slot is ignored), keeps it in the row's section hash, and does not return it from
  any read route, dashboard page or MCP tool yet. The Windows `msi_packages.list_inventory` collector reports an `upgrade_code` for a product named under exactly one upgrade code; no other collector reports one yet. A
  value the server cannot read as a valid attribute field refuses that one section (reason
  `bad_attributes`, below). Two rows that differ only in `attributes` are two rows, and an
  attribute-only change at the same version writes no change-feed entry.

**The per-source report (blob v3).** A v3 report is a list of sections, one per collector source,
each with a status (`full`, `delta`, `constrained`, `timeout`, `oversize`, `not_collected` or
`disabled`). The server applies each section on its own: a `full` section replaces only that
collector's rows, so one collector's failure no longer holds back the rest of the report, and a
status-only section records why a collector did not report and keeps its previous rows. The
latest status of each collector, with the section's content hash, when it last reported in full,
how long the collector took and how many bytes it read, is kept per device. Nothing in the
dashboard or the API shows that record yet.

A section the server cannot accept is asked for again by name (`installed_software:<source>` in
the acknowledgement's `need_full`), while the other sections of the same report are stored. The
first v3 call from a device that applies a section removes the rows its earlier v2 reports left, so a device never
shows the same software from two report formats.

A `delta` section lists only what changed (rows removed by hash, rows added) and carries the hash
the device holds once it has applied it. The server applies it to the rows it holds and checks
its own result against that hash. If the device's starting point is not the one the server holds,
the section is asked for again in full and nothing is written. If a removal names a row the
server does not hold, an added row has the key of a held row, the result
does not match, or the facet would hold more than the per-call record cap (20,000), the section is
undone on its own (the other sections of the report apply) and asked for again in full, which
repairs a delta that went out of step. The
`components` section is stored the same way, per device, as the current list of
components found (`full` replaces the list, `delta` changes it, an empty `full` clears it). A
component section that names one kind and path twice (two components of one kind with an empty
path, for example) is answered the same way, but the full section the agent sends in answer
repeats the pair, so it does not repair itself and none of that section is stored. The fix is in
the agent's component writer, which must send each path once; the server's "did not verify"
warning names the agent (that line is sampled, about 1 in 100).

The server also keeps a change history for installed software: one entry for every install,
removal or upgrade a stored installed-software section produced, with the from and to versions
written as `[epoch:]version[-release]` (non-empty parts only), so a release-only or epoch-only
update (a distribution backport, a Flatpak commit) is an upgrade too. The first full
section the server receives for a collector, the first one following a switch-off and switch-on
of that collector, and a full section for a collector whose stored rows do not match its stored
section hash (an out-of-band change to the table) set the starting point and produce no history;
the last case is logged as a warning and, by decision, no counter or alert counts it. Removed
software is simply deleted from the device's list; the history entry is the record that it was
there. History older than 400 days is pruned, and decommissioning a device deletes its history
and its components with it. A development or UAT database that already holds a Mac's Homebrew rows
from an earlier build (not a supported starting point: a fresh database baselines instead) records
one `remove` and one `install` for each of that Mac's Homebrew formula and cask rows, at an
unchanged version, on its first sync from the build that fills `install_location`, because the
location is part of a row's identity. The pair is recognisable (the same device, facet
`pkg_inventory.packages`, name and version, one `observed_at`; there is no cause label), happens
once per Mac and is pruned with the rest of the history after 400 days; see
[Upgrading](upgrading.md), section 4. The change
history is read through `GET /api/v1/inventory/software/changes` and the components through
`GET /api/v1/inventory/software/components` (see the REST API reference; the MCP tool
`query_software_components` answers the same question); the dashboard shows
neither yet. The agent of this build
sends v3 (and no longer has a v2 writer). Operators can see the outcome of each section in
`yuzu_inventory_section_ingest_total{facet,outcome}`, where `outcome` is `stored`, `status_only`,
`need_full`, `mismatch`, `rejected` or `error`, and `facet` is the collector source
(`unknown` for a name the server does not recognise), and the number of history entries in
`yuzu_software_changes_total{kind}`. The existing
`yuzu_inventory_ingest_total` keeps one outcome per report; a v3 report with any section asked for
again counts as `need_full`. A blob the server cannot split into sections at all (see below) counts
as `dropped` there, and a call whose transaction failed counts as `error` for every section of the
call that was not refused (a refused section stays `rejected`).

**Sequencing, and how the agent answers a per-section request.** Bring up every server
replica before the agents of the same build enroll (a hard cutover: the agent has no v2 writer, and
this record does not describe an agent of this build against an earlier server). The agent treats a
nack token that equals its source name as a request to resend every section in full, and an
`installed_software:<source>` token as a request to resend that one section in full: only the named
section is sent again, the others are not. A section the agent could not collect (a plugin that
failed, timed out or is not loaded) is sent as a status-only section and keeps the previous rows,
whatever the source: the older per-source behaviours that removed a constrained source's rows
(`runtimes.python`, `middleware.ibm_mq`) or kept only the rows it had seen (`runtimes.dotnet`,
`runtimes.jvm`, `pkg_inventory.managers`) are gone.

**When a section is refused.** `yuzu_inventory_section_ingest_total{outcome="rejected"}` counts a
section that broke the blob v3 grammar, and the warn-level server log line "v3 section(s) ...
refused" names the agent and the reason. The reason is one of `unknown_facet`, `duplicate_facet`,
`unknown_status`, `rows_in_status_only`, `delete_in_full`, `wrong_record_for_facet`,
`source_mismatch`, `unknown_record`, `bad_record`, `bad_row_hash`, `bad_version_source`,
`bad_attributes`, `bad_install_date`, `row_cap`, `nul_byte` or `unterminated`. The agent resends the same bytes, so a
refusal never clears on its own, and the refused facet keeps its previous rows and section hash (its rows go stale; nothing is
deleted) until the agent is fixed. The one exception is a device's first v3 call that applies a section: its v2 rows were
already replaced, so a facet refused then has no rows to keep. `facet="unknown"` on the counter means the server does not
recognise the name: that is a version-skew incident (an agent and a server of different builds),
fixed by reprovisioning matching builds rather than by fixing the agent. A blob that cannot be attributed to sections at all (a record
before any section, a header with no section, an unusable section header, more than 32 sections,
or over 3 MiB) is counted `dropped`, logged as "unusable v3 ... blob", and asked for again by the
whole source name.

## How the sync behaves (and why it's quiet on the network)

This section moved to [The Daily Sync](daily-sync.md#how-the-sync-behaves-and-why-its-quiet-on-the-network),
which covers the schedule, hash-skip, full sends and what a timeout does for every source.


## Collection settings

This section moved to [The Daily Sync](daily-sync.md#collection-settings): how often installed
software is collected, in which local-time window and time zone, and which collectors run, set per
management group.

### How saved settings reach machines

This section moved to [The Daily Sync](daily-sync.md#how-saved-settings-reach-machines): how a saved
document and the plugin kill switches reach the machines.


## Reading the inventory

**When a row reads `unconfirmed` because the device is silent.** A software or component row
reads `current` only while its device keeps reporting. Once the device's last accepted
installed-software report (a full one or a hash-only poll) is more than 72 hours old, measured
on the database clock, every row of that device reads `unconfirmed` (a switched-off facet still
reads `disabled`). This applies to the software lists and their `status` filter, every export
format (CSV, JSON, JSONL and XLSX), the component totals (`devices_unconfirmed`), each host
facet's `row_status` and the `component_coverage=incomplete` filter. The 72 hours are fixed
(three missed reports at the default daily interval), so a device whose group collects every 72
hours or less often reads `unconfirmed` between its reports. On a row, `last_seen` is the
device's last accepted report, which the 72 hours count from; `last_confirmed_at` (or
`component_last_confirmed_at`) is when the facet last sent its rows in a full or delta section.
The hourly component totals pick a silent device up at their next refresh.

The Hardware list and record (`/api/v1/hardware`, `list_hardware_ci`, `get_hardware_ci`) carry
a `status` of `current` or `unconfirmed` with the same window, counted from when the device was
last heard from; `last_seen` is its last-confirmed time. The amber `stale` mark after 48 hours
is a separate, earlier signal and does not change the status. The dashboard Hardware list and record
pages show an `unconfirmed` pill on the same rule. The installed-software list
inside a device record carries no per-row status, and the record's `status` is about contact
with the device only: the list is unconfirmed when the record's `software_last_seen` is `0`,
`null` or more than 72 hours old.


The data lands in the Postgres schema **`software_inventory_store`**:

- `installed_software(agent_id, name, version, publisher, install_date, kind,
  ecosystem, epoch, release, arch, signature_status, distro_id, distro_version,
  package_id, source, install_id)`
  — one row per installed package per device. Every column except `agent_id`,
  `name` and `install_id` may be empty (`''`) per the honest-empty contract above; rows
  synced by a pre-v2 agent carry `''` in all eight v2 columns until that
  agent's next full resend. Rows from agents older than this release
  carry `''` in `package_id` and `source`; `install_id` (a row id, reassigned
  on each full report) is always populated.
- `inventory_state(agent_id, source, content_hash, first_seen, last_seen)` — per
  device sync bookkeeping. `first_seen`/`last_seen` are **server receipt times**
  (epoch seconds, stamped when the report is ingested), **not** the agent-supplied
  `collected_at` — so the recency filters and freshness gauge below are immune to
  agent clock skew (#1685).

**Upgrading.** The first server start after the release that added the extended
columns (schema v7) rewrites `installed_software` once, under an exclusive lock,
to add `install_id`, then rebuilds the name index. The time grows with the row
count: about 10-20 s at 4M rows (roughly 13,000 machines, assuming about 300
installed items each), measured on one development host with a single-node
Postgres, and longer beyond that. The pool's 30 s per-statement limit is lifted
for that migration only. Before upgrading, count the rows:

```sql
SELECT count(*) FROM software_inventory_store.installed_software;
```

and check free space: the rewrite needs room for a second copy of the table and
the rebuilt index and writes about as much WAL; with a synchronous standby,
expect the lock to be held until the standby confirms the commit.

Start one server replica first and let the migration finish (`migrated to v7` in
its log) before starting the rest: a second replica waits at most 10 s for the
migration lock and then refuses to start. Avoid long-running
`installed_software` readers during that first start. Above about 2 million rows
(when the lock is held for more than 10 s), also stop every replica before
starting that one: a replica still running the old version queues its
`installed_software` reads and writes behind the lock, holding a pooled
connection for up to 10 s each before erroring, and a custom `options` in the
database connection string that names its own `lock_timeout`, such as 0, replaces the pool's,
so they then wait for the whole migration, up to the 30 second statement timeout. If you are unsure of the row count, stop every replica
first.

The migration is one transaction and logs nothing until `migrated to v7`; watch
it in `pg_stat_activity`. If a supervisor or health check kills the server before
it finishes, Postgres rolls the work back only once it notices the lost
connection, which is when the running statement returns, so the backend can keep
the lock for the rest of the rewrite. Find it in `pg_stat_activity` and
`pg_terminate_backend` it before restarting, or the restart waits 10 s at the
lock and refuses to start. Size start deadlines to the row count: the health
check in `docker-compose.reference.yml` reports unhealthy after about two
minutes, and under the shipped systemd unit a replica refused at the lock can
reach `failed` within a minute and needs `systemctl reset-failed`.

A start refused with `post-migration schema projection check failed` usually
means a column the software queries need is missing although the recorded schema
version is current, for example after restoring only the
`software_inventory_store` schema from an older dump while `public.schema_meta`
kept its newer version. The log ends with the PostgreSQL error, which names the
first missing column; a connection, permission or lock-timeout error there is
not a schema mismatch, so restart. The recorded version is:

```sql
SELECT version FROM public.schema_meta WHERE store = 'software_inventory_store';
```

Deploy the server before any agent that emits the new fields.

**Agent upgrade.** An agent that collects the extra actions (`source`,
Homebrew, optional features) changes its content hash, so its first report after
the upgrade is a full one. It arrives at the agent's existing phase-spread slot
(within about 24 h), not all at once, and carries the new rows; hash-skip
resumes afterwards.

The inventory is queried today with **direct SQL**, e.g.:

```sql
-- Which devices have Google Chrome, and what version?
SELECT agent_id, version
FROM software_inventory_store.installed_software
WHERE name = 'Google Chrome'
ORDER BY version;

-- Everything installed on one device
SELECT name, version, publisher, install_date
FROM software_inventory_store.installed_software
WHERE agent_id = '<agent-id>'
ORDER BY name;

-- Full EVR + provenance for one package across the fleet (rpm/deb hosts)
SELECT agent_id, ecosystem, epoch, version, release, arch,
       signature_status, distro_id, distro_version
FROM software_inventory_store.installed_software
WHERE name = 'openssl'
ORDER BY agent_id;

-- Unsigned rpm packages anywhere in the fleet
SELECT agent_id, name, version, release
FROM software_inventory_store.installed_software
WHERE ecosystem = 'rpm' AND signature_status = 'unsigned'
ORDER BY agent_id, name;
```

**Counting the *active* fleet (excluding decommissioned devices).** A device's
rows persist after it stops reporting — Yuzu keeps last-known state rather than
silently dropping a host (the same posture as the offline-endpoint view). So for
software-asset-management counts ("how many devices run X *right now*"), scope to
recently-seen devices via `inventory_state.last_seen` rather than counting raw
rows, which would include long-gone hosts:

```sql
-- Devices that ran Google Chrome AND reported within the last 30 days
SELECT s.agent_id, s.version
FROM software_inventory_store.installed_software s
JOIN software_inventory_store.inventory_state st
  ON st.agent_id = s.agent_id AND st.source = 'installed_software'
WHERE s.name = 'Google Chrome'
  AND st.last_seen > EXTRACT(EPOCH FROM now()) - 30 * 86400
ORDER BY s.version;
```

(A platform-wide decommission/retention purge across all per-device stores is a
tracked follow-on; until then, `last_seen` is the canonical "is this device still
active" filter.)

### MCP (for agentic workers)

The **`query_installed_software`** MCP tool exposes the same data to agentic
workers, gated SOLELY by `AuthRoutes::require_fleet_read` (#3290 Phase 2):

- Filter by software `name` and/or `agent_id`; omit both for a fleet-wide scan. The lookup
  filters of the REST route are accepted too: `q`, `kind`, `ecosystem`, `source`, `match`
  (`exact`, `prefix` or `contains`), `status` and `version_min` / `version_max`; the rows
  carry the lookup fields and the result carries `count` and `totals`, exactly as the REST
  `data` object (both call one function). `purl` and `vers` are REST-only.
- Returns up to `limit` rows (max 1000; any integer that fits int64 is clamped to 1..1000).
  When `result_truncated_by_cap` is `true` more rows may exist: pass `next_cursor` back as
  `cursor` to continue the keyset walk (the cursor is opaque and bound to the filter set).
  Optional `version` filter; each row also carries `source`. A wrongly typed argument (a
  non-string `agent_id`, `name`, `version`, `cursor` or lookup filter, or a non-integer
  `limit`) is refused with `kInvalidParams`, never ignored or converted.
- **The caller's scope is applied in SQL** — the gate composes management-group
  visibility with the caller's service-scope tag
  (`meet(management-group, service-scope)`), so a management-group-confined
  operator and a correctly-confined service-scoped API token both get a real
  filtered result — a service-scoped token is no longer denied outright as it
  was before #3290. `devices_omitted` is `0` under push-down (up to 10 000
  visible devices), where the result is complete for the caller's own devices. Above that,
  the rows are filtered after the read and `devices_omitted` is the count of distinct
  out-of-scope devices within the scanned window(s), a bounded and audited signal that
  out-of-scope matches exist. A page there can be empty with a non-null `next_cursor`: keep
  paging until it is `null`. This is distinct from the generic
  `query_inventory` / `list_inventory_tables` / `get_agent_inventory` tools, which
  read a *separate* generic blob store on `Inventory:Read` (also through the
  fleet-read check, so a management-group-confined caller reads only its own
  devices) and do **not** surface this typed software data.
- **On store degradation (authoritative reads, ADR-0016 §7):** if the Postgres
  store cannot be read (pool-acquire timeout or query error), the tool returns a
  JSON-RPC error (`kInternalError`) rather than an empty result. Treat any error
  response as "unknown — do **not** proceed as if nothing is installed". A
  genuinely empty result (no error, zero rows) means the query succeeded and
  matched nothing in your scope.
- **Components and sync runs.** `query_software_components` is the twin of
  `GET /api/v1/inventory/software/components` (same gate, scope, filters and `totals` rule;
  strict input, and no CSV export). `sync_hardware_software` starts a paced on-demand sync
  (`confirm`, `last_synced_before`) and returns an `execution_id`; `get_software_sync_status`
  reads that run's progress (the twin of `GET /api/v1/hardware/sync/{execution_id}`).

### REST (for automation / scripts)

The same data is exposed over REST at **`GET /api/v1/inventory/software`**, gated
SOLELY by `AuthRoutes::require_fleet_read` (#3290 Phase 2) — the agentic-first
sibling of the MCP tool:

```bash
# Which devices run Google Chrome (fleet-wide, within your scope)?
curl -H "Authorization: Bearer $TOKEN" \
  "$SERVER/api/v1/inventory/software?name=Google%20Chrome"

# Everything on one device
curl -H "Authorization: Bearer $TOKEN" \
  "$SERVER/api/v1/inventory/software?agent_id=<agent-id>"

# A newly disclosed flaw, in one call each. Which devices run an affected version range of a
# title, still confirmed by their last poll (status=current), with the fleet totals for an
# unfiltered caller (a version filter reads the totals live, so it is not affected by the
# catalogue ceiling):
curl -H "Authorization: Bearer $TOKEN" \
  "$SERVER/api/v1/inventory/software?name=OpenSSL&version_min=3.0.0&version_max=3.0.6&status=current"
# The same for a component bundled inside applications:
curl -H "Authorization: Bearer $TOKEN" \
  "$SERVER/api/v1/inventory/software/components?name=log4j-core&version_min=2.0&version_max=2.14.1"
# The same range as a vers: string (percent-encoded: >= is %3E%3D, | is %7C, < is %3C), which can
# also express several intervals and exclusions. Rows come back identical to version_min/version_max:
curl -H "Authorization: Bearer $TOKEN" \
  "$SERVER/api/v1/inventory/software?name=OpenSSL&vers=vers:generic/%3E%3D3.0.0%7C%3C%3D3.0.6"
# Who runs exactly this package? Search by Package URL (the canonical form, qualifiers and all,
# matched exactly). The purl holds `?` and `&`, so let curl URL-encode it:
curl -G -H "Authorization: Bearer $TOKEN" \
  --data-urlencode 'purl=pkg:deb/debian/openssl@3.0.11-1?arch=amd64&distro=debian-12' \
  "$SERVER/api/v1/inventory/software"
# Hand the device list over as a file (up to 10,000 rows per call; follow X-Next-Cursor for more):
curl -H "Authorization: Bearer $TOKEN" -o affected.csv \
  "$SERVER/api/v1/inventory/software?name=OpenSSL&version_min=3.0.0&version_max=3.0.6&format=csv"
```

- Query params: `name` (exact), `agent_id` (exact), `version` (exact; present-empty
  selects the empty-version rows), `q` (case-insensitive literal substring), `kind`,
  `ecosystem`, `source` (exact), `match` (`exact`, `prefix` or `contains` for `name`),
  `version_min` / `version_max` (inclusive version range), `vers` (the same range as a
  `vers:<scheme>/...` string), `purl` (exact Package URL), `status`, `limit` (max 1000; 10000
  with `format`), `cursor` and `format` (`json` or `csv`: an export). Omit `name` and
  `agent_id` for a fleet-wide scan. The full parameter and error tables are in
  [rest-api.md](rest-api.md); `format`, `purl` and `vers` are REST-only (the MCP tool takes
  every other parameter).
- Success body: `{"data": {"software": [...], "count": N, "devices_omitted": M, "totals":
  {...} | null, ...}, "meta": {"api_version": "v1"}}`. Each REST row has 24 fields: the 15
  package fields `{agent_id, name, version, publisher, install_date, kind, ecosystem, epoch,
  release, arch, signature_status, distro_id, distro_version, source, package_id}` — `""` where the
  ecosystem does not store them (see the availability matrix above); `source` is the
  `<plugin>.<action>` that produced the row; `package_id` is the source's own package
  identifier (the Windows Installer product code on `msi_packages.list_inventory` rows, an
  empty string when the source sets none) — plus the lookup fields `hostname`, `last_seen`
  (the device's last poll), `status` (`current`, `unconfirmed` or `disabled`),
  `last_confirmed_at`, `install_type`, `install_scope`, `install_location`,
  `instance_key` and `purl` (the canonical Package URL, `null` when the row has none). The MCP
  tool's rows carry the same 24 fields.
- **Searching by Package URL and by `vers:` range.** `purl=` returns the rows whose stored
  purl equals the value byte for byte (no prefix or case matching, and it must start `pkg:`),
  so give the full canonical purl as the row shows it, URL-encoded; it needs no `name`, and it
  turns `totals` off (`totals_omitted: "filters"`). `vers=` is the
  same range as `version_min` / `version_max`, written `vers:<scheme>/<constraint>|...` with
  comparators `=` `!=` `<` `<=` `>` `>=` (`*` alone matches every version that has one); a row
  with an empty version is outside every range, `*` and a `!=`-only range included, and is
  selected with a present-empty `version=`. It needs `name` with
  `match=exact` and is not combined with `version`, `version_min` or `version_max`. The
  schemes `generic`, `semver`, `maven`, `npm`, `pypi` and `nuget` are accepted and are **all
  compared with the one catalogue comparator**, so a scheme's own edge ordering (Maven
  qualifiers, PyPI post and dev releases, written epochs) can differ from the scheme's rules;
  `deb` and `rpm` are refused by name and any other scheme is a `400`. The components route
  takes `vers` too; it has no `purl`.
- **Lookup totals.** For an exact `name`, an unfiltered (global) caller also gets `totals`
  (install rows and distinct devices); a management-group-confined caller gets its rows and
  `totals: null` with `totals_omitted: "scope"`: **null means not shown, never zero**. The
  totals rule, the `totals_omitted` reasons and the version-range limit are in
  [rest-api.md](rest-api.md#get-apiv1inventorysoftware).
- **Components.** [`GET /api/v1/inventory/software/components`](rest-api.md#get-apiv1inventorysoftwarecomponents)
  answers the same question for components found inside applications, under the same gate,
  scope confinement, status and `totals` rule; its totals come from an hourly rollup on the
  catalogue rollup's thread (`yuzu_inventory_component_rollup_total{outcome}`, both outcomes
  seeded at 0 so the first failure is an increase; `yuzu_inventory_component_rollup_duration_seconds`;
  `yuzu_inventory_component_rollup_last_success_timestamp`, seeded 0 until the first success;
  watched by the shipped rules `YuzuInventoryComponentRollupStale` and
  `YuzuInventoryComponentRollupFailing`).
  The refresh runs at server start and then hourly, with no manual trigger (a restart runs
  one at once; a restart disconnects that replica's agents, so restart one replica at a
  time); a failed, cancelled or over-budget refresh keeps the last-good rollup and its
  stamp, and the figures read `building` until the first refresh completes. The freshness
  stamp is the single row `component_rollup_meta` (`id = 1`), seeded by the schema: if that
  row is deleted every refresh fails (keep-last-good) until it is restored, so never delete it.
- **Carries the same scope push-down as the MCP tool** — the SAME
  `require_fleet_read` gate, so REST and MCP cannot observe a different
  admit/filter decision for the same caller (see the MCP note above). A positive
  `devices_omitted` appears only on the wide-scope post-filter path and is
  audited as `denied`; an explicit `agent_id` outside the caller's scope is also audited as
  `denied`, with an empty page.
- `result_truncated_by_cap: true` (present only when set) means more rows may exist; continue
  with `next_cursor` (keyset pagination, opaque cursor bound to the filter set). A
  `format=csv` export carries its continuation in the `X-Next-Cursor` response header, with
  `X-Result-Truncated-By-Cap: true` and a trailing `# result_truncated_by_cap` record; a
  wide-scope export can hold fewer than `limit` rows and still be capped.
- **On store degradation** the endpoint returns **`503`** (an A4 error envelope with a
  `correlation_id`), **never** an empty `200` — so a vulnerability query cannot read a
  transient Postgres outage as "installed nowhere" (ADR-0016 §7 authoritative reads).
  Distinct from a genuinely empty result (`200` with `count: 0`), which means the query
  succeeded and matched nothing in your scope. An unexpected `503` here for a
  management-group-scoped-only caller (no global grant) correlates with the
  `YuzuMgmtGroupReadDegraded` Prometheus alert firing — a management-group store
  degrade, not an authorization problem; retry once it clears (sre, governance run
  2026-08-20).

**Scope is applied in SQL.** A confined caller's visible-device set is pushed into the query
for up to 10 000 devices, so it gets **complete pages of its own devices** — the old
"the cap was consumed by out-of-scope devices" short page no longer occurs, and
`devices_omitted` is `0`. Only a scope wider than 10 000 devices falls back to the in-process
post-filter, where `devices_omitted` is a distinct-device count within the scanned window(s)
and still signals that out-of-scope matches exist. The page is refilled with at most four
bounded reads, so it can be empty with a non-null `next_cursor`; that cursor re-anchors at
the last row you were served and skips the rows already scanned (a row inserted or deleted inside
that span, or a scope that widens between pages, can make a walk miss or repeat a row, the
same class as the `install_id` churn noted for a concurrent resync). A continuation's skip is
a position count, so a long run of out-of-scope rows costs proportionally more to resume, and
a statement timeout there degrades the page to a 503 (tracked in #5698). A continuation that would pass over more than 100 000 out-of-scope rows since the last row served is refused (the dashboard shows the same text as a notice) (`cursor refused: more than 100000 rows outside the caller's scope were passed since the last row served; narrow the filter (name, version or agent_id) and restart from the first page, or page with a scope of at most 10000 devices`): in page mode that is 25 consecutive empty pages of the maximum size, and an export, which reads up to 10 000 rows per request, reaches it after a few continuations. The limit is checked when a cursor is presented, so a `next_cursor` the server handed out can itself be refused on use; narrow the filter and restart from the first page, or page with a scope of at most 10 000 devices. Keep paging until
`next_cursor` is `null`.

### Generic inventory blobs, and why the store is usually empty

The generic blob store (`InventoryStore`) holds one stored JSON text per device and source for sources that have no typed store of their own. It is read by `GET /api/v1/inventory/tables`, `GET /api/v1/inventory/{agent_id}/{plugin}`, `POST /api/v1/inventory/query` and `/evaluate`, the legacy `/api/inventory/*` routes, the MCP tools `query_inventory`, `list_inventory_tables` and `get_agent_inventory`, and the `from-inventory-query` result-set producer.

Confinement of these reads to a caller's own devices applies only while RBAC enforcement is on (it is off by default); with it off, every authenticated non-engine caller reads unconfined. A service-scoped token is refused in both states.

**On a stock deployment this store is empty, and an empty answer from those reads is normal, not a fault.** The agent's daily sync registers seven sources (`installed_software`, `app_perf`, `device_ci`, `software_licensing`, `app_usage`, `protection` and `os_support`), and every one of them is a typed source that is skipped by this store. The only writer of the generic store is the gateway-proxied inventory report (`ProxyInventory`), and it stores only a report key that is not a typed source (the direct `ReportInventory` path has no generic write). So rows appear only when a source outside the typed set reports through a gateway. Typed software data is read through the software routes and `query_installed_software`, not these.

Reads of this store are confined to the caller's own devices (the scope is applied inside the query, on every page and before `limit`), the MCP tools are gated on `Inventory:Read`, and a row whose stored text nests deeper than the shared depth bound is left out of a read and counted (see Troubleshooting below).

**Per-device limit on the fleet-wide reads.** In `POST /api/v1/inventory/evaluate` and in a result set created from an inventory query, a device whose generic records visible to that read are more than 32, or more than 1 MiB (each record counting its data, both ids and 8 bytes, the same measure the 8 MiB read budget uses), is left out of the read whole and named in the response (`excluded_agents`, at most 100, and `excluded_agent_count`). The limits are fixed; there is no server flag. Left-out devices also count in the new result set's `agents_unanswered`, so it reads `partial`: all of them with no `parent_id`, only the members of the parent with one (all of them when more than 100 were left out). A device whose `version_gte` or `version_lte` value could not be compared, and that no condition matched, counts in `agents_unanswered` the same way; `POST /api/v1/inventory/evaluate` reports their number as `results_unjudged_by_version`. Running the query again clears this only once the device reports a comparable version; to use such a set under `NOT`, match the other cohort positively, set `combine` to `any` and add an `==` or `contains` condition for the suffix forms (those devices then join the set whatever their version; with the default `all` the extra condition does not help), or have the endpoint report a plain dotted version. `excluded_agents` and `excluded_agent_count` in the response are those of the read, which is made before `conditions` and `parent_id` apply. This read limit refuses and deletes nothing, and the paged reads return the device's rows. The limit stops one device from filling the read budget, not several together. See "Generic inventory per-device read limit" in the server administration guide.

**Sources per device.** Ingest refuses a new generic source name from a device that already holds 1,000 (entries written at the same moment can pass that by the number in flight). The refused entry is dropped and counted (`reason="source_limit"`); a name already held is still written.

### Exporting the installed-software inventory

`GET /api/v1/inventory/software/export?format=jsonl|csv|xlsx` writes every installed-software row
that matches your filters as one download, with no paging: JSONL is one JSON object per line,
CSV is the 24 columns of the list under a single header row, and XLSX is the same 24 columns as a
one-sheet workbook you can open directly (a bold, frozen header row, every cell text). It takes the filters of the
route above (`format=json` is not accepted, and `cursor` and `limit` are refused). It is
confined to your scope like the rest of the Inventory reads; a wide scope is filtered on the
server, so those exports read more rows than they return.

```bash
# The whole inventory visible to you, as a spreadsheet file
curl -H "Authorization: Bearer $TOKEN" -o software.csv \
  "$SERVER/api/v1/inventory/software/export?format=csv"

# The same, as a workbook
curl -H "Authorization: Bearer $TOKEN" -o software.xlsx \
  "$SERVER/api/v1/inventory/software/export?format=xlsx"

# One title, as lines for a script
curl -H "Authorization: Bearer $TOKEN" \
  "$SERVER/api/v1/inventory/software/export?format=jsonl&name=OpenSSL"
```

A few rules for what you build on it:

- **XLSX is built first, then sent.** A workbook cannot be sent before it is finished, so the server builds the whole file before the first byte (it can take minutes for a large estate) and a problem shows up as an ordinary error instead of a cut transfer: `413` when the result is over the sheet's limit of 1,048,575 rows or over a size limit (narrow the filters, or use JSONL or CSV), `503` when the server cannot read the data, is shutting down, is out of disk space for the file, has no usable export directory, or could not write the workbook completely (the server reads the finished file back and checks it before it sends a byte). A `200` is a complete workbook. A cell that begins with `=`, `+`, `-` or `@` is shown as text and never evaluated.
- **A cut-short transfer is an incomplete file.** The server cannot change the status after the first byte, so a failed read, a run past 900 seconds or a server shutdown ends the response without its final chunk and your HTTP client reports an aborted transfer. Start again; do not use the partial file. A clean end means complete.
- **Two exports at a time by default.** Each open export holds a server worker and one lease from the server's held-open stream budget, so a third request gets `503` with `retry_after_ms` 5000. The limit is `--inventory-export-concurrency`, shared by every caller of the server ([Server administration](server-admin.md)). The same `503` is returned when the server's whole held-open budget (`--max-sse-streams`) is full; retry shortly.
- **There is a size limit.** One export writes at most 5,000,000 rows and 1 GiB by default (`--inventory-export-max-rows`, `--inventory-export-max-bytes`, [Server administration](server-admin.md)). Past either, a JSONL or CSV transfer is cut like any other failure, so an over-large request never produces a file that looks complete, and an XLSX request is refused with `413`. For XLSX the byte limit counts the uncompressed sheet including its markup, so it is reached well before the cell text alone would reach it. Narrow the filters and export in parts. A spreadsheet may stop at its own row limit (commonly 1,048,576 rows) with no error from the server.
- **It is a live walk, not a snapshot.** A device that reports while the export runs can have rows repeated or missed.
- **Audited once, up front** as `inventory.software.export` (see [Audit log](audit-log.md)), and counted in `yuzu_server_software_export_total` ([Metrics](metrics.md)).
- **REST only.** A streamed file is not a tool call, so there is no MCP tool; an agentic worker pages the same rows with `query_installed_software`.

Wire reference: [REST API](rest-api.md#get-apiv1inventorysoftwareexport).

### REST: software title catalogue

`GET /api/v1/inventory/software/catalogue` returns one row per software title across the
fleet with filtered `totals`, first-page KPIs, a keyset `next_cursor` and a `format=csv`
export; `GET /api/v1/inventory/software/catalogue/versions` returns installs per version
of one title. Unlike the raw route above, a management-group-confined caller gets `403` on
the fleet view (pass `agent_id` for an in-scope device) and service-scoped tokens are
denied. A degraded read is `503`, never an empty `200`; the fleet export and the unfiltered
versions read are also `503` until the first catalogue refresh has landed. Parameters,
responses and audit behaviour: [REST API](rest-api.md#get-apiv1inventorysoftwarecatalogue).

### Collection health, hosts and the change feed

Three REST reads show how installed-software collection is going. Parameters and responses:
[REST API](rest-api.md#get-apiv1inventorysoftwarehosts).

- **`GET /api/v1/inventory/software/plugin-health`** is the fleet view: one entry per facet (collector) with the number of devices in each status, the share timing out or failing, collection time and bytes read (p50, p95, max) and the ten slowest devices. Start here.
- **`GET /api/v1/inventory/software/hosts`** and **`/hosts/{agent_id}`** are the per-device view: each device's last report time and, per facet, the status, the short `token` explaining it, when it was last confirmed, and what the last collection cost. Use `q` to find a device by hostname or agent id among the devices the roster holds (seen in the last 30 days, the newest 100,000: a search that finds nothing proves nothing while `roster_truncated` is `true`, and a device quiet for over 30 days is listed but not matched; tracked by #7790), and `last_synced_before` to list devices that have gone quiet. `component_coverage=incomplete` (with `component_kind`) lists the devices whose component inventory is incomplete: never sent, switched off, status-only, partial, silent for more than 72 hours or still in the first-collection hold ([The Daily Sync](daily-sync.md#which-devices-have-incomplete-coverage)); it is REST only, and the MCP tool `list_software_hosts` does not take it yet.
- **`GET /api/v1/inventory/software/summary`** gives devices reporting and stale (no report for 48 hours), install, removal and upgrade counts for the last 24 hours and 7 days, and the catalogue size.

**MCP access.** Each read has an MCP twin that returns the same `data` object as the route: `list_software_hosts`, `get_software_host`, `list_software_changes`, `get_software_summary` and `get_software_plugin_health`. They need the same `Inventory:Read` grant, apply the same management-group scope, and are strict about input: an unknown argument or an out-of-range value is refused where the REST route clamps. A device outside the caller's scope and an unknown device answer the same not-found.

**Reading collection health.**

- "Collecting" means a facet reported `full`, `delta`, `constrained`, `timeout` or `oversize`. `not_collected` (the OS has nothing to collect, or the plugin is not loaded) and `disabled` (switched off on purpose) are not failures and are left out of the timeout and failing shares.
- `timeout_share` is the timeouts over collecting devices; `failing_share` adds `constrained` and `oversize`. A share of `null` means no device is collecting that facet.
- The fleet figures are a snapshot recomputed about hourly; `as_of` says when. A caller confined to some management groups sees figures for only those devices, computed on the request. A block that cannot be given is `null` with `omitted` of `scope` or `building`; it is never shown as zero.
- A `constrained` or `timeout` facet keeps the device's last confirmed rows, shown as unconfirmed, so a failing collector never makes software disappear.

**Following changes.** `GET /api/v1/inventory/software/changes` lists installs, removals and upgrades in `(observed_at, change_id)` order. Page with `next_cursor` until it is `null`; a page that is not full has none, so a caught-up feed ends on `null` and there is no cursor to poll with. Start the next poll from `since` set to the `stable_before` of the previous response (earlier by whatever overlap you want), and de-duplicate on `change_id`. Rows appear after a 60-second settle window. A row that commits more than 60 seconds after its own `observed_at` can be missed by a cursor that already passed it; to recover, re-read from an earlier `since` and de-duplicate on `change_id`. A consumer that cannot tolerate a miss should re-read a trailing overlap on every poll. For a caller confined to more than 10,000 devices the cursor carries a count of passed-over rows: a page can be empty with a non-null `next_cursor`, a row deleted inside that span between two pages can make the next page skip a row, and a cursor passing over more than 100,000 rows is a `400` (restart from a later `since`; tracked by #7789).

#### Software facet timeout share

Alert `YuzuSoftwareFacetTimeoutShareHigh` (warning).

**What fired.** For the facet in the `facet` label, more than 5% of the devices collecting it reported `timeout` (the collector ran past its deadline), with at least 20 collecting devices, for 24 hours. A device reports about once a day, so the share has held through a full reporting cycle.

**Check first.**

1. Open `GET /api/v1/inventory/software/plugin-health` and find the facet. Is only this facet over the line, or are several from the same plugin or all of them? One facet points at that collector; all of them point at load on the devices or the agent.
2. Compare `duration_ms` p95 and max with the facet's deadline (60 seconds, or 120 for `installed_apps`, `windows_optional_features` and `hardware`). A p95 near the deadline means the collector is slow; a max at the deadline with a low p95 means a few devices.
3. Take the ten `slowest` devices and read each one's collector state with `GET /api/v1/inventory/software/hosts/{agent_id}`; that response carries the section statuses and tokens, not the OS, the agent version or the management groups. Read the OS and the agent version from `GET /api/v1/devices/{id}`, and the members of a management group from `GET /api/v1/management-groups/{id}`. Are the slow devices one OS, one agent version, or one management group?
4. Read the `token` column. `busy` means a worker of the same plugin was still running from an earlier day, so every facet of that plugin times out together: look at the plugin's other facets and at what the long-running action is. A `timeout` token is a plain deadline miss, and `rejected` is a worker that could not start.
5. If the slow devices share an agent version, check whether the share began when that version was rolled out.

#### Software facet failing share

Alert `YuzuSoftwareFacetFailingShareHigh` (warning).

**What fired.** For the facet in the `facet` label, more than 20% of the devices collecting it reported `constrained`, `timeout` or `oversize`, with at least 20 collecting devices, for 24 hours.

**Check first.**

1. Open `GET /api/v1/inventory/software/plugin-health` and read the per-status split (`devices`) for the facet. Which of the three dominates? If it is `timeout`, follow the timeout runbook above.
2. Is it this facet only or all facets of one plugin? All facets of a plugin failing together suggests the plugin, not one collector.
3. Is it one OS or all? A facet that cannot run on an OS reports `not_collected`, not `constrained`; a `constrained` share concentrated on one OS usually means a tool the collector needs is missing or returning errors there.
4. Check the agent version of the failing devices through `GET /api/v1/devices/{id}` (the software host response does not carry it) and whether the share began with a rollout.
5. Read the `token` column on the failing devices: `rc=<n>` is a non-zero exit, `truncated` is cut-off output, `no_rows` is a read that returned no applications, which the collector treats as a fault and reports as `constrained`, never as an empty estate, `unavailable` is a tool that did not answer, `rejected` is a worker that could not start. For `oversize` the token carries `rows=<n>` or `bytes=<n>`; a facet over 20,000 rows or one report cannot carry sends no rows at all, so consider whether that device is expected to hold that much.

While a facet fails, the server keeps each device's last confirmed rows, so the software list stays complete but is marked unconfirmed until a later `full` section.

### Dashboard (`/inventory` → `/hardware` / `/software`)

The old three-tab **Inventory** dashboard is gone. `/inventory` itself still exists as a
route, but it now just **302-redirects to `/hardware`** (auth still gates first, so an
unauthenticated visitor lands on `/login`, never in a redirect loop through an
authed-only destination) — old bookmarks and links keep working, nothing to change on
your end beyond expecting a redirect. The sidebar's **Estate** group carries two separate links in its
place, **Hardware** and **Software**, each its own page:

- **`/hardware`** — a CMDB-style Configuration-Item list and record; the successor
  to the old **Devices** tab, extended with a generic action runner. The list shows
  hostname, **IP** (new — read live from the Echo fleet-snapshot cache, so it is honestly
  blank once a device goes offline rather than a stale last-known address), OS,
  online/offline/**stale** status, per-page **DEX score**, agent version, last-seen,
  **Tags** (new — click a chip to filter by that exact `key` or `key=value`, or type
  `tag=<key>[=<value>]` directly), and the device-CI columns from before (manufacturer,
  model, serial, CPU model + cores/threads, RAM, OS version). All columns except DEX are
  sortable; a server-side search box (hostname, device id, serial, model, manufacturer, CPU, OS, chassis asset tag, chassis serial, board serial and similar identity fields), OS/status filter
  chips, a filter breadcrumb, and pagination narrow a large fleet. A new checkbox column
  plus a sticky bulk-tag bar let you apply or remove one tag across every selected
  device in one action — under the hood it loops the existing single-device tag routes,
  so each device still runs its own `Tag:Write` gate and its own `tag.set`/`tag.delete`
  audit row; nothing is bulk-authorized. The KPI strip (Total CIs / Online / Offline /
  Stale / CI coverage) is computed over the same rows the table shows. Two readouts sit
  beside it: **Median memory** (over the devices that have synced a positive RAM figure,
  with that device count in the label) and a **By manufacturer** line (case-folded, the
  top eight and an "Other" tail). Both are computed from the devices you can see before
  any search or filter narrows the table, and both are hidden when no device has synced
  the figure or the CI columns are degraded. **The list is
  gated on the global `Inventory:Read`, but — unlike the old Devices tab, whose
  management-group confinement this doc used to flag as "designed for, not yet verified
  effective" — it is wired as a live caller of the real ADR-0017 admit-then-filter
  chokepoint (`require_fleet_read`)**: a management-group-scoped operator's visible
  rows, and the KPI counts drawn from them, genuinely narrow to their scope, the same
  confinement class the REST/MCP software-query surfaces use (see above). The roster
  read is audited as `inventory.devices` (unchanged verb, still the behavioural-PII
  tier). A store-wide CI or Tags read failure (for CI that includes the read running out of its 20-second
  budget) shows its own explicit **"CI columns
  unavailable"** / **"Tags unavailable"** banner (never silently "no CI"/"no tags") —
  distinct from a single device that simply hasn't synced yet, which still shows a plain
  `—` placeholder in just that cell.

  **Online** on the Hardware list means the device holds a session on the
  server answering the request, or the database says it is connected to some server (it has
  recorded a session and been seen within the presence window, the server's session timeout,
  90 seconds by default). The database half is read in the same statement as the roster, so
  there is no second read to fail: on a deployment with more than one server replica a device
  connected to another replica reads Online, on the list, the per-device record, `GET
  /api/v1/hardware/{id}` and MCP `get_hardware_ci` alike, and the Online/Offline filter, the
  status sort and the Online and Offline tiles agree with it. Limits that remain: a device that
  drops without saying goodbye reads Online until the window passes; a device that has just
  connected or reconnected to one replica (its first heartbeat there has not recorded a session
  yet, at most one heartbeat interval, 30 seconds by default) reads Offline on the other
  replicas until it does; and a device connected to another replica reads Online but is not
  reachable from this one, so actions that need a connection to the answering server, such as
  **Sync now**, stay unavailable on its record (the sync route answers 503, "agent is not
  connected"). The Hardware list reads the session timeout as currently configured; the
  registry's own presence read, which the Home figure uses whenever it can answer (and the
  Home page caches that figure for 60 seconds), keeps the value the server started
  with until it is restarted, so the two can differ after a runtime change of
  `heartbeat_timeout`.

  **Click a device** (or visit `/hardware/ci?id=`) for its record — a seven-tab CI
  record, gated per device on `Inventory:Read` for the device's management group
  (`scoped_perm_fn`, the same per-device chokepoint the old drill used):
  - **Overview** — the CI identity block carried over from the old per-device CI panel:
    manufacturer, model, serial, system UUID, domain/OU, BIOS, CPU, memory, primary/all
    MAC addresses (each now its own wrapping chip, not one comma-joined line that used
    to run off the page), NIC count, OS name/version/build, architecture, and
    first/last-synced times. Audited `inventory.device.ci` (behavioural-PII tier). Between
    the Firmware and Network grids sit the **Identity** block (chassis type and serial, asset tag, board
    vendor, product and serial, machine-ID hash and algorithm, each group with its source and
    its status) and one table per stored section in registry order: **Processors**,
    **Memory**, **Disks**, **Swap**, **Volumes**, **Partitions**, **Storage topology**,
    **Fibre Channel adapters** and **iSCSI sessions**. The Identity block shows the chassis
    type the agent stored; the derived cells (`device_type`, `cpu_family`, `cpu_generation`
    and `marketing_name`) are not on the page and are described under Versioned record (v2)
    below.
    They are the sections, statuses, reasons, sources and rows that
    `GET /api/v1/hardware/{id}` serves, and every status is written in words: **OK**,
    **Constrained** (rows shown, with the reason), **Unavailable** or **Permission denied**
    (the reason, no table), **Status not reported**, **Unrecognised status** (the value shown
    verbatim) and **Rows withheld**. A reason the page has words for is written in words; any
    other reason is shown as its token: the plugin's own tokens are listed in the Result status
    table of the hardware plugin README (`agents/plugins/hardware/README.md`), and a server or
    agent integrity token the section's own verdict does not back is shown verbatim (the server's
    tokens are described under Versioned record (v2) below). A section whose stored rows fail the server's integrity
    check (a row-count or content-digest mismatch) reads **Rows withheld** and shows no rows;
    one the server could not verify shows its rows with the note **Integrity not verified**.
    **No rows reported** is printed only for an OK or Constrained section with an empty row
    list, never for a section that is unavailable or denied. An empty cell is a dash, and a
    row value the device reported, including `unknown`, is shown as reported. A device with
    no stored sections reads **No stored sections for this device.** A failed read
    of the stored sections shows one **Stored sections could not be read** banner and keeps
    the Identity values. A line under the tables states that SAN is not part of the device
    record in this build. Opening the Overview lens reads the record and its sections in one
    snapshot and counts section integrity faults in `yuzu_hardware_section_integrity_total`
    as a REST record read does; the other lenses, and each **Sync now** poll tick while it waits
    for a newer record, read the record alone, and the tick that sees the newer record reads the
    sections once and renders the page. The **Stored data…** entry point is the last element of
    the lens. A
    **Sync now** button (new) requests an immediate out-of-cycle daily sync — a source
    picker (or "all") — instead of waiting for the ~24h cadence; the panel then polls
    until the CI store's freshness stamp passes the request time, with an honest note if
    the device is offline, its agent predates 0.13.1, or you lack `Execution:Execute`
    for it (see `inventory.sync.request` in [Audit log](audit-log.md)).
  - **Installed software** — the same per-device software list as before (audited
    `inventory.device.software`), now with its own filter box and, for the first time,
    rendered **Signature**, **Ecosystem**, **Install type** and **Location** columns (Location is a dash where the collector reports no single folder). Carries the same **Sync now**
    affordance, scoped to the `installed_software` source.
  - **Tags and properties** — inline add/remove via the existing tag routes. Add is
    shown when a `Tag:Write` probe passes for the device; Remove needs its own
    `Tag:Delete` probe (a different permission), taken only when this lens is open. The
    lens also hosts **Custom properties** (the device's `props.<key>` values, read from
    `GET /api/agents/{id}/properties`, gated on scoped `Infrastructure:Read`; edit
    controls need `Infrastructure:Write`) and **Property schemas** (fleet-wide, read from
    `GET /api/property-schemas`, so a management-group-confined operator sees a note
    naming the missing fleet-wide `Infrastructure:Read` grant instead). Both load in one
    fragment, `GET /fragments/hardware/ci/properties?id=`; a degraded store reads
    "could not be read", never "No properties set." Property values are written to the
    audit log (`custom_property.set`) and take part in scope expressions.
    Add tag, Remove tag, Add or edit property, Delete property and Save schema open a
    dialog (`static/yuzu-device-data.js` on the shared dialog module); removing or setting
    the `service` tag says that it decides which service-scoped API tokens can reach the
    device. The **environment** tag accepts only `Dev`, `UAT` or `Production`, exact case.
  - **Installed software** also shows "N applications, last synced <time>" (a device that
    never synced and a degraded read are worded differently), and two **click-to-load**
    panels: **Application usage** (hours and runs over the last 30 days, first and last
    seen, the first 200 executables by hours; scoped `Forensics:Read`, audit verb
    `app_usage.agent.view`) and **Detected licences** (scoped `SoftwareLicensing:Read`,
    audit verb `sle.agent.view`; no per-user column). Both write the audit row before
    reading and, when it cannot persist, show "withheld" with `Sec-Audit-Failed: true`
    and no data. They are the HTML twins of `GET /api/v1/forensics/agents/{id}/app-usage`
    and `GET /api/v1/sle/agents/{id}`.
  - **DEX**, **Guardian**, **Live** — not reimplemented: these mount the *same*
    `/fragments/device/*` fragments the (now-redirected) device page used, each gated on
    scoped `GuaranteedState:Read` as before. **Live** additionally carries the ten
    physical-hardware cards (Disks, Memory, Processors, Drivers, Battery, Thermal, Disk
    health (SMART), Volumes, Network adapters, Wi-Fi) — see
    [Device management](device-management.md) for their per-OS availability and audit
    verbs (`device.live.hw_*` and friends).
  - **Actions** (new) — the generic action-runner catalogue: every action a connected
    agent's loaded plugins report, classified by capability (read-only / mutating /
    destructive, irreversible, approval-gated) from the compile-time capability
    catalogue, each with a generated parameter form (filled in from the plugin's own
    documented parameter hints where available) and a dispatch-result panel with
    free-text/regex search, a hit counter, CSV export, and Copy. Dispatch is **not** a
    new endpoint — the form posts to the existing `POST /api/command` route, so
    classification, authorization, the destructive gate, and audit all apply exactly as
    they do for every other caller of that route. Viewing the catalogue needs
    `Inventory:Read`; without `Execution:Execute` for the device you see an honest note
    instead of a form that would only fail on submit. Parameters taken from instruction
    definitions are shown only to a caller with a global `InstructionDefinition:Read` grant
    (a management-group role does not count; with RBAC off, a user with no role assignment
    does not have it either). Anyone else gets forms built from the plugin's own documented
    inputs, and the tab says that the definition details are not shown.
    Audited as `hardware.actions.view`
    (the catalogue was viewed) and `hardware.action.result` (a dispatched action's
    result reached a terminal state — rendered, empty, failed, or timed out; the verb
    records that the *result view* was shown to the operator, not whether the
    underlying action itself succeeded) — see [Audit log](audit-log.md). The reply of
    a Forensics-tier plugin is shown only to a caller who also holds a global `Forensics:Read`
    (there is no per-device or management-group scoped read tier); any other caller sees a note naming that
    permission instead of the reply. The result poll renders a result only to the operator
    who dispatched the command: another operator who opens the same result URL, and a command
    with no dispatch record the server can match, stay on the waiting note and then the
    timeout note, as for a command with no reply yet. That note now reads "No result is shown
    for this command. The action may have run: check Executions before running it again."
    A service-scoped API token cannot start an action from this page: the Run button posts
    to `/api/command`, which refuses a service-scoped token by default (403, an error
    toast, nothing dispatched and no result card). Only a poll URL opened directly with such
    a token reaches the poll, never binds (a service-scoped session owns no record) and ends
    in the timeout note. The `__sync__-` result poll of the same
    page is not bound this way. This limits the poll only, not the stored rows: the generic
    response readers (`GET /api/v1/responses/{id}`, `/fragments/results`, the MCP
    `query_responses` tool) still return them by command id to a holder of `Response:Read`,
    and the binding applies whether RBAC is on or off, so it is not an authorization control.
    The other known limits are listed in [echo.md](echo.md) under "Known limitations of the
    result binding".

    **Troubleshooting a result that never appears.** The poll depends on the dispatch record
    having been written. If the card ends in the timeout note, the cause is usually another
    operator's command id, a service-scoped token, a record write that degraded at dispatch,
    a command dispatched by an older build (its record has no owner), or a record read that
    is degrading now. Check, in order, `yuzu_exec_correlation_write_degrade_total` (the
    alert `YuzuDispatchRecordWriteFailing` does not fire below about one dispatch every 5
    minutes), then `yuzu_server_poll_record_lookup_degraded_total{surface="hardware_ci"}`,
    then PostgreSQL pool health. The remedy is to run the action again as yourself, but for
    a mutating action check Executions first, because the first run may have taken effect.
    The `hardware.action.result` audit row for a timed-out poll (`phase=4`) looks the same
    for a slow action and for an unbound poll. After an upgrade, if results never appear,
    confirm that every server replica runs this build.

    **Parameter fields.** A dropdown starts blank unless its default is one of its choices. A
    blank choice is not sent, and Run refuses a required field left blank, typed or dropdown
    (unless blank is one of the dropdown's choices), a number field holding text that is not
    a number, and an integer field holding anything but a whole number (such as `1e1` or `1.5`).

    **Actions with several instruction definitions.** When the enabled definitions for one action
    disagree on parameters (names, types, required, default or enum), the form on the Actions tab,
    and the REST and MCP lists, show the plugin's own documented inputs instead of any one
    definition's. A definition that stores no parameter schema is not compared. In those
    documented inputs, each of default, description and choices is kept only where the plugin's
    definitions agree on it (a dropped description is empty); an input is marked required only if
    all of them require it, and one that only some declare has no default. Among the built-in
    definitions this applies to `echo.sql`, `files.get_version_info`, `files.replace`
    and `windows_updates.patch_connectivity`. On the Actions tab, a plugin with more than 500
    enabled definitions uses the built-in documentation, as do the plugins after it.

    **The action list over REST and MCP.** `GET /api/v1/hardware/{id}/actions`
    ([REST API](rest-api.md)) and the MCP tool `list_device_actions` ([MCP](mcp.md)) return the
    action list without the dashboard. Unlike the tab, both also list the firewall containment
    actions while the containment controls are hidden. Both need `Inventory:Read` and
    `Execution:Execute` for the device and refuse `supervised` MCP tokens. A person's `readonly`
    token is refused on both; an engine credential (always `readonly`) is refused by MCP and
    admitted by REST on its RBAC grants. Parameters taken from
    instruction definitions are included only for a caller with a global
    `InstructionDefinition:Read` grant: otherwise, and for service-scoped tokens, they are
    omitted and `definition_parameters_included` is `false` (with RBAC off, a user with no role
    assignment also gets `false`; it is also `false` when the definitions cannot be read and for
    an offline device). Running an action is checked separately: `POST /api/command`
    requires `Execution:Execute` as a global grant, so an operator whose grant is only a
    management-group role can see a device's actions but is refused when running one there.
    Dispatch also checks the permission named in the action's `classification`, and its
    `execute_gate` can require an administrator or an approval.

- **`/software`** — installed software by application, version and device, rebuilt on the
  catalogue model that the REST and MCP twins (`GET /api/v1/inventory/software/catalogue`,
  `query_software_catalogue`) share, so the page, the API and the agent tools cannot
  disagree.
  - **Find software** (the first block on the page). Type a package name and press **Find**
    to see how many installs and devices carry it, where, and how fresh the data is. The
    search runs the same model as `GET /api/v1/inventory/software`, so the counts equal that
    route's `totals` and the table rows are its rows, with the REST call shown under the
    box (copy it into a script) and **Export CSV** pointing at that route (the components
    route for a Java, Python or Node search) with `format=csv`. Name matching is exact. Add an exact version, or a from/to range (inclusive,
    in the catalogue's version order), to narrow it. The **Applications** chip searches
    installed applications; **Java**, **Python** and **Node** search the components found
    inside applications (`GET /api/v1/inventory/software/components`), and say plainly that
    a device that has not sent its component list cannot be ruled in or out. The table runs
    application, then version (newest first on each page), then device. An application row
    shows the OS, install location, install type, status (current, unconfirmed or disabled),
    when a report last confirmed the install, and **Last synced**. A component row shows the
    OS, component, version (and where it was read from), path, the application folder it
    sits in, status and **Last synced**; it has no install type or last-confirmed column.
    **Last synced** turns amber after 48 hours. **Load more rows** continues from the
    cursor. For component searches the count card also shows how many of the devices are
    **Not confirmed, or silent for 72 h**, with a link that lists only those; installs searches
    carry no such figure because the model does not return one. An account scoped to
    management groups gets the rows on its own devices and no fleet count (a count of part
    of the fleet could be read as the whole), and a store that does not answer shows a retry
    banner, never an empty table. Every search is audited, under the verb of the REST route it
    mirrors: `inventory.software.query` for an application search and `inventory.components.view`
    for a Java, Python or Node search.
  - **Metrics strip.** Inventory coverage (devices reporting software, devices connected
    now, devices not seen in 48 hours), Titles and publishers, Installs with a
    Windows/macOS/Linux bar and the average per device, Stay current (installs on their
    title's newest version seen in the fleet, a proxy and not a vendor feed), Version
    sprawl (titles on three or more versions; click it to filter to just those) and
    Unsigned packages (rpm only). Figures that cannot be computed show a dash, never a
    guess. A link under the strip reveals five faded tiles for metrics that need data
    Yuzu does not hold yet (end-of-support, unused, unauthorised, new titles,
    normalisation). The strip is the fleet-wide hourly rollup and does not change with
    the filters.
  - **Inventory sources.** A panel under the results lists each collector that has
    written inventory (Source, Devices, Last collected). It is the HTML twin of
    `GET /api/v1/inventory/tables` and needs the fleet-wide `Inventory:Read` grant; a
    caller without it sees a note, a degraded store says so, and an empty store says no
    inventory has been collected yet.
  - **Search and filters.** One search box matches title, publisher, ecosystem or the
    source that found the software; chips narrow by kind, ecosystem and found-by; a host
    type-ahead shows a single device's software. The type-ahead lists the first 1,000
    named hosts by name and says so when the fleet has more; a name it does not list
    cannot be selected, so open that device from Hardware instead. Two devices that share a
    hostname resolve to the first one listed; open the other from Hardware. Active filters appear
    as pills with a Clear all, the URL hash carries them (so a view can be bookmarked or shared), and the
    exact REST call the view corresponds to is shown with a copy button. The filter box on an
    expanded devices table filters only the rows already loaded; the catalogue search
    and chips are server-side. Rows and the **versions** and **devices** controls work from the
    keyboard (Tab, then Enter or Space), and pressing an open control again closes its drill.
    The chip rows are built from the server's vocabulary tables, so **Found by** lists every
    collector source and each **Kind** and **Found by** chip's tooltip says what it covers.
  - **The table** lists titles most-installed first, 100 at a time with a keyset
    **Load more**. **Installs** is the exact number of distinct devices carrying the
    title under the active filters (a device carrying one title through two sources
    counts once), and the count line gives the exact totals across every page. Click a
    row for **installs per version** (share bars and a "newest in fleet" mark; the 200 most-installed versions, and the table says when a title may have more) inline, and
    **devices** on a title or on one version for the hosts running it (a host that carries a
    title through two sources, such as an MSI product also found by the registry walk, appears once
    per source there although **Installs** counts it once). The devices table
    links each host to its Hardware record and shows OS, version, ecosystem and source,
    install date and **Last synced** — the device's installed-software sync time, the same
    value the Hardware record and `GET /api/v1/hardware/{id}` show. It pages 100 at a
    time and gains a filter box once more than eight hosts are loaded; the filter applies
    to the loaded rows only.
  - **Exports** are plain download links to the REST routes: the matching install rows as
    JSON or CSV (up to 10,000; the file says if it was cut off) and the titles as CSV.
    The sprawl filter is not applied to install exports.
  - **Sync now.** The button at the top of the page asks devices to re-send their
    installed-software inventory now instead of waiting for the ~24 h cadence. A dialog
    offers three choices: **This device** (offered while the Host box names a listed host),
    **Devices matching a scope expression or group** (a scope expression, or `group:<id>`),
    and **Whole fleet**. For a scope expression the Review step previews the match count
    through `POST /api/v1/scope/preview`; that route needs `Infrastructure:Read`, so if it is
    refused for lack of permission the dialog goes on to the confirm step without a count; any
    other preview error (an invalid expression, for example) is shown in the dialog before you
    can confirm. After you confirm, a
    notice says how many devices were asked to sync and how many were skipped; a repeat that
    joins a run still spreading is told so, and that nothing new was sent, with that run's
    counts. It calls `POST /api/v1/hardware/sync`.
    - **Who may.** The route needs `Execution:Execute`, checked as a **global** grant (or
      RBAC off). An operator whose `Execution:Execute` is limited to management groups is
      refused with `403` for every choice, including a single device. A browser (session-cookie) request must carry an `Origin` or `Referer` naming this site (`403` otherwise; token callers are exempt). The route also
      confines its targets to the caller's own `Execution:Execute` visible set. **Whole fleet**
      needs a **fleet administrator**: an unfiltered `Execution:Execute` and the global
      `ManagementGroup:Write` grant (`403` otherwise).
    - **Confirmation.** A whole group (`group:<id>`) and the whole fleet are refused with
      `400` unless the request carries `"confirm": true`; a single device and a scope
      expression never need it. The page's dialog sends it for **Whole fleet** and for a
      `group:<id>` typed as the scope, once you confirm. An API or MCP caller
      sends `"confirm": true` itself.
    - **Which devices.** A run reaches agents attached to **this server process** only.
      `skipped_offline` counts the devices this server process did not reach that are not too old: it has no live session for them (a disconnected device, or one attached to another server), or the send was refused by the live stream (for example a gateway-attached agent whose gateway lacks the dispatch capability).
      Which devices are candidates depends on the scope: a group or a single named device lists its disconnected members too, but an `__all__` or scope-expression run lists only this server's own sessions plus the shared presence record, so a device that is offline everywhere is never counted, and if the presence read is degraded an `__all__` run lists fewer devices (those attached to other servers are not listed) while a scope-expression run is refused with 503 (the scope could not be evaluated) and sends nothing.
      `requested` and `skipped_offline` therefore describe what this server could reach; they are not a census of the fleet.
      If the fleet list was read partially (unreadable presence), the record's coverage reads `unrecorded` and the run can finish `completed` at best.
      In the run's execution record (#2673) the selected devices that were offline or too old count as intended and not reached, so such a run finishes `completed`, not `succeeded`; devices skipped as already fresh are not intended. For an `__all__` or scope-expression run the record's `population` is `connected_only`. A run with no device to ask (all selected devices offline, too old or fresh) creates no execution record, and a record whose every send is refused is cancelled. Agents older than 0.13.1 are skipped
      and counted separately (`skipped_version`). A request may also carry `last_synced_before`
      (epoch seconds): only devices whose last accepted report is older are asked, and the rest
      are counted in `skipped_fresh`. A scope expression may be up to 1,024 bytes and a device
      or group id up to 256 bytes.
    - **Pacing.** There is no limit on the number of devices. The server sends the request to
      every reachable device at once, and asks each agent to report at a stable per-device
      offset inside `delay_max_s` seconds (at most 86,400; `0` for a run small enough to go
      at once). Every run still spreading shares one budget of 50 reports per second per
      server process, and a run takes at most half of what is free: a run that finds the
      budget used is refused with `429` (`Retry-After`), and one that could not be spread
      inside 86,400 seconds even then is refused with `413`. `delay_max_s` and the
      `estimated_completion_at` derived from it are **estimates**: the budget bounds what the
      server asks for, not the rate reports arrive at, because an agent keeps a fire it already
      armed when that is sooner than the offset it was given, so a device whose own scheduled
      sync is due sooner reports then, as a full send. A fleet run that lands shortly before
      the nightly sync window turns that window's scheduled syncs into full sends at the
      window's own rate. One run can still make many agents upload their inventory within a
      few seconds; see the connection-pool note in [Server administration](server-admin.md).
    - **Joining and the cooldown.** A request for a group, scope expression or the fleet that
      finds a run of the same target still spreading **joins** it: `202` with that run's
      counts and `"joined": true`, and nothing is sent. Callers share a run only when they
      are sent the same devices: administrators share the fleet's run, callers with an
      unfiltered `Execution:Execute` share a group's run, and a caller confined to part of a
      group has runs of their own and never receives another caller's counts. A scope
      expression belongs to the operator who sent it and to its exact text. A request the
      running run does not cover (a later or absent `last_synced_before` over a filtered run)
      is `409` with the time left in `retry_after_ms`. After a run starts, the same group,
      scope expression or fleet waits out a cooldown, 600 seconds by default
      (`--inventory-sync-cooldown`, `0` for none): `429` with `Retry-After`. A run that no
      device accepted does not start the cooldown. A single device is exempt from the
      spread, the join and the cooldown. At most three send loops are alive in a server
      process at once, and a fourth is `409`: the server sends to its targets one after
      another, so each directly connected agent that does not accept the command delays the
      run until the server cancels that agent's stream.
      When a directly connected agent has not accepted a command by the write
      deadline (30 seconds for an ordinary command, at most 32 minutes for the largest), the
      server cancels that agent's stream; a command whose write had not completed is counted
      in `skipped_offline`, and the agent reconnects once it sees the closed stream and the
      commands it has already accepted have finished. A server clock that steps backwards
      cannot lock a key out: a last-run time in the future is ignored. The run state, the
      cooldown and the budget are held in memory in each server process, not across a
      cluster: with several active servers every one paces and joins on its own, and a
      restart forgets them (agents keep the delays they already armed).
    - **Audit and result.** The request is audited as `inventory.sync.request` (the
      whole-fleet row as `software_estate.sync.fleet_wide`) before anything is sent, and is
      refused if the audit row cannot be written. `202` means the request was sent, not that
      the devices have synced: the page's figures change when each device reports back. In
      the `202` body `agents_reached` is the number of agents that accepted the request; the
      audit row's `reached` is the number the run planned to send to. The body also carries
      an `execution_id`: `GET /api/v1/hardware/sync/{execution_id}` reports the frames
      accepted and the agents that armed the sync or failed (the MCP tool
      `get_software_sync_status` reads the same record). An agent answers when it arms
      the sync, not when its report lands, so those figures count requests taken up, not
      reports received. When the run's coverage is recorded, `failed` counts device
      answers only, and `timed_out`, `not_delivered`, `unknown` and `not_reached` are
      reported separately. A silent device is `timed_out` after 300 seconds plus
      `delay_max_s` (at least 660 seconds).
  - **Who sees what.** The catalogue is a fleet-wide aggregate that cannot be narrowed to
    a management group, so the fleet view, the strip and the version counts need an
    unfiltered `Inventory:Read`; a management-group-scoped account is told so and refused
    (audited as denied); the notice points to Hardware (open the device from
    Hardware, **Installed software**, **Open in Software**) and carries a
    **Clear all filters and reload** link. A scoped account can still use the host view
    and the devices tables for devices in its scope, through that **Open in Software**
    link on a device's Hardware **Installed software** lens (it opens
    `/software#host=<agent_id>`) or a hand-typed address of the same form; the page has no
    host-name type-ahead for them; there the "newest in fleet" mark is
    blanked, no fleet
    figures are read, and device counts omit "of M". A scope wider than 10,000 devices is
    applied after the read in at most four bounded reads, so a devices page can come back short or
    even empty while **Load more** is still offered; keep loading. Service-scoped API
    tokens are denied outright.
  - **Audit.** Every call that serves data (or is refused on scope) is audited, not only the first page: `inventory.software.catalog`
    (title pages), `inventory.software.versions` and `inventory.software.query` (devices
    tables and Find software application searches; Find software component searches write
    `inventory.components.view`). A continuation page is tagged `page=continuation`; a degraded read is
    `failure`; a refused caller is `denied`, as is a devices page that drops devices through the
    scope post-filter or names an `agent_id` outside the caller's scope. See [Audit log](audit-log.md).
  - **Degraded or refused.** A store that cannot answer shows an unavailable banner with
    a Retry button on the catalogue and a plain retry notice on the version and device tables, never an empty table. A malformed filter in the URL shows a notice
    and reads nothing; use the **Clear all filters and reload** link, which drops the
    stored filters. A Load-more token from a different filter set or from before the
    latest hourly refresh shows a notice and reads nothing; reload the page to restart
    from the first page.
  - **Removed routes.** The standalone **Find software** tab and the old Devices-tab
    fragments are gone: `/fragments/inventory/find`, `/fragments/inventory/find/results`,
    `/fragments/inventory/devices` and `/fragments/inventory/device` return `404` for an
    authenticated caller (an unauthenticated request is redirected to the login page
    first, like any other dashboard path); `/inventory` itself still redirects (`302`) to
    `/hardware`.

**On store degradation** the **`/software`** catalogue, its inline version and devices tables, and
the CI record's **Installed software** lens — the *authoritative* reads — show an
explicit **"unavailable"** banner rather than an empty table, because an empty table
would read as "installed nowhere", the fail-open the authoritative-read contract
(ADR-0016 §7) forbids. The **Hardware list** itself (hostname/OS/status/last-seen/IP/
DEX/version) is sourced from the endpoint-state store (a failed read is reported as such, never shown as an empty roster), with the
CI and Tags columns layered on top from a best-effort `DeviceInventoryStore`/tag-store
read — a *whole-store* degrade there is now its own explicit "CI columns unavailable" /
"Tags unavailable" banner (an improvement on the old Devices tab, where a
`DeviceInventoryStore` degrade during the list render was indistinguishable from "not
yet synced"); a FAILED roster read (not only an unwired provider) shows a dedicated
"roster unavailable" banner rather than an empty table, makes `GET /api/v1/hardware`
answer `503` with `retry_after_ms`, and audits `result=failure` (see Troubleshooting
for where to look). On the dashboard's CI record, an unreadable roster with no CI
record to show reads "roster unreadable"; otherwise the record is shown with a note
on the Overview lens that the device identity is unavailable. **REST:** `GET /api/v1/hardware/{id}`
distinguishes "not found" (`404`) from "roster unreadable" (`503`, the device was not
otherwise found: CI record readable-and-absent, no software, no tags) from a record
served with a degraded identity (`identity_state: degraded`). **REST:** a degraded CI store
alongside a degraded roster is a `200` carrying both `identity_state` and `ci_state` as
`degraded`. The **per-device CI record's Overview lens**, by contrast, has always been
an authoritative three-state read: found / genuinely-not-yet-synced ("no CI record
synced yet") / degraded (an explicit "CI record unavailable" banner) are never
conflated. Both degraded displays also appear while the server's collation gate is not
Trusted (a PostgreSQL collation mismatch, or no conclusive collation check yet): the CI
read is then not attempted, so the degrade is the gate and not a failed read, and
`yuzu_inventory_read_degrade_total` does not move; see "PostgreSQL collation version" in
[Server administration](server-admin.md#postgresql-collation-version).

The Hardware list and its KPI strip serve at most the 100,000 most recently seen
endpoints within the 30-day window. A fleet above that sees a **"Partial list"** notice
above the table (and `roster_truncated: true` with `roster_cap: 100000` in the REST and
MCP bodies): the list is still served, it holds the newest 100,000, and everything that
counts it is a lower bound. The KPI counts (Total, Online, Offline, Stale) are shown as
"at least" (`≥`), the REST `total_matching`, `pagination.total`, `devices_omitted` and
`kpis.*` are lower bounds, and a search or filter that finds nothing does **not** prove a
device does not exist. Open the device's record, or call `get_hardware_ci` /
`GET /api/v1/hardware/{id}`, to confirm one device: that read goes straight to the
device's row and is exact at any fleet size (for a device seen within the roster window). The notice is worked out afresh on every
read, so it disappears by itself when the fleet is back under the cap; the list is never
refused because of it. The Dashboard's device estate for a caller with fleet-wide read is
an exact count of every endpoint in the window, so it can read higher than the Hardware
list's "at least" figure on a fleet over the cap; a caller confined to a scope sees the same
"at least" label on the Dashboard. The cap counts distinct enrolled
`agent_id`s seen in the window: a device that disconnects cleanly stays listed as
Offline for the full 30 days (#5678), and a device re-enrolled under a new `agent_id`
appears as two rows until the old one ages out. The per-device record's offline
identity fallback is a direct lookup by `agent_id` within the same 30-day window, so an
offline device outside the newest 100,000 still shows its identity. The Software and
Quarantine pages' hostname column is display-only and reads the same capped roster: a
device outside it shows its `agent_id` in place of the hostname.

The KPI strip's other figures are derived from the same capped roster: the CI-coverage count,
the manufacturer counts and "Showing a-b of N" are lower bounds too, while the median memory
and the CI-coverage ratio describe only the listed devices. The notice says so for the median; the
CI-coverage ratio likewise describes only the listed devices, and only the four count tiles carry the
`≥` mark.

### Known limits above 100,000 devices

The roster cap is a display and read cap, not a tested capacity. Above it:

- Fleet topology answers `413` above the ceiling and cannot be raised past it (#7550).
- The Software and Quarantine hostname column, and the host type-ahead and "of N hosts" count on
  the Software page, show only devices inside the capped roster (a host outside it appears as
  its `agent_id`, or not at all in the type-ahead).
- Every render of the Hardware list reads the CI of the whole roster, up to 100,000 rows, on one
  database connection, and the Home page's confined estate view reads it too for counts that never
  use CI. A burst of concurrent renders on a large fleet can hold the shared database pool (#1783).
- Search, filter and sort run over the capped set, and there is no way to page past the cap
  (#7567). A device seen within the window is always reachable by its id.

A decommissioned device is removed from the roster when `DELETE /api/v1/sle/agents/{id}`
deletes its stored record (#5682); a still-enrolled agent that heartbeats again re-creates
it. A device that is never decommissioned stays listed as Offline for the 30-day window,
and its stored record is deleted 37 days after its last contact.

## Access control

Inventory reads are governed by the **`Inventory`** RBAC securable
(`Inventory:Read`), granted by default to the Administrator, ITServiceOwner,
PlatformEngineer, Viewer, Operator and ForensicsAnalyst roles. (The gate applies to the
inventory REST/MCP surfaces; direct database access is governed by your Postgres
credentials.)

## Troubleshooting

**The `installed_software` table is empty after upgrading agents.** Most likely
the `installed_apps` plugin isn't loaded: the source then reports
`installed_apps.list_inventory` as `not_collected` (token `not_loaded`) and logs
`sync: installed_apps plugin not loaded` at **warn**; the other sources are still reported,
but the device has no application rows. Verify the
agent was built with `-Dbuild_agent=true` (the default for released binaries)
and that `installed_apps` is present in the agent's `--plugin-dir`. The sync also
only runs once per ~24 h per agent (spread across the fleet), so a freshly
enrolled agent populates within minutes (jittered first sync), not instantly.

**One source of a host reports nothing new; its log shows
`sync: <plugin>.<action> … — reported constrained` (or `timeout`, `oversize`).** One of the
collected actions failed, and a failure now affects only that source's section: the other
sources are reported as usual and the failing source keeps its last good rows (nothing is
deleted; they read as unconfirmed). The section's token names the cause:
`rc=<n>` or `truncated` (the action exited non-zero or its output was cut at the capture cap),
the action's own status tokens, the plugin's provenance token for a typed `PARTIAL` result, `unknown`
(the plugin declared no completeness at all, so its rows are not trusted as complete), `bad_status`
(a malformed status row), `no_rows` (an empty `installed_apps` listing: never reported as
"everything uninstalled"), `timeout` (the action did not return within its limit; the worker is left
to finish), `busy` (an earlier run is still going), `rejected` (no worker could be started), and
`rows=<n>` or `bytes=<n>` (`oversize`: more software than one report can carry, so no rows are
sent; review the host's inventory rather than removing a plugin). Typical causes: Windows DISM busy
or `api_unavailable` (the `windows_optional_features` action answers `feature|unavailable|…`), a
constrained Homebrew `packages` read on macOS, or on Linux an unreadable,
symlinked or over-cap snap or flatpak store directory, or a MAC (SELinux or
AppArmor) denial, which makes `store_packages` constrained (tokens
`linux:<source>:<detail>`); the remedy is
read access for the agent identity to `/var/lib/snapd/snaps` and
`/var/lib/flatpak/{app,runtime}`. A Windows host whose token reads
`windows:msi_enum:<code>` has a Windows Installer
enumeration error (for example `1610`, a corrupt registration): `msi_packages.list_inventory`
repeats that status every cycle until the host's Windows Installer registration is repaired, and
its stored rows are kept meanwhile. A token that reads
`windows:msi_prop:<code>` means a product property
could not be read for a reason other than the product not having it (or, as
`windows:msi_prop:oversized`, the value was implausibly long); it behaves the same
way. A token is cut at 64 bytes and characters outside `A-Z a-z 0-9 _ . : = , -` become `_`, so a long
list of constraint tokens is shortened. The server keeps the latest status and token of each source
per device and returns them through `GET /api/v1/inventory/software/plugin-health` (which facets
fail) and `/hosts/{agent_id}` (the device's token per facet), described above under "Collection
health, hosts and the change feed"; the full token list of a facet whose token was cut is the
action's own status row, in the agent's log. Fix
the failing action, or remove its plugin, and the next daily sync recovers; `timeout` and `busy`
are the exception: a worker that never returns holds its plugin's flag across passes and
reconnects, so recovery is the worker returning or an agent restart, and that restart is the
3-second drain and exit code 3 described under "Sections and deltas" (expect the critical
`collector worker(s) still inside a plugin` journal line).

**A Mac's Homebrew software is marked unconfirmed, and the `pkg_inventory.packages` token names a
user prefix (`macos:user_homes:...`, `macos:homebrew_user_prefix:...`,
`macos:homebrew_user_cellar:...` or `macos:homebrew_user_caskroom:...`).**
The agent also walks the `~/homebrew` and `~/.homebrew` prefixes of each home under `/Users`, and a
failed read of any of them makes the whole `packages` answer constrained: the server keeps the
device's stored Homebrew rows, shown as unconfirmed, and no other source is affected. Find the
affected device from its unconfirmed Homebrew row (`GET /api/v1/inventory/software/plugin-health` shows
only whether the facet is affected across the fleet and lists the ten slowest devices), read the
token on `/hosts/{agent_id}`, and look
the detail up here and in the plugin's README (`agents/plugins/pkg_inventory/README.md`, caveats 1
and 4). The tokens never name a user or a path.

| Token (after `macos:`) | Meaning | Remedy |
|---|---|---|
| `user_homes:mounts_unreadable` | The mount table could not be read, so no home is opened. | Clears when the table reads again. |
| `user_homes:network_mount`, `homebrew_user_prefix:network_mount` | `/Users`, a home or a candidate prefix is on a network mount and is never touched. | None while it is mounted. |
| `user_homes:not_a_directory` | `/Users` is a symlink and was refused. It constrains every run. (A symlinked home under `/Users` is skipped silently, as "not a home".) | Make `/Users` a real directory. |
| `user_homes:permission_denied` | The agent cannot open `/Users` or a home: a non-root agent against another account's home (unless its group or an ACL admits it). | Run the agent as root, or remove the prefix (the section stays unconfirmed until then). |
| `homebrew_user_prefix:owner_mismatch` | The prefix is not owned by its home's owner; nothing under it is opened. | Fix the ownership, or remove the prefix. |
| `homebrew_user_prefix:owner_name_unsupported` | A home whose directory name has a non-ASCII, control, pipe or backslash character (or is over 255 bytes) holds a Cellar or Caskroom. | Rename the home, or remove the prefix. It never clears on its own. |
| `homebrew_user_cellar:not_a_directory`, `homebrew_user_caskroom:not_a_directory` | The Cellar or Caskroom is a symlink or a file. | Replace it with a real directory, or remove it. |
| `user_homes`, `homebrew_user_prefix`, `homebrew_user_cellar` or `homebrew_user_caskroom` with `permission_denied`, `symlink_refused` or `io_error` | The directory could not be opened. | Correct its permissions or links. |
| the same four with `entry_cap`, `enumeration_error`, `row_cap`, `byte_cap` or `walk_budget` | A size or time bound stopped the walk (4,096 names per directory, 20,000 rows, 1 MiB of rows, 200,000 entries or 10 seconds per action). | Reduce what the prefix holds. |

A local account can hold its own Homebrew section at "unconfirmed" this way; that is an accepted
trade-off (README caveat 1). There is no switch for the user-prefix walk alone. The collection
setting `plugins.pkg_inventory=false` and the plugin-wide kill switch each switch off all three
`pkg_inventory` facets of the scheduled collection; an on-demand `pkg_inventory.packages` dispatch still
walks the user homes unless the plugin kill switch is set (a kill switch set for one operating system or one action does not stop the
daily collection; see [Collection settings](daily-sync.md#collection-settings)); otherwise remove or re-own the
prefix. A `timeout` or `busy` token recovers when the worker returns or the agent restarts (the
paragraph above). The first sync of a build that fills `install_location` can also add one `remove`
and one `install` per Homebrew row to a carried database's change feed; see [Upgrading](upgrading.md),
section 4.

**A device's Python (or IBM MQ, .NET or Java) rows are marked unconfirmed, but the rest of its
software is still reported; the log shows `sync: runtimes.python constrained (<tokens>) — reported
constrained`.**
The `runtimes` `python` read was constrained, so the agent sent a status-only section for that
source rather than a partial list. The server keeps the stored `python` rows (shown as unconfirmed)
until a read succeeds again and a full section confirms them; no other source is affected. The same
holds for `dotnet`, `jvm`, `middleware` `ibm_mq` and `pkg_inventory` `managers`. The tokens name the cause:
`linux:runtimes:network_fs_skipped` (`/usr/bin`, `/usr/local/bin`, `/var/usrlocal/bin` or
a directory above one of them, such as `/usr/local`, is on a network mount, so it is
never opened), `linux:runtimes:permission_denied`,
`linux:runtimes:symlink_refused` (a symlink at a root that is not a same-action alias;
the rpm-ostree `/usr/local -> ../var/usrlocal` link is covered and is not a cause),
`linux:runtimes:mountinfo_unreadable` and `macos:runtimes:mountinfo_unreadable` (the
mount table could not be read), `macos:runtimes:permission_denied`,
`windows:runtimes:python_reg:access_denied`, the .NET and Java tokens
`windows:runtimes:dotnet_reg:access_denied`, `windows:runtimes:jvm_reg:access_denied`,
`windows:runtimes:jvm:release_unreadable`, `windows:runtimes:jvm:home_unusable`,
`linux:runtimes:release_missing` and `macos:runtimes:release_unparsable`, and any
`<os>:runtimes:row_cap` or `windows:runtimes:python_reg:row_cap` (a walk cap was hit); the `runtimes`
README lists them all. On Linux a Java home with a java binary but no `release` file keeps the source
constrained for as long as it is installed; on macOS the bundle's `Info.plist` supplies the version; on
Windows such a home keeps its row with the registry's version key as its version and the source stays
supported. Fix the named cause; the next daily sync resumes.

**Non-ASCII app names show as `?` after upgrading from a pre-#1662 build.** The
initial `installed_apps` plugin read the Windows registry with the ANSI `Reg*A`
APIs, which return the system code page (cp1252 on Western installs), so any
non-ASCII character in an app or publisher name was stored as `?` (e.g. `Café` →
`Caf?`). This is fixed in the release containing #1662 (the plugin now reads via
`Reg*W` + UTF-8). After upgrading an agent, the corrected names land on that
agent's **next daily sync** — typically within hours. The first report of an agent of
this build sends every source in full (it holds no acknowledged set yet); a later
correction lands as a delta of the changed rows (the old `?`-mangled rows leave the
section and their corrected twins arrive); this source has no weekly full resend to
wait for. Until then, an
exact-match query (`WHERE name = 'Café'`) returns zero rows for that device. To
force the refresh immediately on a device, use **Sync now** for it (or the REST
or MCP sync request), which sends every section in full; restarting the agent
does not, because the agent reloads what it last reported and sends only the
changes. Note that app *counts* can rise slightly after the
fix: names that previously collapsed to the same `?`-mangled string (e.g. two
different non-ASCII apps) now separate into distinct rows.

**A generic (non-typed) inventory source never appears, with no error visible
to the reporting agent.** Reachable only via gateway-proxied agents
(`GatewayUpstreamServiceImpl::ProxyInventory`); the direct
`AgentServiceImpl::ReportInventory` path never writes generic sources to
`InventoryStore` at all, by design, regardless of depth, so a direct-connect
agent cannot hit this case. For a gateway-proxied agent: the agent's own
report is still acknowledged even when the server silently rejects one
over-depth source blob (nesting past `kMcpMaxJsonDepth`, json-dump-depth-guard
fix) - unlike a store/pool degrade, this is not surfaced back to the agent. Because ADR-0016's hash-skip only
resends a source when its content changes, an agent whose plugin keeps
reporting the SAME malformed shape never resends it, so the source stays
permanently, silently absent from `InventoryStore` until the plugin itself
stops emitting the over-depth shape. **Restarting the agent alone does not
help** - unlike the non-ASCII-names case above, there is no cached mismatch
for a restart to force-resend against. Diagnose via
`yuzu_inventory_ingest_total{source="__generic__",outcome="rejected_depth"}`
(non-zero means at least one agent has hit this) and the accompanying
`spdlog::warn` log line, which names the real agent/plugin identifiers.
This is a WRITE-TIME rejection (the source blob never reaches `InventoryStore`
at all); the distinct READ-TIME signal for a record that already made it into
the store but is excluded when a later query evaluates it (over-nested or
malformed `data_json`, #4496 + follow-up) is documented under
[REST API → `POST /api/v1/inventory/evaluate`](rest-api.md#post-apiv1inventoryevaluate).
The two share a root cause only for the over-depth shape: the write-time guard
above checks nesting depth on the raw wire bytes and never attempts a JSON
parse, so a syntactically malformed but shallow blob passes it untouched, is
stored, and is caught only at read time as `parse_error_excluded` - there is
no write-time signal for that shape.

**A generic inventory read is missing a row, `results_excluded_by_poison` or `results_excluded_by_size` is non-zero, or `GET /api/v1/inventory/{agent_id}/{plugin}` answers `404` for a device that reported.** The row was left out on read, and the counts say so: `results_excluded_by_poison` is the number of rows whose stored text nests deeper than the shared depth bound (the single-record read answers `404` for such a row, the same as for an absent one), and `results_excluded_by_size` is the number of rows too large for the response budget on their own. Ingest rejects an over-depth blob (the `rejected_depth` outcome above, with the `YuzuInventoryGenericBlobRejectedDepth` alert), so a row that is excluded on read was written to the database directly. There is no metric for the read-side exclusion. On the versioned REST routes and the MCP tools the count in the response is the only signal; the legacy `/api/inventory/*` routes and the evaluator (`POST /api/v1/inventory/evaluate`, `from-inventory-query`) also write a WARN log line naming the agent and plugin (`excluding agent=<id> plugin=<name> - data_json nests too deeply`). To clear it, find the row in the database (`inventory_store` schema) and delete it; a replacement with a valid depth is served on the next read. A row outside the caller's management-group scope also reads as `404` or as no row, with no count: check the caller's scope before suspecting the data.

**A `need_full` spike right after deploying the blob-v2 release is expected.**
The v2 contract reformats the canonical content hash (12 fields instead of 4),
so every agent's first post-upgrade report mismatches its stored v1 hash and the
server nacks `need_full` — one full resend per agent, phase-spread across the
~24 h sync window, then hash-skip resumes. Watch
`yuzu_inventory_ingest_total{outcome="need_full"}` fall back to baseline within
a day. During a mixed-version window the loop is bounded, not broken: an **old
agent against a new server** (or a new agent against an old server) settles into
roughly one hash-only nack plus one full resend per day — data stays correct,
and it ends when the lagging side upgrades. Deploy **server first, then agents**
(the platform's normal order).

**Observability.** The server emits `yuzu_inventory_ingest_total{source,outcome}`
(outcome ∈ `stored` / `touched` / `need_full` / `error` / `dropped` / `rejected` /
`rejected_depth` / `deferred`: `deferred` is a report skipped without being read or written, not a failure (for `device_ci`, because device-CI writes are paused by a PostgreSQL collation mismatch and the agent was told to resend; see "PostgreSQL collation version" in [Server administration](server-admin.md#postgresql-collation-version)), `rejected` is a whole report rejected at the source-map cap,
`rejected_depth` is a single generic (non-typed) source blob rejected for
nesting past `kMcpMaxJsonDepth`, kept as its own outcome specifically so it
does not page the `YuzuInventoryReportRejected` alert's source-map-cap
runbook - its `source` label is always the fixed sentinel `__generic__`,
never the reporting plugin's actual name, so a query for a specific
plugin's `source` label will not find it there) - watch the `need_full`
and `error` rates to spot a fleet whose hash-skip is degrading or whose
ingest is failing. Four further series sharpen the picture:

- `yuzu_inventory_ingest_duration_seconds{source,phase}` (histogram) — how long
  applying one source's report holds a pooled Postgres connection (advisory lock +
  the atomic replace, whose inserts are now batched into a single `unnest()`
  statement). `phase=full` is the full-payload replace; `phase=hash_only` is the
  cheap hash-skip compare + `last_seen` bump; `phase=v3` is a sectioned report's
  apply (up to 32 sections in one transaction) — split so the steady-state
  hash_only majority doesn't bury the `full` and `v3` tail, the pool-pressure
  signal under a cold-cache `need_full` herd.
- `yuzu_inventory_read_degrade_total{reason, source}` (counter, reason ∈ `store_not_open` /
  `pool_acquire_timeout` / `query_error`, plus `sections_query_error` for `source="device_ci"` only: the hardware record read answered but its v2 sections did not, the case the REST record route answers `503` and the MCP tool with a retryable error, where `query_error` is the record read itself failing; plus `keyed_read_budget` for `source="device_ci"` only: the Hardware list's roster-keyed CI read ran out of its overall budget between chunks, so the list shows "CI columns unavailable" and never partial CI; plus `admission_full` for `source="installed_software"` and `source="ca_issued"` only: a `/crypto` read refused by its in-flight bound before any store call; source ∈ `installed_software` / `device_ci` /
  `software_licensing` / `product_registry` / `app_usage` / `generic`, and the `/crypto` sources `ca_issued` (Yuzu-issued certificate reads) and `crypto_layout` (dashboard layouts), see [metrics.md](metrics.md#crypto-dashboard-metrics)) — an
  **authoritative read** that returned
  a degrade (no data) rather than a silent empty. A degrade caused by the server's collation gate (a mismatch, or no conclusive collation check yet; see [Server administration](server-admin.md#postgresql-collation-version)) is NOT counted here, because that read is refused before the store is called. `/readyz` stays green under pure
  pool saturation, so without this counter a degraded fleet software query is
  otherwise invisible. The per-degrade WARN is sampled per site — the leading edge
  of each outage *episode* (a degrade arriving after a quiet gap), then every 100th
  within it — so a fan-out outage can't flood the log while a second, later outage
  still logs its onset rather than staying silent; the counter is the continuous
  signal.
- `yuzu_inventory_stale_agents{source}` (gauge) — agents that have not synced this
  source within the staleness window (two missed daily cycles), a freshness /
  liveness signal sampled on the metrics sweep. Staleness keys on the **server
  receipt time** (`inventory_state.last_seen`), not the agent's `collected_at`, so a
  future-skewed or hostile agent cannot pin itself "fresh" and hide a dark endpoint
  (#1685). On a degrade the gauge **holds its
  prior value** (it is never set to a false `0`), so pair it with the counter below
  to know whether a low reading is current.
- `yuzu_inventory_stale_count_unavailable_total` (counter) — the freshness count
  could not be computed (pool saturation / query timeout) and the gauge above was
  held at its prior value. A non-zero rate means `yuzu_inventory_stale_agents` may
  be **frozen, not genuinely low** — the freeze-detector that travels with the
  gauge (the freshness count uses a tighter 250 ms budget than the read paths, so
  it can stall while `yuzu_inventory_read_degrade_total` stays quiet).
- `yuzu_fleet_inventory_sync_skipping{source}` (gauge) — agents currently
  heartbeating whose `source` skipped its latest collection cycle(s), from the agent
  heartbeat tag `yuzu.sync.<source>.skip_streak` (written by agents that include the skip-visibility
  change, #5327). `installed_software` no longer skips a report on an agent of this build (a failing
  source is a status-only section instead), and the gauge's label is fixed to `source="installed_software"`,
  so on a fleet of this build it reads 0 (it is kept, not removed). The sources that can still skip a
  cycle (device CI, licensing) set no skip reason, and the agent publishes the skip tags only with
  one, so on this build no source publishes them. The cause is in the agent's own log (the
  `sync: … — skipping this cycle` warning).
  Published every sweep, 0 included. The gauge only counts agents that emit the
  skip-streak heartbeat tag: an agent that does not emit it (older agents, during a
  rollout, or in a mixed-version fleet) contributes zero even when its collector is
  skipping, so a zero gauge does not establish that all collectors are healthy.
- `yuzu_inventory_ingest_dropped_total{reason}` (counter, reason ∈ `store_not_open` /
  `pool_acquire_timeout` / `query_error` / `invalid_key` / `source_limit` / `stale`) — generic-store
  (ADR-0037) upsert calls that did not persist. `invalid_key` is a blank key, or a
  plugin name over 128 bytes (or an agent id over 256 bytes), which is dropped with a
  sampled `WARN` while the report's other entries are stored. That refusal is permanent: an
  over-bound key is refused on every report. An `invalid_key` refusal is not fail-soft: nothing
  repairs it until the entry changes, and `YuzuInventoryReportEntriesRefused` fires on one.
  `source_limit` is a new source name from a device that already holds 1,000 generic records;
  it is refused on every report the same way, and the same alert fires on one.
  For the other reasons ingest is fail-soft (the next
  changed/full report re-sends the blob, bounded by the weekly full floor), so alert on a
  **sustained rate**, never on presence;
  `reason="stale"` in particular spikes benignly for the duration of a server clock
  step-back and self-heals (the stale-overwrite guard compares receipt-clamped
  timestamps).
  `YuzuGenericInventoryPersistenceDropped` warns only after the rate of a reason other
  than `stale`, `invalid_key` or `source_limit` remains non-zero for 15 minutes, avoiding alerts
  for a single self-healing report or expected clock-step stale suppression;
  `invalid_key` and `source_limit` refusals are left to `YuzuInventoryReportEntriesRefused`.
- `yuzu_inventory_bulk_read_excluded_devices_total` (counter): devices the fleet-wide reads
  (evaluate and from-inventory-query) left out for the per-device limit, summed over reads, so
  one device counts once per read. Present at 0 on every boot.
- `yuzu_inventory_typed_purge_rows_total` (counter) — stray typed-source rows removed from the
  generic store by the background boot purge. Present at 0 on every boot; it rises only after
  an upgrade or rollback that left such rows. The pass runs once per boot and then stops, so a
  flat counter after the first minutes is normal.
- `yuzu_inventory_typed_purge_failures_total` (counter) — background purge passes that gave up after a failed
  batch (closed store, pool timeout, SQL error, 20 s statement timeout) through its retries with backoff
  at smaller batch sizes, or because typed rows stayed locked by another session across the retries
  (that path retries without halving). The pass is not retried until the next boot; **a restart re-runs it**, which is the remediation once the database is healthy;
  stray rows stay unreadable meanwhile. Any non-zero value after a boot is worth a look at the
  Postgres pool, not a page. Readiness does not depend on the pass.
- `yuzu_inventory_query_truncated_total` (counter) — generic-store reads that hit their
  row limit (which includes an ordinary full page of the paged query) or the 8 MiB
  aggregate payload cap. On the result-set producer path a cut read pairs with 503s
  (`INVENTORY_QUERY_TRUNCATED: row_cap` or `byte_cap`) from
  `POST /api/v1/result-sets/from-inventory-query` (see #2633); on
  `/inventory/evaluate` it pairs with `truncated: true` and `truncated_reason`
  (and `result_truncated_by_cap: true`) responses.


The **catalogue rollup** (the `/software` page's precomputed counts, refreshed
hourly by the background `SoftwareCatalogRollup` thread) emits three further series:

- `yuzu_inventory_catalog_rollup_total{outcome}` (counter, outcome ∈ `success` / `error`)
  — one per recompute attempt that completes or fails (a shutdown-cancelled attempt is
  not counted as an error); both outcome series are seeded at 0 when the rollup thread
  starts, so the first failure is an increase a rate rule can see. A rising `error` count with a frozen
  `…_last_success_timestamp` means recomputes are failing (PG outage, a statement over
  its 60 s limit, or the 10-minute whole-refresh limit exceeded at scale) and the
  catalogue is going stale; keep-last-good serves the prior rollup meanwhile, except for
  a first refresh that has no last-good (a fresh deployment whose refresh fails or never
  fits its limit), which leaves the catalogue "building" for as long as the refreshes keep
  failing; on a fleet above the ceiling below that is permanent until the rollup is made
  incremental. The first-boot `building` window and what reads it are described in
  [upgrading.md](upgrading.md). The failing statement and its cause are in the server log (warning).
- `yuzu_inventory_catalog_rollup_duration_seconds` (gauge) — the last recompute's
  whole-refresh wall-clock. Compare it with the two compile-time limits (not flags): 60 s
  per statement and 600 s for the whole refresh. A value rising towards either is the
  leading indicator that the fleet is nearing the ceiling below. (A gauge, not a
  histogram: at one sample/hour percentiles add nothing.)
- `yuzu_inventory_catalog_rollup_last_success_timestamp` (gauge, epoch seconds) — the
  primary liveness signal; it is the source of the Software tab's "updated N ago" stamp.
  **Seeded to `0` at startup** so the series always exists (a never-succeeded server is
  still alertable). Alert on `time() - this > 7200` **guarded by `and this > 0`** — the
  `> 0` guard skips the cold-boot "building" window (epoch 0); the never-succeeded /
  ongoing-failure case is caught by `…_rollup_total{outcome="error"}` instead.

**Catalogue rollup grain and KPIs.** The rollup keeps one precomputed row per title x
filter grain x distinct dimension combination, where the grain is which of kind, ecosystem
and source are fixed (eight grains, from "title total" to "one exact combination"); a title
therefore has between 8 and 8 x C rows (C = its count of distinct kind/ecosystem/source
combinations), and every read is one exact lookup, never a sum. The refresh runs in one
`REPEATABLE READ` transaction: one `GROUPING SETS` pass fills every grain (about three sorted
passes of `installed_software`), one further pass computes the exact per-OS-family split, and
the fleet-newest version of every title is folded from `version_rollup` through a server-side
cursor into a transaction-scoped temp table with memory bounded by the batch size, not the
title count. The refresh keeps the 60 s per-statement limit, gains a 10-minute whole-refresh
limit (both compile-time), and aborts cleanly (last-good rollup kept) on shutdown.
Scale ceiling (measured on PostgreSQL 18.6 with synthetic data at about 450 rows per
endpoint, on one M-series host with a warm cache and 4 MB `work_mem`; read it as plus or
minus 40%): the `GROUPING SETS` statement costs about 12.8 times the former single
`GROUP BY` (37 s against 2.9 s at 1.8M installed rows; the whole refresh about 6.5 times)
and reaches the flat 60 s statement limit at about 2.7M installed rows, roughly 6,000
endpoints. A fleet already over that size at the v8 upgrade has no last-good rollup, so its
catalogue stays "building" until the rollup is made incremental; a fleet that outgrows it
later keeps serving the last-good rollup while its "updated N ago" stamp ages. A Windows endpoint
that also reports MSI products adds roughly 120 rows (118 in one capture) to that 450-row basis, about a
quarter more, so a fleet of such endpoints reaches the same limit at about 4,700 endpoints rather than
6,000 (arithmetic from the figures above, not re-measured). The `hardware.drivers_inventory` source adds
one row per signed driver on Windows and per loaded kernel module on Linux. The collector stops at 4,096
rows and reports the source `constrained` (token `windows:drivers_inventory:row_cap` or
`linux:drivers_inventory:row_cap`) rather than send a partial list. The typical
counts are not measured (about 100 to 200 kernel modules on Linux is an estimate, and a Windows count
has none yet), so read the figures as a bound, not a forecast: on the 450-row basis plus 120 MSI rows, a
Windows endpoint with 300 to 600 drivers would reach the limit at about 2,300 to 3,100 endpoints, one at
the cap at about 600, and a Linux endpoint with 150 modules at about 4,500 (arithmetic from these
assumed counts, not measured; there is no per-source off switch, only the `hardware` plugin's kill
switch). The server's
database role needs the `TEMPORARY` privilege (the default `PUBLIC` grant; re-grant it after
a `REVOKE TEMP` hardening), because the refresh uses a transaction-scoped temporary table;
without it every refresh fails with a permission-denied error (SQLSTATE 42501) and the
catalogue stays "building". The [`/crypto` page](crypto.md) does not depend on that: while the catalogue is not fresh (never built, or older than two hours) it reads its package names live from `installed_software` instead (always, on a fleet above about 2.7M rows, until the rollup is incremental). A rollback to an older binary is clean: its grain-less refresh
and read treat every row as a title-grain row (each title once). On an upgrade with older
replicas still running, restart them promptly: the v8 `DROP` queues behind an old replica's
refresh and dies at the pool's 10 s `lock_timeout` (the new server then refuses to start,
fail-closed). A mixed old/new window has three transient asymmetries until each side's next
hourly refresh: an old replica's read lists every grain row the new binary wrote (8 to
8 x C per title), and after an old replica's refresh the new binary's filtered reads are
empty (not "building"), and the KPI numbers stay at their last new-binary values under a
fresh "updated" stamp.

KPI definitions: total installs = distinct (device, title) pairs; the OS split counts each
(device, title) pair once per OS family derived from the ecosystem; stay-current = distinct devices on each title's exact newest
version string divided by distinct devices carrying the title, over every title with a known
version (equivalent spellings such as `1.0` and `1.0.0` are not merged); "newest" is decided
by the catalogue's own transitive version order, which agrees with the NVD comparator on its
documented examples; version sprawl = titles on three or more versions; rpm unsigned = the
unsigned share of rpm installs. After an upgrade the catalogue reads "building" until the
first refresh completes (the rollup tables are derived data and are rebuilt, never migrated).

Shipped alert rules live in the `yuzu-inventory` group of
`docs/prometheus/yuzu-alerts.yml`: `YuzuInventorySustainedIngestErrors` (a non-zero
`error` rate held for 15m), `YuzuInventoryHighNeedFullRatio` (>20% of ingests are
`need_full` for 15m — hash-skip is not taking, so agents keep re-sending full
payloads; ingests counted `deferred`, the device-CI writes paused by a collation mismatch, are
left out of the denominator), `YuzuInventoryDroppedBlobs` (an over-cap blob, or a v3 blob that cannot be split into
sections, dropped + nacked),
`YuzuInventoryReportRejected` (a whole report rejected at the source-map cap),
`YuzuInventoryGenericBlobRejectedDepth` (a generic source blob rejected for
nesting past `kMcpMaxJsonDepth`, json-dump-depth-guard fix),
`YuzuInventoryReadDegraded` (a read returned a degrade, by reason),
`YuzuInventoryIngestSlow` (full-payload and sectioned (`phase=~"full|v3"`) ingests
holding a connection >10s — a leading pool-saturation indicator),
`YuzuInventorySectionIngestRefused` (warning: a v3 section was refused, `outcome="rejected"`,
at least once in the last day, so a single refusal is enough; the refusal is a grammar failure
that never self-heals, so fix the agent, except `facet="unknown"`, a version-skew incident fixed by reprovisioning matching builds),
`YuzuInventorySectionDeltaMismatch` (warning, held 1h: at least 5 `outcome="mismatch"` sections in
the last day for one facet and more than 5% of that facet's sections; a delta or component section
did not verify and is rolled back, the agent resends it in full, and a few a day are expected; a
sustained share means the agent's section writer and the server disagree about the row set, and a
component section that names one kind and path twice fails on every resend), and
`YuzuInventoryStaleCountUnavailable` (the freshness gauge may be frozen).

A **recording rule**, `yuzu:inventory_ingest_duration_seconds:p99{source,phase}`,
ships in the same group: it precomputes the 99th-percentile ingest duration per
`(source, phase)` over a 10m window (matching `YuzuInventoryIngestSlow`) so
dashboards and any future tighter latency alert read a cheap single series rather
than a fan-out `histogram_quantile` at query time — meaningful only because the
extended 10-60s buckets resolve the tail. Reference it directly in Grafana panels
or custom alert expressions; it returns no data unless the shipped rules file is
loaded.

`YuzuInventoryStaleAgents` ships **disabled** (commented out) in the same group:
the `yuzu_inventory_stale_agents` gauge has no fleet-size-independent absolute
threshold (`>50` is day-one noise on a 100-device pilot and 0.1% ambient churn on a
50k fleet), and a fleet-relative ratio against `yuzu_fleet_agents_healthy` needs
explicit `on()/group_left()` matching with a denominator caveat. **Enable it** once
you have observed your fleet's normal stale-count baseline and set the threshold to
~5–10% of your expected active fleet; correlate with `yuzu_fleet_agents_healthy` to
separate "agents offline" from "sync source broken / disabled". Also
correlate with `yuzu_fleet_inventory_sync_skipping{source="installed_software"}`: a
host counted there is online but its collector is skipping (the reason is in that agent's
log, and in its `last_skip` heartbeat tag, which no server page or API returns yet); only an agent
older than this build can be counted there, because an agent of this build reports a failing
source as a status-only section instead of skipping the report. The two gauges count different populations (stored-receipt age over 48 h in
Postgres vs live heartbeats, which include hosts skipping for less than 48 h and
hosts that have never reported), so read them side by side and never subtract one
from the other. Agents that do not emit the skip tag (older agents, or during a
rollout) are not counted, so a zero there does not rule out a skipping collector.

**A Windows device's installed-application rows are marked unconfirmed although the agent is healthy.** Since the #4711 hardening, an Uninstall registry root that cannot be opened or enumerated to the end, or one application subkey whose open fails (access denied above all) or whose name exceeds 255 characters, makes `list_inventory` return rc 1, and the daily sync reports a status-only `installed_apps.list_inventory` section rather than committing a shorter inventory as authoritative; the server keeps the device's last good application rows, shown as unconfirmed, and every other source is still sent. `list` and `query` return the `error|` row with rc 1 for the same condition. The agent log carries both halves: `installed_apps: Uninstall root <HKLM-64|HKLM-32|HKCU> could not be fully read -- the collection is degraded` and `sync: installed_apps.list_inventory rc=1 — reported constrained`. Fix the ACL (the agent runs as LocalSystem) and the next 24 h cycle re-collects and a full section confirms the rows. The section's token and the unconfirmed marker are the signals; there is no skip counter for this condition, because the report is still sent.

**The Hardware list shows "Hardware roster unavailable" (or `GET /api/v1/hardware` answers `503`).** The persisted device roster could not be read. Check `yuzu_server_agent_presence_store_failed_total{op="query_stale_within"}`: `reason="store_unavailable"` means no database connection could be obtained (the pool wait is 0.5-2 s, plus up to 10 s to connect to an unreachable database; see `/readyz` `pg_reachable` and the Postgres pool alerts: `YuzuPgPoolSaturated` with `pg_reachable` green points at pool saturation), `reason="db_error"` means the query itself failed (detail in the server's `query_stale_within failed` warn line). The audit row is `inventory.devices` with `result=failure` and detail `hardware roster read failed`; the REST `503` message `hardware roster unavailable` tells it apart from the audit-persist `503` (`audit subsystem unavailable`), which shares the same `retry_after_ms`. The CI-record symptoms ("Device roster unreadable", "Device identity unavailable", the record `503`) share the counter but audit as `inventory.device.ci` / `inventory.device.software`. The banner clears on the next successful read; no restart is needed. A fleet with more than 100,000 endpoints in the window is **not** this fault: it shows the "Partial list" notice with the table, and `yuzu_server_agent_presence_roster_truncated_total` counts each truncated read (a steady state on such a fleet, so it has no alert). The per-device record's identity lookup counts its own failures under `op="find_within"` of the same failure counter.

**The Hardware list shows "CI columns unavailable".** Either the device-CI read failed or ran out of its 20-second budget, so a blank CI cell is a failed read, not "no CI", or the server's collation gate is not Trusted (a PostgreSQL collation mismatch, or no conclusive collation check yet) and the CI read was not attempted. The gate cause does NOT increment `yuzu_inventory_read_degrade_total`, so if the split below returns nothing, check `yuzu_pg_collation_version_mismatch`, the `[PG]` collation lines in the server log and the "What a mismatch pauses and refuses" section of [Server administration](server-admin.md#postgresql-collation-version); it does not clear by retrying and no restart clears it, only a repaired database or a concluded check does. For a failed read: the list reads CI for the listed devices only, in chunks of 10,000 on one connection; split `yuzu_inventory_read_degrade_total{source="device_ci"}` by `reason`: `keyed_read_budget` or `pool_acquire_timeout` points at pool saturation or a slow database (`yuzu_pg_pool_waiters`, `yuzu_pg_acquire_wait_seconds`, `yuzu_pg_acquire_timeout_total`, the `YuzuPgPoolSaturated` alert); `query_error` has its detail in the `DeviceInventoryStore` warning in the server log; `store_not_open` means the store failed at boot. The banner clears on the next successful render; no restart is needed.

**`install_location` is `-` for many Windows applications and every Linux application.** `-` means the OS
reported no location, not that collection failed. Windows reads each Uninstall key's `InstallLocation`, which many
MSI-registered products, SDK and runtime component packages and some system components never populate (182 of
241 rows on one developer workstation); Linux is always `-` by design, since a package installs to many prefixes.
`-` also results from a Windows value longer than 64 KiB or stored with a non-string registry type (applications installed only into a logged-in
user's own hive produce no row at all; see `list_per_user`). `bundle_id` is `-` on Windows
and Linux, and on macOS for a non-bundle location or for a row the bounded bundle-id pass (30 s, at most 5000 applications, one pass in flight) did not reach -- that run also carries a leading `warning|bundle_id_*` row and a CONSTRAINED status, so a `-` from a cut-short pass is never silent.

**The results table shows column headers with nothing under them.** The dashboard splits `installed_apps` rows at
the first `|` (`app` plus one merged cell) while the headers come from the definition. Nothing is lost: read the
seven tokens from `GET /api/v1/responses/{id}`, its `/export` or MCP `query_responses`, or search the merged cell
with the results search box.

### Software title normalisation (server job)

The server turns every distinct installed-software title into a stable identity once an hour, so later software views can group by product instead of by whatever string each endpoint reported.

- **What runs.** A background job reads the distinct (name, publisher, ecosystem) titles the catalogue rollup already computes, and writes one row per title to a permanent title dimension: the canonical publisher, product, edition, category (`web_server`, `database`, `message_broker`, `runtime` or `other`), the package-URL type for package ecosystems, and the version token embedded in the raw name. It works through the most widely installed titles first, in bounded passes of 2,000 titles, and each pass is a single transaction, so a restart never leaves half a batch. With several server replicas, one runs the job at a time.
- **Cadence.** A quiet fleet is checked once an hour. A tick covers up to 200,000 titles or 60 seconds of work in total, whichever comes first. When it stops at either limit with more waiting (a new pack version, or the first run on a large fleet), the next tick starts after 60 seconds instead of an hour, so a backlog is worked off in back-to-back ticks rather than one tick an hour. The same 60 seconds applies right after a server start or upgrade when the catalogue rollup has not yet produced the title list: the job finds nothing to do and keeps checking every 60 seconds until the rollup has produced the title list, instead of waiting an hour. A tick that fails or times out is retried at the hourly interval, because an immediate retry would pick the same batch and fail the same way.
- **The alias pack.** Resolution is driven by a versioned alias pack (`YYYY.MM.N`) stored in Postgres. A seed pack ships inside the server and is loaded on first boot only when no pack exists; a newer server build does not replace a pack that is already loaded (the boot log names both versions). If the pack cannot be loaded for any reason, including a transient database error, the server refuses to start and logs `[PG] Refusing to start`.
- **Settled titles are re-resolved only when something changes.** A title is resolved when it first appears and again when the pack version changes, its product is deleted, or a registry write marks it stale. A curated alias (`POST /api/v1/inventory/software/normalization/aliases`) or a replaced pack (`POST .../pack`) marks every title stale in the same transaction, so the next hourly passes pick the fleet up again; rejecting a queue entry does not.
- **Unnormalized never means guessed.** A title resolves only through a curated or pack alias, or to the product whose key is exactly the title's cleaned-up publisher, product and edition; similar-looking products are never used, so a companion title such as a remote-desktop host does not resolve to the main product. A title that does not resolve this way is labelled `unnormalized`, keeps its cleaned-up publisher, product and edition, and has no product. A name that reduces to nothing once versions and architectures are removed (for example `2019` or `(x64)`) is always `unnormalized`. The title is also added to the curation queue with its device count, so the most widely installed unknowns surface first. The queue follows the fleet: counts are refreshed every hour (only when a count changed, or at least daily) and a title that has left the fleet is dropped and comes back, still open, when the title does. A title a curator has rejected stays rejected, even after the title later resolves.
- **How a title and a publisher are cleaned up.** The product key is built from the publisher, the title and the edition, each cleaned the same way every time. Case is folded for ASCII letters and runs of spaces collapse. A title loses its standalone version words (`2019`, `16.0.1`, `v2.1`; the first is kept as the title's version), its architecture words (`x64`, `(64-bit)`) and a bare `-` separator. An edition word (`Standard`, `Enterprise`, `Pro`, `Home`, ...) is the edition only after a title word: `Windows 11 Pro` is `windows` with edition `pro`, while a title that is one (`Home`) or starts with one (`Pro Display Calibrator`) keeps it as part of the title. The word `edition` right after an architecture word, or after a word taken as the edition, is dropped (`7-Zip 26.04 (x64 edition)` is `7-zip`); a leading edition word kept as part of the title does not arm it (`Home Edition` is `home edition`). A Homebrew `name@version` keeps the name and supplies the version (`openssl@3` is `openssl`, version `3`). A year range such as `2015-2022` stays in the title because it names a runtime generation; a version glued to a name (`python3.14`, `postgresql-18`) is not stripped, since such package names are legitimate, so the seed pack lists those it knows. A publisher loses only the trailing run of legal-suffix words (`Inc.`, `Corporation`, `GmbH`, `L.L.C.`, `Software`, `Foundation`, ...) and never its last word, so `Python Software Foundation` is `python`, `macOS Software Signing` keeps its name and `Software` stays `software`; compound forms such as `GmbH & Co. KG` are not reduced. These rules decide the keys the pack and the curation queue use; see [Upgrading](upgrading.md) for what a change to them does to a server that already holds a pack.
- **Origin labels.** A publisher of the form `via:<ecosystem>` (for example `via:brew`) names where a row came from, not a vendor, so it normalises to no vendor. It is the title's raw key: the queue and `GET .../queue` show it as `raw_publisher`, and a title the pack or a curated alias covers resolves through that alias like a title with no publisher.
- **Editions are distinct products.** An alias binds exactly one edition, and a title is never matched to a different edition of the same product, so SQL Server Standard and SQL Server Enterprise resolve separately and an edition the pack does not list lands in the queue rather than on its neighbour.
- **Automatic product creation is off.** The job does not create products for unmatched titles; they wait in the queue.
- **What is kept, and for how long.** The title dimension is permanent: it keeps one row for every distinct title the fleet has ever reported, and is never pruned. Titles that embed a version in their name (many do) therefore add rows over time, so the table grows with the number of distinct titles ever seen, not with the current fleet. `yuzu_software_titles` shows how many titles are in the current fleet; the table's size is visible in Postgres. A future retention policy would be a separate decision. The curation queue is different: its open rows always mirror the current fleet, and an empty title list (see below) empties it; only each row's first-queued time is lost, because the rows are rebuilt as titles return.
- **Titles that are too long.** A title whose name, publisher and ecosystem together exceed 2,400 bytes is left out of the title list, and so is never normalised or queued; this is far beyond any real software name and exists so that one malformed report cannot stop the whole catalogue refresh. Each catalogue refresh that leaves such titles out writes one warning to the server log with their count.
- **Where to look.** `GET /api/v1/inventory/software/normalization/status` gives the pack version and the title and queue counts, and `GET .../queue` lists the titles waiting for curation, most-installed first (see [REST API](rest-api.md#software-normalisation-curation)). The same operations are MCP tools: `get_software_normalization_status`, `list_software_curation_queue`, `curate_software_alias`, `reject_software_curation` and `replace_software_normalization_pack` each call the same function as their route, under the same global grant and the same audit-before-write rows (the MCP `requested` row omits the correlation id the REST row carries; see [Audit log](audit-log.md)), and the three writes need a supervised-tier MCP token ([MCP tools](mcp.md)); over MCP the whole JSON-RPC request is also capped at 4 MiB before routing. There is no page for this yet. The Postgres tables `product_registry_store.title_dimension` (one row per title) and `product_registry_store.curation_queue`, and the metrics below, remain available.
- **Known limits of the seed pack.** The seed is a starting set, not a measured one. Its Windows rows bind to the `windows` ecosystem only, so the same product reported as an `msi`, `optional_feature` or `macos_pkgutil` title is queued rather than matched. Several raw names will not match what a collector really reports (a locale suffix, or an edition word the real title omits). The version token recorded for a title is its first version-like word, so `SQL Server 2019` records `2019`. A short generic name with no vendor (a `via:` label: `git`, `curl`, `bash`) matches a pack row that carries a product token, so `normalized` does not mean the publisher was verified. And the pack names products with short canonical titles, so a deployment whose registry already holds a longer name for the same product may hold both.
- **Metrics and alerts.** `yuzu_software_titles{norm_status}`, `yuzu_software_unnormalized_ratio` (install-weighted, the headline coverage figure), `yuzu_software_normalization_curation_queue_size`, `yuzu_software_normalization_pack_info{pack_version}` and the job's run, duration and last-success series. `YuzuSoftwareNormalizationStale` fires when no clean tick has completed for over two hours; `YuzuSoftwareNormalizationFailing` fires when two hourly ticks fail within three hours. The ratio is not exported until the title list has had a first non-empty read, and it keeps its last value if the list later becomes empty; an empty list is never reported as a perfect score.
- **When the catalogue rollup stalls.** The job's title list is rebuilt by the hourly catalogue rollup, so it inherits that rollup's limits, including its scale ceiling of about 6,000 endpoints. When the rollup stops completing, the title list stops refreshing, the normalisation gauges freeze at their last values and no new title is picked up, while the job itself keeps ticking cleanly, so neither normalisation alert fires. The signal is the catalogue rollup's own alerts (`YuzuInventoryCatalogRollupStale` and `YuzuInventoryCatalogRollupFailing`): check them first.

### Product governance status

Each catalogue product carries two labels an operator sets through the [REST API](rest-api.md#catalogue-product-governance-status) or MCP:

- **`governance_status`**: `approved`, `prohibited`, `evaluation` or `none` (the default).
- **`managed`**: whether the product is a managed application (default `false`).

No rule acts on either value: marking a product `prohibited` blocks, removes and alerts on nothing. Setting them does not change how titles resolve to products, and replacing the alias pack keeps them. There is no page for them. `GET /api/v1/inventory/software/normalization/products` lists them, and the MCP tools `list_software_products` and `set_software_product_governance` list and set them (see [MCP tools](mcp.md)).

### Software lifecycle (server store)

The server keeps the dates after which a software title or an operating system version is past support, so a later software view can say whether an installed version is supported. The store, the evaluator and the REST routes that import, list and remove the imported rule set exist so far: nothing reads the evaluated state yet (no REST route, MCP tool, page or background job). A Linux device whose operating system declares a support-end date reports it once a day ([daily sync](daily-sync.md#os-declared-support-end-date-os_support)).

- **Two tables, no stored state.** Rules (`lifecycle_rule`) carry a product key, a version prefix, an event (`end_of_support` or `end_of_life`), a date and the public page the date came from. Declared facts (`lifecycle_declared`) carry the reporting device, a product key, one exact version, an event, a date and when that device last repeated it. A declared date belongs to the device that reported it: it is used when that device is evaluated and never for another. A device holds one fact per event, its next report replaces it, and decommissioning the device erases it. The state of a version is computed on every read from those two tables, so changing a rule or correcting a date never leaves an old answer behind.
- **Keys.** A software title is `product:` plus its registry key (for example `product:postgresql:postgresql`). An operating system is `os:<distro id>` on Linux (the version is the distro version), or `os:windows` / `os:macos` with the OS version.
- **States.** `end_of_life` once the end-of-life date has arrived, else `end_of_support` once the end-of-support date has, else `supported` when at least one date is known and it is still ahead, else `unknown`. A version with no rule and no fact is always `unknown`, never `supported`. Every answer names the date and source of each event it resolved; an answer from a rule also names the public page its date was read from, and a host-declared date has no page.
- **Which date wins.** Per event: a date the evaluated device declared and repeated in the last 48 hours first; then `external`, then `imported`, then `shipped` rules; then, only when nothing else exists, the device's declared date that it has not repeated lately, reported as `unconfirmed`. A rule tier that disagrees with the winner raises the conflict flag and is listed. Inside one tier the longest dot-component version prefix wins (`3.8` covers `3.8.10`, not `3.80`; an empty prefix covers every version).
- **A corrected date.** The device's next report replaces its stored date. A declaration the device stops repeating falls below every rule once 48 hours pass.
- **The shipped rules.** The server ships rules for PostgreSQL, Python, Node.js, .NET (runtime and SDK), Ubuntu, Debian and Red Hat Enterprise Linux, each row naming the public page its date came from, in `content/software-lifecycle/rules.csv`. The shipped dates were read from those pages in November 2026. A release whose date could not be confirmed is left out and reads `unknown`; Windows and macOS releases are not covered yet. At every start the server replaces its stored shipped rules with the ones in the binary, so a newer server's rules always apply. Rule files are limited to 256 KiB, 5000 rows and 256 bytes per field, and a file with any defect is refused whole.
- **If the store cannot open.** The schema is created at start, so the database role needs `CREATE` on the database. The server refuses to start, like the other Postgres stores, when the store cannot open or when the shipped rules cannot be parsed, are empty or cannot be loaded; the log line (`[PG] Refusing to start: software lifecycle ...`) states which and why, and `/readyz` lists `software_lifecycle_store` among its checks. An unparseable or empty shipped rule set is a defective build; a failed open or a failed load is a database fault, so check the role's `CREATE` right and then the Postgres log. A read that cannot be answered is reported as unavailable, never as an empty or `supported` answer. The two counters are in [Metrics](metrics.md#software-lifecycle-store-metrics).
- **Importing rules.** An administrator loads a rule file with `POST /api/v1/inventory/software/lifecycle/rules` (global `Inventory:Write`), lists the stored rules of a source with `GET` (`Inventory:Read`) and removes the imported set with `DELETE` ([REST API](rest-api.md#software-lifecycle-rules)). The formats are `csv` and `cle` only. `csv` is the rule-file grammar above. `cle` is a Common Lifecycle Enumeration document (ECMA-428 1st edition, schema 1.0.0). An import **replaces the whole `imported` set** and never touches the `shipped` or `external` rules. The file is read all or nothing: a `csv` body of at most 256 KiB, a `cle` body of at most 4 MiB, and at most 5000 rules either way. An imported CLE rule applies to every version of its product: a CLE record that names one exact version, or a version range, is skipped and counted in the answer's `skipped` list, never stored as a prefix, because the rule model matches by dot-component prefix (a stored `3.8` would also claim `3.8.10`). A CLE identifier that lists more than 5000 aliases is refused. Because `imported` outranks `shipped` for the same event, an imported rule overrides the shipped date for the versions it covers. OpenEoX import is not offered yet: its published schema does not name a product (follow-up: #8000). The same three operations are MCP tools, `list_software_lifecycle_rules`, `import_software_lifecycle_rules` and `delete_software_lifecycle_rules`: each calls the same function as its route, under the same global grant, limits, refusals and audit rows, and is available to a supervised-tier MCP token ([MCP tools](mcp.md)); the whole JSON-RPC request is also capped at 4 MiB before routing, so a large `cle` file whose JSON-escaped form plus the envelope passes that cap is refused by the transport. The catalogue identity and `package_id` half of the lifecycle surface is not part of this and is not built yet (#8357).
- **What is not kept.** A replaced declared date is not kept. There is no prune: the table holds one row per device per event, and decommissioning the device erases its rows. A still-running agent's next report stores the declared date again: stop the agent first and run the decommission again.

## Device-identity inventory (`device_ci`)

A second daily-sync source, **`device_ci`** (ADR-0016 source #3), is live on the
agent and server. It collects the machine's stable hardware/OS identity — a
CMDB-style configuration item — and persists one row per device in the
Postgres schema **`device_inventory_store`** (table `device_ci`): manufacturer,
model, **serial number**, **system UUID**, BIOS vendor/version/date, CPU
model/cores/threads, RAM, a disk summary, **primary MAC** + MAC summary + NIC
count, OS name/version/build, and architecture. Serial number and system UUID are
the CMDB correlation key. Each row also carries **`changed_at`** (epoch seconds, stamped from
the database clock, in the same behavioural-PII tier as the rest of the row): the time the
record's content last changed. It moves only when the content hash changes, so the daily sync
that finds nothing new leaves it alone, unlike `last_seen`. It is deleted with the row when the
device is decommissioned.

The agent's side moved to [The Daily Sync](daily-sync.md#device-identity-inventory-device_ci): how
the record is collected and what it excludes, the Windows reads, scope and privacy, and the sections
and levels the agent sends.

- **Observability.** Ingest shares
  `yuzu_inventory_ingest_total{source="device_ci"}` +
  `yuzu_inventory_ingest_duration_seconds{source="device_ci"}`; read degrades use
  `yuzu_inventory_read_degrade_total{source="device_ci"}` (`reason` is `store_not_open`,
  `pool_acquire_timeout`, `query_error`, `sections_query_error` or `keyed_read_budget`, the Hardware
  list's CI join giving up between chunks; each series appears on its first occurrence). The Hardware
  list reads CI only for the devices on its roster, in chunks of 10,000 on one connection, so a
  listed device is never left without CI by a row cap. The 20-second budget is checked between
  chunks, so it applies only to rosters over 10,000 devices, and one slow statement can still run
  to the pool's 30-second statement bound: the worst case for one read is about 50 seconds of one
  connection. A Postgres setting that logs statements (`log_statement=all`, a low
  `log_min_duration_statement`) records each chunk's id list; set `log_parameter_max_length` to
  limit how much of each id list is logged. The store joins `/readyz` + `/healthz`.
- **VMs / serial-less hosts.** A device with no SMBIOS serial (many VMs) reports
  `serial`/`system_uuid` as the literal `"unknown"` — use `manufacturer`/`model`
  (e.g. "VMware, Inc."/"VMware7,1") to recognise it.
- **Versioned record (v2).** The server also stores a versioned record that adds
  chassis (type, serial, asset tag), baseboard (vendor, product, serial) and a hashed
  machine-id, each with its source, plus typed per-device rows for CPUs, DIMMs, disks,
  swap, volumes, partitions, storage topology, Fibre Channel adapters and iSCSI sessions, each section with its own
  status.
  Volumes and partitions are read on Linux from the mount table and sysfs (partitions also on
  Windows and macOS), storage topology on macOS (APFS containers on internal physical disks) and
  on Linux from sysfs, where it reads `constrained` whenever it lists a layer or meets an LVM
  layer it cannot list; Windows reports `windows:planned` for topology, meaning not read; Fibre
  Channel adapters and iSCSI sessions are planned everywhere. A Mac reports chassis, baseboard and
  machine-id as unsupported (`macos:public_smbios_api:absent`, `macos:os_machine_id:absent`),
  and its one DIMM row is the memory total, constrained `macos:per_dimm_api:absent`; its `cpu` section is constrained with `macos:sysctl_hw_physicalcpu:unread`, `macos:sysctl_hw_logicalcpu:unread` or `macos:sysctl_machdep_cpu_brand_string:unread` when the core count, thread count or brand string could not be read; its one
  swap row names the swap device and carries no sizes, because macOS grows swap on demand and the
  total moves: `total_mb` reads null. A Linux `/proc/swaps` read that is refused is
  `permission_denied` with `linux:swap:denied`. The stored sections are served by
  `GET /api/v1/hardware/{id}` and the MCP `get_hardware_ci` tool, and the Overview lens of the
  device's Hardware page renders them.
  Four derived cells ride beside the stored scalars on `GET /api/v1/hardware/{id}`,
  `GET /api/v1/hardware-ci` and the MCP tools `get_hardware_ci` and `list_hardware_ci_records`:
  `device_type`, `cpu_family`, `cpu_generation` and `marketing_name`, each with a `_source` key
  that is `derived` when the value is set. The server computes them when it serves the record,
  from the stored chassis type, model and CPU model. They are not stored, they do not change
  `content_hash` or `changed_at`, and the Hardware page does not show them. `device_type` is
  `laptop`, `desktop`, `server` or `tablet`, taken from the stored chassis type when there is
  one and otherwise from a Mac's model identifier. `cpu_generation` is the number the vendor
  encodes in the model number, so a model number that encodes none gives a family alone, and a
  CPU model string outside the rules gives nothing. For an Apple chip the family and generation
  name the chip number only (`Apple M3`, generation 3), so a Pro, Max or Ultra tier is not
  reported. For a Ryzen the generation is the first digit of the four-digit model number
  (`7735HS` reads 7), which is the vendor's series number and not the processor architecture
  generation. `marketing_name` is set only for a model identifier in the server's built-in table
  and is `null` for every other, so a Mac whose identifier is not in the table has none. A bare
  `Mac<N>,<M>` identifier that is not in the table gives no device type either when the record
  has no chassis type, while one with a family prefix such as `MacBookPro` or `iMac` still gives
  one. A consumer takes the
  derived cells from every row of a full walk; a delta pull does not deliver them on a record
  whose stored content did not change (see [REST API](rest-api.md)).
  Ten OS and posture values ride in the same `ci` object, each `null` when the agent sent no
  value, and each with a status-only section. A failed or unsupported read gives its reason on the
  section. A section that reads `ok` beside a `null` value has no reason: the read answered and
  held no value (for example an OS with no release name, a Windows host in no directory site, or a
  machine with no hypervisor). Linux does not read MDM enrolment, so `mdm_enrolled` and
  `mdm_provider` are always `null` there, and that alone adds no reason to `mgmt`.

  | Field | Windows | Linux | macOS | Section |
  |---|---|---|---|---|
  | `os_display_version` | `DisplayVersion`, else `ReleaseId` | `VERSION_ID` of `/etc/os-release` | product version | `os_display_version` |
  | `timezone` | the Windows zone name | the zoneinfo name | the zoneinfo name | `timezone` |
  | `last_boot` | unix seconds, floored to a minute | the same | the same | `last_boot` |
  | `os_install_date` | unix seconds, the registry `InstallDate` | the creation time of `/` | the Setup Assistant completion time | `install_date` |
  | `directory_site` | the directory site | `null` (not read) | `null` (not read) | `site` |
  | `encryption_summary` | `full`, `partial` or `none` | `null` (not derivable) | `full`, `partial` or `none` (APFS volumes) | `encryption` |
  | `mdm_enrolled` | `true` or `false` | `null` | `true` or `false` | `mgmt` |
  | `mdm_provider` | the host of the discovery URL | `null` | the management server host | `mgmt` |
  | `vm_flag` | `yes` or `no` | `yes` or `no` | `yes` or `no` | `virt` |
  | `hypervisor` | the hypervisor of a guest or hypervisor host | the same | the same | `virt` |

  `timezone` is the operating system's own name, so a Windows name and an IANA name for one place
  are different strings. `encryption_summary` comes from the per-volume states of the `bitlocker`
  answer: `full` when every volume is `encrypted`, `none` when every volume is `not_encrypted` or
  `suspended` (an encrypted volume with protection suspended counts as off), and `partial`
  otherwise. It is `null` with `agent:encryption_unknown` when a volume is `encrypting`,
  `decrypting` or `unknown`, the listing is partial or the answer lists no volume, and on Linux,
  where the listing names encrypted containers only (an empty listing included), with
  `agent:encryption_summary_not_derivable`. A failed read
  replaces the stored value with `null`; a read that does not complete keeps the stored record.
  `vm_role` is derived by the server when the record is served: `physical`, `vm`, `cloud_pc` (a
  virtual machine whose model contains `Cloud PC` or `Windows 365`) or `unknown` (no `vm_flag`).
  The two model names follow the vendor's device-filter guide and were not checked on such a
  host. It is not stored and does not change `content_hash` or `changed_at`. The Hardware page
  does not show these eleven fields; read them from REST or MCP.
  `blob_version` says which format an agent last sent. A device whose agent is still on
  the original format has **no** section rows stored — read that as "not stored", not
  "the device has none". A section reported `constrained` with reason `server_cap:<n>`
  means the server kept only the first `n` rows; `server:machine_id_shape` on the
  `machine_id` section means the reported machine ID was not a hash and was discarded;
`server:value_shape` on the `last_boot`, `install_date`, `encryption`, `mgmt` or `virt` section
means a value outside its vocabulary (unix seconds of at most 19 digits; `full`, `partial` or
`none`; `true` or `false`; `yes` or `no`) was discarded and the section is served `constrained`;
  `server:row_count_mismatch` means the rows stored for the section no longer match the count
  recorded when the device last synced in full (rows were lost outside the product, for example
  a partial database restore), so the section is served `constrained` and incomplete with its
  `rows` empty: the rows that remain are withheld, not listed (#7165). `server:content_digest_mismatch` means the number of rows still matches but
  the rows no longer hash to the digest the server recorded beside the section's status when the
  device last synced in full (a row was edited, or the rows were swapped for another sync's out
  of band): the section is served `constrained` and incomplete with its `rows` empty, because the
  rows read are **not** the values the agent reported. This holds even when the agent's own level
  was already `constrained` (for example `server_cap:<n>`). Only a full device-record sync
  repairs either. A damaged stored digest alone, with intact rows, is withheld the same way. The
  stored rows stay in the database (read them with SQL if you need to inspect them; none of the
  Hardware page, REST and MCP shows them). A lost row
  reports `server:row_count_mismatch` alone. A third token, `server:content_digest_unverifiable`,
  means this **server** could not compute the digest to compare (its digest provider failed, an
  OpenSSL fault): the section is served `constrained` and incomplete with the rows that were read,
  which are not known to be wrong. It is a fault of the server, not of the device or the stored
  rows, so no device sync clears it. The verdict is recomputed on every read, so a transient
  provider fault may clear on a later read; a persistent one needs an operator to fix the server's
  OpenSSL provider or FIPS configuration (for example `openssl list -providers` in the server's
  environment). None of the mismatch or digest tokens is stored: all are worked out each time the record is read,
  so they never appear in the `device_ci_section` query further down. Each faulted section of a
  read composed is also counted in `yuzu_hardware_section_integrity_total` ([Metrics](metrics.md#hardware-record-section-integrity-metric-7159)).
  Reading the record again does not clear either mismatch token (it may clear
  `server:content_digest_unverifiable`, see above). **Only a full device-record sync
  repairs either mismatch** (a device whose hardware has not changed sends only a hash on its daily sync,
  which leaves the rows alone): use **Sync now** on the device's Hardware page, or
  `POST /api/v1/hardware/{id}/sync` with `source` omitted (`all`) or `device_ci`. The fleet-wide
  `POST /api/v1/hardware/sync` and the MCP tool `sync_hardware_software` re-send installed
  software only and do not repair a section, and there is no MCP tool that does: an agentic
  client should ask an operator to run Sync now on the device, or call
  `POST /api/v1/hardware/{id}/sync` if it holds REST access. Otherwise it clears on the device's next hardware
  change or its weekly full report (at most 7 days). A section with neither a recorded count nor a
  digest is not verified; the device's next full sync stores both.
  The digest is computed by the server from the rows it was about to insert (the same projection
  that is stored; never taken from the agent) and is an integrity check against accident and
  non-malicious drift, not tamper resistance: someone who can write the table can rewrite the
  digest. It covers the rows only, not the section's `status` or `reason`. Stored, it carries a
  layout version prefix (`v1:` then the SHA-256). A well-formed digest of a different layout
  version (for example `v2:` followed by a digest) is not compared (left unchecked, no token),
  because this server cannot recompute it (the version is one to six digits, not starting with 0 and not 1, followed
  by a colon and a non-empty remainder). Any other stored value that is not the current form (an
  empty or damaged value, `V1:`, a bare hex string, a malformed version) is compared as a
  mismatch and reported as `server:content_digest_mismatch`, so a damaged column cannot let an
  edited section read as complete. Only an absent value (a section with no stored digest, or
  a status-only kind) or a well-formed digest of another layout version is left unchecked (no
  token). A section
  whose row count already disagrees reports the count token alone, and an `unavailable` or
  `permission_denied` section is never compared.
  Chassis, board and DIMM serial numbers, the Fibre Channel port and node WWNs and the iSCSI initiator, target and portal values (declared, and read on no OS in this build) are personal data on the same footing as the
  device serial and system UUID. Agents keep working unchanged; upgrade the server
  before the agents.
- **Bulk pull.** To read every stored record without one call per device, page through
  `GET /api/v1/hardware-ci` (MCP: `list_hardware_ci_records`): the scalar `ci` fields of each
  device plus its stored `content_hash` and `blob_version`, 100 devices per page by default (the MCP tool defaults to 20) and
  1000 at most, with no sections. A page also ends early at a byte bound (REST: device rows up to
  4 MiB of JSON, so the body is at most 4 MiB plus a few KB; MCP: 1 MiB of rows, and the payload
  is emitted twice, so the body can reach about 3 MiB), signalled by `page_bytes_capped: true`: a
  page is therefore sometimes shorter than `limit`, so follow `next_cursor` until it is empty and
  never take a short page as the last. A page always holds at least one device and a row is never
  truncated. The byte bound limits the response only: a `limit=1000` request still reads 1001 rows
  from the store, and only the per-replica read cap bounds that (a read refused for it is a retryable `503`; see [Server administration](server-admin.md#bulk-device-ci-read-concurrency)). It reads the stored records, not the 30-day device roster, so a
  device that has been offline longer still appears while its record exists. Walk the pages one
  at a time and off-peak; do not fan pages out in parallel. Every page leases one connection from
  the server's shared PostgreSQL pool (`--postgres-pool-size`), which also serves RBAC checks and
  audit writes. Rows are ordered by the byte value of `agent_id`, not by the database's collation, and every `agent_id` comparison it makes (the single-device `?agent_id=` read included) is byte-ordered, so a change to the operating system's collation rules cannot make this READ skip or miss a device; an index on that byte order makes an index scan available for each page (the planner decides, and the representative plans measured use it). Writes, decommission and the per-device reads (`GET /api/v1/hardware/{id}`, `get_hardware_ci`) still go through the primary key, which follows the database collation. If the collation changes and the indexes are not rebuilt, an emulation (20,000 devices, one run; an upper bound, not a prediction for a real upgrade) showed about 6 in 10 existing devices not found by those per-device reads, every report inserting a new row instead of updating the record (about 38,000 rows after four rounds), some reports refused, duplicate and divergent records for one device served by this walk (and for some devices not the newest copy), and a decommission reporting success while removing only about 4 records in 10, so decommissioned devices stayed stored and kept being served. Once a replica has detected the mismatch, it pauses device-CI writes (ingest is answered `need_full` and not stored, decommission removal is not attempted) and refuses this read with a retryable `503` (`retry_after_ms` 60000); the per-device reads then answer in their degraded state. After such a refusal restart the walk from the first page rather than resuming the old cursor, and compare with your copy. A gate that is Unproven because the check cannot conclude (the database records a collation version while the host reports none, the catalog read is refused, or the versions are equal while an invalid index exists in the schema `device_inventory_store`, a `REINDEX ... CONCURRENTLY` still running included) does not clear on its own and has no override flag: the read stays refused, while writes are not paused. The invalid-index case clears when the index is dropped or rebuilt. The pause does not repair rows duplicated before it began, detection can take up to an hour, and every other keyset read still follows the database collation and is not gated: see "PostgreSQL collation version" in [Server administration](server-admin.md#postgresql-collation-version). A complete walk is not a snapshot: confirm a device with `?agent_id=<id>` (byte-exact; refused too while the collation gate is not Trusted, so retire nothing while you cannot confirm) before acting on its absence, and treat an empty confirm page as "not found" (no stored record, or outside the credential's scope), not as "deleted". `GET /api/v1/devices/{id}` is no substitute: it answers only for a device with a live session, so a long-offline device is `404` although its record exists. Retire a configuration item only through your own decommission process, never from absence in a walk or a `404` there. **Delta pulls.** `changed_since` (epoch seconds) returns only the rows whose `changed_at` is at or after it, and each row carries `changed_at`. The first response of a walk (the one with no `cursor` and no `agent_id`) carries `next_changed_since`, the database clock minus 300 seconds; cursor pages and `?agent_id=` reads omit it. Keep only that first value for the next pull, never one derived from `max(changed_at)`, a later page or your own clock, and restart a failed walk from the first page rather than resuming a saved cursor. Delivery is at-least-once (upsert by `agent_id`), a delta carries no removal signal, and `last_seen` goes stale on an unchanged device under a delta, so run a periodic full walk as the backstop. A delta needs a credential with a fleet-wide `Inventory:Read` grant: a scope-confined caller is refused. Do not send `changed_since` on a `?agent_id=` confirm read: an empty page there means nothing changed, not that the device is not found. See [REST API](rest-api.md#get-apiv1hardware-ci) "Delta sync".
- **Delta pulls and the removals feed.** A scheduled pull into an external CMDB reads only what
  changed: `GET /api/v1/hardware-ci?changed_since=<value>` returns the records whose content
  changed at or after the value (each row carries `changed_at`), and the first response of a walk
  carries `next_changed_since` to keep for the next run. `last_boot` is part of the content, so a
  restart changes `content_hash` and `changed_at`; uptime itself is not sent. A delta never says
  that a device is gone.
  That signal is the device removals feed, `GET /api/v1/inventory/removals?removed_since=<value>`
  (MCP: `list_device_removals`): one tombstone per decommissioned device, holding the `agent_id` and
  `removed_at` only (no serial, MAC address or system UUID), kept for 90 days, with `complete_since`
  naming how far back it is complete, `epoch` (every page: the database's identity token) and `next_removed_since` (first response of a walk only);
  keep the last two together, as a pair, for the next run, and send the epoch back as `epoch` on every pull. One feed covers the hardware CI AND the installed software, because a
  decommission removes both. The consumer recipe: for each `agent_id`, erase the hardware CI and the
  installed software the CMDB holds for the device, unless the device registered again after
  `removed_at` (the hardware record's `changed_at`, or the software's `last_seen`, is at or after it:
  the test is `>=`, so a same-second re-registration keeps the row); a
  tombstone does not block re-ingest, so a decommission of a device whose agent is still running is
  undone by that agent's next report. A tombstone means the device store deleted its rows, not that
  all ten cascade stores did: apply the re-registration test to EVERY row of any later walk for a
  tombstoned `agent_id`, because a partial cascade can leave software rows that a walk made before
  the operator retries the decommission returns again. `removed_at` is the database clock and the
  software `last_seen` is the server receipt time on a replica, so a gap under 300 seconds is "keep
  it and verify on the next full walk". Delivery is at-least-once (a repeat tombstone is harmless, the
  erase must be idempotent), and the periodic full walk of the hardware CI and of the installed
  software is the backstop: the 300 second margin on both watermarks is an estimate, and the feed
  says nothing about a device that stopped reporting without being decommissioned. A pull whose
  `removed_since` is older than `complete_since` receives the terminal `400`; `complete_since` is never
  later than about 90 days back (except on a store younger than about 90 days, where it is the
  seed, the creation time minus 300 s, and after a repair, where it is the database clock of the repair
  until the 90 day cutoff overtakes it, about 90 days), so a consumer that pulls within 90 days is not refused, except that a repair of the claim refuses every consumer whose kept watermark predates it (a longer gap
  may be served or refused: always act on the refusal). To start
  (and to recover from that refusal), in this order: call the feed with `removed_since` set to the
  current time of an NTP-synchronised host (a consumer clock more than 60 s ahead of the server is
  refused as a future value), without `epoch`, and keep the `next_removed_since` and the `epoch` of that first page (right after a repair of the
  completeness claim that first page can be a retryable error for up to 300 seconds: wait the `Retry-After` hint and send the same request again); then run the full walks of the
  hardware CI and of the installed software and reconcile; then continue pulling from the kept values.
  The watermark comes first so that a removal landing during the walks is still delivered. A database
  restore or failover changes the epoch: a pull that sends `epoch` (or carries a cursor issued under the
  old one) is then refused with a terminal `400` (`database epoch changed (restore or failover): request a first page with removed_since set to the current time and no epoch parameter, keep its next_removed_since and epoch, then run the full walks of GET /api/v1/hardware-ci and of the installed-software inventory, reconcile, and continue from the kept values`), and the
  consumer discards its kept pair and saved cursor and repeats the start sequence, sending the first page
  without the stale `epoch` (a first page that carries it is refused again). The epoch detects a point-in-time or base-backup restore promoted onto a new
  timeline, a dump restored into a new cluster or as a new table, a failover (also when nothing was lost,
  which costs each consumer one re-baseline) and the promotion of a logical replica. It does not detect on its own a
  reverted file-system or virtual-machine snapshot of a stopped primary, a base backup restored without a
  recovery signal file, a data-only restore into the same table, two promotions that land on the same
  timeline number from the same base backup, or `TRUNCATE ... RESTART IDENTITY` on the removal table: the
  an administrator closes those by calling the epoch bump after the restore (`POST
  /api/v1/inventory/removals/epoch-bump`, MCP `bump_device_removals_epoch`: it stores a fresh random nonce,
  which becomes part of the epoch, so every consumer that sends `epoch` is refused on its next pull; see
  [Device removals feed: operator epoch bump after a
  restore](server-admin.md#device-removals-feed-operator-epoch-bump-after-a-restore)). The bump is manual and
  helps only if it is called; if it was not, the administrator must tell every consumer to repeat the start
  sequence (the periodic full walk is the only other cover). A consumer that sends no `epoch` is not protected
  against a restore at all (its cursors still are). Yuzu gives no per-consumer acknowledgement; a consumer past the 90
  day horizon keeps its copy until its own full walk, and erasing the CMDB copy is the consumer's duty
  as controller. A tombstone holds the `agent_id`, which is operator-set and can embed a hostname, so
  it is personal data on the same footing as the device identity and leaves the table only through the
  90 day prune. Both routes need a fleet-wide
  `Inventory:Read` credential and share the per-replica bulk-read slots (see [Server
  administration](server-admin.md#bulk-device-ci-read-concurrency)). Details and the client loop:
  [REST API](rest-api.md#get-apiv1inventoryremovals).

The operator-facing read surface — the **Hardware** list's CI columns and the CI
record's **Overview** lens — is live; see the **`/hardware`** bullet above for its
columns, fields, and audit/degrade posture.

## App usage inventory (`app_usage`)

A further daily-sync source, **`app_usage`**, is live on the agent and server. It
derives machine-scope executable usage evidence read-only from Echo's `usage` fold
(`usage_daily`/`usage_daily_user`/`usage_live` inside `echo.db`) and persists it in
the typed Postgres schema **`app_usage_store`**: per-executable run counts, total
seconds, first/last-seen, and a distinct-user count over a 30-day sliding window.

- **Agent side.** The scope and privacy of what is collected is in
  [The Daily Sync](daily-sync.md#app-usage-inventory-app_usage), with the per-host executable cap.
- **Observability.** Ingest shares `yuzu_inventory_ingest_total{source="app_usage"}`
  + `yuzu_inventory_ingest_duration_seconds{source="app_usage"}`; read degrades use
  `yuzu_inventory_read_degrade_total{source="app_usage"}`. The store joins
  `/readyz` + `/healthz`.
- **Read surface.** Unlike the sources above, `app_usage` is NOT exposed through
  the generic inventory read endpoints — it is gated behind the **`Forensics`**
  securable (`GET /api/v1/forensics/agents/{id}/app-usage` + MCP
  `get_agent_app_usage`), scoped to the device and floored to Administrator under
  RBAC-off. See `docs/authz-model.md` §4 and the `execution_artifacts`/`app_usage`
  rows in `.claude/routed-concerns.md`.

## Protection state (`protection`)

A further daily-sync source, **`protection`**, reports each device's anti-virus and disk-encryption
state, and the running state of the services an admin lists, and persists it in the typed Postgres
schema **`protection_store`** (six tables: a device header, one status row per section, anti-virus
products, the real-time status, per-volume encryption and watched services). The agent's side (what is read, the caps, the opt-out) is in
[The Daily Sync](daily-sync.md#protection-state-protection).

- **What is stored.** Per device: the products (name, state), the real-time state and definitions
  date, per volume its encryption state and method, and per watched service its name and state
  (`running`, `stopped` or `not_found`). Each of the four sections also keeps its
  own status (`ok`, `constrained`, `unsupported`, `unavailable`, `permission_denied` or
  `disabled`), a reason token and a `confirmed_at` time. Definition versions, scan timestamps and
  the percentage encrypted are not stored. Rows are stored only from an answer in the protection row
  schema (`agents/shared/protection_row_schema.hpp`); the `antivirus` and `bitlocker` plugins answer in it, so the two
  anti-virus sections hold rows and the encryption section holds a row per volume the plugin reports
  (each encryptable volume on Windows, each LUKS device on Linux, each APFS volume except Preboot,
  Recovery, VM, xART, Hardware and Update on macOS).
  The service rows take their names from the settings document's watch list and their states from
  the `services` plugin's list, not from a plugin row schema.
- **Setting a watch list.** Put `watched_services` (up to 16 names) in a management group's
  collection settings document, with
  [`PUT /api/v1/inventory/software/collection-settings/{group_id}`](rest-api.md#software-collection-settings)
  or the MCP tool `set_software_collection_settings`. The root group's document is the fleet-wide
  default. A settings write must carry the field; `[]` lists none. A device takes the list of the
  one document that applies to it; lists are not merged, so a group document that lists no name
  watches nothing on its devices even when the fleet-wide document lists names. On Linux a name is
  the unit's own name as `systemctl list-units --type=service` prints it or an alias of that unit,
  with or without `.service`. Removing every name clears a device's stored service rows at its next
  report.
- **A status-only section keeps its rows.** When a section is not `ok` the server records the new
  status and reason and leaves the rows it holds for that section; `confirmed_at` moves only when
  the section is `ok`, so a reader sees how old the rows are. A hash-only report touches the
  device's last-seen time and the `confirmed_at` of every `ok` section, and leaves every row alone.
- **Times** are the database clock at receipt, never the agent's `collected_at`.
- **Read surface.** The records are written and erased with the device; this build adds no REST
  route, MCP tool or dashboard page that reads them, and the generic inventory read endpoints do
  not return them.
- **Decommission.** `DELETE /api/v1/sle/agents/{agent_id}` removes the device's protection records
  with its other stores. A still-running agent stores its record again on its next report: stop the
  agent first and re-run the DELETE, which is idempotent.
- **Observability.** Ingest uses `yuzu_inventory_ingest_total{source="protection"}` and
  `yuzu_inventory_ingest_duration_seconds{source="protection"}`; a failed read of the store counts on
  `yuzu_inventory_read_degrade_total{source="protection",reason}` (`store_not_open`,
  `pool_acquire_timeout` or `query_error`); devices that have not synced in two
  missed cycles are on `yuzu_inventory_stale_agents{source="protection"}`. The store is a
  `protection_store` entry on `/readyz`, and the server does not start when it
  cannot open it.

## Certificate inventory (`certificate_inventory`) - server side

A further daily-sync source, **`certificate_inventory`**, is received by the server
(ADR-0070 D12; the agent collector and the read surface ship in later changes, so on
its own this change stores reports and exposes nothing). No agent sends
`certificate_inventory` yet: an agent starts only once the server advertises that it
accepts the source, which ships in a separate later change, so until then this store
stays empty. It is persisted in the typed
Postgres schema **`certificate_inventory_store`**: one row per (device, certificate) with its X.509
facts, the places it was seen (store and path), and its SANs, EKUs and CRL distribution
points. It never lands in the generic inventory store, on either path.

- **Wire format.** A version-1 pipe-delimited blob (`ver|`, `store|`, `cert|`, `loc|`,
  `san|`, `eku|`, `cdp|`, `der|`), every field framed with `\\`, `\|`, `\n` and `\r`
  escapes so store ids, DNs and paths round-trip byte for byte. The agent writer
  (`certificates_inventory_blob.hpp`) defines the record and its 33 `cert|` fields; the
  server parser follows it, and the order is documented in the header of
  `server/core/src/certificate_inventory_ingestion.hpp`. Digests are stored lower-case and
  serial, subject key id and authority key id upper-case, so filters compare
  case-insensitively. A DER that does not hash to its certificate's SHA-256 is dropped, the
  certificate marked `der_hash_mismatch` and the report counted under that reason. A
  field sent as `?` is unknown and stored NULL, which is not the same as an empty value.
  The stored hash is the SHA-256 of the received bytes, never the agent's claim.
- **Per-store rules.** Every store reports one status. `ok` replaces the store's rows
  with exactly those reported. `absent` removes them. `constrained` upserts what was
  reported and keeps the rest, because a partial read cannot prove a removal.
  `unreadable` leaves the rows alone. A store the device used to report and omits is
  marked `not_observed` from the first omission, with its rows kept. Each store has its
  own `observed_at` (last report in which it read `ok` or `absent`) and `status_at`
  (last report that carried it), both server receipt time.
- **Hash-skip.** A report byte-identical to the last full one is answered by hash only.
  The server advances `observed_at` for `ok`/`absent` stores only, and the location
  `last_seen` only for the locations that last full report carried, so kept, unreported
  locations still age. A cold cache or a changed hash is answered `need_full`.
- **Refusals, never truncation.** A record over a cap (64 stores, 10,000 distinct
  certificates, 2,000 certificates per store, 64 SANs of 256 bytes, 32 EKUs, 8 CRL
  distribution points of 512 bytes, 1,024-byte DNs, 16 KiB DER and 1 MiB of DER per
  blob, 3 MiB per blob) is refused, never truncated. A refused or malformed record makes
  the store it belongs to read `constrained` (reason `row_cap` for a size cap,
  `parse_error` for a defect), keeps that store's rows, and the blob is still
  acknowledged. A record that cannot be tied to a store constrains the whole report.
  Invalid UTF-8 is replaced with U+FFFD and the field is named in the certificate's
  `constrained_fields` (a `?` for is_ca, path_len or self_signed is named
  `unknown:<field>`). A DER that does not hash to its certificate is dropped and the
  certificate marked `der_hash_mismatch`. No private key material is ever stored; the
  optional public DER and key-association metadata are.
- **A refused device freezes.** A whole blob that is over 3 MiB, has an unknown major
  version, an unparseable header, more than 64 stores or 10,000 certificates, or arrives
  with more than 64 sources is **rejected**: acknowledged without asking for a resend (the
  same bytes would be refused again), nothing is written, and the device's stored
  inventory stops changing. Its next daily cycle is cold (hash-only, then a full resend)
  and is refused again, so this repeats once per interval until the agent is fixed. It is
  visible only as `yuzu_server_cert_inventory_ingest_total{result="rejected",reason}` (the
  `YuzuCertInventoryReportsRejected` alert) and a warn log naming the agent. To diagnose,
  find the agent in the warn line `blob from agent=... refused`, then check its agent
  version against the server's (unknown major version) and its store count. A
  transaction that runs past its time budget (scaled with the report size) is rolled
  back, counted as `error`/`budget_exceeded`, and is likewise acknowledged and retried
  next interval. **A device whose report deterministically exceeds the budget is frozen
  the same way** (never stored, retried once per interval) and is covered by the same
  alert. An unexpected exception in the ingest seam is counted `error`/`exception`: a
  full report is then asked to resend, a hash-only report is acknowledged and retries
  next interval. At most four full-report ingests run at once; a fifth is deferred
  (`deferred`/`agent_busy`).
- **Busy device.** Reports for one device are serialised. A report that finds another
  for the same device in flight is counted `deferred`/`agent_busy`; a full report is asked
  to resend, and a hash-only report just retries next cycle. A hash-only claim must be
  exactly 64 lowercase hex characters (an empty or malformed claim is answered with a
  resend request, counted `need_full`/`bad_claim`). Consumers of a device's `status_at`
  must tolerate one missed interval.
- **Erasure.** Erasing a device (`DELETE /api/v1/sle/agents/{id}`) removes its
  certificate rows in one transaction. Erasure does not unenrol the device, so a
  still-running agent re-creates its rows on its next report.
- **Observability.** `yuzu_server_cert_inventory_ingest_total{result,reason}` (see
  [Metrics](metrics.md)). The store (`certificate_inventory_store`) is a `/readyz` and
  `/healthz` component: the server refuses to start if its schema cannot be created,
  and a store that failed to open would otherwise acknowledge the blob with no rows.
- **Deploy order.** Upgrade servers before agents. `certificate_inventory` is in the
  typed set from the typed-source read filter change, so even a gateway-proxied blob
  reaching a server without this store is not stored in the generic store.

## See also

- `docs/adr/0016-agent-daily-sync-framework.md` — the design and rationale.
- `docs/os-capability-matrix.md` — per-OS collection coverage.
