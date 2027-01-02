#!/usr/bin/env python3
"""ADR-3008 lexical gate: how plugin code may reach a blocking OS call.

Over agents/plugins/**/*.{cpp,hpp,mm}, with comments and string/char literals blanked:
  (a) no direct call of a Windows API that agent-core reads for plugins (BANNED, the two WTS reads
      in their unsuffixed, A, W and Ex spellings, every WLAN service call: Wlan[A-Z]*, the Windows Update Agent history
      reads QueryHistory and GetTotalHistoryCount, and GetComputerObjectName and
      DsGetSiteName in their A and W spellings); GetAdaptersAddresses stays allowed in the firewall plugin only; and
      no spelling at all of the five NTFS-only control codes the NTFS reads use or could use and of the
      volume-extents code read_volumes uses (BANNED_CODES: a code is an
      argument, so a call pattern would not see it);
  (b) no include of the agent-core driver bounded_single_flight.hpp or of agents/core/src/
      open_descriptor_hash_internal.hpp, and no use of a *_for_test
      seam declared in agents/core/include/yuzu/agent/win_*.hpp, proc_snapshot_read.hpp,
      pkgdb_files_read.hpp, pkgdb_changes_read.hpp, binary_version_read.hpp, efi_variable_read.hpp, macos_firmlinks_read.hpp,
      path_stat_read.hpp, walk_read.hpp or
      agents/core/src/device_load_read.hpp, agents/core/src/open_descriptor_hash_seam.hpp or
      agents/core/src/win_held_file.hpp (hash_file_handle_with_cache_for_test);
  (c) the per-file count of `bounded_call*(` sites equals GRANDFATHERED. A new file or a higher
      count fails; a lower count fails until the table is lowered, so the freeze only ratchets down;
  (d) each WIRED site keeps the text that handles a bounded answer, in shells no unit test reaches:
      shares' unanswered page; users' "did not complete" returns, its declaration of a failed or
      cut read, its return on a refused session listing, and the tool budget's deadline, settlement
      and end-of-run status on the per-account tools; the status device_identity, network_config and os_info
      forward; the cause filesystem_posture puts on its VSS marks; and disk_actions' volumes leg,
      which hands read_volumes' answer to its portable half; and mgmt_posture's Windows leg, which
      hands the bounded join and registry answers to its portable decision;
  (e) no `.detach(`: a thread detached by plugin code can outlive the plugin;
  (f) no spelling of `read_package_files`, `read_host_packages` or `read_package_changes`
      (agents/core/include/yuzu/agent/pkgdb_read.hpp): neither reader has a wall-clock bound of its
      own, so a plugin reaches them only through a bounded agent-core function. The one spelling
      allowed is the HostReader default of read_host_packages_bounded in installed_apps, and a
      WIRED row keeps it to that one;
  (g) no spelling of `read_file_content_chunk` (agents/core/include/yuzu/agent/file_content_read.hpp)
      in a plugin: a file that reads a file's content is named in ALLOWED in this gate, on
      purpose, in the change that adds the consumer (the reader's confinement is the ADR-3008 row of
      .claude/routed-concerns-software-estate.md). The certificates plugin has three: the POSIX leg
      `discover` and `scan` share (certificates_file_leg.hpp), the Windows leg they share (certificates_file_leg_win.cpp) and
      protocols_reader.cpp, the one reader TU of the protocols report on every OS;
  (h) no spelling of `read_efi_variable` (agents/core/include/yuzu/agent/efi_variable_read.hpp) in a plugin except
      certificates/src/certificates_discover_linux.cpp, the one caller: it reads firmware variables, which have no
      timeout of their own, so a plugin reaches them through the bounded agent-core function and a second caller
      is added to ALLOWED here, on purpose, in the change that adds it;
  (i) no spelling of `hash_file_handle_bounded` (agents/core/include/yuzu/agent/win_file_hash.hpp), of
      `hash_held_file_on_worker` (agents/core/src/win_held_file.hpp), of `hash_open_descriptor` or of
      `new_descriptor_hash_action_token` (the token a caller scopes that hash's digest cache with)
      (agents/core/include/yuzu/agent/open_descriptor_hash.hpp) in a plugin: the first hashes a handle the caller
      already holds, bounded and cancellable, and no plugin names it (agent core's walk_read.cpp calls it); the
      second is the body the descriptor hash shares with it and only agent core calls it; the third hashes the
      file behind a descriptor of another process and the fourth gives one action its digest cache's token; the
      first two have no entry in ALLOWED, and the last two have one, the processes plugin's `open_files` action
      (processes/src/processes_plugin.cpp); a plugin that first names one adds its file here, on purpose, in the
      change that adds the consumer. `read_mapped_files` and `hash_mapped_file`
      (agents/core/include/yuzu/agent/mapped_file_read.hpp) are under the same rule;
  (j) over agent-core's own win_file_hash.hpp, win_file_hash.cpp and win_held_file.hpp (not plugins): the
      unit enables no privilege (no FILE_FLAG_BACKUP_SEMANTICS, AdjustTokenPrivileges, SeBackupPrivilege or its
      relatives), moves no file pointer (no SetFilePointer(Ex): reads are positioned), spells no
      spdlog (a failure is a typed outcome, never a log line per file), and the production signatures
      of hash_file_handle_bounded and hash_held_file_on_worker (the body the descriptor hash shares, declared in
      win_held_file.hpp and defined in win_file_hash.cpp) take no std::function and no default argument
      (ADR-3008 D5); win_file_hash.hpp and win_file_hash.cpp spell no open and no right the gate can name but
      the FILE_READ_DATA of their one ReOpenFile, and the cpp makes no second owner of a handle from the held
      handle's get() or the caller's raw handle; the agent-core units are read after the compiler's line splice
      (a name split by backslash-newline is one token), a list of spellings that does not see a numeric mask
      or a right reached through a macro or a variable;
  (k) no spelling of `read_tag_ea_bounded` or `write_tag_ea_bounded` (agents/core/include/yuzu/agent/win_file_ea.hpp)
      in a plugin: they read and write one extended attribute of a handle the caller already holds, and no plugin
      consumes them yet, so ALLOWED holds no entry for either; the file that first does adds one here, on purpose,
      in the change that adds the consumer;
  (v) the tag leg of a walk (agent-core's walk_read.cpp and walk_tag.hpp, ADR-3019 D10): outside win_file_ea itself
      the walk is the ONE caller of the tag attribute calls (no other file of agents/core or agents/shared names
      either), walk_read.cpp makes exactly one write call and one read call, the write passes the stamp the hash
      returned (`hashed.stamp`) and the walk's stop flag (`cancel`) and the unit's deadline, every
      bounded<WalkStampRead> and bounded<WalkHashRead> call of walk_read.cpp takes its outer wait from
      walk_stamp_wait( or walk_hash_wait( (walk_tag.hpp, which test_walk_tag.cpp tests), never a bare deadline,
      every such call is spelled (volume, deadline) so the wait is the volume's own and never a bool the walk
      computes, the outer end the confirming hash is cut at comes from walk_hash_wait(volume, deadline), and
      neither file names a privilege, a token call or a backup flag;
  (w) over agent-core's macOS tag attribute unit, agents/core/src/mac_file_tag.hpp (ADR-3019 D10, ADR-3008 D1, D6):
      exactly one `fgetxattr(` and one `fsetxattr(` call, each naming kMacFileTagName and passing no option
      (position 0, options 0), so the attribute name is fixed and the calls are made on a descriptor; no path-form
      attribute call (getxattr, setxattr and their l-forms), no remove or list call, no XATTR_ constant (so no
      XATTR_NOFOLLOW), no spdlog and no key type or key store name. The unit has no exported function of its own: its
      one includer under agents/ is core/src/walk_read.cpp, so the calls run only inside read_walk_stamp and
      hash_walk_file, the exported functions that bound them (D1); and no other file under agents/ spells fgetxattr,
      fsetxattr, setxattr, removexattr or their l- and f-forms. The files plugin's path-form `getxattr` of a Linux ACL
      is neither, and stays;
  (l) over agent-core's own win_file_ea.hpp and win_file_ea.cpp (not plugins): the unit enables no privilege and
      opens nothing with backup intent, spells no access right but its own four (FILE_READ_EA, FILE_WRITE_EA,
      FILE_READ_ATTRIBUTES, SYNCHRONIZE): not GENERIC_*, FILE_GENERIC_*, STANDARD_RIGHTS_*, SPECIFIC_RIGHTS_ALL,
      FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_LIST_DIRECTORY, FILE_ADD_FILE,
      FILE_ADD_SUBDIRECTORY, FILE_EXECUTE, FILE_TRAVERSE, FILE_DELETE_CHILD, FILE_CREATE_PIPE_INSTANCE, WRITE_DAC,
      WRITE_OWNER, READ_CONTROL, ACCESS_SYSTEM_SECURITY, DELETE, MAXIMUM_ALLOWED or FILE_ALL_ACCESS, and calls no
      CreateFile (its one open is ReOpenFile on the duplicate), spells no spdlog, makes exactly one NtSetEaFile
      call, one NtQueryEaFile call and one
      FILE_WRITE_EA spelling between the two files, gives its two exported functions no std::function and no
      default argument, makes no second owner of a handle from another owner's `.get()`, and keeps ONE
      `run(g_file_ea_slot, ...)` call, whose setup takes the duplicate by a move into the one owner `os_ops`
      empties it into (ADR-3008 D3, D5). The helper that makes the duplicate (win_held_file.hpp) is held to the
      same open and access-right spellings, since it opens nothing of its own (DuplicateHandle with
      DUPLICATE_SAME_ACCESS);
  (m) no spelling of `read_volume_names` (agents/core/include/yuzu/agent/win_volumes.hpp) in a plugin except
      files/src/file_search_win.cpp (the listing of every Windows volume for the all-volumes root) and
      certificates/src/certificates_scan_win.cpp (the volume behind each drive letter, for the walk's units) and
      processes/src/processes_plugin.cpp (the NT device name behind each drive letter, for the paths of `open_files`),
      which a plugin reaches only through the bounded agent-core function;
  (n) no spelling of `read_macos_firmlinks` (agents/core/include/yuzu/agent/macos_firmlinks_read.hpp) in a plugin
      except files/src/file_search_posix.cpp, the one caller: the verified macOS firmlink list that lets the
      search of the root or of every volume search the Data volume once, which a plugin reaches only through the
      bounded agent-core function;
  (o) no spelling of `write_file_content` (agents/core/include/yuzu/agent/file_content_write.hpp) in a plugin except
      files/src/files_actions.cpp, the one caller: the bounded write behind the six write actions of the files plugin;
      and that file spells no direct write of its own (`ofstream`, `write_file_atomic`, a std::filesystem rename,
      remove, create_directory or copy).

  (o) over the Imprint plugin (imprint/**): no shared atomic made in plugin text (make_shared,
      allocate_shared or `new` of a std::atomic): the cancel flag a bounded agent-core call holds comes
      from yuzu::agent::win::make_hash_cancel_flag(), so the code that destroys it is agent-core's: the
      call's worker holds a copy of it and can outlive an unloaded plugin (ADR-3008 D1, D3). And in
      agent-core, win_file_hash.hpp must declare that factory and win_file_hash.cpp define it;
  (p) over agent-core's own win_profile_list_read.hpp and win_profile_list_read.cpp (not plugins): the production
      signature of read_profile_list takes no std::function and no default argument (ADR-3008 D5), and both files
      exist, so the export cannot be moved out from under the gate;
  (q) no spelling of `enumerate_profile_list`, `enumerate_profile_records` or `enumerate_hku_subkeys_checked`
      (agents/shared/win_profiles.hpp) in the certificates plugin: the registry walks have no wall-clock bound of
      their own, so its Windows shells read the ProfileList and the HKEY_USERS names through the one bounded
      agent-core call `read_profile_list`, and a WIRED row keeps each shell's handling of an answer that did not
      come (the other plugins that call those helpers are outside this rule);
  (r) over agent-core's own action_slot.hpp and action_slot.cpp (not plugins): the production functions of the action
      slot (try_hold_action_slot and the two it calls) take no std::function and no default argument (ADR-3008 D5), and
      both files exist, so the export cannot be moved out from under the gate;
  (s) over agent-core's own src/keychain_read.cpp (not plugins): kSecMatchLimit is set only inside set_match_limit,
      whose body holds the numeric cap plus one, and kSecMatchLimitAll is spelled nowhere, so no query asks for a whole
      keychain; no CFStringGetCString, CFStringGetCStringPtr or CFStringGetMaximumSizeForEncoding is spelled, and
      cfstring_text judges a string's UTF-8 length with fits_field_bound and returns for one over the bound before it
      builds a buffer; an item's label_over_bound is set from that state of its label, and both trust-settings
      constraint texts keep the cut add_constraint_text reports; SecKeychainSetUserInteractionAllowed is called once,
      with false, inside keychain_page_raw and before its SecKeychainOpen, so a page read raises no dialog;
  (t) over agent-core's own bounded_single_flight.hpp (not plugins): a static_assert requires the late-return hook to be
      nothrow-move-constructible and nothrow-invocable, because it runs where the worker releases the slot;
  (u) over agent-core's own open_descriptor_hash.hpp and open_descriptor_hash.cpp, and the mapped-file header and TUs
      (not plugins): the production signature of hash_open_descriptor, read_mapped_files and hash_mapped_file takes no std::function and no default argument (ADR-3008 D5), and both files exist, so the
      export cannot be moved out from under the gate. The call shapes of the descriptor hash's own TU are
      gated in tests/test_open_descriptors_lexical.py;
  (x) over agent-core's own win_wlan.hpp and win_wlan.cpp (not plugins): the production signatures of read_wlan_networks
      and read_wlan_connections take no std::function and no default argument (ADR-3008 D5), and win_wlan.cpp answers
      read_wlan_networks, read_wlan_connections and read_wlan_for_test each on its own slot (ADR-3008 D2: one slot per
      function), and both files exist, so the exports cannot be moved out from under the gate.
  (y) over agent-core's own win_directory_read.hpp and win_directory_read.cpp (not plugins): the production
      signatures of read_computer_dn and read_directory_site take no std::function and no default argument
      (ADR-3008 D5), and both files exist, so the exports cannot be moved out from under the gate.

  (y) over agent-core's own src/pkgdb_changes_read.cpp (not plugins): the bounded read goes through
      bounded_run::run_bounded_read, the shell that writes the late-return log line (ADR-3008 D2), and the file calls
      no bounded_single_flight( of its own, so the read cannot drift back to a copy of that shell;
  (z) over agent-core's own win_update_history.hpp and win_update_history.cpp, and pkgdb_changes_read.hpp and
      pkgdb_changes_read.cpp (not plugins): the production signatures of read_update_history and
      read_package_changes_bounded take no std::function and no default argument (ADR-3008 D5), and the files exist,
      so the exports cannot be moved out from under the gate; each .cpp cuts a longer caller deadline to its constant;
  (aa) over agent-core's own path_stat_read.hpp and path_stat_read.cpp (not plugins): the production signature of
      read_path_stat takes no std::function and no default argument (ADR-3008 D5), and both files exist;
  (bb) over agent-core's own file_content_read.hpp and file_content_read.cpp (not plugins): the production
      signatures of prepare_refused_mounts and read_file_content_chunk take no std::function and no default argument
      (ADR-3008 D5), and both files exist;
  (cc) the same over connection_evidence.hpp and connection_evidence.cpp for connections::collect.

Stated limits: a wrapper whose name does not start with `bounded_call` is not seen, nor is a call
with explicit template arguments (`bounded_call_ex<F>(`); (a) matches the listed spellings only
(IOCTL_STORAGE_QUERY_PROPERTY stays allowed: disk_actions and echo use it); (b) sees a direct
include, not a transitive one; (e) does not see `->detach(`; (f) sees the two public names only,
not the `detail::` readers beneath them (read_dpkg, read_rpm_host); (g), (h) and (i) see the one public name each;
(j) and (l) see the named files' text, so a spelling behind a macro or in another file is not seen; (l) refuses
the access-right spellings it lists, so a numeric mask or a right reached through a variable is not seen;
(k) sees the two public names only;
(w) reads the unit's text and the spellings it lists, so an attribute call reached through a macro, a function
pointer or a name built at run time is not seen;
(o) sees the one public name;
(q) sees the three public names in the plugin's own files, not a helper that
calls them from another plugin's header.
Lexical only; the
self-test plants each violation in memory and requires it flagged.
"""
import functools
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGINS = ROOT / "agents" / "plugins"

BANNED = (
    "NetShareEnum", "NetUserEnum", "NetLocalGroupGetMembers", "NetSessionEnum",
    "NetGetJoinInformation", "WTSEnumerateSessions(?:Ex)?[AW]?",
    "WTSQuerySessionInformation(?:Ex)?[AW]?", "CreateVssBackupComponents", "GetAdaptersAddresses",
    "QueryAllTraces[AW]?",
    "OpenFileById", "QueryHistory", "GetTotalHistoryCount",
    "Wlan[A-Z]\\w*",
    "GetComputerObjectName[AW]?", "DsGetSiteName[AW]?",
)
BANNED_CODES = ("FSCTL_ENUM_USN_DATA", "FSCTL_QUERY_USN_JOURNAL", "FSCTL_GET_NTFS_VOLUME_DATA",
                "FSCTL_READ_USN_JOURNAL", "FSCTL_READ_UNPRIVILEGED_USN_JOURNAL",
                "IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS")
ALLOWED = {("firewall/src/firewall_plugin.cpp", "GetAdaptersAddresses"),
           ("installed_apps/src/installed_apps_pkgdb_read.hpp", "read_host_packages"),
           # the consumers of the bounded content read (ADR-3010): certificates `discover` and `scan` (the POSIX leg
           # and the Windows leg both shells share; one file at a time through fs_read::read_bounded), and
           # the config files and directory typing byte of the certificates protocols report (one reader TU for every OS)
           ("certificates/src/certificates_file_leg.hpp", "read_file_content_chunk"),
           ("certificates/src/certificates_file_leg_win.cpp", "read_file_content_chunk"),
           ("certificates/src/protocols_reader.cpp", "read_file_content_chunk"),
           # the one consumer of the bounded firmware variable read (ADR-3010 D5: the Secure Boot and MOK sources of `discover` on Linux)
           ("certificates/src/certificates_discover_linux.cpp", "read_efi_variable"),
           # the three consumers of the bounded Windows volume-names listing: the all-volumes root of file_search, the
           # Windows facts of the certificates walk (the volume behind each drive letter), and the drive-letter paths
           # of the processes plugin's `open_files` action
           ("files/src/file_search_win.cpp", "read_volume_names"),
           ("certificates/src/certificates_scan_win.cpp", "read_volume_names"),
           ("processes/src/processes_plugin.cpp", "read_volume_names"),
           # the one consumer of the descriptor hash and of its digest-cache token: the processes plugin's `open_files`
           ("processes/src/processes_plugin.cpp", "hash_open_descriptor"),
           ("processes/src/processes_plugin.cpp", "new_descriptor_hash_action_token"),
           # the one consumer of the bounded change-journal reads: the Windows shell of Imprint
           ("imprint/src/imprint_fs_win.cpp", "read_usn_journal"),
           ("imprint/src/imprint_fs_win.cpp", "read_usn_journal_position"),
           # and the one consumer of the mapped-file listing and its hash: `open_files` with kind=mapped
           ("processes/src/processes_plugin.cpp", "read_mapped_files"),
           ("processes/src/processes_plugin.cpp", "hash_mapped_file"),
           # the one consumer of the bounded macOS firmlink read (the all-volumes and root `/` searches on macOS)
           ("files/src/file_search_posix.cpp", "read_macos_firmlinks"),
           # the digest a search takes of a matched file, one bounded chunk per call, once in each OS shell
           ("files/src/file_search_posix.cpp", "read_file_content_chunk"),
           ("files/src/file_search_win.cpp", "read_file_content_chunk"),
           # the digest file_hash takes of the caller's file
           ("files/src/files_actions.cpp", "read_file_content_chunk"),
           # the one consumer of the bounded file write: the six write actions of the files plugin
           ("files/src/files_actions.cpp", "write_file_content")}

# Frozen plugin-local sites, relative to agents/plugins: definitions of bounded_call* wrappers
# count too. Lower a number when a site moves to agent-core; never raise one (ADR-3008 D7 repeats
# this table).
GRANDFATHERED = {
    "disk_space/src/disk_space_plugin.cpp": 1,
    "discovery/src/discovery_plugin.cpp": 1,
    "echo/src/echo_mapdrive_collector.cpp": 1,
    "echo/src/echo_registry_source.cpp": 2,
    "files/src/file_search_shell.cpp": 1,
    "files/src/file_search_win.cpp": 1,
    "installed_apps/src/installed_apps_pkgdb_read.hpp": 1,
    "ioc/src/ioc_plugin.cpp": 1,
    "power_health/src/power_health_plugin.cpp": 10,
    "printing/src/printing_plugin.cpp": 3,
    "processes/src/processes_plugin.cpp": 2,
    "procfetch/src/procfetch_plugin.cpp": 1,
    "windows_updates/src/windows_updates_plugin.cpp": 1,
}

# What may lie between a users read and its handling: anything but the next users read.
BEFORE_NEXT_USERS_READ = (r"(?:(?!\bread_(?:wts_sessions|local_users|local_group_members)\s*\()"
                          r"[\s\S])*?")

# (d) (file, what starts a site, what must follow it, how many sites there are).
WIRED = (
    ("shares/src/shares_win.cpp", r"\bread_share_page\s*\(",
     r"[^{}]*\bpage\.unanswered\s*=\s*yuzu::agent::bounded_cause\s*\(\s*read\.status\s*\)\s*;", 1),
    ("users/src/users_plugin.cpp",
     r"\bread_(?:wts_sessions|local_users|local_group_members)\s*\(",
     r"[^;]*;\s*if\s*\(\s*yuzu::agent::forward_bounded_failure\s*\(\s*ctx\s*,\s*read\.status\b"
     r"[^;{]*(?:\{[^{}]*)?\breturn\s+1\s*;", 5),
    ("users/src/users_plugin.cpp", r"\brun_account_tool\s*\(\s*ctx\s*,",
     r"\s*\{[^{}]*\}\s*,\s*\*deadline\s*,\s*status_forwarded\s*,\s*tool_skipped\s*\)\s*;", 4),
    ("users/src/users_plugin.cpp", r"\bToolOutcome\s+run_account_tool\s*\(",
     r"[^{}]*\{\s*auto\s+out\s*=\s*run_tool\s*\(\s*std::move\(argv\)\s*,\s*0\s*,\s*deadline\s*\)", 1),
    # ... and every such `deadline` comes from the budget.
    ("users/src/users_plugin.cpp",
     r"\bdeadline\s*=\s*(?:tool_deadline\s*\(\s*\)|budget\.next_deadline\s*\()", "", 5),
    # Each per-account tool's outcome is settled against that deadline and the full one,
    ("users/src/users_plugin.cpp", r"\bToolOutcome\s+run_account_tool\s*\(",
     r"[^{}]*\{[^{}]*\byuzu::users::settle_account_tool\s*\(\s*ctx\s*,\s*out\.res\s*,"
     r"\s*deadline\s*,\s*kUsersCmdDeadline\s*,\s*out\.output\s*,"
     r"\s*status_forwarded\s*,\s*tool_skipped\s*\)\s*;", 1),
    # ... and both declare calls (Linux, macOS) keep the two flags in order.
    ("users/src/users_plugin.cpp", r"\byuzu::users::declare_budget_exhausted\s*\(",
     r"\s*ctx\s*,\s*,\s*tool_skipped\s*,\s*status_forwarded\s*\)\s*;", 2),
    # An answered read that is not the whole list is declared before the next read.
    ("users/src/users_plugin.cpp", r"\bread_wts_sessions\s*\(",
     BEFORE_NEXT_USERS_READ + r"\bdeclare_partial\s*\(\s*ctx\s*,\s*"
     r"yuzu::users_win::wts_degraded_provenance\s*\(\s*read\s*\)\s*\)\s*;", 2),
    ("users/src/users_plugin.cpp", r"\bread_(?:local_users|local_group_members)\s*\(",
     BEFORE_NEXT_USERS_READ + r"\bdeclare_partial\s*\(\s*ctx\s*,\s*"
     r"yuzu::users_win::incomplete_provenance\s*\(\s*,\s*read\.truncated\s*,"
     r"\s*read\.no_progress\s*\)\s*\)\s*;", 3),
    # A refused session listing then fails the command.
    ("users/src/users_plugin.cpp", r"\bread_wts_sessions\s*\(",
     BEFORE_NEXT_USERS_READ + r"\bdeclare_partial\s*\([^;]*;\s*"
     r"if\s*\(\s*!\s*read\.enumerated\s*\)\s*return\s+1\s*;", 2),
    # The status writes of the other Windows shells.
    ("device_identity/src/device_identity_plugin.cpp", r"\bread_join_info\s*\(",
     r"[^{}]*\byuzu::agent::forward_bounded_failure\s*\(\s*ctx\s*,\s*read\.status\s*,\s*\)\s*;",
     1),
    ("device_identity/src/device_identity_plugin.cpp", r"\bread_computer_dn\s*\(",
     r"[^{}]*\byuzu::agent::forward_bounded_failure\s*\(\s*ctx\s*,\s*dn\.status\s*,\s*\)\s*;", 1),
    ("device_identity/src/device_identity_plugin.cpp", r"\bread_directory_site\s*\(",
     r"[^{}]*\byuzu::agent::forward_bounded_failure\s*\(\s*ctx\s*,\s*read\.status\s*,\s*\)\s*;", 1),
    ("network_config/src/network_config_plugin.cpp", r"\bread_adapters\s*\(",
     r"[^;]*;\s*yuzu::agent::forward_bounded_failure\s*\(\s*ctx\s*,\s*list\.status\s*,\s*\)\s*;"
     r"\s*if\s*\(\s*yuzu::network_config::emit_adapter_list_failure\s*\(\s*ctx\s*,\s*list\s*\)\s*\)",
     1),
    # os_info's one registry read forwards a call that did not answer; os_name and os_build return 1 without a row,
    # and the three Windows fact actions write a `-` row and return 0.
    ("os_info/src/os_info_plugin.cpp", r"\bread_hklm_values\s*\(",
     r"[^;]*;\s*return\s*!\s*yuzu::agent::forward_bounded_failure\s*\(\s*ctx\s*,\s*out\.status\s*,"
     r"\s*\)\s*;", 1),
    ("filesystem_posture/src/filesystem_posture_win.cpp", r"\bread_vss_snapshots\s*\(",
     r"[\s\S]*?\bprovenance\.append\s*\(\s*\)\s*\.append\s*\(\s*mark\.cause\s*\)\s*;", 1),
    # The Windows update history read feeds the pure merge, which carries a call that did not answer into the status.
    ("windows_updates/src/windows_updates_plugin.cpp", r"\bread_update_history\s*\(",
     r"[^;]*;[\s\S]*?\binstalled_answer_windows\s*\(\s*history\s*,", 1),
    # The Linux package read feeds the pure answer, which carries a failed or cut read into the status.
    ("windows_updates/src/windows_updates_plugin.cpp", r"\bread_package_changes_bounded\s*\(",
     r"[^;]*;\s*const\s+auto\s+answer\s*=\s*yuzu::windows_updates::installed_answer_linux\s*\(\s*read\s*\)",
     1),
    # The ETW session read is the pure report's only input.
    ("system_hardening/src/system_hardening_win.cpp", r"\bread_etw_sessions\s*\(",
     r"[^;]*;\s*const\s+auto\s+report\s*=\s*trace::build_trace_report\s*\(\s*read\s*\)\s*;", 1),
    # The Windows volumes leg reads through agent-core and hands the answer to its portable half.
    ("disk_actions/src/disk_actions_win.cpp",
     r"\breport_volumes\s*\(\s*ctx\s*,\s*yuzu::agent::win::read_volumes\s*\(",
     r"\s*yuzu::agent::win::kVolumesDeadline\s*\)\s*\)\s*;", 1),
    # The mgmt_posture Windows leg binds the bounded join and registry reads and hands them to its portable decision.
    ("mgmt_posture/src/mgmt_posture_win.cpp",
     r"\byuzu::agent::win::read_join_info\s*\(\s*yuzu::agent::win::kJoinInfoDeadline\s*\)",
     r"[\s\S]*?\byuzu::agent::win::read_hklm_values\s*\(\s*req\s*,\s*yuzu::agent::win::kRegistryReadDeadline\s*\)"
     r"[\s\S]*?\breport_posture\s*\(\s*ctx\s*,\s*posture_windows\s*\(\s*os\s*\)\s*\)\s*;", 1),
    # The certificates shells read the ProfileList and the HKEY_USERS names in one bounded call, and a call that did not
    # answer ends the read before any other field of it is used: `discover` as one failing source, `scan` as a cause
    # on the facts, which the one profile judgement turns into the coverage of every root.
    ("certificates/src/certificates_discover_win.cpp", r"\bread_profile_list\s*\(",
     r"[^;]*;\s*if\s*\(\s*const\s+auto\s+gap\s*=\s*bounded_gap\s*\(\s*listing\.status\s*\)\s*\)\s*\{"
     r"[^{}]*\breturn\s+plan\s*;", 1),
    ("certificates/src/certificates_scan_win.cpp", r"\bread_profile_list\s*\(",
     r"[^;]*;\s*if\s*\(\s*const\s+auto\s+gap\s*=\s*cd::bounded_gap\s*\(\s*listing\.status\s*\)\s*\)\s*\{"
     r"\s*out\.profiles\.cause\s*=\s*gap->reason\.str\(\)\s*;\s*return\s+out\s*;", 1),
    # A source that did not answer carries the cause a continued call answers `busy` with: the one status source every
    # shell builds its failed sources with.
    ("certificates/src/certificates_discover.hpp", r"\bSource\s+status_source\s*\(",
     r"[^{}]*\{[^{}]*\bs\.unanswered\s*=\s*unanswered_cause\s*\(\s*status\s*\)\s*;", 1),
    # The Linux leg of `scan` reads /etc/passwd through the bounded content read only, whole or not at all: the file
    # names no other reader.
    ("certificates/src/certificates_scan_linux.cpp", r"\bread_small_file\s*\(",
     r"\s*,\s*kPasswdCap\s*,\s*cd::bounded_chunk_reader\s*\(", 1),
    ("certificates/src/certificates_scan_linux.cpp", r"\b(?:read_file_no_follow|ifstream|fopen)\b", "", 0),
    # The wifi shell reads the WLAN service in one bounded call, once per action, and hands the whole answer
    # to its one writer, which forwards a call that did not answer.
    ("wifi/src/wifi_plugin.cpp", r"\bread_wlan_networks\s*\(",
     r"[^;]*;\s*return\s+write_answer\s*\(\s*ctx\s*,\s*wifi_win::list_networks_answer\s*\(\s*read\s*\)\s*,"
     r"\s*read\.status\s*\)\s*;", 1),
    ("wifi/src/wifi_plugin.cpp", r"\bread_wlan_connections\s*\(",
     r"[^;]*;\s*return\s+write_answer\s*\(\s*ctx\s*,\s*wifi_win::connected_answer\s*\(\s*read\s*\)\s*,"
     r"\s*read\.status\s*\)\s*;", 1),
    ("wifi/src/wifi_plugin.cpp", r"\bint\s+write_answer\s*\(",
     r"[^{}]*\{[^{}]*\byuzu::agent::forward_bounded_failure\s*\(\s*ctx\s*,\s*read_status\s*,"
     r"\s*\)\s*;", 1),
    # The one allowed spelling of read_host_packages (see ALLOWED) is the HostReader default.
    ("installed_apps/src/installed_apps_pkgdb_read.hpp", r"\bread_host_packages\b",
     r"\s*\)\s*\{", 1),
)

SITE = re.compile(r"\bbounded_call\w*\s*\(")
BANNED_CALL = re.compile(r"\b(" + "|".join(BANNED) + r")\s*\(")
BANNED_CODE = re.compile(r"\b(" + "|".join(BANNED_CODES) + r")\b")
DETACH = re.compile(r"\.\s*detach\s*\(")
UNBOUNDED_PKGDB = re.compile(r"\b(read_package_files|read_host_packages|read_package_changes)\b")
CONTENT_READ = re.compile(r"\b(read_file_content_chunk)\b")
CONTENT_WRITE = re.compile(r"\b(write_file_content)\b")
# (o): the one file that writes, and the spellings of a write that would bypass the bounded function.
WRITE_ACTIONS = "files/src/files_actions.cpp"
DIRECT_WRITE = re.compile(
    r"\b(ofstream|write_file_atomic\w*|(?:fs|std::filesystem)::(?:rename|remove\w*|create_director\w*|copy\w*))")
ONE_CALLER_READ = re.compile(
    r"\b(read_efi_variable|read_volume_names|read_macos_firmlinks|read_usn_journal|read_usn_journal_position)\b")
HANDLE_HASH = re.compile(r"\b(hash_file_handle_bounded|hash_held_file_on_worker|hash_open_descriptor|"
                         r"new_descriptor_hash_action_token)\b")
MAPPED_FILES = re.compile(r"\b(read_mapped_files|hash_mapped_file)\b")
# (o): a shared atomic made in a plugin's own text. Only the Imprint plugin hands such a flag to an agent-core worker.
PLUGIN_FLAG_DIRS = ("imprint/",)
SHARED_FLAG = re.compile(r"\b(?:make_shared|allocate_shared)\s*<\s*(?:const\s+)?(?:std::)?atomic\b"
                         r"|\bnew\s+(?:std::)?atomic\b")
CANCEL_FLAG_FACTORY = re.compile(r"\bmake_hash_cancel_flag\s*\(\s*\)")
# (q): the unbounded registry walks of agents/shared/win_profiles.hpp, refused in the certificates plugin.
PROFILE_HELPERS = re.compile(r"\b(enumerate_profile_list|enumerate_profile_records|enumerate_hku_subkeys_checked)\b")
# (j): agent-core's handle hash unit, relative to agents/core.
# (j): os_ops takes the duplicated handle as a move-only value, empties it into the one owner before it builds
# the closures, and its one caller hands the handle over with a move: no second owner can close it on the
# calling thread after the worker is done.
HANDLE_HASH_OPS_OWNER = re.compile(
    r"os_ops\(yuzu::win::NoReparseHandle\s+(\w+)\)[^{]*\{\s*const\s+auto\s+os\s*=\s*std::make_shared<OsFile>\(\)\s*;"
    r"\s*os->duplicate\s*=\s*std::move\(\1\)\s*;\s*os->held\s*=\s*os->duplicate\.get\(\)\s*;")
HANDLE_HASH_OPS_CALL = re.compile(
    r"\brun_setup\(\s*slot\s*,\s*\[&(\w+)\]\s*\{\s*return\s+os_ops\(\s*std::move\(\s*\1\s*\)\s*\)\s*;\s*\}")
HANDLE_HASH_UNIT = ("include/yuzu/agent/win_file_hash.hpp", "src/win_file_hash.cpp", "src/win_held_file.hpp")
HANDLE_HASH_FORBIDDEN = re.compile(
    r"\b(FILE_FLAG_BACKUP_SEMANTICS|AdjustTokenPrivileges|SeBackupPrivilege|SE_BACKUP_NAME|"
    r"LookupPrivilegeValue[AW]?|RtlAdjustPrivilege|SetFilePointer(?:Ex)?|spdlog)\b")
HANDLE_HASH_SIGNATURE = re.compile(r"\b(?:hash_file_handle_bounded|hash_held_file_on_worker)\s*\([^)]*(std::function|=)")
# (j): the body the descriptor hash shares is declared in win_held_file.hpp and defined in win_file_hash.cpp.
HASH_HELD_DECLARATION = re.compile(r"\bhash_held_file_on_worker\s*\([^)]*\)\s*;")
HASH_HELD_DEFINITION = re.compile(r"\bhash_held_file_on_worker\s*\([^)]*\)\s*\{")
# (u): agent-core's descriptor hash, relative to agents/core. hash_open_descriptor_for_test is the seam, which takes a
# std::function: the pattern ends the name at the open parenthesis, so it matches the production function only.
DESCRIPTOR_HASH_UNIT = ("include/yuzu/agent/open_descriptor_hash.hpp", "src/open_descriptor_hash.cpp")
DESCRIPTOR_HASH_SIGNATURE = re.compile(r"\bhash_open_descriptor\s*\([^)]*(std::function|=)")
# (u): the mapped-file exports, under the same signature rule.
MAPPED_UNIT = ("include/yuzu/agent/mapped_file_read.hpp", "src/mapped_file_read.cpp", "src/mapped_file_hash.cpp")
MAPPED_SIGNATURE = re.compile(r"\b(?:read_mapped_files|hash_mapped_file)\s*\([^)]*(std::function|=)")
# (p): agent-core's profile list read, relative to agents/core. read_profile_list_for_test is the seam, which may take a
# std::function: the pattern ends the name at the open parenthesis, so it matches the production function only.
PROFILE_LIST_UNIT = ("include/yuzu/agent/win_profile_list_read.hpp", "src/win_profile_list_read.cpp")
PROFILE_LIST_SIGNATURE = re.compile(r"\bread_profile_list\s*\([^)]*(std::function|=)")
# (w): agent-core's WLAN reads, relative to agents/core. read_wlan_for_test is the seam: the pattern ends the name at
# the open parenthesis after `networks` or `connections`, so it matches the production functions only. Each of the
# three definitions hands the driver its own slot.
WLAN_UNIT = ("include/yuzu/agent/win_wlan.hpp", "src/win_wlan.cpp")
WLAN_SIGNATURE = re.compile(r"\bread_wlan_(?:networks|connections)\s*\([^)]*(std::function|=)")
WLAN_SLOT = re.compile(r"\bWlanRead\s+(read_wlan_(?:networks|connections|for_test))\s*\([^{;]*\)\s*\{\s*"
                       r"return\s+bounded_run::run_bounded_read\s*<\s*WlanRead\s*>\s*\(\s*(\w+)")
# (r): agent-core's action slot, relative to agents/core. A production function takes no std::function and no default.
ACTION_SLOT_UNIT = ("include/yuzu/agent/action_slot.hpp", "src/action_slot.cpp")
ACTION_SLOT_SIGNATURE = re.compile(r"\b(?:try_hold|acquire|release)_action_slot\s*\([^)]*(std::function|=)")
# (w): agent-core's directory reads, relative to agents/core. The _for_test seams may take a std::function: the pattern
# ends the name at the open parenthesis, so it matches the production functions only.
DIRECTORY_READ_UNIT = ("include/yuzu/agent/win_directory_read.hpp", "src/win_directory_read.cpp")
DIRECTORY_READ_SIGNATURE = re.compile(r"\b(?:read_computer_dn|read_directory_site)\s*\([^)]*(std::function|=)")
KEYCHAIN_UNIT = ("src/keychain_read.cpp",)
PAGE_READ_DEFINITION = re.compile(r"\bKeychainPage\s+keychain_page_raw\s*\(")
INTERACTION_CALL = re.compile(r"\bSecKeychainSetUserInteractionAllowed\s*\(")
INTERACTION_OFF = re.compile(r"\bSecKeychainSetUserInteractionAllowed\s*\(\s*false\s*\)")
# (w): the package-changes read, relative to agents/core: one call of the shared shell, never the driver itself.
CHANGES_READ_UNIT = ("src/pkgdb_changes_read.cpp",)
CHANGES_SHELL_CALL = re.compile(r"\bbounded_run::run_bounded_read\s*<")
CHANGES_DRIVER_CALL = re.compile(r"\bbounded_single_flight\s*[<(]")
# (x): agent-core's update history read and package-changes read, relative to agents/core. The _for_test seams take a
# std::function: each pattern ends the name at the open parenthesis, so it matches the production function only.
UPDATE_HISTORY_UNIT = ("include/yuzu/agent/win_update_history.hpp", "src/win_update_history.cpp")
UPDATE_HISTORY_SIGNATURE = re.compile(r"\bread_update_history\s*\([^)]*(std::function|=)")
PACKAGE_CHANGES_UNIT = ("include/yuzu/agent/pkgdb_changes_read.hpp", "src/pkgdb_changes_read.cpp")
# The production export of each cuts a longer caller deadline to its constant (ADR-3008 D6 table).
DEADLINE_CLAMPS = {"src/win_update_history.cpp": "(std::min)(deadline, kUpdateHistoryDeadline)",
                   "src/pkgdb_changes_read.cpp": "(std::min)(deadline, kPackageChangesDeadline)",
                   "src/connection_evidence.cpp": "std::min(budget, kConnectionDeadline)"}
PACKAGE_CHANGES_SIGNATURE = re.compile(r"\bread_package_changes_bounded\s*\([^)]*(std::function|=)")
# (aa): agent-core's bounded stat of one path, relative to agents/core. read_path_stat_for_test is the seam: the
# pattern ends the name at the open parenthesis, so it matches the production function only.
PATH_STAT_UNIT = ("include/yuzu/agent/path_stat_read.hpp", "src/path_stat_read.cpp")
PATH_STAT_SIGNATURE = re.compile(r"\bread_path_stat\s*\([^)]*(std::function|=)")
# (bb): agent-core's content read, relative to agents/core. The detail:: seams are named apart from the two exports.
FILE_CONTENT_UNIT = ("include/yuzu/agent/file_content_read.hpp", "src/file_content_read.cpp")
FILE_CONTENT_SIGNATURE = re.compile(r"\b(prepare_refused_mounts|read_file_content_chunk)\s*\([^)]*(std::function|=)")
# (cc): the socket collection of processes.connections, relative to agents/core.
CONNECTIONS_UNIT = ("include/yuzu/agent/connection_evidence.hpp", "src/connection_evidence.cpp")
CONNECTIONS_SIGNATURE = re.compile(r"\bcollect\s*\([^)]*(std::function|=)")
# (t): the bounded driver, relative to agents/core. The late-return hook runs where the worker releases the slot.
DRIVER_UNIT = ("include/yuzu/agent/bounded_single_flight.hpp",)
ON_LATE_NOTHROW = re.compile(r"static_assert\s*\(\s*std::is_nothrow_move_constructible_v<OnLate>\s*&&\s*"
                             r"std::is_nothrow_invocable_v<OnLate&>\s*,")
MATCH_LIMIT = re.compile(r"\bkSecMatchLimit\b")
MATCH_LIMIT_ALL = re.compile(r"\bkSecMatchLimitAll\b")
UNSIZED_CFSTRING = re.compile(r"\b(CFStringGetCString|CFStringGetCStringPtr|CFStringGetMaximumSizeForEncoding)\s*\(")
SET_MATCH_LIMIT_DEFINITION = re.compile(r"\bbool\s+set_match_limit\s*\(")
CAP_PLUS_ONE = re.compile(r"\bstatic_cast\s*<\s*long\s+long\s*>\s*\(\s*cap\s*\)\s*\+\s*1\b")
RETURN_OUT = re.compile(r"\breturn\s+out\s*;")
LABEL_OVER_BOUND = re.compile(r"\bFieldText\s+label\s*=\s*cfstring_text\s*\([^;]*;[^{}]*"
                              r"\bout\.label_over_bound\s*=\s*label\.state\s*==\s*detail::FieldText::State::over_bound\s*;")
CONSTRAINT_TEXT = re.compile(r"\badd_constraint_text\s*\(")
CONSTRAINT_CUT = re.compile(r"\bcut\s*=\s*detail::add_constraint_text\s*\([^;]*\)\s*\|\|\s*cut\s*;")
CFSTRING_TEXT_DEFINITION = re.compile(r"\bFieldText\s+cfstring_text\s*\(")
FILE_EA = re.compile(r"\b(read_tag_ea_bounded|write_tag_ea_bounded)\b")
# (v): the walk's tag leg, relative to agents/core. Its write passes the stamp the hash returned, the walk's stop
# flag and the call's deadline; the lazy gap tolerates the value argument's own commas and braces.
WALK_UNIT = "src/walk_read.cpp"
WALK_TAG_HEADER = "include/yuzu/agent/walk_tag.hpp"
WALK_TAG_FILES = (WALK_UNIT, WALK_TAG_HEADER)
WALK_WRITE_NAME = re.compile(r"\bwrite_tag_ea_bounded\b")
WALK_READ_NAME = re.compile(r"\bread_tag_ea_bounded\b")
WALK_WRITE_CALL = re.compile(
    r"\bwrite_tag_ea_bounded\s*\([^;]*?,\s*hashed\.stamp\s*,\s*cancel\s*,\s*win::kFileEaDeadline\s*\)")
# The outer waits of the walk's stamp read and hash are the two helpers' (ADR-3008 D6): the allowances they hold are
# tested in test_walk_tag.cpp, so a call that spells its own sum would leave them untested. Each call is spelled with
# the volume and the deadline: the volume form holds the per-OS rule that test_walk_tag.cpp checks over a WalkVolume,
# so a bool the walk computes (which no test reads) is not a wait of this build (ADR-3008 D2).
WALK_WAITS = (("WalkStampRead", "walk_stamp_wait"), ("WalkHashRead", "walk_hash_wait"))
WALK_OUTER_END = re.compile(r"\bouter_end\s*=[^;]*\bwalk_hash_wait\s*\(\s*volume\s*,\s*deadline\s*\)")
WALK_PRIVILEGE = re.compile(
    r"\b(FILE_FLAG_BACKUP_SEMANTICS|AdjustTokenPrivileges|LookupPrivilegeValue\w*|OpenProcessToken|OpenThreadToken|"
    r"RtlAdjustPrivilege|Se[A-Z]\w*Privilege|SE_\w+_NAME)\b")
# (w): the macOS tag attribute unit, relative to agents/. The one includer is the walk, so the two calls run only on
# the worker of read_walk_stamp and hash_walk_file; the calls name the fixed attribute and pass position 0 and options 0.
MAC_TAG_UNIT = "core/src/mac_file_tag.hpp"
MAC_TAG_INCLUDER = "core/src/walk_read.cpp"
MAC_TAG_INCLUDE = re.compile(r'[ \t]*[<"][^<>"\n]*\bmac_file_tag\.hpp[>"]')
MAC_TAG_NEEDLES = ("xattr", "mac_file_tag")  # every call and the include name spell one: the raw text is a superset of the code


def mac_tag_candidate(raw):
    """Plain substring tests, because a regex over all of agents/ for each of the self-test's passes costs seconds."""
    return any(needle in raw for needle in MAC_TAG_NEEDLES)


MAC_TAG_CALLS = (
    ("fgetxattr", re.compile(r"\bfgetxattr\s*\(")),
    ("fsetxattr", re.compile(r"\bfsetxattr\s*\(")))
MAC_TAG_PINNED = {
    name: re.compile(rf"\b{name}\s*\(\s*\w+\s*,\s*kMacFileTagName\s*\.\s*data\s*\(\s*\)\s*,[^;]*?,\s*0\s*,\s*0\s*\)")
    for name, _ in MAC_TAG_CALLS}
MAC_TAG_FORBIDDEN = re.compile(
    r"\b(l?getxattr|l?setxattr|l?removexattr|l?listxattr|fremovexattr|flistxattr|XATTR_\w+|spdlog|TagKey|"
    r"tag_key_store)\b")
MAC_TAG_ELSEWHERE = re.compile(
    r"\b(fgetxattr|fsetxattr|l?setxattr|l?removexattr|fremovexattr)\b")
# (l): agent-core's tag attribute unit, relative to agents/core. Its one open is ReOpenFile on the duplicate with
# attribute rights only (FILE_READ_EA, FILE_WRITE_EA, FILE_READ_ATTRIBUTES, SYNCHRONIZE), so no other access right
# the gate can name, no CreateFile and no privilege or backup spelling. A list of spellings: a numeric mask, or a
# right reached through a macro or a variable, is not seen.
FILE_EA_UNIT = ("include/yuzu/agent/win_file_ea.hpp", "src/win_file_ea.cpp")
# The open and access-right spellings: also what the helper that makes the duplicate (win_held_file.hpp) must not
# spell, since it opens nothing of its own (DuplicateHandle with DUPLICATE_SAME_ACCESS).
FILE_EA_OPEN_AND_RIGHTS = (
    r"SeRestorePrivilege|SE_RESTORE_NAME|CreateFile\w*|GENERIC_\w+|FILE_GENERIC_\w+|STANDARD_RIGHTS_\w+|"
    r"SPECIFIC_RIGHTS_ALL|FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_READ_DATA|FILE_WRITE_ATTRIBUTES|FILE_LIST_DIRECTORY|"
    r"FILE_ADD_FILE|FILE_ADD_SUBDIRECTORY|FILE_EXECUTE|FILE_TRAVERSE|FILE_DELETE_CHILD|FILE_CREATE_PIPE_INSTANCE|"
    r"WRITE_DAC|WRITE_OWNER|READ_CONTROL|ACCESS_SYSTEM_SECURITY|DELETE|MAXIMUM_ALLOWED|FILE_ALL_ACCESS|"
    r"(?:Nt|Zw)(?:CreateFile|OpenFile|WriteFile|SetInformationFile)|SetFileSecurity\w*|SetSecurityInfo")
FILE_EA_FORBIDDEN = re.compile(
    r"\b(FILE_FLAG_BACKUP_SEMANTICS|AdjustTokenPrivileges|SeBackupPrivilege|SE_BACKUP_NAME|"
    r"LookupPrivilegeValue[AW]?|RtlAdjustPrivilege|spdlog|" + FILE_EA_OPEN_AND_RIGHTS + r")\b")
HELD_FILE_FORBIDDEN = re.compile(r"\b(" + FILE_EA_OPEN_AND_RIGHTS + r")\b")
# The handle hash's one open is ReOpenFile with FILE_READ_DATA, FILE_READ_ATTRIBUTES and SYNCHRONIZE: it spells no
# other open and no other right the gate can name (win_held_file.hpp is held to the whole list by HELD_FILE_FORBIDDEN).
HANDLE_HASH_RIGHTS_FORBIDDEN = re.compile(r"\b(" + FILE_EA_OPEN_AND_RIGHTS.replace("FILE_READ_DATA|", "") + r")\b")
HELD_FILE = "src/win_held_file.hpp"
# What the two files together spell exactly once: the one set, the one query, the one write right.
FILE_EA_ONCE = (("NtSetEaFile call", re.compile(r"\bNtSetEaFile\s*\(")),
                ("NtQueryEaFile call", re.compile(r"\bNtQueryEaFile\s*\(")),
                ("FILE_WRITE_EA spelling", re.compile(r"\bFILE_WRITE_EA\b")))
FILE_EA_SIGNATURE = re.compile(r"\b(?:read|write)_tag_ea_bounded\s*\([^)]*(std::function|=)")
FILE_EA_OPS_OWNER = re.compile(
    r"os_ops\(yuzu::win::NoReparseHandle\s+(\w+)\s*,\s*EaAccess\s+\w+\)[^{]*\{\s*"
    r"const\s+auto\s+os\s*=\s*std::make_shared<OsFile>\(\)\s*;\s*os->held\s*=\s*std::move\(\1\)\s*;")
FILE_EA_RUN_SITE = re.compile(r"\brun\(\s*g_file_ea_slot\s*,")
FILE_EA_RUN_CALL = re.compile(
    r"\brun\(\s*g_file_ea_slot\s*,\s*\[&(\w+)\s*,\s*access\s*\]\s*\{\s*return\s+os_ops\(\s*std::move\(\s*\1\s*\)"
    r"\s*,\s*access\s*\)\s*;\s*\}")
FILE_EA_ALIAS = re.compile(r"\bNoReparseHandle\s+\w+\s*[({]\s*[\w:]+(?:(?:\.|->)\w+)*?(?:\.|->)get\s*\(")
# (j): the handle hash's one owner of each handle: no second owning construction from the held handle's get() or
# from the caller's raw handle (the constructor adopts what it is given, so a second owner closes it twice).
HANDLE_HASH_RAW_ALIAS = re.compile(
    r"\bNoReparseHandle\s+\w+\s*[({]\s*(?:(?:static|reinterpret)_cast\s*<[^<>]*>\s*\(\s*)?file_handle\b")
INCLUDE = re.compile(r"^[ \t]*#[ \t]*include\b", re.M)
# (b): agent-core's own header between the descriptor hash and the mapped-file hash. No plugin includes it.
HASH_INTERNAL = re.compile(r'[ \t]*[<"][^<>"\n]*\bopen_descriptor_hash_internal\.hpp[>"]')
DRIVER = re.compile(r'[ \t]*[<"][^<>"\n]*\bbounded_single_flight\.hpp[>"]')
TOKEN = re.compile(
    r"//(?:\\\n|[^\n])*"                                                 # line comment
    r"|/\*.*?(?:\*/|\Z)"                                                 # block comment
    r'|\b(?:u8|[uUL])?R"(?P<d>[^ ()\\\n]{0,16})\(.*?(?:\)(?P=d)"|\Z)'    # raw string
    r"|(?P<num>\b\d(?:'?\w)*)"                                           # 1'000 opens no char
    r'|"(?:\\.|[^"\\\n])*"?'                                             # string
    r"|'(?:\\.|[^'\\\n])*'?",                                            # char
    re.S)


@functools.lru_cache(maxsize=None)
def blank(text):
    """Blank comments and literals in one left-to-right pass; offsets and newlines are kept."""
    return TOKEN.sub(lambda m: m["num"] or re.sub(r"[^\n]", " ", m[0]), text)


def blank_core(text):
    """`blank` after the compiler's line splice: an identifier split by backslash-newline is one token to it."""
    return blank(re.sub(r"\\\r?\n", "", text))


def replace_last(text, old, new):
    """`text` with the LAST occurrence of `old` replaced: the self-tests aim at the branch that ends the file."""
    i = text.rindex(old)
    return text[:i] + new + text[i + len(old):]


def sources():
    return {p.relative_to(PLUGINS).as_posix(): p.read_text(encoding="utf-8", errors="replace")
            for ext in ("*.cpp", "*.hpp", "*.mm") for p in PLUGINS.rglob(ext)}


def seams():
    core = ROOT / "agents" / "core"
    headers = core / "include" / "yuzu" / "agent"
    return {name
            for p in (*headers.glob("win_*.hpp"), headers / "proc_snapshot_read.hpp",
                      headers / "pkgdb_files_read.hpp", headers / "pkgdb_changes_read.hpp",
                      headers / "binary_version_read.hpp", headers / "file_content_read.hpp",
                      headers / "file_content_write.hpp",
                      headers / "efi_variable_read.hpp", headers / "macos_firmlinks_read.hpp",
                      headers / "path_stat_read.hpp",
                      headers / "walk_read.hpp", headers / "luks_scan_read.hpp",
                      core / "src" / "device_load_read.hpp", core / "src" / "open_descriptor_hash_seam.hpp",
                      core / "src" / "win_held_file.hpp", core / "src" / "mapped_file_read_seam.hpp")
            for name in re.findall(r"\b(\w+_for_test)\s*\(", blank(p.read_text(encoding="utf-8")))}


@functools.lru_cache(maxsize=None)
def scan(name, raw, seam):
    """One file's (a), (b) and (e) findings and its (c) site count. Cached on the name and the full
    text, so a self-test edit rescans only the file it changes."""
    code, found = blank(raw), []
    for m in BANNED_CALL.finditer(code):
        if (name, m[1]) not in ALLOWED:
            found.append(f"{name}: calls {m[1]}: use the bounded agent-core read (ADR-3008)")
    for m in BANNED_CODE.finditer(code):
        found.append(f"{name}: spells {m[1]}: use the bounded agent-core read (ADR-3008)")
    if any(DRIVER.match(raw, m.end()) for m in INCLUDE.finditer(code)):
        found.append(f"{name}: includes bounded_single_flight.hpp, which is agent-core only")
    if any(HASH_INTERNAL.match(raw, m.end()) for m in INCLUDE.finditer(code)):
        found.append(f"{name}: includes open_descriptor_hash_internal.hpp, which is agent-core only")
    for m in seam.finditer(code):
        found.append(f"{name}: names {m[1]}, a seam for test binaries")
    if DETACH.search(code):
        found.append(f"{name}: detaches a thread, which can outlive the plugin (ADR-3008)")
    for m in UNBOUNDED_PKGDB.finditer(code):
        if (name, m[1]) not in ALLOWED:
            found.append(f"{name}: names {m[1]}, which has no wall-clock bound: reach it "
                         "through a bounded agent-core function (ADR-3008)")
    for m in CONTENT_READ.finditer(code):
        if (name, m[1]) not in ALLOWED:
            found.append(f"{name}: names {m[1]}, the bounded file content read: only the files in ALLOWED "
                         "here may (today the certificates file legs of `discover` and `scan`, and the protocols report); a new "
                         "consumer adds its file to ALLOWED here, on purpose (ADR-3008)")
    for m in CONTENT_WRITE.finditer(code):
        if (name, m[1]) not in ALLOWED:
            found.append(f"{name}: names {m[1]}, the bounded file write: its one plugin caller is "
                         "files/src/files_actions.cpp (ADR-3008)")
    for m in DIRECT_WRITE.finditer(code if name == WRITE_ACTIONS else ""):
        found.append(f"{name}: spells {m[1]}, a direct write: the write actions write only through "
                     "write_file_content (ADR-3008)")
    for m in ONE_CALLER_READ.finditer(code):
        if (name, m[1]) not in ALLOWED:
            found.append(f"{name}: names {m[1]}, a bounded agent-core read with one allowed plugin caller: only the "
                         "files in ALLOWED here may (the Linux shell of the certificates `discover` action for the "
                         "firmware variable read, the Windows shells of file_search and of the certificates scan for the volume names, the POSIX shell of "
                         "file_search for the macOS firmlinks, the Windows shell of Imprint for the change journal); a new "
                         "consumer adds its file to ALLOWED here, on purpose (ADR-3008)")
    for m in HANDLE_HASH.finditer(code):
        if (name, m[1]) not in ALLOWED:
            found.append(f"{name}: names {m[1]}, the bounded handle hash: no plugin names it yet; the file "
                         "that first does adds itself to ALLOWED here, on purpose (ADR-3008)")
    for m in MAPPED_FILES.finditer(code):
        if (name, m[1]) not in ALLOWED:
            found.append(f"{name}: names {m[1]}, the bounded mapped-file listing or its hash: only the files in "
                         "ALLOWED here may; a new consumer adds its file there, on purpose (ADR-3008)")
    if name.startswith("certificates/"):
        for m in PROFILE_HELPERS.finditer(code):
            found.append(f"{name}: names {m[1]}, a registry walk with no wall-clock bound: the certificates plugin "
                         "reads the ProfileList and the HKEY_USERS names through the bounded agent-core call "
                         "read_profile_list (ADR-3008)")
    for m in FILE_EA.finditer(code):
        if (name, m[1]) not in ALLOWED:
            found.append(f"{name}: names {m[1]}, the bounded tag attribute call: no plugin names it yet; the file "
                         "that first does adds itself to ALLOWED here, on purpose (ADR-3008)")
    if name.startswith(PLUGIN_FLAG_DIRS):
        for m in SHARED_FLAG.finditer(code):
            found.append(f"{name}: makes a shared atomic flag: take the cancel flag of a bounded agent-core call "
                         "from yuzu::agent::win::make_hash_cancel_flag(), so agent-core owns its control block "
                         "(a worker can outlive this plugin: ADR-3008 D1, D3)")
    return tuple(found), len(SITE.findall(code))


def body_of(code, definition):
    """The text between the braces of the first function `definition` matches, or "" when there is none."""
    m = definition.search(code)
    open_at = code.find("{", m.end()) if m else -1
    depth = 0
    for i in range(open_at, len(code)) if open_at >= 0 else ():
        depth += {"{": 1, "}": -1}.get(code[i], 0)
        if depth == 0:
            return code[open_at:i + 1]
    return ""


def keychain_problems(rel, code):
    """(s): the match limit of a keychain query, the buffer of a keychain string, the flags of one over its bound and
    the page read's dialog switch."""
    found = []
    page_body = body_of(code, PAGE_READ_DEFINITION)
    off, opened = INTERACTION_OFF.search(page_body), page_body.find("SecKeychainOpen(")
    if len(INTERACTION_CALL.findall(code)) != 1 or not off or not off.start() < opened:
        found.append(f"{rel}: the page read calls SecKeychainSetUserInteractionAllowed(false) once, before SecKeychainOpen")
    limit_body, string_body = body_of(code, SET_MATCH_LIMIT_DEFINITION), body_of(code, CFSTRING_TEXT_DEFINITION)
    if len(MATCH_LIMIT.findall(code)) != 1 or len(MATCH_LIMIT.findall(limit_body)) != 1:
        found.append(f"{rel}: kSecMatchLimit is set once, inside set_match_limit (the cap plus one), and nowhere else")
    if not CAP_PLUS_ONE.search(limit_body):
        found.append(f"{rel}: set_match_limit must set the cap plus one, so a list cut at the cap is told from a whole one")
    if MATCH_LIMIT_ALL.search(code):
        found.append(f"{rel}: spells kSecMatchLimitAll: a keychain query asks for at most the cap plus one")
    for m in UNSIZED_CFSTRING.finditer(code):
        found.append(f"{rel}: spells {m[1]}: the buffer of a keychain string is sized from its UTF-8 length")
    judged, built = string_body.find("fits_field_bound("), string_body.find(".text.resize(")
    if judged < 0 or built < 0 or judged > built:
        found.append(f"{rel}: cfstring_text must judge a string's length with fits_field_bound before it builds a buffer")
    elif not RETURN_OUT.search(string_body, judged, built):
        found.append(f"{rel}: cfstring_text must return for a string over the bound before it builds a buffer")
    if not LABEL_OVER_BOUND.search(code):
        found.append(f"{rel}: a label over the bound is reported: set label_over_bound from the state cfstring_text gave")
    if (len(CONSTRAINT_CUT.findall(code)), len(CONSTRAINT_TEXT.findall(code))) != (2, 2):
        found.append(f"{rel}: both constraint texts must keep the cut add_constraint_text reports")
    return found


def core_sources():
    core = ROOT / "agents" / "core"
    return {rel: (core / rel).read_text(encoding="utf-8") for rel in (*HANDLE_HASH_UNIT, *FILE_EA_UNIT, *PROFILE_LIST_UNIT, *ACTION_SLOT_UNIT,
                        *KEYCHAIN_UNIT, *DRIVER_UNIT, *DESCRIPTOR_HASH_UNIT, *MAPPED_UNIT, *DIRECTORY_READ_UNIT, *WLAN_UNIT,
                        *CHANGES_READ_UNIT, *UPDATE_HISTORY_UNIT, *PACKAGE_CHANGES_UNIT,
                        *PATH_STAT_UNIT, *FILE_CONTENT_UNIT, *CONNECTIONS_UNIT, *WALK_TAG_FILES)}


def outside_sources():
    """(v): every file of agent-core and agents/shared the tag leg's caller rule is read over."""
    out = {}
    for root in (ROOT / "agents" / "core", ROOT / "agents" / "shared"):
        for ext in ("*.cpp", "*.hpp", "*.mm"):
            for p in root.rglob(ext):
                out[p.relative_to(ROOT / "agents").as_posix()] = p.read_text(encoding="utf-8", errors="replace")
    return out


def walk_tag_problems(core_srcs, outside):
    """(v): the walk is the one caller of the tag attribute calls, and its write is pinned to the hash's stamp and
    the walk's stop flag."""
    found = [f"{rel}: missing: the walk's tag leg is gated here (ADR-3019 D10)"
             for rel in WALK_TAG_FILES if rel not in core_srcs]
    if found:
        return found
    walk = blank_core(core_srcs[WALK_UNIT])
    writes, reads = len(WALK_WRITE_NAME.findall(walk)), len(WALK_READ_NAME.findall(walk))
    if (writes, reads) != (1, 1):
        found.append(f"{WALK_UNIT}: {writes} write_tag_ea_bounded and {reads} read_tag_ea_bounded calls, 1 and 1 "
                     "expected: the walk's one write and one read (ADR-3019 D10)")
    if len(WALK_WRITE_CALL.findall(walk)) != 1:
        found.append(f"{WALK_UNIT}: the tag write does not pass `hashed.stamp` as the expected stamp, the walk's "
                     "`cancel` flag and win::kFileEaDeadline: a write is made only over the stamp the hash returned "
                     "and ends when the walk is stopped (ADR-3019 D10)")
    for result, helper in WALK_WAITS:
        calls = len(re.findall(rf"\bbounded<{result}>\s*\(", walk))
        from_helper = len(re.findall(rf"\bbounded<{result}>\s*\(\s*\*slot\s*,\s*{helper}\s*\(", walk))
        if calls == 0 or calls != from_helper:
            found.append(f"{WALK_UNIT}: {calls - from_helper} of {calls} bounded<{result}> calls do not take their wait from "
                         f"{helper}(: its allowances are tested in test_walk_tag.cpp and a spelled sum is not (ADR-3008 D6)")
        named = len(re.findall(rf"\b{helper}\s*\(", walk))
        spelled = len(re.findall(rf"\b{helper}\s*\(\s*volume\s*,\s*deadline\s*\)", walk))
        if named != spelled:
            found.append(f"{WALK_UNIT}: {named - spelled} of {named} {helper}( calls are not spelled (volume, deadline): "
                         "the wait is the volume's own, never a bool the walk computes (ADR-3008 D2, D6)")
    if len(WALK_OUTER_END.findall(walk)) != 1:
        found.append(f"{WALK_UNIT}: the outer end the confirming hash is cut at does not come from "
                     "walk_hash_wait(volume, deadline): a second pass would start past the wait that covers it "
                     "(ADR-3008 D2)")
    for rel in WALK_TAG_FILES:
        for m in WALK_PRIVILEGE.finditer(blank_core(core_srcs[rel])):
            found.append(f"{rel}: spells {m[1]}: the tag leg enables no privilege and opens nothing with backup "
                         "intent (ADR-3019 D10, ADR-3008 D6)")
    skip = {f"core/{rel}" for rel in (*FILE_EA_UNIT, WALK_UNIT)}
    for rel, text in sorted(outside.items()):
        if rel in skip:
            continue
        m = FILE_EA.search(blank_core(text))
        if m:
            found.append(f"{rel}: names {m[1]}: the walk (agents/core/src/walk_read.cpp) is the one caller of the tag "
                         "attribute calls (ADR-3019 D10)")
    return found


def agents_sources():
    """(w): every source under agents/, keyed relative to agents/, for the includer and spelling rules."""
    root = ROOT / "agents"
    return {p.relative_to(root).as_posix(): p.read_text(encoding="utf-8", errors="replace")
            for ext in ("*.cpp", "*.hpp", "*.mm", "*.h") for p in root.rglob(ext)}


def mac_tag_problems(agents):
    """(w): the macOS tag attribute unit makes its two descriptor calls on the one fixed attribute and nothing
    else, walk_read.cpp is its one includer under agents/, and no other file spells those calls."""
    unit = agents.get(MAC_TAG_UNIT)
    if unit is None:
        return [f"{MAC_TAG_UNIT}: missing: the macOS tag attribute unit is gated here (ADR-3019 D10, ADR-3008)"]
    found, code = [], blank_core(unit)
    for name, pattern in MAC_TAG_CALLS:
        calls, pinned = len(pattern.findall(code)), len(MAC_TAG_PINNED[name].findall(code))
        if (calls, pinned) != (1, 1):
            found.append(f"{MAC_TAG_UNIT}: {calls} {name}( call(s), {pinned} naming kMacFileTagName with position 0 "
                         "and options 0: 1 and 1 expected, one call on the fixed attribute and no flag "
                         "(ADR-3019 D10)")
    for m in MAC_TAG_FORBIDDEN.finditer(code):
        found.append(f"{MAC_TAG_UNIT}: spells {m[1]}: the unit makes two descriptor calls on one fixed attribute and "
                     "no path-form, remove, list or flagged call, logs nothing and names no key (ADR-3019 D10, "
                     "ADR-3008)")
    includers = []
    for rel, raw in sorted(agents.items()):
        if rel == MAC_TAG_UNIT or not mac_tag_candidate(raw):
            continue
        if any(MAC_TAG_INCLUDE.match(raw, m.end()) for m in INCLUDE.finditer(blank(raw))):
            includers.append(rel)
        for m in MAC_TAG_ELSEWHERE.finditer(blank_core(raw)):
            found.append(f"{rel}: spells {m[1]}: the attribute calls are made only in {MAC_TAG_UNIT}, which "
                         f"{MAC_TAG_INCLUDER} alone includes (ADR-3019 D10, ADR-3008 D1)")
    if includers != [MAC_TAG_INCLUDER]:
        found.append(f"{MAC_TAG_UNIT}: included by {includers or 'no file'}, [{MAC_TAG_INCLUDER!r}] expected: the "
                     "walk is the one includer, so the calls run only inside read_walk_stamp and hash_walk_file, "
                     "the exported functions that bound them (ADR-3008 D1)")
    return found


def file_ea_problems(core_srcs):
    """(l): what the tag attribute unit in agent-core must not spell, and the call sites it must keep."""
    found = [f"{rel}: missing: the tag attribute unit is gated here (ADR-3008)"
             for rel in FILE_EA_UNIT if rel not in core_srcs]
    present = [rel for rel in FILE_EA_UNIT if rel in core_srcs]
    for rel in present:
        code = blank_core(core_srcs[rel])
        for m in FILE_EA_FORBIDDEN.finditer(code):
            found.append(f"{rel}: spells {m[1]}: the tag attribute calls enable no privilege, open with no backup "
                         "intent, ask for attribute rights only (the one open is ReOpenFile on the duplicate) and "
                         "log nothing (ADR-3008)")
        for m in FILE_EA_SIGNATURE.finditer(code):
            found.append(f"{rel}: an exported tag attribute function takes {m[1]!r}: no std::function and no "
                         "default argument (ADR-3008 D5)")
        for m in FILE_EA_ALIAS.finditer(code):
            found.append(f"{rel}: makes an owner of a handle from another owner's get(): one owner closes "
                         "each handle, on the worker (ADR-3008 D3)")
    if len(present) != len(FILE_EA_UNIT):
        return found
    both = "\n".join(blank_core(core_srcs[rel]) for rel in FILE_EA_UNIT)
    for what, pattern in FILE_EA_ONCE:
        n = len(pattern.findall(both))
        if n != 1:
            found.append(f"win_file_ea: {n} {what}s, 1 expected: one set, one query and one write right, each "
                         "behind the one worker (ADR-3008)")
    source = blank_core(core_srcs[FILE_EA_UNIT[1]])
    if not FILE_EA_OPS_OWNER.search(source):
        found.append(f"{FILE_EA_UNIT[1]}: os_ops does not take a move-only handle and empty it into its one owner "
                     "before it builds the closures (ADR-3008 D3)")
    sites, pinned = len(FILE_EA_RUN_SITE.findall(source)), len(FILE_EA_RUN_CALL.findall(source))
    if (sites, pinned) != (1, 1):
        found.append(f"{FILE_EA_UNIT[1]}: {pinned} of {sites} run(g_file_ea_slot, ...) sites hand os_ops a moved "
                     "handle, 1 expected: a second owner can close the handles on the calling thread, after the "
                     "worker is done (ADR-3008 D3)")
    return found


def core_problems(core_srcs):
    """(j) and (l): what the handle hash unit and the tag attribute unit in agent-core must not spell. (p): the profile
    list read's signature. (r): the action slot's signatures. (t): the driver's late-return hook. (u): the descriptor
    hash's signature. (w): the package-changes read's shell. (x): the update history and package-changes signatures."""
    found = [f"{rel}: missing: the unit is gated here (ADR-3008)"
             for rel in dict.fromkeys((*HANDLE_HASH_UNIT, *PROFILE_LIST_UNIT, *WLAN_UNIT, *ACTION_SLOT_UNIT, *KEYCHAIN_UNIT,
                                       *DRIVER_UNIT, *DESCRIPTOR_HASH_UNIT, *MAPPED_UNIT, *DIRECTORY_READ_UNIT,
                                       *CHANGES_READ_UNIT, *UPDATE_HISTORY_UNIT, *PACKAGE_CHANGES_UNIT,
                                       *PATH_STAT_UNIT, *FILE_CONTENT_UNIT, *CONNECTIONS_UNIT))
             if rel not in core_srcs]
    found += file_ea_problems(core_srcs)
    for rel in sorted(core_srcs):
        if rel in FILE_EA_UNIT:
            continue
        code = blank_core(core_srcs[rel])
        if rel in HANDLE_HASH_UNIT:
            for m in HANDLE_HASH_FORBIDDEN.finditer(code):
                found.append(f"{rel}: spells {m[1]}: the handle hash enables no privilege, moves no file pointer "
                             "and logs nothing per file (ADR-3008)")
            if rel != HELD_FILE:
                for m in HANDLE_HASH_RIGHTS_FORBIDDEN.finditer(code):
                    found.append(f"{rel}: spells {m[1]}: the handle hash's one open is ReOpenFile on the duplicate "
                                 "with FILE_READ_DATA, FILE_READ_ATTRIBUTES and SYNCHRONIZE, no other open and no "
                                 "other right (ADR-3008)")
            if rel.endswith("win_file_hash.hpp") and not CANCEL_FLAG_FACTORY.search(code):
                found.append(f"{rel}: does not declare make_hash_cancel_flag(), the cancel flag's one maker (ADR-3008 D3)")
            if rel.endswith("win_file_hash.cpp") and not re.search(
                    r"\bmake_hash_cancel_flag\s*\(\s*\)\s*\{[^{}]*\bmake_shared<\s*std::atomic<bool>\s*>", code):
                found.append(f"{rel}: does not define make_hash_cancel_flag(): agent-core makes the cancel flag (ADR-3008 D3)")
            if rel == HELD_FILE and not HASH_HELD_DECLARATION.search(code):
                found.append(f"{rel}: does not declare hash_held_file_on_worker, the body the descriptor hash shares "
                             "(ADR-3008 D6)")
            if rel.endswith("win_file_hash.cpp") and not HASH_HELD_DEFINITION.search(code):
                found.append(f"{rel}: does not define hash_held_file_on_worker, the body the descriptor hash shares "
                             "(ADR-3008 D6)")
            if rel == HELD_FILE:
                for m in HELD_FILE_FORBIDDEN.finditer(code):
                    found.append(f"{rel}: spells {m[1]}: the helper that makes the duplicate opens nothing of its own and "
                                 "asks for no access right, so the tag attribute calls keep the attribute rights "
                                 "their one open asks for (ADR-3008)")
            if rel.endswith("win_file_hash.cpp") and not (HANDLE_HASH_OPS_OWNER.search(code)
                                                          and HANDLE_HASH_OPS_CALL.search(code)):
                found.append(f"{rel}: os_ops does not take a move-only handle, empty it into its one owner and get it "
                             "from a moved argument: a second owner of the handles can close them on the calling "
                             "thread, after the worker is done (ADR-3008 D3)")
            for m in HANDLE_HASH_SIGNATURE.finditer(code):
                found.append(f"{rel}: a handle hash function takes {m[1]!r}: an exported production function "
                             "takes no std::function and no default argument (ADR-3008 D5)")
            if rel.endswith("win_file_hash.cpp"):
                for m in (*FILE_EA_ALIAS.finditer(code), *HANDLE_HASH_RAW_ALIAS.finditer(code)):
                    found.append(f"{rel}: makes an owner of a handle from the held handle's get() or the raw handle: "
                                 "one owner closes each handle, on the worker (ADR-3008 D3)")
        if rel in DESCRIPTOR_HASH_UNIT:
            for m in DESCRIPTOR_HASH_SIGNATURE.finditer(code):
                found.append(f"{rel}: hash_open_descriptor takes {m[1]!r}: an exported production function "
                             "takes no std::function and no default argument (ADR-3008 D5)")
        if rel in MAPPED_UNIT:
            for m in MAPPED_SIGNATURE.finditer(code):
                found.append(f"{rel}: a mapped-file function takes {m[1]!r}: an exported production function "
                             "takes no std::function and no default argument (ADR-3008 D5)")
        if rel in PROFILE_LIST_UNIT:
            for m in PROFILE_LIST_SIGNATURE.finditer(code):
                found.append(f"{rel}: read_profile_list takes {m[1]!r}: an exported production function "
                             "takes no std::function and no default argument (ADR-3008 D5)")
        if rel in WLAN_UNIT:
            for m in WLAN_SIGNATURE.finditer(code):
                found.append(f"{rel}: a WLAN read takes {m[1]!r}: an exported production function "
                             "takes no std::function and no default argument (ADR-3008 D5)")
        if rel == WLAN_UNIT[1]:
            slots = {m[1]: m[2] for m in WLAN_SLOT.finditer(code)}
            if len(slots) != 3 or len(set(slots.values())) != 3:
                found.append(f"{rel}: read_wlan_networks, read_wlan_connections and read_wlan_for_test do not each "
                             f"hand the driver a slot of their own ({slots}): one slot per function (ADR-3008 D2)")
        if rel in DIRECTORY_READ_UNIT:
            for m in DIRECTORY_READ_SIGNATURE.finditer(code):
                found.append(f"{rel}: a directory read takes {m[1]!r}: an exported production function "
                             "takes no std::function and no default argument (ADR-3008 D5)")
        if rel in ACTION_SLOT_UNIT:
            for m in ACTION_SLOT_SIGNATURE.finditer(code):
                found.append(f"{rel}: the action slot takes {m[1]!r}: an exported production function "
                             "takes no std::function and no default argument (ADR-3008 D5)")
        if rel in UPDATE_HISTORY_UNIT:
            for m in UPDATE_HISTORY_SIGNATURE.finditer(code):
                found.append(f"{rel}: read_update_history takes {m[1]!r}: an exported production function "
                             "takes no std::function and no default argument (ADR-3008 D5)")
        if rel in PACKAGE_CHANGES_UNIT:
            for m in PACKAGE_CHANGES_SIGNATURE.finditer(code):
                found.append(f"{rel}: read_package_changes_bounded takes {m[1]!r}: an exported production function "
                             "takes no std::function and no default argument (ADR-3008 D5)")
        if rel in PATH_STAT_UNIT:
            for m in PATH_STAT_SIGNATURE.finditer(code):
                found.append(f"{rel}: read_path_stat takes {m[1]!r}: an exported production function "
                             "takes no std::function and no default argument (ADR-3008 D5)")
        if rel in FILE_CONTENT_UNIT:
            for m in FILE_CONTENT_SIGNATURE.finditer(code):
                found.append(f"{rel}: {m[1]} takes {m[2]!r}: an exported production function takes no std::function "
                             "and no default argument (ADR-3008 D5)")
        if rel in CONNECTIONS_UNIT:
            for m in CONNECTIONS_SIGNATURE.finditer(code):
                found.append(f"{rel}: collect takes {m[1]!r}: an exported production function "
                             "takes no std::function and no default argument (ADR-3008 D5)")
        if rel in DEADLINE_CLAMPS and DEADLINE_CLAMPS[rel] not in code:
            found.append(f"{rel}: a caller deadline is not cut to the constant: the call lacks "
                         f"{DEADLINE_CLAMPS[rel]!r} (ADR-3008 D6)")
        if rel in KEYCHAIN_UNIT:
            found += keychain_problems(rel, code)
        if rel in CHANGES_READ_UNIT:
            if not CHANGES_SHELL_CALL.search(code):
                found.append(f"{rel}: does not call bounded_run::run_bounded_read: the read goes through the shared "
                             "shell, which writes the late-return log line (ADR-3008 D2)")
            for m in CHANGES_DRIVER_CALL.finditer(code):
                found.append(f"{rel}: calls bounded_single_flight itself: the shared shell bounded_run::run_bounded_read "
                             "does, and writes the late-return log line (ADR-3008 D2)")
        if rel in DRIVER_UNIT and not ON_LATE_NOTHROW.search(code):
            found.append(f"{rel}: the late-return hook is not statically required to be nothrow: it runs where the "
                         "worker releases the slot, so it cannot throw (ADR-3008)")
    return found


@functools.lru_cache(maxsize=None)
def wired_counts(code, site, then):
    """(sites, handled) for one WIRED row. Cached: every self-test edit reruns the whole gate."""
    return tuple(len(re.findall(p, code)) for p in (site, site + then))


def problems(srcs, table, seam_names):
    found, counts = [], {}
    seam = re.compile(r"\b(" + "|".join(sorted(seam_names)) + r")\b")
    for name, raw in sorted(srcs.items()):
        file_found, n = scan(name, raw, seam)
        found += file_found
        if n:
            counts[name] = n
    for name in sorted(counts.keys() | table.keys()):
        have, frozen = counts.get(name, 0), table.get(name, 0)
        if have > frozen:
            found.append(f"{name}: {have} bounded_call sites, {frozen} frozen: no new detached "
                         "call in a plugin; bound it in agent-core (ADR-3008)")
        elif have < frozen:
            found.append(f"{name}: {have} bounded_call sites, {frozen} frozen: lower "
                         "GRANDFATHERED (and the table in ADR-3008)")
    for name, site, then, expected in WIRED:
        code = blank(srcs.get(name, ""))
        sites, handled = wired_counts(code, site, then)
        if (sites, handled) != (expected, expected):
            found.append(f"{name}: {handled} of {sites} `{site}` sites are handled, {expected} "
                         "expected: keep the bounded-answer wiring (ADR-3008)")
    return found


D5_ADR = ROOT / "docs" / "adr" / "3008-bounded-os-calls-in-agent-core.md"
AGENT_HEADERS = ROOT / "agents" / "core" / "include" / "yuzu" / "agent"
AGENT_INCLUDE = re.compile(r'[ \t]*[<"]yuzu/agent/(\w+\.hpp)[>"]')
# Headers that cite ADR-3008 and that another decision adds, so D5's list is not theirs.
OTHER_DECISIONS = {
    "keychain_read.hpp",         # ADR-3010, the certificates `discover` reads
    "open_descriptor_hash.hpp",  # ADR-3012, the hash of what a descriptor names
    "pkgdb_read.hpp",            # the shared package database readers; ADR-3008 freezes one site of them
}


def d5_headers(adr):
    """The headers D5 lets a plugin include; `win_*.hpp` is a clause of the same sentence."""
    section = adr.split("### D5. The plugin boundary", 1)[1]
    sentence = section.split("- Of the headers this decision adds", 1)[1].split("It does not include", 1)[0]
    return set(re.findall(r"`(\w+\.hpp)`", sentence))


def include_list_problems(srcs, listed, headers=AGENT_HEADERS):
    found = []
    for name, raw in srcs.items():
        for m in INCLUDE.finditer(blank(raw)):
            inc = AGENT_INCLUDE.match(raw, m.end())
            if not inc or inc[1].startswith("win_") or inc[1] in listed | OTHER_DECISIONS:
                continue
            header = headers / inc[1]
            if header.is_file() and "ADR-3008" in header.read_text(encoding="utf-8", errors="replace"):
                found.append(f"{name}: includes {inc[1]}, which ADR-3008 D5 does not list")
    return found


class BoundedOsCall(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srcs, cls.seams, cls.core = sources(), seams(), core_sources()  # one read of the tree; no test edits it
        cls.outside = outside_sources()
        cls.agents = agents_sources()

    def run_gate(self, edits=None, table=GRANDFATHERED):
        return problems({**self.srcs, **(edits or {})}, table, self.seams)

    def assert_flagged(self, name, needle, **kwargs):
        got = self.run_gate(**kwargs)
        self.assertEqual(len(got), 1, got)
        self.assertTrue(got[0].startswith(name + ":") and needle in got[0], got)

    def append(self, name, line):
        return {name: self.srcs.get(name, "") + "\n" + line + "\n"}

    def test_tree(self):
        self.assertIn("read_vss_snapshots_for_test", self.seams)  # else (b) is vacuous
        self.assertIn("read_update_history_for_test", self.seams)
        self.assertIn("read_binary_version_for_test", self.seams)  # the file_search header read's seam
        self.assertIn("set_device_load_for_test", self.seams)
        self.assertIn("read_package_files_bounded_for_test", self.seams)
        self.assertIn("read_package_changes_bounded_for_test", self.seams)
        self.assertIn("read_luks_devices_bounded_for_test", self.seams)
        self.assertIn("set_file_content_for_test", self.seams)
        self.assertIn("set_dataless_guard_failure_for_test", self.seams)
        self.assertIn("set_file_write_for_test", self.seams)
        self.assertIn("set_file_write_setup_for_test", self.seams)
        self.assertIn("set_efi_os_for_test", self.seams)
        self.assertIn("set_efi_syscalls_for_test", self.seams)
        self.assertIn("read_macos_firmlinks_for_test", self.seams)
        self.assertIn("read_usn_journal_for_test", self.seams)
        self.assertIn("read_usn_journal_position_for_test", self.seams)
        self.assertIn("hash_file_handle_for_test", self.seams)
        self.assertIn("hash_open_descriptor_for_test", self.seams)
        self.assertIn("hash_pinned_source_for_test", self.seams)
        self.assertIn("set_descriptor_hash_dataless_guard_failure_for_test", self.seams)
        self.assertIn("set_walk_read_hook_for_test", self.seams)
        self.assertIn("hash_file_handle_setup_for_test", self.seams)
        self.assertIn("hash_file_handle_with_cache_for_test", self.seams)
        self.assertIn("read_tag_ea_for_test", self.seams)
        self.assertIn("write_tag_ea_for_test", self.seams)
        self.assertEqual(self.run_gate(), [])
        self.assertEqual(core_problems(self.core), [])
        self.assertEqual(walk_tag_problems(self.core, self.outside), [])
        self.assertEqual(mac_tag_problems(self.agents), [])

    def test_plugins_include_only_the_headers_d5_lists(self):
        listed = d5_headers(D5_ADR.read_text(encoding="utf-8"))
        self.assertIn("pkgdb_changes_read.hpp", listed)  # else the parse found nothing
        self.assertEqual(include_list_problems(self.srcs, listed), [])
        planted = {"shares/src/planted.cpp": "#include <yuzu/agent/pkgdb_changes_read.hpp>\n"}
        got = include_list_problems(planted, listed - {"pkgdb_changes_read.hpp"})
        self.assertEqual(len(got), 1, got)
        self.assertIn("does not list", got[0])

    def test_selftest_planted_violations_are_caught(self):
        new = "shares/src/planted.cpp"
        processes = "processes/src/processes_plugin.cpp"
        other_processes = "processes/src/processes_open_files_answer.hpp"
        power = "power_health/src/power_health_plugin.cpp"
        wrapper = "installed_apps/src/installed_apps_pkgdb_read.hpp"
        for name, line, needle in (
            (new, "void f() { ::NetShareEnum (nullptr); }", "calls NetShareEnum"),
            (new, "void f() { GetAdaptersAddresses(0); }", "calls GetAdaptersAddresses"),
            (new, "void f() { ::OpenFileById(h, &d, 0, 0, nullptr, 0); }", "calls OpenFileById"),
            (new, "auto c = FSCTL_ENUM_USN_DATA;", "spells FSCTL_ENUM_USN_DATA"),
            (new, "DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, 0, 0, o, 8, &n, 0);",
             "spells FSCTL_QUERY_USN_JOURNAL"),
            (new, "constexpr auto c = ::FSCTL_GET_NTFS_VOLUME_DATA;",
             "spells FSCTL_GET_NTFS_VOLUME_DATA"),
            (new, "DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, 0, 0, o, 8, &n, 0);",
             "spells IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS"),
            (new, "#include <yuzu/agent/bounded_single_flight.hpp>", "agent-core only"),
            (new, '  #  include "bounded_single_flight.hpp"', "agent-core only"),
            (new, '#include "open_descriptor_hash_internal.hpp"', "open_descriptor_hash_internal.hpp, which is agent-core only"),
            (new, "auto r = read_vss_snapshots_for_test(d, f);", "seam for test binaries"),
            (new, "auto r = read_update_history_for_test(d, f);", "seam for test binaries"),
            (new, "void f() { searcher->QueryHistory(0, 5, &out); }", "calls QueryHistory"),
            (new, "void f() { searcher->GetTotalHistoryCount(&n); }", "calls GetTotalHistoryCount"),
            (new, "auto r = read_proc_snapshot_bounded_for_test(p, d, f);", "seam for test binaries"),
            (new, "auto r = read_binary_version_for_test(q, d, f);", "seam for test binaries"),
            (new, "yuzu::agent::detail::set_device_load_for_test(f, true);", "seam for test binaries"),
            (new, "auto r = read_package_files_bounded_for_test(n, d, f);", "seam for test binaries"),
            (new, "auto r = read_package_changes_bounded_for_test(d, f);", "seam for test binaries"),
            (new, "auto r = yuzu::agent::pkgdb::read_package_changes(root, lim, {});",
             "names read_package_changes"),
            (new, "yuzu::agent::detail::set_file_content_for_test(f, true);", "seam for test binaries"),
            (new, "yuzu::agent::detail::set_dataless_guard_failure_for_test(true);", "seam for test binaries"),
            (new, "void f(std::thread t) { t.detach(); }", "detaches a thread"),
            (new, "void f() { QueryAllTracesW(p, 4, &n); }", "calls QueryAllTracesW"),
            (new, "void f() { ::WlanOpenHandle(2, nullptr, &v, &h); }", "calls WlanOpenHandle"),
            (new, "void f() { WlanQueryInterface(h, &g, o, nullptr, &n, &p, &t); }",
             "calls WlanQueryInterface"),
            (new, "void f() { ::GetComputerObjectNameW(NameFullyQualifiedDN, b, &n); }",
             "calls GetComputerObjectNameW"),
            (new, "void f() { GetComputerObjectNameA(NameFullyQualifiedDN, b, &n); }",
             "calls GetComputerObjectNameA"),
            (new, "void f() { ::DsGetSiteNameW(nullptr, &p); }", "calls DsGetSiteNameW"),
            (new, "void f() { DsGetSiteNameA(nullptr, &p); }", "calls DsGetSiteNameA"),
            (new, "auto r = yuzu::agent::pkgdb::read_package_files(root, n, lim, {});",
             "names read_package_files"),
            (new, "auto r = yuzu::agent::pkgdb::read_host_packages(root, lim, {});",
             "names read_host_packages"),
            (new, "auto r = yuzu::agent::read_file_content_chunk(p, {}, 0, 4096, d);",
             "names read_file_content_chunk"),
            (new, "auto r = yuzu::agent::write_file_content(std::move(q), d);",
             "names write_file_content"),
            (new, "yuzu::agent::detail::set_file_write_for_test(f, true);", "seam for test binaries"),
            (new, "yuzu::agent::detail::set_efi_os_for_test(f, true);", "seam for test binaries"),
            (new, "yuzu::agent::detail::set_efi_syscalls_for_test(&t, true);", "seam for test binaries"),
            (new, "auto r = yuzu::agent::win::hash_file_handle_for_test(s, o, 1, d, c);",
             "seam for test binaries"),
            (new, "auto r = yuzu::agent::win::hash_file_handle_bounded(h, 1, d, c, m);",
             "names hash_file_handle_bounded"),
            (new, "auto r = yuzu::agent::win::detail::hash_held_file_on_worker(h, 1, d, nullptr, nullptr);",
             "names hash_held_file_on_worker"),
            ("imprint/src/imprint_plugin.cpp",
             "auto r = yuzu::agent::win::detail::hash_held_file_on_worker(h, 1, d, nullptr, nullptr);",
             "names hash_held_file_on_worker"),
            (new, "auto r = yuzu::agent::win::detail::hash_file_handle_with_cache_for_test(s, o, 1, d, c, k);",
             "seam for test binaries"),
            (new, "auto r = yuzu::agent::hash_open_descriptor(q, d);", "names hash_open_descriptor"),
            (other_processes, "auto r = hash_open_descriptor(q, d);", "names hash_open_descriptor"),
            (other_processes, "auto t = yuzu::agent::new_descriptor_hash_action_token();",
             "names new_descriptor_hash_action_token"),
            (other_processes, "auto r = yuzu::agent::win::read_volume_names(d);", "names read_volume_names"),
            ("imprint/src/imprint_plugin.cpp", "auto r = yuzu::agent::hash_open_descriptor(q, d);",
             "names hash_open_descriptor"),
            (new, "auto r = yuzu::agent::hash_open_descriptor_for_test(s, b, q, d);", "seam for test binaries"),
            (new, "auto r = yuzu::agent::hash_pinned_source_for_test(s, src, q, d);", "seam for test binaries"),
            (new, "auto r = yuzu::agent::read_mapped_files(p, d);", "names read_mapped_files"),
            (other_processes, "auto r = yuzu::agent::hash_mapped_file(q, d);", "names hash_mapped_file"),
            (new, "auto r = yuzu::agent::read_mapped_files_for_test(s, f, d);", "seam for test binaries"),
            (new, "yuzu::agent::detail::set_descriptor_hash_dataless_guard_failure_for_test(true);",
             "seam for test binaries"),
            # an unbounded registry walk of the profile list or the loaded user hives in a certificates file
            ("certificates/src/certificates_scan_win.cpp", "auto l = yuzu::win::enumerate_profile_list();",
             "names enumerate_profile_list"),
            ("certificates/src/certificates_discover_win.cpp", "auto l = yuzu::win::enumerate_profile_records(1);",
             "names enumerate_profile_records"),
            ("certificates/src/certificates_walk_win.cpp", "auto h = yuzu::win::enumerate_hku_subkeys_checked();",
             "names enumerate_hku_subkeys_checked"),
            (new, "auto r = yuzu::agent::win::read_tag_ea_bounded(h, d);", "names read_tag_ea_bounded"),
            (new, "auto r = yuzu::agent::win::write_tag_ea_bounded(h, v, s, c, d);", "names write_tag_ea_bounded"),
            (new, "auto r = yuzu::agent::win::read_tag_ea_for_test(s, f, d);", "seam for test binaries"),
            (new, "auto r = yuzu::agent::win::write_tag_ea_for_test(s, f, v, e, c, d);", "seam for test binaries"),
            (new, "auto r = yuzu::agent::win::hash_file_handle_setup_for_test(s, f, 1, d, c);",
             "seam for test binaries"),
            # a second plugin caller of the firmware read: any certificates file but the Linux discover shell
            ("certificates/src/certificates_discover_macos.cpp",
             "auto r = yuzu::agent::read_efi_variable(yuzu::agent::EfiVar::db, d);",
             "names read_efi_variable"),
            (new, "auto r = yuzu::agent::read_efi_variable(yuzu::agent::EfiVar::pk, d);",
             "names read_efi_variable"),
            (wrapper, "auto p = read_host_packages(r, l, {});", "1 of 2"),
            ("certificates/src/certificates_scan_linux.cpp", "std::ifstream in(name);", "0 expected"),
            (new, "void f() { WTSEnumerateSessions(0); }", "calls WTSEnumerateSessions"),
            (new, "void f() { ::WTSEnumerateSessionsExW(0); }", "calls WTSEnumerateSessionsExW"),
            (new, "void f() { WTSQuerySessionInformationA(0); }",
             "calls WTSQuerySessionInformationA"),
            (new, "auto r = yuzu::shared::bounded_call(d, f);", "1 bounded_call sites, 0 frozen"),
            (processes, "auto r = yuzu::shared::bounded_call_ex(d, f);", "3 bounded_call sites"),
            (power, "auto r = bounded_call_tracked(f);", "11 bounded_call sites"),
            (new, "int n = 1'000; bounded_call(d, f); char c = 'x';", "1 bounded_call sites"),
        ):
            with self.subTest(line=line):
                self.assert_flagged(name, needle, edits=self.append(name, line))

    def test_selftest_the_write_actions_file_spells_no_direct_write(self):
        actions = "files/src/files_actions.cpp"
        for line, needle in (
            ("std::ofstream out(p, std::ios::binary);", "spells ofstream"),
            ("auto r = yuzu::shared::write_file_atomic(p, c);", "spells write_file_atomic"),
            ("auto r = yuzu::shared::write_file_atomic_at(d, n, c);", "spells write_file_atomic_at"),
            ("fs::rename(a, b);", "spells fs::rename"),
            ("std::filesystem::remove_all(p, ec);", "spells std::filesystem::remove_all"),
            ("fs::create_directories(p, ec);", "spells fs::create_directories"),
            ("fs::copy_file(a, b, ec);", "spells fs::copy_file"),
        ):
            with self.subTest(line=line):
                self.assert_flagged(actions, needle, edits=self.append(actions, line))
        # the rule is that file's alone, and neither a comment nor a literal is a spelling
        other = "shares/src/planted.cpp"
        self.assertEqual(self.run_gate(edits=self.append(other, "std::ofstream out(p);")), [])
        self.assertEqual(self.run_gate(edits=self.append(actions, '// std::ofstream\nauto s = "fs::rename";')), [])

    def test_selftest_dropped_wiring_is_caught(self):
        shares, users = "shares/src/shares_win.cpp", "users/src/users_plugin.cpp"
        identity = "device_identity/src/device_identity_plugin.cpp"
        network = "network_config/src/network_config_plugin.cpp"
        posture = "filesystem_posture/src/filesystem_posture_win.cpp"
        osinfo = "os_info/src/os_info_plugin.cpp"
        hardening = "system_hardening/src/system_hardening_win.cpp"
        updates = "windows_updates/src/windows_updates_plugin.cpp"
        disks = "disk_actions/src/disk_actions_win.cpp"
        mgmt = "mgmt_posture/src/mgmt_posture_win.cpp"
        certs_discover = "certificates/src/certificates_discover_win.cpp"
        certs_discover_hpp = "certificates/src/certificates_discover.hpp"
        certs_scan = "certificates/src/certificates_scan_win.cpp"
        certs_scan_linux = "certificates/src/certificates_scan_linux.cpp"
        wifi = "wifi/src/wifi_plugin.cpp"
        guard = r"if \(yuzu::agent::forward_bounded_failure\("
        # (file, what to break, its replacement, how often it occurs): one occurrence at a time.
        for name, pattern, replacement, expected in (
            (shares, r"page\.unanswered = [^;]*;", "", 1),
            (users, r"(?s)" + guard + r".*?return 1;(?:\n    \})?", "", 5),
            (users, r"(?s)(" + guard + r".*?)return 1;", r"\1", 5),
            (users, r"\*deadline,", "kUsersCmdDeadline,", 4),
            (users, r"std::move\(argv\), 0, deadline", "std::move(argv)", 1),
            (users, r"deadline =\s+(?:tool_deadline|budget\.next_deadline)\(", "deadline = f(", 5),
            (users, r"yuzu::users::settle_account_tool\([^;]*;", "", 1),
            (users, r"status_forwarded, tool_skipped\);", "tool_skipped, status_forwarded);", 5),
            (users, r"yuzu::users::declare_budget_exhausted\([^;]*;", "", 2),
            (users, r"declare_partial\(ctx, yuzu::users_win::wts_degraded_provenance\(read\)\);",
             "", 2),
            (users, r"(?s)declare_partial\(ctx, yuzu::users_win::incomplete_provenance\(.*?\);",
             "", 3),
            (users, r"if \(!read\.enumerated\)\s+return 1;", "", 2),
            (identity, r"yuzu::agent::forward_bounded_failure\([^;]*;", "", 3),
            (network, r"yuzu::agent::forward_bounded_failure\([^;]*;", "", 1),
            (osinfo, r"yuzu::agent::forward_bounded_failure\([^;]*;", "", 1),
            (network, r"if \(yuzu::network_config::emit_adapter_list_failure\(ctx, list\)\)", "if (false)", 1),
            (posture, r"provenance\.append\([^;]*mark\.cause\);", "", 1),
            (hardening, r"trace::build_trace_report\(read\)", "trace::build_trace_report(other)", 1),
            (updates, r"installed_answer_windows\(history,", "installed_answer_windows(other,", 1),
            (updates, r"installed_answer_linux\(read\)", "installed_answer_linux(other)", 1),
            (updates, r"yuzu::agent::read_package_changes_bounded\(", "yuzu::agent::read_other(", 1),
            (updates, r"yuzu::agent::win::read_update_history\(", "yuzu::agent::win::read_other(", 1),
            (disks, r"yuzu::agent::win::read_volumes\(", "yuzu::agent::win::read_other(", 1),
            (disks, r"yuzu::agent::win::kVolumesDeadline", "std::chrono::seconds{0}", 1),
            (mgmt, r"posture_windows\(os\)", "posture_windows(other)", 1),
            (mgmt, r"yuzu::agent::win::kJoinInfoDeadline", "std::chrono::seconds{0}", 1),
            (mgmt, r"yuzu::agent::win::kRegistryReadDeadline", "std::chrono::seconds{0}", 1),
            (mgmt, r"yuzu::agent::win::read_hklm_values\(", "yuzu::agent::win::read_other(", 1),
            (certs_discover, r"if \(const auto gap = bounded_gap\(listing\.status\)\) \{", "if (false) {", 1),
            (certs_discover, r"(?s)(bounded_gap\(listing\.status\)\) \{.*?)return plan;", r"\1", 1),
            (certs_scan, r"out\.profiles\.cause = gap->reason\.str\(\);", "", 1),
            (certs_scan, r"yuzu::agent::win::read_profile_list\(", "yuzu::agent::win::read_other(", 1),
            (certs_scan_linux, r"cd::bounded_chunk_reader\(\{\}\)", "reader", 1),
            (certs_discover_hpp, r"s\.unanswered = unanswered_cause\(status\);", "", 1),
            (wifi, r"yuzu::agent::win::read_wlan_networks\(", "yuzu::agent::win::read_other(", 1),
            (wifi, r"yuzu::agent::win::read_wlan_connections\(", "yuzu::agent::win::read_other(", 1),
            (wifi, r"list_networks_answer\(read\), read\.status\)",
             "list_networks_answer(read), yuzu::agent::BoundedStatus::Completed)", 1),
            (wifi, r"connected_answer\(read\), read\.status\)",
             "connected_answer(read), yuzu::agent::BoundedStatus::Completed)", 1),
            (wifi, r"yuzu::agent::forward_bounded_failure\(ctx, read_status, \"wifi:wlan\"\);", "", 1),
        ):
            src = self.srcs[name]
            matches = list(re.finditer(pattern, src))
            self.assertEqual(len(matches), expected, pattern)
            for m in matches:
                with self.subTest(pattern=pattern, at=m.start()):
                    edit = src[:m.start()] + m.expand(replacement) + src[m.end():]
                    got = self.run_gate(edits={name: edit})
                    self.assertTrue(got and all(g.startswith(name + ":") for g in got), got)

    def test_selftest_the_cancel_flag_is_never_made_in_the_imprint_plugin(self):
        plugin = "imprint/src/imprint_plugin.cpp"
        self.assertIn(plugin, self.srcs)  # else the plants below are vacuous
        self.assertIn("make_hash_cancel_flag", blank(self.srcs[plugin]))  # the call, not the include comment
        for name in (plugin, "imprint/src/imprint_fs_win.cpp", "imprint/src/imprint_fs_posix.cpp"):
            for line in ("auto c = std::make_shared<std::atomic<bool>>(false);",
                         "auto c = std::allocate_shared<std::atomic<bool>>(a, false);",
                         "std::shared_ptr<std::atomic<bool>> c{new std::atomic<bool>(false)};",
                         "auto c = make_shared< const std::atomic<bool> >(false);"):
                with self.subTest(file=name, line=line):
                    self.assert_flagged(name, "makes a shared atomic flag", edits=self.append(name, line))
        # another plugin's own flag is its own business; a declaration or a parameter is not a making
        other = "file_search/src/file_search_state.hpp"
        self.assertEqual(self.run_gate(edits=self.append(other, "auto c = std::make_shared<std::atomic<bool>>(false);")), [])
        self.assertEqual(self.run_gate(edits=self.append(plugin, "void f(const std::shared_ptr<std::atomic<bool>>& c);")), [])
        # the factory itself is gated in agent-core: both halves must exist
        header, source = HANDLE_HASH_UNIT[:2]
        for rel, old in ((header, "make_hash_cancel_flag"), (source, "make_hash_cancel_flag")):
            weakened = self.core[rel].replace(old, "make_other_flag")
            with self.subTest(weakened=rel):
                got = core_problems({**self.core, rel: weakened})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(rel + ":") and "make_hash_cancel_flag" in got[0], got)

    def test_selftest_the_firmware_read_has_one_allowed_caller(self):
        linux = "certificates/src/certificates_discover_linux.cpp"
        self.assertIn(linux, self.srcs)  # else the allowance below is vacuous
        line = "auto r = yuzu::agent::read_efi_variable(yuzu::agent::EfiVar::db, d);"
        self.assertEqual(self.run_gate(edits=self.append(linux, line)), [])
        # the same line anywhere else in the plugin tree is the planted second caller
        for other in ("certificates/src/certificates_discover_win.cpp", "certificates/src/certificates_plugin.cpp"):
            with self.subTest(file=other):
                self.assert_flagged(other, "names read_efi_variable", edits=self.append(other, line))

    def test_selftest_the_volume_names_read_has_three_allowed_callers(self):
        win = "files/src/file_search_win.cpp"
        facts = "certificates/src/certificates_scan_win.cpp"
        open_files = "processes/src/processes_plugin.cpp"
        for allowed in (win, facts, open_files):
            self.assertIn(allowed, self.srcs)  # else the allowance below is vacuous
        line = "auto r = yuzu::agent::win::read_volume_names(d);"
        self.assertEqual(self.run_gate(edits=self.append(win, line)), [])
        self.assertEqual(self.run_gate(edits=self.append(facts, line)), [])
        self.assertEqual(self.run_gate(edits=self.append(open_files, line)), [])
        # the same line anywhere else in the plugin tree is the planted extra caller
        for other in ("files/src/file_search_posix.cpp", "disk_actions/src/disk_actions_win.cpp",
                      "certificates/src/certificates_walk_win.cpp"):
            with self.subTest(file=other):
                self.assert_flagged(other, "names read_volume_names", edits=self.append(other, line))
        for allowed in (win, facts, open_files):
            with self.subTest(file=allowed):
                self.assert_flagged(allowed, "seam for test binaries",
                                    edits=self.append(allowed, "auto r = yuzu::agent::win::read_volume_names_for_test(d, l, f);"))

    def test_selftest_the_journal_reads_have_one_allowed_caller(self):
        win = "imprint/src/imprint_fs_win.cpp"
        self.assertIn(win, self.srcs)  # else the allowance below is vacuous
        for read in ("read_usn_journal", "read_usn_journal_position"):
            line = f"auto r = yuzu::agent::win::{read}(v, d);"
            with self.subTest(read=read):
                self.assertEqual(self.run_gate(edits=self.append(win, line)), [])
                for other in ("imprint/src/imprint_fs_posix.cpp", "files/src/file_search_win.cpp"):
                    self.assert_flagged(other, f"names {read}", edits=self.append(other, line))
                self.assert_flagged(win, "seam for test binaries",
                                    edits=self.append(win, f"auto r = yuzu::agent::win::{read}_for_test(v, d, f);"))
        for code in ("FSCTL_READ_USN_JOURNAL", "FSCTL_READ_UNPRIVILEGED_USN_JOURNAL"):
            self.assert_flagged(win, f"spells {code}", edits=self.append(win, f"auto c = {code};"))

    def test_selftest_the_firmlinks_read_has_one_allowed_caller(self):
        posix = "files/src/file_search_posix.cpp"
        self.assertIn(posix, self.srcs)  # else the allowance below is vacuous
        line = "auto r = yuzu::agent::read_macos_firmlinks(m, d);"
        self.assertEqual(self.run_gate(edits=self.append(posix, line)), [])
        # the same line anywhere else in the plugin tree is the planted second caller
        for other in ("files/src/file_search_win.cpp", "certificates/src/certificates_walk_macos.cpp"):
            with self.subTest(file=other):
                self.assert_flagged(other, "names read_macos_firmlinks", edits=self.append(other, line))
        self.assert_flagged(posix, "seam for test binaries",
                            edits=self.append(posix, "auto r = yuzu::agent::read_macos_firmlinks_for_test(m, d, f);"))

    def test_selftest_the_handle_hash_unit_stays_privilege_free(self):
        header, source, held = HANDLE_HASH_UNIT
        for rel, line, needle in (
            (source, "auto f = FILE_FLAG_BACKUP_SEMANTICS;", "spells FILE_FLAG_BACKUP_SEMANTICS"),
            (source, "HANDLE h = CreateFileW(p, 0, 0, 0, OPEN_EXISTING, 0, 0);", "spells CreateFileW"),
            (source, "DWORD r = GENERIC_READ;", "spells GENERIC_READ"),
            (source, "DWORD r = FILE_WRITE_DATA | FILE_READ_DATA;", "spells FILE_WRITE_DATA"),
            (source, "DWORD r = FILE_WRITE_ATTRIBUTES;", "spells FILE_WRITE_ATTRIBUTES"),
            (source, "DWORD r = DELETE;", "spells DELETE"),
            (source, "NtCreateFile(&h, 0, &oa, &i, 0, 0, 0, 0, 0, 0, 0);", "spells NtCreateFile"),
            (source, "NtOpenFile(&h, 0, &oa, &i, 0, 0);", "spells NtOpenFile"),
            (source, "DWORD r = FILE_GENERIC_\\\nWRITE;", "spells FILE_GENERIC_WRITE"),
            (source, "AdjustTokenPrivileges(t, FALSE, &n, 0, 0, 0);", "spells AdjustTokenPrivileges"),
            (source, "auto n = SE_BACKUP_NAME;", "spells SE_BACKUP_NAME"),
            (source, "LookupPrivilegeValueW(0, L\"SeBackupPrivilege\", &l);", "spells LookupPrivilegeValueW"),
            (source, "RtlAdjustPrivilege(17, 1, 0, &was);", "spells RtlAdjustPrivilege"),
            (source, "SetFilePointer(h, 0, 0, FILE_BEGIN);", "spells SetFilePointer"),
            (source, "SetFilePointerEx(h, o, &n, FILE_CURRENT);", "spells SetFilePointerEx"),
            (source, "spdlog::warn(\"{}\", 1);", "spells spdlog"),
            (source, "yuzu::win::NoReparseHandle alias{held.get()};", "makes an owner of a handle"),
            (source, "yuzu::win::NoReparseHandle alias{os->duplicate.get()};", "makes an owner of a handle"),
            (source, "yuzu::win::NoReparseHandle alias{static_cast<HANDLE>(file_handle)};", "makes an owner of a handle"),
            (source, "yuzu::win::NoReparseHandle alias(file_handle);", "makes an owner of a handle"),
            (header, "inline auto log = spdlog::default_logger();", "spells spdlog"),
            (held, "auto f = FILE_FLAG_BACKUP_SEMANTICS;", "spells FILE_FLAG_BACKUP_SEMANTICS"),
            (held, "AdjustTokenPrivileges(t, FALSE, &n, 0, 0, 0);", "spells AdjustTokenPrivileges"),
            (held, "SetFilePointerEx(h, o, &n, FILE_CURRENT);", "spells SetFilePointerEx"),
            (held, "spdlog::warn(\"{}\", 1);", "spells spdlog"),
            (header, "YUZU_EXPORT int hash_file_handle_bounded(void* h, std::function<void()> f);", "std::function"),
            (header, "YUZU_EXPORT int hash_file_handle_bounded(void* h, int n = 3);", "'='"),
            (held, "HandleHashResult hash_held_file_on_worker(HANDLE h, std::function<void()> f);", "std::function"),
            (held, "HandleHashResult hash_held_file_on_worker(HANDLE h, const HeldHashCache* c = nullptr);", "'='"),
            (source, "HandleHashResult hash_held_file_on_worker(HANDLE h, std::function<void()> f) { return {}; }",
             "std::function"),
        ):
            with self.subTest(line=line):
                got = core_problems({**self.core, rel: self.core[rel] + "\n" + line + "\n"})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(rel + ":") and needle in got[0], got)
        source_text = self.core[source]
        for old, new in (("os->duplicate = std::move(held_in);", "os->duplicate = held_in;"),
                         ("os->held = os->duplicate.get();", "os->held = INVALID_HANDLE_VALUE;"),
                         ("os_ops(std::move(held))", "os_ops(held)"),
                         ("yuzu::win::NoReparseHandle held_in", "std::shared_ptr<OsFile> held_in")):
            weakened = source_text.replace(old, new)
            with self.subTest(weakened=old):
                self.assertNotEqual(weakened, source_text)
                got = core_problems({**self.core, source: weakened})
                self.assertEqual(len(got), 1, got)
                self.assertIn("does not take a move-only handle", got[0])
        # a decoy os_ops(std::move(x)) elsewhere in the file does not stand in for the real call site (#10404)
        decoy = source_text.replace("[&held] { return os_ops(std::move(held)); }", "[&held] { return os_ops(held); }")
        self.assertNotEqual(decoy, source_text)
        decoy += "\nauto planted = os_ops(std::move(other));\n"
        got = core_problems({**self.core, source: decoy})
        self.assertEqual(len(got), 1, got)
        self.assertIn("does not take a move-only handle", got[0])
        for rel in HANDLE_HASH_UNIT:  # a missing file is flagged
            with self.subTest(missing=rel):
                got = core_problems({k: v for k, v in self.core.items() if k != rel})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(rel + ":") and "missing" in got[0], got)
        # the body the descriptor hash shares is declared in the held-file header and defined with the hash
        for rel in (held, source):
            weakened = self.core[rel].replace("hash_held_file_on_worker", "hash_other_file_on_worker")
            with self.subTest(body=rel):
                self.assertNotEqual(weakened, self.core[rel])
                got = core_problems({**self.core, rel: weakened})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(rel + ":") and "hash_held_file_on_worker" in got[0], got)

    def test_selftest_the_descriptor_hash_takes_no_default_or_function(self):
        for rel in DESCRIPTOR_HASH_UNIT:
            for line, needle in (
                ("YUZU_EXPORT int hash_open_descriptor(int r, std::function<void()> f);", "std::function"),
                ("YUZU_EXPORT int hash_open_descriptor(int r, int d = 3);", "'='"),
            ):
                with self.subTest(rel=rel, line=line):
                    got = core_problems({**self.core, rel: self.core[rel] + "\n" + line + "\n"})
                    self.assertEqual(len(got), 1, got)
                    self.assertTrue(got[0].startswith(rel + ":") and needle in got[0], got)
        # the seam may take a std::function; a comment or a literal is not a signature
        quiet = ("// hash_open_descriptor(int r, std::function<void()> f = {})\n"
                 'auto s = "hash_open_descriptor(int d = 3)";\n'
                 "YUZU_EXPORT int hash_open_descriptor_for_test(int s, std::function<void()> b, int d = 3);\n")
        for rel in DESCRIPTOR_HASH_UNIT:
            self.assertEqual(core_problems({**self.core, rel: self.core[rel] + quiet}), [])
        for rel in DESCRIPTOR_HASH_UNIT:  # a missing file is flagged
            with self.subTest(missing=rel):
                got = core_problems({k: v for k, v in self.core.items() if k != rel})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(rel + ":") and "missing" in got[0], got)

    def test_selftest_the_mapped_file_exports_take_no_default_or_function(self):
        for rel in MAPPED_UNIT:
            weakened = self.core[rel] + "\nYUZU_EXPORT int hash_mapped_file(int r, int d = 3);\n"
            got = core_problems({**self.core, rel: weakened})
            self.assertEqual(len(got), 1, got)
            self.assertTrue(got[0].startswith(rel + ":") and "'='" in got[0], got)

    def test_selftest_the_profile_list_read_takes_no_default_or_function(self):
        header, source = PROFILE_LIST_UNIT
        for rel, line, needle in (
            (header, "YUZU_EXPORT ProfileListRead read_profile_list(std::function<int()> f);", "std::function"),
            (header, "YUZU_EXPORT ProfileListRead read_profile_list(std::chrono::milliseconds d = 5s);", "'='"),
            (source, "ProfileListRead read_profile_list(std::chrono::milliseconds d, int n = 1) { return {}; }", "'='"),
        ):
            with self.subTest(line=line):
                got = core_problems({**self.core, rel: self.core[rel] + "\n" + line + "\n"})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(rel + ":") and needle in got[0], got)
        # the seam may take a std::function: it is not the production function
        seam = "YUZU_EXPORT ProfileListRead read_profile_list_for_test(int d, const std::function<int()>& r);"
        self.assertEqual(core_problems({**self.core, header: self.core[header] + "\n" + seam + "\n"}), [])
        # a missing file is flagged
        self.assertEqual(len(core_problems({rel: t for rel, t in self.core.items() if rel != source})), 1)

    def test_selftest_the_wlan_reads_take_no_default_or_function(self):
        header, source = WLAN_UNIT
        for rel, line, needle in (
            (header, "YUZU_EXPORT WlanRead read_wlan_networks(std::function<WlanRead()> f);", "std::function"),
            (header, "YUZU_EXPORT WlanRead read_wlan_connections(std::chrono::milliseconds d = 5s);", "'='"),
            (source, "WlanRead read_wlan_networks(std::chrono::milliseconds d, int n = 1) { return {}; }", "'='"),
        ):
            with self.subTest(line=line):
                got = core_problems({**self.core, rel: self.core[rel] + "\n" + line + "\n"})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(rel + ":") and needle in got[0], got)
        # the seam may take a std::function: it is not a production function
        seam = "YUZU_EXPORT WlanRead read_wlan_for_test(int d, const std::function<WlanRead()>& r);"
        self.assertEqual(core_problems({**self.core, header: self.core[header] + "\n" + seam + "\n"}), [])
        # a missing file is flagged
        self.assertEqual(len(core_problems({rel: t for rel, t in self.core.items() if rel != source})), 1)

    def test_selftest_each_wlan_read_answers_on_its_own_slot(self):
        source = WLAN_UNIT[1]
        text = self.core[source]
        for name, slot in (("read_wlan_networks", "g_wlan_networks_slot"),
                           ("read_wlan_connections", "g_wlan_connections_slot"),
                           ("read_wlan_for_test", "g_wlan_test_slot")):
            for other in ("g_wlan_networks_slot", "g_wlan_connections_slot", "g_wlan_test_slot"):
                if other == slot:
                    continue
                # the whole definition head, so the swap lands on this function's own call only
                head = re.search(r"WlanRead\s+" + name + r"\s*\([^{;]*\)\s*\{\s*return\s+bounded_run::"
                                 r"run_bounded_read<WlanRead>\(\s*" + slot, text)
                self.assertIsNotNone(head, name)
                shared = text[:head.end() - len(slot)] + other + text[head.end():]
                with self.subTest(function=name, shares=other):
                    got = core_problems({**self.core, source: shared})
                    self.assertEqual(len(got), 1, got)
                    self.assertTrue(got[0].startswith(source + ":") and "slot of their own" in got[0], got)

    def test_selftest_the_directory_reads_take_no_default_or_function(self):
        header, source = DIRECTORY_READ_UNIT
        for rel, line, needle in (
            (header, "YUZU_EXPORT ComputerDnRead read_computer_dn(std::function<int()> f);", "std::function"),
            (header, "YUZU_EXPORT ComputerDnRead read_computer_dn(std::chrono::milliseconds d = 5s);", "'='"),
            (header, "YUZU_EXPORT DirectorySiteRead read_directory_site(std::function<int()> f);", "std::function"),
            (header, "YUZU_EXPORT DirectorySiteRead read_directory_site(std::chrono::milliseconds d = 5s);", "'='"),
            (source, "DirectorySiteRead read_directory_site(std::chrono::milliseconds d, int n = 1) { return {}; }",
             "'='"),
        ):
            with self.subTest(line=line):
                got = core_problems({**self.core, rel: self.core[rel] + "\n" + line + "\n"})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(rel + ":") and needle in got[0], got)
        # the seams may take a std::function: they are not the production functions
        seams = ("YUZU_EXPORT ComputerDnRead read_computer_dn_for_test(int d, const std::function<int()>& r);\n"
                 "YUZU_EXPORT DirectorySiteRead read_directory_site_for_test(int d, const std::function<int()>& r);")
        self.assertEqual(core_problems({**self.core, header: self.core[header] + "\n" + seams + "\n"}), [])
        # a missing file is flagged
        self.assertEqual(len(core_problems({rel: t for rel, t in self.core.items() if rel != source})), 1)

    def test_selftest_a_history_deadline_passed_through_unclamped_is_flagged(self):
        for rel, clamp in DEADLINE_CLAMPS.items():
            planted = {**self.core, rel: self.core[rel].replace(clamp, "deadline")}
            self.assertEqual(len(core_problems(planted)), 1, rel)

    def test_selftest_the_update_history_and_package_changes_reads_take_no_default_or_function(self):
        for unit, name, seam in (
            (UPDATE_HISTORY_UNIT, "read_update_history", "YUZU_EXPORT UpdateHistoryRead read_update_history_for_test("
                                                         "int d, const std::function<int()>& r);"),
            (PACKAGE_CHANGES_UNIT, "read_package_changes_bounded",
             "YUZU_EXPORT PackageChangesRead read_package_changes_bounded_for_test(int d, "
             "const std::function<int()>& r, int n = 1);"),
            (PATH_STAT_UNIT, "read_path_stat",
             "YUZU_EXPORT PathStat read_path_stat_for_test(int d, const std::function<int()>& r, int n = 1);"),
            (FILE_CONTENT_UNIT, "prepare_refused_mounts",
             "YUZU_EXPORT void prepare_refused_mounts_for_test(const std::function<int()>& r, int n = 1);"),
            (FILE_CONTENT_UNIT, "read_file_content_chunk",
             "YUZU_EXPORT void read_file_content_chunk_for_test(const std::function<int()>& r, int n = 1);"),
            (CONNECTIONS_UNIT, "collect",
             "YUZU_EXPORT Capture collect_for_test(int d, const std::function<int()>& r, int n = 1);"),
        ):
            header, source = unit
            for rel, line, needle in (
                (header, f"YUZU_EXPORT Read {name}(std::function<int()> f);", "std::function"),
                (header, f"YUZU_EXPORT Read {name}(std::chrono::milliseconds d = 5s);", "'='"),
                (source, f"Read {name}(std::chrono::milliseconds d, int n = 1) {{ return {{}}; }}", "'='"),
            ):
                with self.subTest(line=line):
                    got = core_problems({**self.core, rel: self.core[rel] + "\n" + line + "\n"})
                    self.assertEqual(len(got), 1, got)
                    self.assertTrue(got[0].startswith(rel + ":") and needle in got[0], got)
            # the seam may take a std::function and a default: it is not the production function
            self.assertEqual(core_problems({**self.core, header: self.core[header] + "\n" + seam + "\n"}), [])
            for rel in unit:  # a missing file is flagged
                with self.subTest(missing=rel):
                    got = core_problems({k: v for k, v in self.core.items() if k != rel})
                    self.assertEqual(len(got), 1, got)
                    self.assertTrue(got[0].startswith(rel + ":") and "missing" in got[0], got)

    def test_selftest_the_action_slot_takes_no_default_or_function(self):
        header, source = ACTION_SLOT_UNIT
        for rel, line, needle in (
            (header, "[[nodiscard]] inline ActionSlotHold try_hold_action_slot(std::function<int()> f) noexcept;",
             "std::function"),
            (header, "[[nodiscard]] inline ActionSlotHold try_hold_action_slot(ActionSlotId id = Walk) noexcept;", "'='"),
            (header, "YUZU_EXPORT bool acquire_action_slot(ActionSlotId id, int n = 1) noexcept;", "'='"),
            (source, "void release_action_slot(ActionSlotId id, std::function<void()> f) noexcept {}", "std::function"),
        ):
            with self.subTest(line=line):
                got = core_problems({**self.core, rel: self.core[rel] + "\n" + line + "\n"})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(rel + ":") and needle in got[0], got)
        # a missing file is flagged
        self.assertEqual(len(core_problems({rel: t for rel, t in self.core.items() if rel != source})), 1)

    def test_selftest_the_package_changes_read_uses_the_shared_shell(self):
        (source,) = CHANGES_READ_UNIT
        real = self.core[source]
        self.assertTrue(CHANGES_SHELL_CALL.search(blank_core(real)))
        for what, mutated, needle in (
            ("the shell is not called", real.replace("bounded_run::run_bounded_read", "bounded_run::other_read"),
             "does not call bounded_run::run_bounded_read"),
            ("the driver is called", real + "\nvoid f() { auto x = detail::bounded_single_flight(s, d, w, fn); }\n",
             "calls bounded_single_flight itself"),
        ):
            with self.subTest(what):
                self.assertNotEqual(mutated, real)
                got = core_problems({**self.core, source: mutated})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(source + ":") and needle in got[0], got)
        # a comment or a literal that spells the driver is not a call, and its include is not one either
        quiet = ('// detail::bounded_single_flight(slot, d, w, fn)\nauto s = "bounded_single_flight(x)";\n'
                 "#include <yuzu/agent/bounded_single_flight.hpp>\n")
        self.assertEqual(core_problems({**self.core, source: real + quiet}), [])
        # a missing file is flagged
        got = core_problems({rel: t for rel, t in self.core.items() if rel != source})
        self.assertEqual(len(got), 1, got)
        self.assertTrue(got[0].startswith(source + ":") and "missing" in got[0], got)

    def test_selftest_the_keychain_match_limit_and_string_buffer(self):
        (source,) = KEYCHAIN_UNIT
        real = self.core[source]
        limit = "CFDictionarySetValue(query, kSecMatchLimit, number.get());"
        for what, mutated, needle in (
            ("a limit set elsewhere", real + "\nvoid f() { CFDictionarySetValue(q, kSecMatchLimit, n); }\n",
             "set once, inside set_match_limit"),
            ("a limit not set inside set_match_limit", real.replace(limit, ";"), "set once, inside set_match_limit"),
            ("a query for everything", real + "\nauto v = kSecMatchLimitAll;\n", "spells kSecMatchLimitAll"),
            ("an unsized string read", real + "\nvoid g() { CFStringGetCString(s, b, n, e); }\n",
             "spells CFStringGetCString"),
            ("a buffer built from the maximum size",
             real + "\nvoid h() { CFStringGetMaximumSizeForEncoding(n, e); }\n", "CFStringGetMaximumSizeForEncoding"),
            ("a buffer built before the bound is judged",
             real.replace("detail::fits_field_bound(out.length)", "true"), "before it builds a buffer"),
            ("the limit is the cap itself", real.replace("static_cast<long long>(cap) + 1", "static_cast<long long>(cap)"),
             "must set the cap plus one"),
            ("no return for a string over the bound",
             real.replace("out.state = detail::FieldText::State::over_bound;\n        return out;",
                          "out.state = detail::FieldText::State::over_bound;"),
             "must return for a string over the bound"),
            ("a label over the bound not flagged",
             real.replace("out.label_over_bound = label.state == detail::FieldText::State::over_bound;", ""),
             "set label_over_bound"),
            *((f"the cut of the {key} text dropped",
               re.sub(rf'(cut = detail::add_constraint_text\(kv, "{key}", .*?) \|\| cut;', r"\1;", real),
               "keep the cut") for key in ("policy_string", "policy")),
            ("a second dialog switch", real + "\nvoid i() { SecKeychainSetUserInteractionAllowed(false); }\n",
             "before SecKeychainOpen"),
            ("the dialog switch removed", real.replace("SecKeychainSetUserInteractionAllowed(false)", "errSecSuccess"),
             "before SecKeychainOpen"),
            ("the dialog switch turned on", real.replace("Allowed(false)", "Allowed(true)"), "before SecKeychainOpen"),
        ):
            with self.subTest(what):
                self.assertNotEqual(mutated, real, what)  # the mutation found its text
                got = core_problems({**self.core, source: mutated})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(source + ":") and needle in got[0], got)

    def test_selftest_the_late_return_hook_cannot_throw(self):
        (header,) = DRIVER_UNIT
        real = self.core[header]
        clause = "std::is_nothrow_invocable_v<OnLate&>"
        for what, mutated in (
            ("the clause dropped", real.replace(clause, "true")),
            ("a hook that may throw", real.replace(clause, "std::is_invocable_v<OnLate&>")),
            ("the assert commented out", real.replace("static_assert(std::is_nothrow_move_constructible_v<OnLate>",
                                                      "// static_assert(std::is_nothrow_move_constructible_v<OnLate>")),
        ):
            with self.subTest(what):
                self.assertNotEqual(mutated, real, what)  # the mutation found its text
                got = core_problems({**self.core, header: mutated})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(header + ":") and "late-return hook" in got[0], got)
        self.assertEqual(len(core_problems({rel: t for rel, t in self.core.items() if rel != header})), 1)

    def test_selftest_the_tag_attribute_unit_stays_rights_free_and_single_site(self):
        header, source = FILE_EA_UNIT
        for rel, line, needle in (
            (source, "HANDLE h = CreateFileW(p, 0, 0, 0, OPEN_EXISTING, 0, 0);", "spells CreateFileW"),
            (source, "HANDLE h = CreateFile2(p, 0, 0, OPEN_EXISTING, 0);", "spells CreateFile2"),
            (source, "HANDLE h = ::CreateFileA(p, 0, 0, 0, OPEN_EXISTING, 0, 0);", "spells CreateFileA"),
            (source, "auto f = FILE_FLAG_BACKUP_SEMANTICS;", "spells FILE_FLAG_BACKUP_SEMANTICS"),
            (source, "AdjustTokenPrivileges(t, FALSE, &n, 0, 0, 0);", "spells AdjustTokenPrivileges"),
            (source, "auto n = SE_RESTORE_NAME;", "spells SE_RESTORE_NAME"),
            (source, "RtlAdjustPrivilege(17, 1, 0, &was);", "spells RtlAdjustPrivilege"),
            (source, "spdlog::warn(\"{}\", 1);", "spells spdlog"),
            (header, "inline auto log = spdlog::default_logger();", "spells spdlog"),
            (source, "DWORD r = GENERIC_READ;", "spells GENERIC_READ"),
            (source, "DWORD r = GENERIC_ALL | FILE_READ_EA;", "spells GENERIC_ALL"),
            (source, "DWORD r = FILE_WRITE_DATA;", "spells FILE_WRITE_DATA"),
            (source, "DWORD r = FILE_APPEND_DATA;", "spells FILE_APPEND_DATA"),
            (source, "DWORD r = FILE_READ_DATA;", "spells FILE_READ_DATA"),
            (source, "DWORD r = FILE_WRITE_ATTRIBUTES;", "spells FILE_WRITE_ATTRIBUTES"),
            (source, "DWORD r = WRITE_DAC;", "spells WRITE_DAC"),
            (source, "DWORD r = WRITE_OWNER;", "spells WRITE_OWNER"),
            (source, "DWORD r = DELETE | SYNCHRONIZE;", "spells DELETE"),
            (source, "DWORD r = MAXIMUM_ALLOWED;", "spells MAXIMUM_ALLOWED"),
            (source, "DWORD r = FILE_ALL_ACCESS;", "spells FILE_ALL_ACCESS"),
            (source, "DWORD r = FILE_GENERIC_WRITE;", "spells FILE_GENERIC_WRITE"),
            (source, "DWORD r = FILE_GENERIC_READ | SYNCHRONIZE;", "spells FILE_GENERIC_READ"),
            (source, "DWORD r = FILE_GENERIC_EXECUTE;", "spells FILE_GENERIC_EXECUTE"),
            (source, "DWORD r = STANDARD_RIGHTS_ALL;", "spells STANDARD_RIGHTS_ALL"),
            (source, "DWORD r = STANDARD_RIGHTS_REQUIRED;", "spells STANDARD_RIGHTS_REQUIRED"),
            (source, "DWORD r = SPECIFIC_RIGHTS_ALL;", "spells SPECIFIC_RIGHTS_ALL"),
            (source, "DWORD r = FILE_LIST_DIRECTORY;", "spells FILE_LIST_DIRECTORY"),
            (source, "DWORD r = FILE_ADD_FILE;", "spells FILE_ADD_FILE"),
            (source, "DWORD r = FILE_ADD_SUBDIRECTORY;", "spells FILE_ADD_SUBDIRECTORY"),
            (source, "DWORD r = FILE_EXECUTE;", "spells FILE_EXECUTE"),
            (source, "DWORD r = FILE_TRAVERSE;", "spells FILE_TRAVERSE"),
            (source, "DWORD r = FILE_DELETE_CHILD;", "spells FILE_DELETE_CHILD"),
            (source, "DWORD r = FILE_CREATE_PIPE_INSTANCE;", "spells FILE_CREATE_PIPE_INSTANCE"),
            (source, "DWORD r = READ_CONTROL;", "spells READ_CONTROL"),
            (source, "DWORD r = ACCESS_SYSTEM_SECURITY;", "spells ACCESS_SYSTEM_SECURITY"),
            (source, "NtCreateFile(&h, 0, &oa, &i, 0, 0, 0, 0, 0, 0, 0);", "spells NtCreateFile"),
            (source, "ZwCreateFile(&h, 0, &oa, &i, 0, 0, 0, 0, 0, 0, 0);", "spells ZwCreateFile"),
            (source, "NtOpenFile(&h, 0, &oa, &i, 0, 0);", "spells NtOpenFile"),
            (source, "ZwOpenFile(&h, 0, &oa, &i, 0, 0);", "spells ZwOpenFile"),
            (source, "NtWriteFile(h, 0, 0, 0, &i, b, 1, 0, 0);", "spells NtWriteFile"),
            (source, "NtSetInformationFile(h, &i, b, 1, 4);", "spells NtSetInformationFile"),
            (source, "SetFileSecurityW(p, 4, sd);", "spells SetFileSecurityW"),
            (source, "SetSecurityInfo(h, SE_FILE_OBJECT, 4, 0, 0, 0, 0);", "spells SetSecurityInfo"),
            (source, "DWORD r = FILE_GENERIC_\\\nWRITE;", "spells FILE_GENERIC_WRITE"),
            (header, "constexpr DWORD kRights = FILE_GENERIC_WRITE;", "spells FILE_GENERIC_WRITE"),
            (header, "constexpr DWORD kRights = FILE_LIST_DIRECTORY;", "spells FILE_LIST_DIRECTORY"),
            (source, "NtSetEaFile(h, &i, b, 1);", "2 NtSetEaFile calls"),
            (header, "NtSetEaFile(h, &i, b, 1);", "2 NtSetEaFile calls"),
            (source, "NtQueryEaFile(h, &i, b, 1, 1, 0, 0, 0, 1);", "2 NtQueryEaFile calls"),
            (source, "DWORD r = FILE_WRITE_EA;", "2 FILE_WRITE_EA spellings"),
            (header, "YUZU_EXPORT FileEaResult read_tag_ea_bounded(void* h, std::function<void()> f);",
             "std::function"),
            (header, "YUZU_EXPORT FileEaResult write_tag_ea_bounded(void* h, int n = 3);", "'='"),
            (source, "yuzu::win::NoReparseHandle alias{held.get()};", "from another owner's get()"),
            (source, "yuzu::win::NoReparseHandle alias(os->ea.get());", "from another owner's get()"),
        ):
            with self.subTest(line=line):
                got = core_problems({**self.core, rel: self.core[rel] + "\n" + line + "\n"})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith((rel, "win_file_ea")) and needle in got[0], got)
        source_text = self.core[source]
        for old, new, needle in (
            ("os->held = std::move(held_in);", "os->held = held_in;", "does not take a move-only handle"),
            ("yuzu::win::NoReparseHandle held_in", "std::shared_ptr<OsFile> held_in",
             "does not take a move-only handle"),
            ("os_ops(std::move(held), access)", "os_ops(held, access)", "0 of 1 run(g_file_ea_slot"),
            ("run(\n        g_file_ea_slot,", "run(\n        g_other_slot,", "0 of 0 run(g_file_ea_slot"),
        ):
            weakened = source_text.replace(old, new)
            with self.subTest(weakened=old):
                self.assertNotEqual(weakened, source_text)
                got = core_problems({**self.core, source: weakened})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(source) and needle in got[0], got)
        # a decoy that looks like the call, away from the call site, does not stand in for it
        decoy = source_text.replace("os_ops(std::move(held), access)", "os_ops(held, access)")
        decoy += "\nvoid decoy() { auto d = os_ops(std::move(x), access); }\n"
        got = core_problems({**self.core, source: decoy})
        self.assertEqual(len(got), 1, got)
        self.assertIn("0 of 1 run(g_file_ea_slot", got[0])
        # a second run site, even a clean one, is a second owner chain
        second = source_text + "\nvoid g() { run(g_file_ea_slot, [&held, access] { return os_ops(std::move(held), access); }, nullptr, d); }\n"
        got = core_problems({**self.core, source: second})
        self.assertEqual(len(got), 1, got)
        self.assertIn("2 of 2 run(g_file_ea_slot", got[0])
        for rel in FILE_EA_UNIT:  # a missing file is flagged
            with self.subTest(missing=rel):
                got = core_problems({k: v for k, v in self.core.items() if k != rel})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(rel + ":") and "missing" in got[0], got)

    def test_selftest_the_held_file_helper_opens_nothing_and_asks_for_no_right(self):
        held = HELD_FILE
        self.assertIn(held, self.core)
        for line, needle in (
            ("HANDLE h = CreateFileW(p, 0, 0, 0, OPEN_EXISTING, 0, 0);", "spells CreateFileW"),
            ("HANDLE h = CreateFile2(p, 0, 0, OPEN_EXISTING, 0);", "spells CreateFile2"),
            ("auto n = SE_RESTORE_NAME;", "spells SE_RESTORE_NAME"),
            ("auto n = SeRestorePrivilege;", "spells SeRestorePrivilege"),
            ("DWORD r = GENERIC_READ;", "spells GENERIC_READ"),
            ("DWORD r = FILE_GENERIC_WRITE;", "spells FILE_GENERIC_WRITE"),
            ("DWORD r = STANDARD_RIGHTS_ALL;", "spells STANDARD_RIGHTS_ALL"),
            ("DWORD r = SPECIFIC_RIGHTS_ALL;", "spells SPECIFIC_RIGHTS_ALL"),
            ("DWORD r = FILE_READ_DATA;", "spells FILE_READ_DATA"),
            ("DWORD r = FILE_WRITE_DATA;", "spells FILE_WRITE_DATA"),
            ("DWORD r = FILE_APPEND_DATA;", "spells FILE_APPEND_DATA"),
            ("DWORD r = FILE_WRITE_ATTRIBUTES;", "spells FILE_WRITE_ATTRIBUTES"),
            ("DWORD r = FILE_LIST_DIRECTORY;", "spells FILE_LIST_DIRECTORY"),
            ("DWORD r = FILE_ADD_FILE;", "spells FILE_ADD_FILE"),
            ("DWORD r = FILE_ADD_SUBDIRECTORY;", "spells FILE_ADD_SUBDIRECTORY"),
            ("DWORD r = FILE_EXECUTE;", "spells FILE_EXECUTE"),
            ("DWORD r = FILE_TRAVERSE;", "spells FILE_TRAVERSE"),
            ("DWORD r = FILE_DELETE_CHILD;", "spells FILE_DELETE_CHILD"),
            ("DWORD r = FILE_CREATE_PIPE_INSTANCE;", "spells FILE_CREATE_PIPE_INSTANCE"),
            ("DWORD r = WRITE_DAC;", "spells WRITE_DAC"),
            ("DWORD r = WRITE_OWNER;", "spells WRITE_OWNER"),
            ("DWORD r = READ_CONTROL;", "spells READ_CONTROL"),
            ("DWORD r = ACCESS_SYSTEM_SECURITY;", "spells ACCESS_SYSTEM_SECURITY"),
            ("DWORD r = DELETE | SYNCHRONIZE;", "spells DELETE"),
            ("DWORD r = MAXIMUM_ALLOWED;", "spells MAXIMUM_ALLOWED"),
            ("DWORD r = FILE_ALL_ACCESS;", "spells FILE_ALL_ACCESS"),
            ("NtCreateFile(&h, 0, &oa, &i, 0, 0, 0, 0, 0, 0, 0);", "spells NtCreateFile"),
            ("ZwCreateFile(&h, 0, &oa, &i, 0, 0, 0, 0, 0, 0, 0);", "spells ZwCreateFile"),
            ("NtOpenFile(&h, 0, &oa, &i, 0, 0);", "spells NtOpenFile"),
            ("ZwOpenFile(&h, 0, &oa, &i, 0, 0);", "spells ZwOpenFile"),
            ("NtWriteFile(h, 0, 0, 0, &i, b, 1, 0, 0);", "spells NtWriteFile"),
            ("NtSetInformationFile(h, &i, b, 1, 4);", "spells NtSetInformationFile"),
            ("SetFileSecurityW(p, 4, sd);", "spells SetFileSecurityW"),
            ("SetSecurityInfo(h, SE_FILE_OBJECT, 4, 0, 0, 0, 0);", "spells SetSecurityInfo"),
            ("DWORD r = FILE_GENERIC_\\\nWRITE;", "spells FILE_GENERIC_WRITE"),
        ):
            with self.subTest(line=line):
                got = core_problems({**self.core, held: self.core[held] + "\n" + line + "\n"})
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(held + ":") and needle in got[0], got)

    def test_selftest_the_attribute_rights_and_the_duplicate_are_allowed(self):
        # What the unit's own open asks for, and what the duplicate is made with, are not findings.
        allowed = ("DWORD r = FILE_READ_EA | FILE_WRITE_EA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;\n"
                   "BOOL d = DuplicateHandle(p, h, p, &o, 0, FALSE, DUPLICATE_SAME_ACCESS);\n"
                   "DWORD s = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE | FILE_FLAG_OPEN_REPARSE_POINT;\n"
                   "bool b = GetFileType(h) == FILE_TYPE_DISK; auto kFileGenericNote = 1; auto my_DELETE = 2;\n")
        header, source = FILE_EA_UNIT
        for rel in (HELD_FILE,):
            with self.subTest(rel=rel):
                self.assertEqual(core_problems({**self.core, rel: self.core[rel] + "\n" + allowed}), [])
        # the unit may spell the write right once more only as the one-spelling rule says, so plant the rest
        rest = allowed.replace(" | FILE_WRITE_EA", "")
        self.assertEqual(core_problems({**self.core, source: self.core[source] + "\n" + rest}), [])

    def test_selftest_the_walk_is_the_one_caller_of_the_tag_attribute_calls(self):
        walk, header = WALK_UNIT, WALK_TAG_HEADER
        write = self.core[walk]
        pinned = "hashed.stamp, cancel,"
        self.assertIn(pinned, write)  # else the mutations below plant nothing
        clean = lambda **edits: walk_tag_problems({**self.core, **edits}, self.outside)
        self.assertEqual(clean(), [])
        for label, edit, needle in (
            ("a second write", write + "\nvoid again() { win::write_tag_ea_bounded(h, v, hashed.stamp, cancel, "
             "win::kFileEaDeadline); }\n", "2 write_tag_ea_bounded"),
            ("a second read", write + "\nvoid again() { win::read_tag_ea_bounded(h, d); }\n", "2 read_tag_ea_bounded"),
            ("another stamp", write.replace(pinned, "out.after, cancel,", 1), "does not pass `hashed.stamp`"),
            ("no stop flag", write.replace(pinned, "hashed.stamp, nullptr,", 1), "does not pass `hashed.stamp`"),
            ("another deadline", write.replace("cancel, win::kFileEaDeadline", "cancel, deadline", 1),
             "does not pass `hashed.stamp`"),
            ("a bare stamp wait", write.replace("walk_stamp_wait(volume, deadline)", "deadline", 1),
             "do not take their wait from walk_stamp_wait("),
            ("a bare hash wait", write.replace("walk_hash_wait(volume, deadline)", "deadline", 1),
             "do not take their wait from walk_hash_wait("),
            ("a bare hash wait off Windows", replace_last(write, "bounded<WalkHashRead>(*slot, walk_hash_wait(volume, deadline)",
                                                          "bounded<WalkHashRead>(*slot, deadline"),
             "do not take their wait from walk_hash_wait("),
            ("a spelled hash wait", replace_last(write, "bounded<WalkHashRead>(*slot, walk_hash_wait(volume, deadline)",
                                                 "bounded<WalkHashRead>(*slot, deadline + kWalkStampDeadline"),
             "do not take their wait from walk_hash_wait("),
            ("a bool stamp wait", write.replace("walk_stamp_wait(volume, deadline)",
                                                "walk_stamp_wait(deadline, volume.read_tags)", 1),
             "walk_stamp_wait( calls are not spelled (volume, deadline)"),
            ("a bool hash wait", write.replace("walk_hash_wait(volume, deadline)",
                                               "walk_hash_wait(deadline, volume.tag_key != nullptr)", 1),
             "walk_hash_wait( calls are not spelled (volume, deadline)"),
            ("a bool hash wait off Windows", replace_last(write, "bounded<WalkHashRead>(*slot, walk_hash_wait(volume, deadline)",
                                                          "bounded<WalkHashRead>(*slot, walk_hash_wait(deadline, false)"),
             "walk_hash_wait( calls are not spelled (volume, deadline)"),
            ("a bare outer end", write.replace("HashClock::now() + walk_hash_wait(volume, deadline);",
                                               "HashClock::now() + deadline;", 1),
             "the outer end the confirming hash is cut at"),
            ("a backup flag", write + "\nauto f = FILE_FLAG_BACKUP_SEMANTICS;\n", "spells FILE_FLAG_BACKUP_SEMANTICS"),
            ("a privilege call", write + "\nAdjustTokenPrivileges(t, 0, &n, 0, 0, 0);\n", "spells AdjustTokenPrivileges"),
            ("a token open", write + "\nOpenProcessToken(p, 8, &t);\n", "spells OpenProcessToken"),
        ):
            with self.subTest(label=label):
                got = clean(**{walk: edit})
                self.assertTrue(got, "the mutation was not caught")
                self.assertIn(needle, got[0])
        for label, rel, needle in (
            ("a privilege in the pure rules", header, "spells SeRestorePrivilege"),
        ):
            with self.subTest(label=label):
                got = clean(**{rel: self.core[rel] + "\nauto n = SeRestorePrivilege;\n"})
                self.assertEqual(len(got), 1, got)
                self.assertIn(needle, got[0])
        # another file of agent-core or agents/shared that names either call is a second caller
        for rel in ("core/src/walk_read_other.cpp", "shared/fs_walk_planted.hpp", "core/include/yuzu/agent/walk_tag.hpp"):
            for call in ("win::write_tag_ea_bounded(h, v, s, c, d);", "win::read_tag_ea_bounded(h, d);"):
                with self.subTest(rel=rel, call=call):
                    got = walk_tag_problems(self.core, {**self.outside, rel: "void f() { " + call + " }\n"})
                    self.assertEqual(len(got), 1, got)
                    self.assertTrue(got[0].startswith(rel + ":"), got)
        # comments and strings name nothing
        self.assertEqual(walk_tag_problems(self.core, {**self.outside, "core/src/x.cpp":
                         '// write_tag_ea_bounded(h)\nauto s = "read_tag_ea_bounded(";\n'}), [])
        # a missing file is flagged
        self.assertTrue(walk_tag_problems({k: v for k, v in self.core.items() if k != header}, self.outside))

    def test_selftest_the_macos_tag_unit_makes_two_descriptor_calls_and_the_walk_alone_includes_it(self):
        unit, walk = MAC_TAG_UNIT, MAC_TAG_INCLUDER
        text = self.agents[unit]
        get_call = "::fgetxattr(fd, kMacFileTagName.data(), buffer, size, 0, 0)"
        set_call = "::fsetxattr(fd, kMacFileTagName.data(), value.data(), value.size(), 0, 0)"
        self.assertIn(get_call, text)  # else the mutations below plant nothing
        self.assertIn(set_call, text)
        self.assertIn("mac_file_tag.hpp", self.agents[walk])
        clean = lambda **edits: mac_tag_problems({**self.agents, **edits})
        self.assertEqual(clean(), [])
        for label, edit, needle in (
            ("a second get", text + "\nssize_t again() { return ::fgetxattr(fd, kMacFileTagName.data(), b, n, 0, 0); }\n",
             "2 fgetxattr( call(s), 2 naming"),
            ("a second set", text + "\nint again() { return ::fsetxattr(fd, kMacFileTagName.data(), v, 3, 0, 0); }\n",
             "2 fsetxattr( call(s), 2 naming"),
            ("a get of another name", text.replace(get_call, "::fgetxattr(fd, \"com.apple.quarantine\", buffer, size, 0, 0)"),
             "1 fgetxattr( call(s), 0 naming"),
            ("a set of a name in a variable", text.replace(set_call, "::fsetxattr(fd, name.c_str(), value.data(), value.size(), 0, 0)"),
             "1 fsetxattr( call(s), 0 naming"),
            ("a get with an option", text.replace(get_call, get_call.replace("0, 0)", "0, XATTR_NOFOLLOW)")),
             "1 fgetxattr( call(s), 0 naming"),
            ("a set with a position", text.replace(set_call, set_call.replace("0, 0)", "8, 0)")), "1 fsetxattr( call(s), 0 naming"),
            ("a flag constant", text + "\nconstexpr int f = XATTR_NOFOLLOW;\n", "spells XATTR_NOFOLLOW"),
            ("a create flag", text + "\nconstexpr int f = XATTR_CREATE;\n", "spells XATTR_CREATE"),
            ("a path-form get", text + "\nvoid p(const char* path) { ::getxattr(path, n, b, s, 0, 0); }\n", "spells getxattr"),
            ("a path-form set", text + "\nvoid p(const char* path) { ::setxattr(path, n, v, 3, 0, 0); }\n", "spells setxattr"),
            ("a link-form set", text + "\nvoid p(const char* path) { ::lsetxattr(path, n, v, 3, 0); }\n", "spells lsetxattr"),
            ("a remove", text + "\nvoid r(const char* path) { ::removexattr(path, n, 0); }\n", "spells removexattr"),
            ("a descriptor remove", text + "\nvoid r(int fd) { ::fremovexattr(fd, n, 0); }\n", "spells fremovexattr"),
            ("a list", text + "\nvoid l(const char* path) { ::listxattr(path, b, s, 0); }\n", "spells listxattr"),
            ("a descriptor list", text + "\nvoid l(int fd) { ::flistxattr(fd, b, s, 0); }\n", "spells flistxattr"),
            ("a log call", text + "\nvoid g() { spdlog::warn(\"tag\"); }\n", "spells spdlog"),
            ("a key type", text + "\nvoid k(const yuzu::agent::TagKey&) {}\n", "spells TagKey"),
            ("the key store header", text + "\n#include <yuzu/agent/tag_key_store.hpp>\n", "spells tag_key_store"),
        ):
            with self.subTest(label=label):
                got = clean(**{unit: edit})
                self.assertTrue(got, "the mutation was not caught")
                self.assertTrue(any(needle in g and g.startswith(unit + ":") for g in got), got)
        # a second file of agents/ that makes either call, or the remove calls, is a second site
        for rel in ("plugins/imprint/src/planted.cpp", "core/src/planted.cpp", "shared/planted.hpp"):
            for call, needle in (("::fsetxattr(fd, n, v, 3, 0, 0);", "fsetxattr"), ("::fgetxattr(fd, n, b, s, 0, 0);", "fgetxattr"),
                                 ("::setxattr(p, n, v, 3, 0, 0);", "setxattr"), ("::removexattr(p, n, 0);", "removexattr"),
                                 ("::fremovexattr(fd, n, 0);", "fremovexattr")):
                with self.subTest(rel=rel, call=call):
                    got = clean(**{rel: "void f() { " + call + " }\n"})
                    self.assertEqual(len(got), 1, got)
                    self.assertTrue(got[0].startswith(rel + ":") and needle in got[0], got)
        # a second includer, in either spelling, and a walk that does not include it
        for rel in ("core/src/planted.cpp", "plugins/imprint/src/planted.cpp"):
            for include in ('#include "mac_file_tag.hpp"', "#  include <mac_file_tag.hpp>"):
                with self.subTest(rel=rel, include=include):
                    got = clean(**{rel: include + "\n"})
                    self.assertEqual(len(got), 1, got)
                    self.assertIn("the walk is the one includer", got[0])
        got = clean(**{walk: re.sub(r'#include "mac_file_tag.hpp"[^\n]*\n', "", self.agents[walk])})
        self.assertEqual(len(got), 1, got)
        self.assertIn("included by no file", got[0])
        # the files plugin's path-form getxattr of a Linux ACL, a comment and a string name nothing
        self.assertEqual(clean(**{"plugins/files/src/planted.cpp":
                                  "void f() { ::getxattr(path, name, buf, n); }\n"
                                  '// ::fsetxattr(fd, n, v, 3, 0, 0) mac_file_tag.hpp\nauto s = "removexattr fsetxattr";\n'
                                  'auto i = "#include <mac_file_tag.hpp>";\nvoid g() { my_fsetxattr_x(); }\n'}), [])
        # a missing unit is flagged
        self.assertTrue(mac_tag_problems({k: v for k, v in self.agents.items() if k != unit}))

    def test_selftest_the_table_only_ratchets_down(self):
        name = "processes/src/processes_plugin.cpp"
        self.assert_flagged(name, "lower GRANDFATHERED", table={**GRANDFATHERED, name: 3})
        self.assert_flagged(name, "0 bounded_call sites", edits={name: ""})

    def test_selftest_comments_and_literals_are_not_sites(self):
        text = ('// bounded_call(a) NetUserEnum(b)\n/* bounded_call_ex(\n NetSessionEnum( */\n'
                'auto s = "bounded_call(\\" NetShareEnum(";\n'
                'auto r = R"x(bounded_call(")x";\n// #include <bounded_single_flight.hpp>\n'
                'auto t = "#include <bounded_single_flight.hpp>";\n'
                'void f() { dism_bounded_call(); }\n'
                '// OpenFileById( FSCTL_ENUM_USN_DATA\nauto n = "FSCTL_QUERY_USN_JOURNAL";\n'
                'auto k = IOCTL_STORAGE_QUERY_PROPERTY;\n'
                '// IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS\nauto x = "IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS";\n'
                '// read_package_files(r, n, l, e)\nauto u = "read_package_files(";\n'
                'void g() { read_package_files_bounded(); }\n'
                '// read_package_changes(r, l, e)\nauto uc = "read_package_changes(";\n'
                'void gc() { read_package_changes_bounded(); }\n'
                '// read_host_packages(r, l, e)\nauto v = "read_host_packages(";\n'
                'void h() { read_host_packages_bounded(); }\n'
                '// read_file_content_chunk(p, {}, 0, 4, d)\nauto w = "read_file_content_chunk(";\n'
                'void i() { read_file_content_chunks(); my_read_file_content_chunk(); }\n'
                '// read_efi_variable(v, d)\nauto x = "read_efi_variable(";\n'
                'void j() { read_efi_variables(); my_read_efi_variable(); }\n'
                '// read_volume_names(d)\nauto y = "read_volume_names(";\n'
                'void k() { read_volume_names_for_x(); my_read_volume_names(); }\n'
                '// read_macos_firmlinks(m, d)\nauto z = "read_macos_firmlinks(";\n'
                'void l() { read_macos_firmlinks_x(); my_read_macos_firmlinks(); }\n'
                '// hash_file_handle_bounded(h, 1, d, c, m)\nauto hy = "hash_file_handle_bounded(";\n'
                'void hk() { my_hash_file_handle_bounded_x(); }\n'
                '// hash_open_descriptor(q, d)\nauto hz = "hash_open_descriptor(";\n'
                'void hd() { my_hash_open_descriptor(); hash_open_descriptors(); }\n'
                '// read_tag_ea_bounded(h, d) write_tag_ea_bounded(h, v, s, d)\nauto tz = "write_tag_ea_bounded(";\n'
                'void tl() { my_read_tag_ea_bounded_x(); write_tag_ea_bounded_x(); }\n')
        self.assertEqual(self.run_gate(edits={"shares/src/planted.cpp": text}), [])
        flag = ('// auto c = std::make_shared<std::atomic<bool>>(false);\n'
                'auto s = "std::make_shared<std::atomic<bool>>(";\n'
                'void f() { make_hash_cancel_flag(); my_make_shared_atomic(); }\n')
        self.assertEqual(self.run_gate(edits={"imprint/src/planted.cpp": flag}), [])
        unit = ("// AdjustTokenPrivileges( FILE_FLAG_BACKUP_SEMANTICS SetFilePointerEx( spdlog::warn\n"
                'auto s = "SeBackupPrivilege spdlog";\n/* hash_file_handle_bounded(h, std::function f = 1) */\n')
        header, source, held = HANDLE_HASH_UNIT
        for rel in (source, held):
            self.assertEqual(core_problems({**self.core, rel: self.core[rel] + unit}), [])
        ea_unit = ("// CreateFileW( GENERIC_READ DELETE FILE_WRITE_EA NtSetEaFile( NtQueryEaFile( spdlog::warn\n"
                   'auto s = "AdjustTokenPrivileges FILE_WRITE_DATA NtSetEaFile(";\n'
                   "/* run(g_file_ea_slot, f) read_tag_ea_bounded(h, std::function f = 1) */\n")
        for rel in FILE_EA_UNIT:
            self.assertEqual(core_problems({**self.core, rel: self.core[rel] + ea_unit}), [])
        rights = ("// FILE_GENERIC_WRITE STANDARD_RIGHTS_ALL FILE_LIST_DIRECTORY CreateFileW( READ_CONTROL\n"
                  'auto s = "FILE_ADD_FILE FILE_EXECUTE ACCESS_SYSTEM_SECURITY";\n')
        for rel in (*FILE_EA_UNIT, HELD_FILE):
            self.assertEqual(core_problems({**self.core, rel: self.core[rel] + rights}), [])


if __name__ == "__main__":
    sys.exit(unittest.main(argv=[sys.argv[0]]) or 0)
