if host_os == 'windows'
  # Same #375-class IMPORTED_LOCATION_RELEASE problem as protobuf/grpc/cli11
  # in the top-level meson.build: meson's cmake dep translator picks
  # the release-CRT Catch2 lib for both debug and release consumers,
  # so a debug test binary linking with /MDd against release Catch2
  # trips dozens of LNK2038 _ITERATOR_DEBUG_LEVEL mismatches.
  #
  # Catch2's vcpkg layout (verified against vcpkg_installed/x64-linux/
  # — same convention on Windows with .lib instead of .a):
  #
  #   lib/Catch2.lib                              <- base lib
  #   lib/manual-link/Catch2Main.lib              <- defines main()
  #   debug/lib/Catch2d.lib                       <- debug, `d` suffix
  #   debug/lib/manual-link/Catch2Maind.lib
  #
  # Three quirks:
  #   1. Two libs in two directories. Catch2 is in plain lib/; only
  #      Catch2Main lives in lib/manual-link/. (vcpkg convention:
  #      libs that define main() — that the consumer must explicitly
  #      opt into linking — go in manual-link/.)
  #   2. The lib file is named Catch2Main, NOT Catch2WithMain. The
  #      cmake TARGET is Catch2::Catch2WithMain but the underlying
  #      filename omits the "With".
  #   3. Same `d` suffix convention as protobuf for the debug variant.
  #      _pbd is established in the top-level Windows block ('' for
  #      release, 'd' for debug).
  _cxx_tests = meson.get_compiler('cpp')
  _libcatch2     = _cxx_tests.find_library('Catch2'     + _pbd, dirs: [_vcpkg_lib_win],                 required: true)
  _libcatch2main = _cxx_tests.find_library('Catch2Main' + _pbd, dirs: [_vcpkg_lib_win / 'manual-link'], required: true)
  catch2_dep = declare_dependency(
    # Reuse the project-root-anchored IncludeDirs object from the top-level
    # meson.build. Recreating it here with include_directories() would resolve
    # the relative path against tests/ and fail with "vcpkg_installed/...
    # does not exist".
    include_directories: _vcpkg_inc_win,
    # Order matters: Catch2Main defines main() and references symbols
    # from Catch2. List Main first so the linker pulls it in, then
    # Catch2 satisfies the leftover refs.
    dependencies: [_libcatch2main, _libcatch2],
  )
  # No-main variant for yuzu_agent_tests AND yuzu_server_tests (#1648/#3507):
  # both suites supply their own main() via the shared unit/test_runner_main.cpp
  # so they can log Catch2's real return code and, on Windows, hard_exit()
  # immediately after a clean run — so neither must also pull in Catch2Main.
  catch2_nomain_dep = declare_dependency(
    include_directories: _vcpkg_inc_win,
    dependencies: [_libcatch2],
  )
else
  catch2_dep = dependency('Catch2', modules: ['Catch2::Catch2WithMain'], method: 'cmake', required: true, include_type: 'system')
  catch2_nomain_dep = dependency('Catch2', modules: ['Catch2::Catch2'], method: 'cmake', required: true, include_type: 'system')
endif

# Every Catch2 binary carries the case-result listener (off unless YUZU_TEST_CASE_LOG_DIR is
# set), so the CI history can follow a case across shards. See the file's header.
_case_log_listener = files('unit/test_case_log_listener.cpp')
catch2_dep = declare_dependency(dependencies: catch2_dep, sources: _case_log_listener)
catch2_nomain_dep = declare_dependency(dependencies: catch2_nomain_dep, sources: _case_log_listener)

# ── Test fixture: plugin with a reserved name (#453) ─────────────────────────
# Built only when tests are enabled; test_plugin_loader.cpp scans against this
# shared library to verify the reserved-name rejection path.
reserved_name_fixture_plugin = shared_library(
  'reserved_name_fixture_plugin',
  files('unit/fixtures/reserved_name_plugin.cpp'),
  name_prefix: '',
  dependencies: [yuzu_sdk_dep, yuzu_agent_core_dep],
  install: false,
)

# ── Test fixture: plugin with a malformed name (#822) ────────────────────────
# Declares a name outside the [A-Za-z0-9_] identifier set; test_plugin_loader.cpp
# scans against it to verify the invalid-name rejection path.
invalid_name_fixture_plugin = shared_library(
  'invalid_name_fixture_plugin',
  files('unit/fixtures/invalid_name_plugin.cpp'),
  name_prefix: '',
  dependencies: [yuzu_sdk_dep, yuzu_agent_core_dep],
  install: false,
)

# ── Test fixture: plugin with the retired pre-rename name ────────────────────
# Declares `tar` (the Echo plugin's name before the rename); test_plugin_loader.cpp
# scans against it to verify the upgrade-window rejection of a stale plugin.
retired_name_fixture_plugin = shared_library(
  'retired_name_fixture_plugin',
  files('unit/fixtures/retired_name_plugin.cpp'),
  name_prefix: '',
  dependencies: [yuzu_sdk_dep, yuzu_agent_core_dep],
  install: false,
)

# PLAN-08: test_native_raii.cpp (PR1.3) includes <IOKit/IOKitLib.h> and
# <CoreFoundation/CoreFoundation.h> for the ScopedIOObject/ScopedCFRef vectors.
# agent-core links IOKit (a hard dependency, C0) and Security/CoreFoundation (A0's optional
# probe) itself (agents/core/meson.build's darwin arm), but the test exe still pulls its own copy here: yuzu_agent_core_dep
# (the declare_dependency() this exe consumes) declares no `dependencies:` kwarg at
# all, so agent_platform_deps (IOKit/CoreFoundation/Security/ES) never propagates to
# a consumer regardless of configuration -- not an AppleFrameworks -isystem quirk
# (dependency('appleframeworks', ...) never emits -isystem args in the first place).
# This stays a direct probe. Darwin-only; empty elsewhere.
agent_test_native_deps = []
agent_test_native_args = []
if host_machine.system() == 'darwin'
  agent_test_native_deps += dependency('appleframeworks', modules: ['IOKit', 'CoreFoundation'])
  # Wave 4 PR4.3a: test_installed_apps_macos_enrich.cpp exercises
  # installed_apps_macos_enrich.hpp's SecStaticCode path directly. Same
  # required:false + -D shape as installed_apps/meson.build's own block, so a
  # box without the Security framework compiles the header's honest no-op and
  # the test self-skips rather than failing configure.
  agent_test_security_dep = dependency('appleframeworks', modules: ['Security'],
                                       required: false, include_type: 'system')
  if agent_test_security_dep.found()
    agent_test_native_deps += agent_test_security_dep
    agent_test_native_args += ['-DYUZU_HAVE_SECURITY_FRAMEWORK']
  endif
  # Endpoint Security (A0): shared top-level probe, so a darwin test TU that
  # includes agent-core's ES-dependent headers (es_client.hpp today; a full
  # shared ES client in a later slice) compiles the same way core itself does.
  agent_test_native_deps += endpoint_security_deps
  agent_test_native_args += endpoint_security_args
elif host_machine.system() == 'linux'
  # test_spark_mechanism.cpp's private-bus harness (#8985) calls the real sd-bus API
  # directly (a fake org.freedesktop.systemd1 owner and its parent-side probe), under
  # the same YUZU_HAVE_LIBSYSTEMD gate that agent_platform_args carries. The yuzu_agent_core_dep
  # above declares no `dependencies:`, so libsystemd never propagates to this exe either.
  # Same shape as the echo tests' probe below and agents/core/meson.build: honours
  # systemd_guard, so a build without libsystemd still configures when it is auto/disabled.
  libsystemd_agent_test_dep = dependency('libsystemd', required: get_option('systemd_guard'),
                                         include_type: 'system')
  if libsystemd_agent_test_dep.found()
    agent_test_native_deps += libsystemd_agent_test_dep
  endif
elif host_machine.system() == 'windows'
  # test_icmp_probe.cpp (Wave 2 WP-0): ws2_32 for WSAStartup/getaddrinfo/
  # htons, iphlpapi for IcmpCreateFile/IcmpCloseHandle -- icmp_probe.hpp's
  # own consumers (discovery/wol) link these themselves; the test TU needs
  # its own copy, same shape as echo_test_deps' Windows block below.
  agent_test_native_deps += cxx.find_library('ws2_32')
  agent_test_native_deps += cxx.find_library('iphlpapi')
  # test_wmi_bounded.cpp / test_wmi_local_dispatcher.cpp include the
  # header-only agents/shared/wmi_bounded.hpp directly into this exe (same
  # shape as echo_test_deps' Windows block) — bounded WMI needs WbemLocator
  # (wbemuuid) + COM init/BSTR (ole32/oleaut32).
  agent_test_native_deps += cxx.find_library('wbemuuid')
  agent_test_native_deps += cxx.find_library('ole32')
  agent_test_native_deps += cxx.find_library('oleaut32')
  # test_msi_packages_actions.cpp's live per-user cross-check calls MsiEnumProductsExW directly.
  agent_test_native_deps += cxx.find_library('msi')
  # test_app_usage_local_dispatcher.cpp's foreign-owner case calls SetNamedSecurityInfoW and
  # AdjustTokenPrivileges directly, as echo_test_deps' Windows block does for its DACL cases.
  agent_test_native_deps += cxx.find_library('advapi32')
  # component_fs_win.cpp is compiled into this exe (SAM-49): SHGetKnownFolderPath is shell32's; its
  # CoTaskMemFree comes from ole32, above.
  agent_test_native_deps += cxx.find_library('shell32')
  # test_win_cert_store_read.cpp's salted-store case opens and removes a real LocalMachine store
  # directly: CertOpenStore, CertAddEncodedCertificateToStore, CertUnregisterSystemStore, CertCloseStore.
  agent_test_native_deps += cxx.find_library('crypt32')
endif

# ── Test fixture: FROZEN ABI3-layout plugin (PLAN-03 — real backward-compat) ──
# A genuine old-layout plugin compiled against the FROZEN tests/fixtures/abi3/
# plugin_abi3.h (quoted include, resolved next to the .cpp) — deliberately NOT
# yuzu_sdk_dep, so it never picks up the live ABI4 header. test_capability_
# descriptor.cpp dlopens it by explicit path to prove the ABI4 loader still
# accepts an ABI3 descriptor (MIN=1). name_prefix '' so it lands at
# <builddir>/tests/abi3_fixture_plugin<ext> like the fixtures above.
abi3_fixture_plugin = shared_library(
  'abi3_fixture_plugin',
  files('fixtures/abi3/abi3_fixture_plugin.cpp'),
  name_prefix: '',
  install: false,
)

# ── Test fixture: FROZEN ABI4-layout plugin ──────────────────────────────────
# The same shape for the layout before the ABI5 append: compiled against the
# frozen tests/fixtures/abi4/plugin_abi4.h, never yuzu_sdk_dep, so the loader is
# proved against a descriptor that really ends at action_descriptor_count.
abi4_frozen_fixture_plugin = shared_library(
  'abi4_frozen_fixture_plugin',
  files('fixtures/abi4/abi4_frozen_fixture_plugin.cpp'),
  name_prefix: '',
  install: false,
)

# ── Test fixture: plugin declaring session bridge tables (ABI v5) ────────────
# The invalid variant is the same source with a session table naming an action it
# does not list: PluginLoader must refuse it.
session_fixture_plugin = shared_library(
  'session_fixture_plugin',
  files('fixtures/abi5/session_fixture_plugin.cpp'),
  name_prefix: '',
  dependencies: [yuzu_sdk_dep, yuzu_agent_core_dep],
  install: false,
)
# A second session plugin the helper tests stage beside the first and never list: its static
# initialiser sets an environment variable, so a load shows.
unlisted_fixture_plugin = shared_library(
  'unlisted_fixture_plugin',
  files('fixtures/abi5/unlisted_fixture_plugin.cpp'),
  name_prefix: '',
  dependencies: [yuzu_sdk_dep, yuzu_agent_core_dep],
  install: false,
)
session_invalid_fixture_plugin = shared_library(
  'session_invalid_fixture_plugin',
  files('fixtures/abi5/session_fixture_plugin.cpp'),
  cpp_args: ['-DYUZU_SESSION_FIXTURE_INVALID'],
  name_prefix: '',
  dependencies: [yuzu_sdk_dep, yuzu_agent_core_dep],
  install: false,
)

# ── Test fixture: ABI4 plugin that DECLARES capabilities (PR1.1 finding F10) ─
# Every shipped plugin is still undeclared, so the capability-matrix gate only
# ever observed the all-undeclared state and proved nothing about how
# capmatrix-gen renders a real declaration. This fixture is the declared input
# tests/shell/test_capability_matrix_gate.sh feeds to the real binary.
# yuzu_sdk_dep only (header-only declare_dependency): the module must stay
# self-contained so the shell test can copy it into a hermetic fixture tree.
# name_prefix '' so it lands at <builddir>/tests/abi4_declared_fixture_plugin<ext>.
# build-ci B3: this target used to sit in no test's `depends:`/`link_depends`
# anywhere, so it built ONLY via build_by_default and nothing in the meson
# graph noticed if it stopped building — see the "capability matrix gate
# shell tests" test() near the end of this file, which now depends on it.
abi4_declared_fixture_plugin = shared_library(
  'abi4_declared_fixture_plugin',
  files('fixtures/abi4/abi4_declared_fixture_plugin.cpp'),
  name_prefix: '',
  dependencies: [yuzu_sdk_dep],
  install: false,
)

# Sibling of abi4_declared_fixture_plugin, built identically, but written
# through the C++ `yuzu::Plugin` + YUZU_PLUGIN_EXPORT path rather than
# hand-rolling the C descriptor. It is the regression proving the descriptor
# seam (the two non-pure virtuals on yuzu::Plugin) actually reaches
# capmatrix-gen — the path all 49 real plugins take.
abi4_cpp_wrapper_fixture_plugin = shared_library(
  'abi4_cpp_wrapper_fixture_plugin',
  files('fixtures/abi4/abi4_cpp_wrapper_fixture_plugin.cpp'),
  name_prefix: '',
  dependencies: [yuzu_sdk_dep],
  install: false,
)

# ── Test fixture: deterministic argv-echo binary (BR-006 exec-verify test) ───
# test_content_dist_exec_seam.cpp's real end-to-end B6 exec-verify test used
# to stage a copy of the host's /bin/echo and assert it echoed its argv back.
# That broke on a CI runner whose /bin/echo turned out to be a GNU coreutils
# multi-call binary: coreutils dispatches by inspecting /proc/self/exe, and
# B6's fd-based execveat(fd, "", ..., AT_EMPTY_PATH) exec presents
# /proc/self/exe as an fd-numbered path rather than a real one, so coreutils
# tried to dispatch to a utility literally named after the fd number and
# failed. A standalone, single-purpose binary has no argv[0]/exe-path-
# sensitive dispatch to break. No dependencies at all -- deliberately plain,
# so it stays a stable fixture regardless of what the rest of the tree links.
echo_argv_fixture = executable(
  'echo_argv_fixture',
  files('fixtures/echo_argv_fixture.cpp'),
  install: false,
)

# ── Agent unit tests ──────────────────────────────────────────────────────────
#
# Proto-dep choice is platform-conditional (#572 + Windows MSVC follow-up):
#
#   * Linux + macOS: yuzu_proto_headers_dep (no link_with). The proto
#     symbols are baked into libyuzu_agent_core.so as `.dynsym` entries
#     because proto/meson.build compiles with -fvisibility=default. The
#     test binary resolves them dynamically at runtime → single
#     descriptor registration → ASan-clean.
#
#   * Windows MSVC: yuzu_proto_dep (with link_with). MSVC shared_library
#     does NOT export symbols by default — there's no equivalent of
#     -fvisibility=default that lets every symbol cross the DLL boundary
#     without __declspec(dllexport). So libyuzu_agent_core.dll's import
#     lib does not surface proto symbols and the test binary must link
#     yuzu_proto.lib directly. Same proto archive, double-registered — the
#     nightly windows-asan job (.github/workflows/nightly.yml) builds and
#     runs this exact configuration under MSVC ASan, so whatever the
#     underlying reason, the duplicate-descriptor CHECK that drove #572
#     does not fire here either — not, as previously stated here, because
#     ASan is absent from Windows MSVC coverage entirely (it isn't — it
#     runs as nightly.yml's standalone windows-asan job; it genuinely IS
#     absent from ci.yml's own build matrix, a separate and narrower term
#     per docs/ci-architecture.md). See that job's own run history for
#     current pass/fail status per ref.
#
# Without this split, Windows MSVC fails LNK2019 on every .pb.o symbol
# in test_guardian_engine.cpp (the canary that surfaces the broken link).
if host_machine.system() == 'windows'
  agent_test_proto_dep = yuzu_proto_dep
else
  agent_test_proto_dep = yuzu_proto_headers_dep
endif

# test_plugin_loader.cpp uses OpenSSL CMS APIs to mint test fixtures
# (CA + signing cert + detached PEM signature) so the verifier tests do not
# depend on `openssl(1)` at runtime or pre-baked .pem files that drift.
agent_test_openssl_dep = dependency('openssl', required: true, include_type: 'system')

# Test fixtures deliberately partial-aggregate-init wide inventory structs
# (SwEntry and SoftwareEntry are 14 members each (16 wire slots); a 4-field
# init IS the contract — "the rest stays empty"). -Wextra's
# missing-field-initializers would flag every such fixture; suppress it for
# the TEST targets only — production code stays fully warned.
if cxx.get_id() == 'msvc'
  test_partial_init_args = []
else
  test_partial_init_args = ['-Wno-missing-field-initializers']
endif

# procfetch is a demo plugin built only when build_examples is on (#4262); a test that loads it
# skips itself when the library is absent.
procfetch_test_dep = build_examples ? [procfetch_plugin_lib] : []
# netprobe is likewise built only with build_examples (meson.build); test_netprobe_destination.cpp
# skips itself when the library is absent (#8277).
netprobe_test_dep = build_examples ? [netprobe_plugin_lib] : []
# When netprobe is built, a lookup miss must FAIL, never skip (a wrong cwd must not turn the guard green).
netprobe_test_args = build_examples ? ['-DYUZU_NETPROBE_BUILT=1'] : []
# Same for the example plugin (ADR-3011): test_command_secrets.cpp loads it. A build with
# -Dbuild_examples=false still configures and skips that case; a build that made the plugin must
# find it, so a lookup miss FAILS there.
example_test_dep = build_examples ? [example_plugin_lib] : []
example_test_args = build_examples ? ['-DYUZU_EXAMPLE_BUILT=1'] : []

agent_test_exe = executable(
  'yuzu_agent_tests',
  files(
    # Custom Catch2 entry point (#1648 diagnostic) — logs Session::run()'s
    # real return value; see unit/test_runner_main.cpp and catch2_nomain_dep
    # above.
    'unit/test_runner_main.cpp',
    'unit/test_progress_listener.cpp', # #4018 per-test START/END progress log, env-gated
    'unit/test_detached_signature.cpp', # shared detached-CMS verifier (#416/#3807)
    'unit/test_updater_signature.cpp', # OTA signature gate, end to end (#416/#3807)
    'unit/test_agent_ota_disabled_lifecycle.cpp', # registration → command → reconnect, OTA disabled
    'unit/test_agent_enrollment_token_file_lifecycle.cpp', # --enrollment-token-file: removed after an accepted Register or a refusal of the token (kept while pending, retried after a failed removal), kept after an administrator's denial (POSIX only)
    'unit/test_update_signature_mode.cpp', # OTA update-signature mode report + env typo check (#5249)
    'unit/test_plugin_loader.cpp',
    'unit/test_capability_registry_tables.cpp',
    'unit/test_sdk_utilities.cpp',
    'unit/test_temp_file.cpp',
    'unit/test_atomic_file_write_at.cpp', # writes relative to a held parent: outcomes, stop point, expected stamp
    'unit/test_updater.cpp',
    'unit/test_files_read.cpp',
    'unit/test_files_actions.cpp',
    'unit/test_plugin_row_neutralisation.cpp',  # WP11: pipe/CR/LF in endpoint-derived fields cannot forge rows (filesystem, installed_apps, processes, procfetch, wmi, network_config proxy redaction)
    'unit/test_files_local_dispatcher.cpp', # #4728: real files plugin via LocalDispatcher -- `replace` through the shared atomic write
    'unit/test_files_action_mounts.cpp',  # files_action_mounts.hpp: the mount list, the lexical spelling and the drive rule of the path actions
    'unit/test_confined_fs_rules.cpp',
    'unit/test_confined_fs_walk.cpp',
    'unit/test_confined_fs_posix.cpp',
    'unit/test_confined_fs_win.cpp',
    'unit/test_string_utils.cpp',
    'unit/test_vuln_rules.cpp',
    'unit/test_vuln_single_flight.cpp', # vuln_scan single-flight/cache helper cannot wedge (portable)
    'unit/test_vuln_macos_software.cpp', # macOS enumeration status/abs-path contract (macos_software.hpp), portable
    'unit/test_vuln_windows_software.cpp', # Windows per-user walk + coverage decisions (windows_software.hpp), portable
    'unit/test_vuln_config_checks.cpp', # #4961: pure config-check decisions over injected reads (vuln_scan config_checks.hpp), portable
    'unit/test_metrics.cpp',
    'unit/test_metrics_perf.cpp',
    'unit/test_kv_store.cpp',
    'unit/test_fake_journal_store.cpp', # IJournalStore test double contract (#4153)
    'unit/test_command_dedup_store.cpp',
    'unit/test_command_dedup_decision.cpp', # decide_after_claim/should_claim pure core (#3668)
    'unit/test_trigger_engine.cpp',
    'unit/test_guardian_engine.cpp',
    'unit/test_guardian_engine_legacy_sink.cpp', # #4783 commit 1: [!mayfail] red evidence only
    'unit/test_guardian_journal_format.cpp',
    'unit/test_guardian_lifecycle_journal.cpp',
    'unit/test_guardian_journal_heartbeat.cpp',
    'unit/test_guardian_arm_heartbeat.cpp', # rung 9c PR-3
    'unit/test_guardian_baseline_heartbeat.cpp', # #5605
    'unit/test_guardian_health_heartbeat.cpp',
    'unit/test_guardian_backend_heartbeat.cpp',
    'unit/test_guardian_unsupported_heartbeat.cpp',
    'unit/test_plugin_heartbeat_tags.cpp', # #1567: plugin KV -> heartbeat tag bridge (pure, lambda-fed)
    'unit/test_command_secrets.cpp', # ADR-3011: agent-side per-command secret bag and scope (pure)
    'unit/test_guard_registry.cpp',
    'unit/test_guard_file.cpp',
    'unit/test_guard_service.cpp',
    'unit/test_guard_systemd.cpp',
    'unit/test_dex_signals.cpp',
    'unit/test_dex_macos.cpp',
    'unit/test_dex_win_poll.cpp',
    'unit/test_dex_perf_breach.cpp',
    'unit/test_net_quality_sampler.cpp',
    'unit/test_clock_offset.cpp',          # heartbeat clock-offset estimator, jump detector, sleep-inclusive clock
    'unit/test_dex_linux_proc.cpp',
    'unit/test_dex_macos_perf.cpp',
    'unit/test_device_load_read.cpp',        # agent core device load reading: test seam, per-signal containment, real read, sysfs battery leg (Linux)
    'unit/test_file_content_read.cpp',       # agent core bounded file content read: test seam, bound, real small files, the special files and links it refuses, the macOS dataless guard (Windows body: junction and directory)
    'unit/test_file_content_write.cpp',      # agent core bounded file write: the bound and admission, the throwing setup, the deadline rule, the real worker over a salted tree
    'unit/test_dex_linux_journal.cpp',
    'unit/test_session_log_fingerprint.cpp', # #8159: session id never logged raw
    'unit/test_dex_linux_kmsg.cpp',
    'unit/test_dex_linux_sysfs.cpp',
    'unit/test_dex_rate_limiter.cpp',
    'unit/test_resilience_strategy.cpp',
    'unit/test_thread_pool.cpp',
    'unit/test_interruptible_wait.cpp', # a stagger sleep is sliced and stop-aware
    'unit/test_command_start_gate.cpp', # a protective task still runs at teardown (ADR-2005)
    'unit/test_proc_stat.cpp', # a recycled pid is detected by the process start time
    'unit/test_command_params.cpp', # sg10: agent NUL-parameter refusal predicate
    'unit/test_shutdown_pipe.cpp',
    'unit/test_hard_exit.cpp',
    'unit/test_shutdown_deadline_guard.cpp',
    'unit/test_log_handoff.cpp', # #4666 PR-1: bounded async log hand-off primitive
    'unit/test_service_completion.cpp', # #4666 PR-2: service shutdown completion handshake
    'unit/test_agent_log_wiring.cpp', # #4666 PR-2: install/release wrapper (agent_log_wiring.hpp)
    'unit/test_log_handoff_multi_image.cpp', # #4666 PR-2 W3a: macOS multi-image topology fixture (MI-1/MI-3)
    'unit/test_spark_detached_call.cpp',
    'unit/test_spark_disk.cpp',
    'unit/test_spark_engine.cpp',
    'unit/test_spark_key_rule_index.cpp',
    'unit/test_spark_mechanism.cpp',
    'unit/test_spark_registry_verdict.cpp', # #7877 R2: the pure verdict classifier (spark_registry_verdict.hpp), every platform
    'unit/test_spark_registry_chain.cpp', # #7877 R3 PR-A: the pure chain header (spark_registry_chain.hpp), every platform
    'unit/test_spark_file_sentinel.cpp', # #7877 F2: the pure half of the File parent-directory watch (spark_file_sentinel.hpp), every platform
    'unit/test_spark_worker_pulse.cpp', # #8985: SparkWorkerPulse (spark_worker_pulse.hpp), the one definition of "inside a pass", every platform
    'unit/test_guardian_spark_bridge.cpp',
    'unit/test_guardian_spark_pairs_crosscheck.cpp', # #5718: kKnownGuardPairs (server/core/src/guardian_spark_pairs.hpp) == the pairs the agent's Spark-bridge parser accepts
    'unit/test_guardian_spark_backend.cpp',
    'unit/test_guardian_emit_decider.cpp',
    'unit/test_guardian_rule_eval.cpp',
    'unit/test_guardian_drift_event.cpp',
    'unit/test_guardian_scope_guard.cpp',
    'unit/test_offline_hive_mutex.cpp',       # ScopedOfflineHiveLock RAII/mutual-exclusion contract
    'unit/test_guardian_outbox.cpp',
    'unit/test_guardian_spark_send.cpp',
    'unit/test_guardian_emit_seq.cpp',
    'unit/test_guardian_boot_epoch.cpp',
    'unit/test_guardian_spark_runtime.cpp',
    'unit/test_guardian_fix_signal.cpp',
    'unit/test_guardian_fix_coordinator.cpp',
    'unit/test_guardian_fix_wiring.cpp',
    'unit/test_guardian_fix_actions_win.cpp',
    'unit/test_guardian_state_reader.cpp',
    'unit/test_guardian_convergence_scheduler.cpp',
    'unit/test_guardian_io_executor.cpp',
    'unit/test_guardian_outbox_send_executor.cpp',
    'unit/test_guardian_legacy_sink_executor.cpp',
    'unit/test_guardian_outbox_drain_worker.cpp',
    'unit/test_guardian_engine_spark_reconcile.cpp',
    'unit/test_guardian_spark_reapply_skip_engine.cpp',   # #4415 PR-A: engine-level skip effect-set tests
    'unit/test_guardian_spark_reapply_skip_runtime.cpp',  # #4415 PR-A: attach_core reuse / follower tests
    'unit/test_guardian_arm_ack.cpp',
    'unit/test_new_plugins.cpp',
    'unit/test_netprobe_stats.cpp',
    'unit/test_outbound_address_policy_agent.cpp', # #8277: agent DestinationPolicy + resolve-once/judge-all answer rule (pure)
    'unit/test_netprobe_destination.cpp',      # #8277: netprobe icmp/tcp destination guard via the real plugin (POSIX-only TU guard)
    'unit/test_outbound_sinks_dispatch.cpp',   # #8277: network_actions.ping / wol.check / discovery.scan_subnet guard via the real plugins (POSIX-only)
    'unit/test_antivirus_parsers.cpp',
    'unit/test_firewall_parsers.cpp',
    'unit/test_ioc_parsers.cpp',  # #7710: exact hostname-column match of /etc/hosts (pure)
    'unit/test_disk_actions_local_dispatcher.cpp', # Wave 6 PR6.1-a-1: real disk_actions dylib/.so/.dll
    'unit/test_disk_actions_partitions.cpp', # H.5b: pure layer of the Windows partitions leg (runs on every host)
    'unit/test_disk_actions_linux_parsers.cpp', # pure layer of the Linux volumes, partitions and topology legs (runs on every host)
    'unit/test_disk_actions_macos_parsers.cpp', # pure layer of the macOS partitions and topology answers; plist bridge on Apple
    'unit/test_subprocess_degradation.cpp', # shared run-failure cause (agents/shared/subprocess_degradation.hpp), pure
    'unit/test_disk_actions_volumes_win.cpp', # portable half of the Windows volumes leg: rows, cause texts, typed status and token, denial precedence (runs on every host)
    'unit/test_firewall_local_dispatcher.cpp',
    'unit/test_firewall_quarantine_parsers.cpp', # PRQ.1: pure quarantine core (allow set, exception grammar, verify/rollback, generations, phases, TTL, state, argv plans), fake seam, unguarded on every OS
    'unit/test_firewall_quarantine_live.cpp', # PRQ.1: the built firewall plugin's action boundary ([agent][firewall_quarantine], refuses before any OS call, every OS) plus hidden [.] real-host runs; those need YUZU_FIREWALL_QUARANTINE_LIVE=1 and root/admin, or the agent account on a host where install-agent-user.sh --check is clean
    'unit/test_firewall_restore_compare.cpp', # #8318: the pure restore comparison the live harness decides with (firewall_restore_compare.hpp), fed sanitised lab excerpts, every OS
    'unit/test_agent_csr.cpp',
    'unit/test_tls_policy.cpp', # #4722: shared TLS cipher policy (common/include/yuzu/tls_policy.hpp), pure
    'unit/test_enrollment_token_file.cpp', # --enrollment-token-file: shared token shape + text parser (common/include/yuzu/enrollment_token_shape.hpp), the no-follow reader and source precedence (agents/core/include/yuzu/agent/enrollment_token_file.hpp)
    'unit/test_protective_actions.cpp', # shared protective-action predicate (common/include/yuzu/protective_actions.hpp), pure
    'unit/test_status_tag_digest.cpp', # ADR-0073 D1/D3: shared tag classes, caps and v1 state digest (common/include/yuzu/status_tag_{classes,digest}.hpp), pure; ALSO compiled into yuzu_server_tests so both suites read the same golden vectors (tests/unit/fixtures/status-tags/)
    'unit/test_status_tag_cost.cpp', # ADR-0073 U2: would-be tag cost per wire policy (agents/core/src/status_tag_cost.hpp), proto3 size arithmetic checked against the generated encoder
    'unit/test_cert_discovery.cpp',
    'unit/test_env_util.cpp',
    'unit/test_inventory_sync.cpp',
    'unit/test_installed_software_v3.cpp', # SAM-15: the pure blob-v3 writer (installed_software_v3.hpp), server golden parity
    'unit/test_sync_window.cpp', # SAM-19: sync_window.hpp placement + overdue catch-up, fake zone
    'unit/test_inventory_sync_action_table.cpp',
    'unit/test_agent_sync_command.cpp', # round-3 remediation: decide_sync_now pure-core extraction
                                          # from agent.cpp's __sync__.now reserved-command branch
    'unit/test_collection_settings_agent.cpp', # settings command parse, golden vectors, scheduler and collector application
    'unit/test_device_ci_sync.cpp',
    'unit/test_sync_source_app_perf.cpp',
    'unit/test_win_str_utils.cpp',
    'unit/test_launchctl_list.cpp',     # A0: shared launchctl-list row parser (agents/shared/launchctl_list.hpp)
    'unit/test_launchd_state.cpp',      # A0 fix round: launchd_state_for (yuzu/agent/launchd_state.hpp)
    'unit/test_wmi_bounded.cpp',        # shared bounded WMI helper (roadmap C-8 extraction); header-only, no separate .cpp to list
    'unit/test_wmi_error_token.cpp',    # #4895: shared stage-aware WMI token classifier (agents/shared/wmi_error_token.hpp), portable
    'unit/test_inventory_status_row.cpp', # shared inventory status-row grammar (agents/shared/inventory_status_row.hpp), portable
    'unit/test_installed_apps_registry_utf8.cpp',
    'unit/test_service_binpath.cpp',
    'unit/test_agent_log_options.cpp', # #4666 PR-2: make_log_handoff_options CLI-flags translator
    'unit/test_installed_apps_inventory.cpp',
    'unit/test_licensing_parsers.cpp',
    'unit/test_licensing_bplist.cpp',    # bounded bplist00 top-level string lookup over REAL CAPTURE Info.plist fixtures + hostile/wrap/boundary corpus, portable
    'unit/test_licensing_x509.cpp',      # pure in-process PEM -> notAfter (libcrypto) over generated vectors, portable (OpenSSL on every OS leg)
    'unit/test_licensing_sync.cpp',
    'unit/test_wifi_corewlan.cpp',
    'unit/test_wifi_parsers.cpp',           # PKG-WIFI: pure nmcli/iw/iwlist/iwconfig/airport/
                                              # system_profiler text parsers + NM D-Bus AP-tuple helpers
    'unit/test_wifi_win.cpp',               # PR14.6: pure Windows list_networks / connected decisions over an injected WLAN read
    'unit/test_wifi_local_dispatcher.cpp',  # PKG-WIFI remediation: real wifi.dylib/.so driven
                                              # end to end via LocalDispatcher (POSIX-only; a no-op
                                              # TU on Windows via the file's own #ifndef _WIN32 guard),
                                              # same pattern as test_users_posix_actions.cpp
    'unit/test_interaction_parsers.cpp',
    'unit/test_interaction_form_model.cpp',  # interaction native forms: the pure model (validation, layout at a DPI, scroll, answer cleaning, outcome rows, deadlines), every OS
    'unit/test_interaction_form_tools.cpp',  # interaction Linux dialogs: the pure rules of the zenity and notify-send legs (environment, display test, command lines, what each ending means, a form run against a scripted runner), every OS
    'unit/test_session_bridge_wire.cpp',   # user-session bridge: frame codec, helper-row checks against the server's parser, payload budgets
    'unit/test_session_bridge_route.cpp',  # user-session bridge: pure declaration, routing, targeting and aggregation decisions
    'unit/test_session_bridge.cpp',        # user-session bridge: the daemon side over a scripted backend and pipe (no process, pipe or file)
    'unit/test_session_stream_state.cpp',  # user-session bridge: surveys, the pure reducer, budgets, admission, purge and rendering
    'unit/test_session_standing_state.cpp',  # user-session bridge: standing collectors, the slice grammar, day records, markers, caps, plan and rendering (pure)
    'unit/test_session_helper.cpp',        # user-session bridge: the helper loop over an in-memory channel with the real fixture plugins
    'unit/test_session_bridge_win_rules.cpp',  # user-session bridge, Windows: SID and SDDL rules, pipe suffix and owner, service SID, session resolution (pure, every OS)
    'unit/test_session_bridge_mac_rules.cpp',  # user-session bridge, macOS: uid key, session resolution, peer requirement, XPC message and reply classes, launchctl trigger plan, provenance (pure, every OS)
    'unit/test_session_bridge_mac_state.cpp',  # user-session bridge, macOS: frame inbox, acknowledgement and peer waiters, contained() (every OS)
    'unit/test_session_bridge_linux_rules.cpp',  # user-session bridge, Linux: the pure rules (paths, session ids, kernel gate, cgroup and peer checks, provenance), every OS
    'unit/test_session_unix_channel.cpp',  # user-session bridge: UnixChannel over a socket pair (POSIX; an empty unit on Windows)
    'unit/test_session_bridge_linux.cpp',  # user-session bridge, Linux: the rendezvous socket, accept and peer verdicts, the SO_PEERPIDFD probe and the backend's start order (Linux only; an empty unit elsewhere)
    'unit/test_hardware_disks_macos.cpp',
    'unit/test_hardware_disks_win.cpp',  # portable half of the Windows disks leg: tokens, row, the drive read (fake reader or a stub that did not complete), the re-check of its answers and the written answer with its typed status; runs on every host
    'unit/test_certificates_macos.cpp',  # A-1.11 (INT-2 handoff): existed unregistered on the branch;
                                          # macos_console_user.hpp already reachable via the agents/shared
                                          # include_directories entry below.
    'unit/test_passwd_lookup.cpp',       # #3406: bounded passwd resolution (agent-core seam). The
                                          # load-bearing case injects a NEVER-RETURNING lookup and asserts
                                          # the caller is released inside its budget -- the regression that
                                          # argv-izing the login-keychain read introduced.
    'unit/test_keychain_read.cpp',        # #3246: bounded SecItem keychain read (agent-core seam); never-returning-read case is the regression test
    'unit/agent/test_services_macos.cpp',     # C-1.12: launchctl print-disabled parser (P8)
    'unit/agent/test_msi_macos.cpp',          # C-1.21: pkgutil --pkg-info parser (P8)
    'unit/agent/test_bitlocker_macos.cpp',    # A-1.16: diskutil apfs list parser (P8)
    'unit/test_subprocess_runner.cpp',        # #2273: agent-core bounded subprocess runner (POSIX deadline/reap)
    'unit/test_es_client.cpp',                # A0: pure ES helpers relocated from echo_proc_es.cpp (yuzu/agent/es_client.hpp)
    'unit/test_native_raii.cpp',              # PR1.3: ScopedCFRef/ScopedIOObject/ScopedFd RAII
    'unit/test_subprocess_launch_spec.cpp',   # PR1.2: host-agnostic pure launch-spec tests (run on Windows too)
    'unit/test_capability_descriptor.cpp',    # PR1.1: ABI4 descriptor + plugin->host result seam + declared-vs-observable honesty
    'unit/test_files_macos_sig.cpp',     # #2273/1.14: pure codesign/plutil classifiers
    'unit/test_files_acl_parsers.cpp',   # filesystem get_acl: pure posix_acl xattr / acl_to_text / Windows ACE-row decoders over real-capture fixtures (+ real-syscall macOS cases under __APPLE__)
    'unit/test_files_get_acl_dispatcher.cpp',  # files get_acl: real plugin via LocalDispatcher (row order, failure rows, Linux default-ACL-only aggregation)
    'unit/test_files_reserved_paths.cpp',  # WP06 F55: files plugin refuses the agent's own data dir/log/key paths
    'unit/test_files_reserved_walk_cache.cpp',  # #8731: per-walk cache of the reserved-path decision (cost + freshness)
    'unit/test_event_logs_macos.cpp',         # BR-08: pure `log show` SubprocessResult classifier
    'unit/test_event_logs_parsers.cpp',       # Wave 4 PR4.2: pure Windows event-XML / journal row parse+format helpers
    'unit/test_event_logs_journalctl.cpp',    # Wave 4 PR4.2: pure Linux journalctl-fallback outcome classifier (runs on every host)
    'unit/test_event_logs_posix_actions.cpp', # Wave 4 PR4.2 remediation: real event_logs.dylib/.so driven
                                                # end to end via LocalDispatcher (POSIX-only; a no-op
                                                # TU on Windows via the file's own #ifndef _WIN32 guard)
    'unit/test_event_logs_win_actions.cpp',   # Wave 4 PR4.2 remediation: real event_logs.dll driven
                                                # end to end via LocalDispatcher (Windows-only; a no-op
                                                # TU elsewhere via the file's own #ifdef _WIN32 guard)
    'unit/test_users_macos_last.cpp',         # qe-M1: pure `last -y` timestamp/weekday parsers
    'unit/test_user_profile_model.cpp',       # PR1.7: pure ProfileList/HKU model (runs on every host)
    'unit/test_value_enumeration.cpp',        # Wave 3 gate-2 remediation: pure registry-enumeration
                                                # completeness decision (runs on every host)
    'unit/test_registry_local_dispatcher.cpp', # PR1.7 remediation fix #3: real registry.dll driven
                                                # end to end via LocalDispatcher (Windows-only; a no-op
                                                # TU elsewhere via the file's own #ifdef _WIN32 guard)
    'unit/test_registry_parsers.cpp',          # registry value encoders, validators and the audit line (pure, every host)
    'unit/test_registry_plan.cpp',             # apply plan parser and the item/undo/summary row renderers (pure, every host)
    'unit/test_registry_core.cpp',             # registry write logic over an in-memory fake registry (checked open, fast open, verify, delete_key; every host)
    'unit/test_registry_write_local_dispatcher.cpp', # real registry.dll writes via LocalDispatcher (Windows branch, elevated); descriptor/version/sentinel pins on every host
    'unit/test_registry_win_internals.cpp',    # TU-inclusion seam over registry_win.cpp -- Win32Registry on a dangling link and the final_name/root_name calls (Windows-only body, elevated; empty TU elsewhere)
    'unit/test_agent_command_frames.cpp',     # agents/core/src/command_frames.hpp -- the CommandResponse.action stamp on output + final frames (pure, every host)
    'unit/test_wmi_local_dispatcher.cpp',      # gate-1 remediation: real wmi.dll's query/get_instance
                                                # actions driven end to end via LocalDispatcher, same
                                                # pattern as test_registry_local_dispatcher.cpp above
                                                # (Windows-only; a no-op TU elsewhere)
    'unit/test_content_dist_upload_parsers.cpp', # PR1.6b: pure upload-protocol planner/classifier (no I/O)
    'unit/test_runner_status.cpp',             # Wave 2 WP-0: pure runner-outcome -> ABI4 result-seam table
    'unit/test_host_arg.cpp',                 # Wave 2 WP-0: shared leading-'-' host-arg gate (Decision 6)
    'unit/test_sudo_argv.cpp',                # Wave 2 WP-0: Decision-8 canonical sudo argv form (POSIX-only TU)
    'unit/test_icmp_probe.cpp',               # Wave 2 WP-0: RFC-1071 checksum + numeric-literal resolve/set_port
    'unit/test_users_win_events.cpp',         # Wave 2 WP-A: pure wevtapi event-XML -> LogonEvent parser
    'unit/test_users_posix_actions.cpp',      # Wave 2 WP-A remediation: real users.dylib/.so driven
                                                # end to end via LocalDispatcher (POSIX-only; a no-op
                                                # TU on Windows via the file's own #ifndef _WIN32 guard)
    'unit/test_script_exec_actions.cpp',       # Wave 5 PR5.1: script_exec exec/bash dispatch via LocalDispatcher (POSIX-only TU guard)
    'unit/test_script_exec_win_actions.cpp',   # Wave 5 PR5.1 round-3 remediation (BR3-003): script_exec
                                                # exec/powershell dispatch via LocalDispatcher, real
                                                # script_exec.dll (Windows-only TU guard; proves BR3-001's
                                                # windows_system_directory() PowerShell resolution end to end)
    'unit/test_script_exec_parsers.cpp',       # Wave 5 PR5.1: pure argv-assembly / PATH-resolution helpers (no I/O)
    'unit/test_http_client_get_output.cpp',   # WP14-A: pure http_client get Content-Encoding refusal decision
    'unit/test_content_dist_actions.cpp',      # Wave 5 PR5.1: content_dist dispatch gates via LocalDispatcher (POSIX-only TU guard)
    'unit/test_content_dist_exec_parsers.cpp', # Wave 5 PR5.1: pure SubprocessResult -> wire mapping + options builder (no I/O)
    'unit/test_content_dist_exec_seam.cpp',    # Wave 5 PR5.1 round-2 remediation (BR-006): real staged-file
                                                # execute_verified_payload() end to end (real chmod, real
                                                # runner spawn, no KV/g_ctx wall; POSIX-only TU guard)
    'unit/test_content_dist_exec_seam_win.cpp', # Wave 5 PR5.1 round-3 remediation (BR3-003): Windows twin of
                                                # the above -- real staged/copied executable payload, real
                                                # runner spawn (Windows-only TU guard)
    'unit/test_cert_x509.cpp',                # Wave 2 WP-B: pure libcrypto PEM/DER field extraction
    'unit/test_cert_der.cpp',                 # cert discover: the pure DER reader and certificate walk (agents/shared/cert_der.hpp), spans and typed extensions over the corpus
    'unit/test_cert_object.cpp',              # cert discover: certificate-only PEM framing, object id and occurrence id (agents/shared/cert_object.hpp), pure
    'unit/test_cert_budget.cpp',              # cert reads: the one budget (nested reads, objects, octets, key derivation, time) and its reason table, pure
    'unit/test_cert_x509_decode.cpp',         # cert discover: decode_x509 (agents/shared/cert_x509.hpp) over the generated corpus, with the truncate-and-flip sweep
    'unit/test_cert_rows_filter.cpp',         # cert discover: the row generator, budgets and key table (cert_rows.hpp) and the predicate filter with its convenience table (cert_filter.hpp), pure
    'unit/test_cert_ssh.cpp',                 # cert discover: SSH key and certificate decode, the three line grammars and the sniff (agents/shared/cert_ssh.hpp), ssh-keygen fixtures
    'unit/test_cert_openpgp.cpp',              # cert discover: OpenPGP armor, packet framing, keyring split and certificate decode (agents/shared/cert_openpgp.hpp), gpg fixtures
    'unit/test_cert_keybox.cpp',               # cert discover: the GnuPG keybox framing (bounds K1-K8) and split into OpenPGP certificates (agents/shared/cert_keybox.hpp), gpg and gpgsm fixtures
    'unit/test_cert_coverage.cpp',             # cert discover: the typed coverage model (agents/shared/cert_coverage.hpp), states, the one is_gap, the reason table and the tally, pure
    'unit/test_cert_cms_signers.cpp',          # cert discover: CMS SignedData reader and signer roles (agents/shared/cert_cms.hpp), signed and timestamped fixtures, hostile set
    'unit/test_cert_jwk.cpp',                  # cert discover: JWK and JWKS reader, RFC 7638 canonical form and decode_jwk (agents/shared/cert_jwk.hpp), private members refuse the file
    'unit/test_certificates_profiles.cpp',     # cert discover: configuration and provisioning profile reader (certificates_profiles.hpp), certificate payloads only, pure
    'unit/test_certificates_container_layers.cpp',  # cert discover: container store layer roots from store metadata (certificates_container_layers.hpp), over an in-memory fake store, no temp tree
    'unit/test_win_cert_store_read.cpp',      # cert discover: the Windows system-store reads (agent-core), the property rule and the two-pass paging over an injected store walk
    'unit/test_win_cert_store_delete.cpp',    # cert delete: the Windows system-store delete (agent-core), the walk over an injected store, the driver and the refused name or location
    'unit/test_win_profile_list_read.cpp',    # cert discover and scan: the bounded read of the ProfileList and the loaded user hive names (agent-core), over an injected reader on every OS
    'unit/test_certificates_discover.cpp',    # cert discover: the pure driver (request, keyed adapter, slices, paging inside a row group, sealed cursor) over fake sources
    'unit/test_cert_revocation.cpp',  # cert discover: CRL and OCSP response decode (agents/shared/cert_revocation.hpp), pure
    'unit/test_cert_request.cpp',  # cert discover: CSR and attribute-certificate decode (agents/shared/cert_request.hpp), pure
    'unit/test_cert_cvc.cpp',  # cert discover: card verifiable certificate decode (agents/shared/cert_cvc.hpp), pure
    'unit/test_cert_signed_relatives.cpp',  # cert discover: CTL and timestamp-token decode over the CMS reader (agents/shared/cert_signed_relatives.hpp), pure
    'unit/test_cert_efi_siglist.cpp',  # cert discover: EFI signature-list parse (agents/shared/cert_efi_siglist.hpp), pure
    'unit/test_efi_variable_read.cpp',  # cert discover: the firmware variable read (agent-core) over an injected variable source
    'unit/test_certificates_firmware.cpp',  # cert discover: the firmware certificate source of the certificates plugin over an injected variable read
    'unit/test_certificates_relatives.cpp',  # cert discover and scan: the relatives of the certificate through the decode seam, the row writer's csr rule and the files that hold them (scan), over bytes handed in
    'unit/test_certificates_discover_legs.cpp',  # cert discover: the file source over a temp tree (POSIX), the cert-file, p11-kit and Windows blob parsers; temp files use the yuzu_test_ prefix
    'unit/test_certificates_discover_local_dispatcher.cpp',  # cert discover and scan: the real plugin via LocalDispatcher, real init (cursor key); discover's real per-OS plan on the build host, scan's descriptor and refusals (never its real plan: it would walk the build host)
    'unit/test_certificates_keystore_java.cpp',  # cert scan: the JKS, JCEKS and BKS readers against files written by keytool and BouncyCastle (integrity values, bounds, key entries skipped)
    'unit/test_certificates_keystore_misc.cpp',  # cert scan: the NSS cert9 reader (a database written by NSS, deserialized in memory) and the formats recognised by name only
    'unit/test_certificates_keystore_pkcs.cpp',  # cert scan: the PKCS#12 reader (real openssl fixtures, built safes) and the key-derivation work budget it spends
    'unit/test_certificates_carried.cpp',     # cert scan: certificates other files carry (a PE or Mach-O signature read by range, a catalogue, JWK and profile files, container layer roots) over an injected tree and leg; no OS call, no process
    'unit/test_certificates_scan.cpp',        # cert scan: source-kind vocabulary, the file source's admit rule, the #9364 integrity control, candidate tiers, the sniff read and the key-derivation work budget (injected tree and reader, no OS call)
    'unit/test_certificates_walk.cpp',        # cert walk: the pure plan (mount and drive rules, user directories, the Windows profile list), the leg wrappers, stages, slot and busy answers, and the acceptance cases over an in-memory tree
    'unit/test_certificates_governor.cpp',    # cert actions: the one admission rule (the family slot first, the device-load check second), pure
    'unit/test_certificates_pipeline_table.cpp', # cert actions: every source state through discover, scan, walk and protocols, one verdict column, pure
    'unit/test_certificates_delete.cpp',       # cert delete: the request, the lookup of an occurrence, every refusal and answer of the acts over injected boundaries
    'unit/test_sealed_token.cpp',             # cert discover: the keyed mac, keystream and whole-token seal (agents/shared/sealed_token.hpp), pure
    'unit/test_certificates_cursor.cpp',      # cert actions: the sealed cursor (certificates_cursor.hpp), the body codec apart from the seal, pure
    'unit/test_certificates_resume_counting.cpp', # cert actions: what a resumed read does not pay again, counted at the listing, file, page and row boundaries (exact counts, pure)
    'unit/test_tag_key_store.cpp',            # Imprint tag key custody: the key file format (agents/shared/tag_key_format.hpp) and the key store (agents/core) over injected and real file operations
    'unit/test_file_tag_codec.cpp',           # Imprint file tag: the 50-byte tag layout and the keyed MAC binding (agents/shared/file_tag_codec.hpp), pure
    'unit/test_ntfs_ea_parsers.cpp',          # NTFS extended attribute record encode and decode, the returned-count rule and the status table (agents/shared/ntfs_ea_parsers.hpp), pure
    'unit/test_mutation_gate.cpp',            # MutationGate bounded-wait serialization (#3286)
    'unit/test_reconnect_backoff.cpp',        # HA WS-13 (#291): jittered reconnect delay, pure, random source injected
    'unit/test_server_address_parsers.cpp',   # #3429 round 4: pure host:port / IP-literal helpers for
                                                # server_address_resolver.cpp's boot-time DNS resolution
    'unit/test_server_address_resolver.cpp',  # #3429 round 4 fix: resolve_bounded's deadline wrapper,
                                                # resolver injected (no network) -- proves the caller
                                                # returns at the deadline, not after the resolver finishes
    'unit/test_network_actions_parsers.cpp',  # Wave 2 WP-D: pure resolver-flush-flag selection
    'unit/test_wol_check_plan.cpp',           # Wave 2 WP-E: pure check-mechanism decision logic
    'unit/test_services_parsers.cpp',         # Wave 2 WP-G: pure systemctl/launchctl output parsers
    'unit/test_discovery_parsers.cpp',        # Wave 2 WP-C: pure /proc/net/arp parser
    'unit/test_discovery_scan_plan.cpp',      # Wave 2 WP-C: pure sweep bounds + honest-degrade decisions
    'unit/test_network_config_parsers.cpp',   # PKG-NC: pure /proc/net/arp, dns_cache line filters,
                                                # rtnetlink + PF_ROUTE default-route binary decoders
    'unit/test_network_config_routes.cpp',    # Wave 11 PR11.2-a: `routes` row format + rtnetlink/PF_ROUTE
                                                # full-table decoders (real-capture fixtures)
    'unit/test_network_config_local_dispatcher.cpp', # PKG-NC: real network_config.dylib/.so driven
                                                # end to end via LocalDispatcher (POSIX-only; a no-op
                                                # TU on Windows via the file's own #ifndef _WIN32 guard)
    'unit/test_route_sysctl_arp.cpp',         # Wave 2 WP-C: pure sysctl NET_RT_FLAGS/RTF_LLINFO binary parser
    'unit/test_bounded_wait.cpp',             # Wave 2 WP-C remediation: uncancellable-call timeout wrapper
    'unit/agent/test_socket_walk.cpp',        # Wave 3 PR3.1: macos_socket_walk.hpp libproc walk (Darwin-only, self-gated)
    'unit/agent/test_netstat_attribution.cpp', # gate-1 remediation (#3403/#3404): real netstat.dylib
                                                # attribution action driven end to end via LocalDispatcher
                                                # (Darwin-only, self-gated) -- same shape as
                                                # test_wave3_pr31_macos_actions.cpp
    'unit/test_proc_access.cpp',              # WP13 UP14: /proc refusal tally (agents/shared/proc_access.hpp)
    'unit/test_netstat_parsers.cpp',          # gate-2 remediation: pure escape_pipes() CR/LF handling
                                                # (netstat_parsers.hpp, portable, every host)
    'unit/test_proc_net_sockets.cpp',         # /proc/net address, port and TCP-state helpers (agents/shared/proc_net_sockets.hpp), [open_descriptors][agent], POSIX (no-op TU on Windows)
    'unit/test_os_info_macos.cpp',            # Wave 3 PR3.1: os_info_macos.hpp SystemVersion.plist extractor (pure, every host)
    'unit/test_os_info_parsers.cpp',          # os_info_parsers.hpp: registry field states, zone/btime/FILETIME parsers, fact rows (pure, every host)
    'unit/agent/test_wave3_pr31_macos_actions.cpp', # Wave 3 PR3.1 remediation: real os_info/processes/
                                                # network_diag/ioc .dylib driven end to end via
                                                # LocalDispatcher (Darwin-only, self-gated) -- same
                                                # shape as test_users_posix_actions.cpp
    'unit/test_hardware_macos_bios.cpp',      # Wave 3 PR3.2: pure Boot ROM / System Firmware Version parser
    'unit/test_hardware_linux_parsers.cpp',   # Wave 3 PR3.2: pure dmidecode memory parser + injected /sys/block disk-row builder
    'unit/test_hardware_linux_estate.cpp',    # H.11: pure Linux chassis/baseboard/swap/machine_id builders, SMBIOS table ladder, type 17/4 joins, read_dmi_snapshot refusals
    'unit/test_device_identity_macos.cpp',    # Wave 3 PR3.2: pure dsconfigad -show parser (device_identity's first tests)
    'unit/test_device_identity_linux.cpp',    # device_identity: pure Linux domain parsers (InfoPipe object path, realm list, sssd.conf) and the domain ladder
    'unit/test_hardware_device_identity_posix_actions.cpp', # Wave 3 PR3.2 gate-1 remediation: real
                                                # hardware.dylib/device_identity.dylib driven end to end
                                                # via LocalDispatcher (macOS-only; a no-op TU elsewhere
                                                # via the file's own #if defined(__APPLE__) guard)
    'unit/test_windows_updates_parsers.cpp',  # Wave 3: pure installed/missing parse+format helpers
    'unit/test_windows_updates_posix_actions.cpp', # Wave 3 PR33d remediation: real windows_updates.dylib/.so driven (Linux/macOS)
    'unit/test_windows_updates_win_actions.cpp',   # Wave 3 PR33d remediation: real windows_updates.dll driven (Windows WMI)
    'unit/test_sccm_parsers.cpp',             # Wave 3 PR33d: pure SCM-status mirror + real authority-key/IDispatch decision logic
    'unit/test_sccm_win_actions.cpp',         # Wave 3 PR33d remediation: real sccm.dll driven (Windows SCM/COM)
    'unit/test_bitlocker_windows_wmi.cpp',    # Wave 3: pure WMI-row -> BitLocker output-row mapping
    'unit/test_bitlocker_linux_parsers.cpp',  # Wave 3: pure dm-crypt uuid / LUKS state parser
    'unit/test_antivirus_local_dispatcher.cpp', # Wave 3 gate remediation: real antivirus.dll driven
                                                # end to end via LocalDispatcher (Windows-only; a no-op
                                                # TU elsewhere via the file's own #ifdef _WIN32 guard)
    'unit/test_bitlocker_local_dispatcher.cpp', # Wave 3 gate remediation: real bitlocker.dll driven
                                                # end to end via LocalDispatcher (Windows-only; a no-op
                                                # TU elsewhere via the file's own #ifdef _WIN32 guard)
    'unit/test_installed_apps_parsers.cpp',   # Wave 4 PR4.3a: pure dpkg/rpm/pacman/system_profiler/
                                                # brew/pkgutil parsers (installed_apps_parsers.hpp)
    'unit/test_dpkg_status_parsers.cpp',      # SAM-45: dpkg status text parser (agents/shared/dpkg_status_parsers.hpp) over real captures, [dpkg][pkgdb], portable
    'unit/test_dpkg_list_parsers.cpp',        # dpkg package file-list parser + package/arch name rules (agents/shared/dpkg_list_parsers.hpp), [dpkg][pkgdb], portable
    'unit/test_rpmdb_parsers.cpp',            # SAM-45: rpm header blob + ndb + Berkeley DB hash readers (agents/shared/rpmdb_parsers.hpp) over real captures, [rpmdb][pkgdb], portable
    'unit/test_installed_apps_pkgdb.cpp',     # SAM-45: installed_apps package-database shell, detection, limits, status.d, row-set parity with the old path, [installed_apps][pkgdb] (POSIX; no-op TU on Windows)
    'unit/test_pkgdb_file_list.cpp',          # read_package_files over scratch roots + the dpkg before-and-after consistency check (agents/core/include/yuzu/agent/pkgdb_read.hpp), [pkgdb][file_list] (POSIX; no-op TU on Windows)
    'unit/test_pkgdb_files_read.cpp',         # read_package_files_bounded over its _for_test seam: the single-flight bound around read_package_files (agents/core/include/yuzu/agent/pkgdb_files_read.hpp)
    'unit/test_pkgdb_changes_read.cpp',       # read_package_changes_bounded over its _for_test seam: the single-flight bound around read_package_changes (agents/core/include/yuzu/agent/pkgdb_changes_read.hpp)
    'unit/test_pkgdb_changes.cpp',            # read_package_changes over scratch roots: rpm install time, dpkg list-file time (agents/core/include/yuzu/agent/pkgdb_read.hpp), [pkgdb][changes] (POSIX; no-op TU on Windows)
    'unit/test_installed_apps_actions.cpp',   # Wave 4 PR4.3a remediation: real installed_apps.dylib/.so
                                                # driven end to end via LocalDispatcher (POSIX-only; a
                                                # no-op TU on Windows via the file's own #ifndef _WIN32 guard)
    'unit/test_installed_apps_bundle_ids.cpp', # #4710: pure apply_bundle_ids composition + cap/status mapping (every OS)
    'unit/test_installed_apps_win_actions.cpp', # #4716: real installed_apps.dll `list` via LocalDispatcher (Windows-only; no-op TU elsewhere via #ifdef _WIN32)
    'unit/test_installed_apps_registry_walk.cpp', # #4711: Uninstall-hive walk against a process-suffixed scratch key: ok/absent/failed/mixed (Windows-only; no-op TU elsewhere)
    'unit/test_bundle_id_read.cpp',            # #4710: agent-core bounded bundle-id pass driver (portable; the CF reader is injected)
    'unit/test_proc_snapshot_read.cpp',        # SRE-1: agent-core bounded process snapshot driver (portable; the reader is injected; one real-API case on Windows)
    'unit/test_macos_firmlinks_read.cpp',      # agent-core bounded read of the verified macOS firmlinks (portable; the reader is injected)
    'unit/test_process_detail_linux.cpp',      # process detail read: /proc parsers, row assembly over an injected source, pid list (agents/shared/process_detail.hpp), fixtures; [process_detail][agent]
    'unit/test_process_detail_win.cpp',        # process detail read: Windows snapshot walk, handle-facts settle and list over fixture buffers (agents/shared/process_detail_win.hpp), portable; [process_detail][agent]
    'unit/test_process_detail_macos.cpp',      # process detail read: libproc record mapping, rusage bracket, descriptor count and pid list over plain mirrors (agents/shared/process_detail.hpp), portable; [process_detail][agent]
    'unit/test_process_detail_read.cpp',       # process detail read: a spent deadline on the real function, and one real listing (agents/core process_detail_read.hpp); [process_detail][bounded_os_call][agent]
    'unit/test_account_names.cpp',             # account-name lookup: uid and SID text parsers and the closed cause tokens (agents/shared/account_names.hpp), portable; [account_names][agent]
    'unit/test_account_name_read.cpp',         # account-name lookup: the bounded batch through its seam, and one real lookup (agents/core account_name_read.hpp); [account_names][bounded_os_call][agent]
    'unit/test_processes_filters.cpp',         # processes plugin: listing filters, parse and match, and the hashed row's read order (processes_filters.hpp), portable; [processes][agent]
    'unit/test_processes_detail_rows.cpp',     # processes plugin: detail row text, one schema for both row kinds (processes_detail_rows.hpp), portable; [processes][agent]
    'unit/test_processes_detail_answer.cpp',   # processes plugin: the detail answer from a listing and a name read, causes and verdict (processes_detail_answer.hpp), portable; [processes][agent]
    'unit/test_processes_open_files_rows.cpp', # processes plugin: open_files row text, one schema for both row kinds (processes_open_files_rows.hpp), portable; [processes][agent]
    'unit/test_processes_open_files_answer.cpp', # processes plugin: the open_files answer, hash budget, verdict and causes (processes_open_files_answer.hpp), portable; [processes][agent]
    'unit/test_open_descriptors_linux.cpp',    # open descriptors: one Linux process over an injected /proc source, the socket endpoint join, the list (agents/shared/open_descriptors_linux.hpp, open_descriptors.hpp), portable; [open_descriptors][agent]
    'unit/test_open_descriptors_macos.cpp',    # open descriptors: one macOS process over plain mirrors of the libproc answers, the two rusage samples, socket endpoints (agents/shared/open_descriptors_macos.hpp), portable; [open_descriptors][agent]
    'unit/test_open_descriptor_read.cpp',      # open descriptors: the bounded call (agents/core open_descriptor_read.hpp), a stalled reader through the test seam, and one real listing of this process, a held-unreaped child and a pid that cannot exist; [open_descriptors][bounded_os_call][agent]
    'unit/test_open_descriptor_hash.cpp',      # open descriptors: the bounded hash call (agents/core open_descriptor_hash.hpp): deadline and byte clamps, a stalled body through the test seam, the field mapping and the deadline function; [open_descriptors][bounded_os_call][agent]
    'unit/test_open_descriptors_win.cpp',      # open descriptors: the Windows handle snapshot, per-handle facts, owner-pid tables and one process's assembly over fixtures (agents/shared/open_descriptors_win.hpp), portable; [open_descriptors][agent]
    'unit/test_open_descriptors_hash.cpp',     # open descriptors: the decisions of hashing the file behind a descriptor over fixtures (agents/shared/open_descriptors_hash.hpp), portable; [open_descriptors][open_descriptors_hash][agent]
    'unit/test_open_descriptor_probe_lane.cpp', # open descriptors: the probe lane (agents/core/src/open_descriptor_probe_lane.hpp) over an injected job: ownership, release order, thread lifetime; portable; [open_descriptors][bounded_os_call][agent]
    'unit/test_bounded_single_flight.cpp',      # the shared single-flight slot, bounded driver and status mapping (portable; the call is injected)
    'unit/test_action_slot.cpp',                # the certificates action slots: one hold per family, released by its destructor (portable, in memory)
    'unit/test_binary_version_read.cpp',        # agent-core bounded binary version read: the driver over an injected reader, and real files under a temp tree (POSIX; Windows drive and Volume GUID roots); [bounded_os_call][agent]
    'unit/test_walk_read.cpp',                 # agent-core bounded walk reads: a stalled worker and the stop flag; [walk_read][bounded_os_call][agent]
    'unit/test_walk_tag.cpp',                  # the pure rules of a walk's file tag: binding, lead, write kind, confirming hash; [walk_tag][agent]
    'unit/test_mac_file_tag.cpp',              # the macOS tag attribute unit (agents/core/src/mac_file_tag.hpp): verdict, errno table, read and write flows over fake calls; [mac_file_tag][agent]
    'unit/test_win_wts_sessions.cpp',           # agent-core bounded WTS session read (injected reader on every OS; one real-API case on Windows)
    'unit/test_win_account_sid.cpp',            # agent-core bounded account-name to SID lookup (injected reader on every OS; one real-API case on Windows)
    'unit/test_win_session_task.cpp',           # agent-core bounded Task Scheduler calls for the session helper (injected runner on every OS; one real-API case on a task nobody registered)
    'unit/test_mac_gui_sessions.cpp',           # agent-core bounded macOS graphical-session read for the session bridge (injected reader on every OS; the real read answers Rejected off macOS)
    'unit/test_mac_session_watch.cpp',          # macOS console-user watch: the portable gate (fire only while live, close waits for a fire in flight) on every OS; the system subscription on macOS
    'unit/test_linux_login_sessions.cpp',       # agent-core bounded Linux login-session read for the session bridge (injected reader on every OS; the real read answers Rejected off Linux and is skipped by name without logind or libsystemd)
    'unit/test_win_share_enum.cpp',             # agent-core bounded share enumeration
    'unit/test_win_ntfs_enum.cpp',              # agent-core bounded NTFS enumeration (injected readers and the names loop on every OS; real-API cases on Windows)
    'unit/test_ntfs_usn_parsers.cpp',           # NTFS USN record and hard-link decoders, volume-name grammar (agents/shared/ntfs_usn_parsers.hpp, [ntfs_usn], portable)
    'unit/test_win_session_enum.cpp',           # agent-core bounded server-session enumeration
    'unit/test_win_account_enum.cpp',           # agent-core bounded account enumeration
    'unit/test_users_win_rows.cpp',             # users plugin Windows row formatters
    'unit/test_users_tool_budget.cpp',          # users plugin per-account tool budget
    'unit/test_win_vss_snapshots.cpp',          # agent-core bounded VSS snapshot enumeration
    'unit/test_win_update_history.cpp',         # agent-core bounded Windows Update Agent install-history read (injected reader on every OS; the production read where it is the stub)
    'unit/test_win_join_registry.cpp',          # agent-core bounded join-information and registry reads
    'unit/test_win_directory_read.cpp',         # agent-core bounded computer-DN and directory-site reads (injected readers, own test slots)
    'unit/test_device_identity_win.cpp',        # device_identity Windows decisions
    'unit/test_win_adapter_list.cpp',           # agent-core bounded network adapter list
    'unit/test_win_wlan.cpp',                   # agent-core bounded WLAN network and connection reads
    'unit/test_win_etw_sessions.cpp',           # agent-core bounded ETW session read
    'unit/test_win_physical_drives.cpp',        # agent-core bounded physical-drive bus and seek-penalty read
    'unit/test_win_file_hash.cpp',              # agent-core bounded, cancellable SHA-256 of a held file handle
    'unit/test_win_file_ea.cpp',                # agent-core bounded read and write of the one file tag extended attribute on a held file handle
    'unit/test_win_volumes.cpp',                # agent-core bounded volume read (mount points, filesystem, backing drives)
    'unit/test_msi_packages_actions.cpp',     # Wave 4 PR4.3a remediation: real msi_packages.dylib driven
                                                # end to end via LocalDispatcher (macOS and Windows, self-gated)
    'unit/test_msi_packages_inventory.cpp',   # pure list_inventory builder over the committed Kingsley REAL CAPTURE (fixture via YUZU_TEST_FIXTURE_DIR; runs on every OS)
    'unit/test_msi_installer_records.cpp',   # SAM-46: pure Installer-records builder over a real SYSTEM capture fixture (packed GUID codec, path gate, caps, row-level reasons), runs on every OS
    'unit/test_msi_database_read.cpp',   # SAM-46: agent-core bounded MSI Property-table read (single-flight slot on every OS; real-API cases Windows-only)
    'unit/test_install_row_attributes.cpp',   # SAM-46: shared install-row attribute field (canonical form, closed key table), portable
    'unit/test_installed_apps_macos_enrich.cpp', # Wave 4 PR4.3a gate-1 fix: SecStaticCode signed/unsigned
                                                # discrimination (macOS-only; a no-op TU elsewhere)
    'unit/test_installed_apps_macos_receipts.cpp', # round-3 sync-speed fix: pure receipt-plist byte
                                                # parser against a real captured fixture (macOS-only;
                                                # a no-op TU elsewhere)
    'unit/test_software_actions_parsers.cpp', # Wave 4 PR4.3b: software_actions' FIRST tests --
                                                # pure winget/apt/yum/softwareupdate/dpkg-query parsers
    'unit/test_software_actions_actions.cpp', # Wave 4 PR4.3b: real software_actions.dylib/.so/.dll
                                                # driven end to end via LocalDispatcher
                                                # (installed_count only; the Windows leg covers the
                                                # native rung-1 Uninstall-key registry read)
    'unit/test_license_scan_actions.cpp',    # Wave 4 PR4.3b: real license_scan.dylib/.so driven
                                                # end to end via LocalDispatcher after the Linux-leg
                                                # runner migration (POSIX-only, a no-op TU on Windows)
    'unit/test_license_scan_probe_host_posix.cpp', # ProbeHost::read_file_capped / list_dir errno contract over a real temp tree (POSIX-only, a no-op TU on Windows)
    '../agents/plugins/license_scan/src/licensing_probes.cpp', # the ProbeHost default bodies under test (compiles on every OS; the plugin carries the same TU)
    'unit/test_license_scan_surfaces.cpp',   # the per-OS surface shells (run_entitlement_certs_surface / run_mas_receipt_surface) through a recording FakeProbeHost; each OS's cases compile only there, an empty TU on Windows
    '../agents/plugins/license_scan/src/licensing_linux.cpp', # the shells under test (the plugin carries the same TU); empty off Linux via its #ifdef
    '../agents/plugins/license_scan/src/licensing_macos.cpp', # likewise, empty off macOS via its #ifdef
    'unit/test_filesystem_posture_parsers.cpp', # Wave 6 PR6.1-b: pure /proc/self/mountinfo, quotactl
                                                # errno classification, fs_snapshot_list attrlist walk,
                                                # and the legs.hpp pure row formatters
    'unit/test_filesystem_posture_local_dispatcher.cpp', # Wave 6 PR6.1-b: real filesystem_posture dylib
                                                # driven end to end via LocalDispatcher (POSIX-only; a no-op
                                                # TU on Windows via the file's own #ifndef _WIN32 guard)
    'unit/test_power_health_parsers.cpp',        # Wave 6 PR6.2-a: pure power_health parser/decision tests, fixture-driven, no OS calls
    'unit/test_windows_optional_features_parsers.cpp',           # Wave 9 PR9.2a: DismSlot CAS state machine +
                                                # row/parameter parsers (agents/shared, agent-core primitive)
    'unit/test_windows_optional_features_local_dispatcher.cpp',  # Wave 9 PR9.2b: real windows_optional_features
                                                # dylib/.so/.dll driven end to end via LocalDispatcher
    'unit/test_app_control_parsers.cpp',         # Wave 8 PR8.6: pure app_control mappers/row formatters/dump
                                                # parsers over the-rig REAL CAPTURE fixtures (REQUIRE(exists))
    'unit/test_app_control_local_dispatcher.cpp', # Wave 8 PR8.6: real app_control dylib/.so/.dll driven end to
                                                # end via LocalDispatcher (unguarded: non-Windows asserts the
                                                # exact unsupported row)
    'unit/test_power_health_local_dispatcher.cpp', # Wave 6 PR6.2-a: real power_health dylib/.so via
                                                # LocalDispatcher. Deliberately NOT platform-guarded — it
                                                # runs on every OS, and on a host with no battery it emits an
                                                # explicit named SKIP rather than passing silently.
    'unit/test_autoruns_parsers.cpp',   # Wave 7 PR7.1: pure parsers over REAL CAPTURE fixtures (dispatcher test lands with the OS legs)
    'unit/test_autoruns_local_dispatcher.cpp',  # Wave 7 PR7.1: real plugin via LocalDispatcher, unguarded on every OS
    'unit/test_autoruns_win_local.cpp',         # Wave 7 PR7.1: Windows leg (+ OS-independent WMI join tests)
    'unit/test_autoruns_linux_local.cpp',       # Wave 7 PR7.1: Linux leg (+ read_file_bounded internals)
    'unit/test_autoruns_macos_local.cpp',       # Wave 7 PR7.1: macOS leg (CFPropertyList over REAL plists)
    'unit/test_peripherals_parsers.cpp',           # Wave 9 PR9.1a: pure row formatters/hex helpers, fixture-driven
    'unit/test_peripherals_local_dispatcher.cpp',  # Wave 9 PR9.1a: real peripherals dylib/.so/.dll via LocalDispatcher, unguarded on every OS
    'unit/test_peripherals_linux_parsers.cpp',     # Wave 9 PR9.1a: pure sysfs walk/attr parsers over a committed fixture tree
    'unit/test_peripherals_macos_parsers.cpp',     # Wave 9 PR9.1a: pure IOKit OSData decoders over this-Mac REAL CAPTURE fixtures
    'unit/test_peripherals_win_parsers.cpp',       # Wave 9 PR9.1a2: pure SetupAPI hardware-id parsers over the-rig REAL CAPTURE fixtures
    'unit/test_app_usage_parsers.cpp',           # Wave 7b PR7b.3: pure sqlite seam, :memory: db seeded from the REAL CAPTURE export
    'unit/test_app_usage_foreground.cpp',        # app_usage foreground collector: pure timeline, slice bounds and row grammar
    'unit/test_app_usage_local_dispatcher.cpp',  # Wave 7b PR7b.3: real plugin via LocalDispatcher, unguarded on every OS; seeded via StandalonePluginContext
    'unit/test_agent_logging_local_dispatcher.cpp',  # agent_logging plugin: a UTF-8 agent.data_dir is read and named as UTF-8 text
    'unit/test_echo_local_dispatcher.cpp',        # #1567/#1846: real echo plugin via LocalDispatcher + KvStore-backed StandalonePluginContext, unguarded on every OS
    'unit/test_sync_source_app_usage.cpp',       # Wave 7b PR7b.3: app_usage daily-sync source
    'unit/test_sync_source_protection.cpp',      # protection daily-sync source: row schema, parser, report, bounded collection
    'unit/test_execution_artifacts_parsers.cpp',   # Wave 7b PR7b.1: pure binary parsers over REAL CAPTURE fixtures + mutation fuzz
    'unit/test_execution_artifacts_local_dispatcher.cpp',  # Wave 7b PR7b.1: real plugin via LocalDispatcher, unguarded on every OS
    'unit/test_execution_artifacts_win_local.cpp',  # Wave 7b PR7b.1: Windows leg shape assertions, unguarded TU
    'unit/test_execution_artifacts_scratch_sweep.cpp',  # #4390: portable scratch-dir selection policy (every OS) + Windows handle-relative sweep, init()/dispatch e2e
    'unit/test_execution_artifacts_win_internals.cpp',  # #4392: TU-inclusion seam over execution_artifacts_win.cpp (Windows-only body, empty TU elsewhere)
    'unit/test_privacy_permissions_parsers.cpp',          # Wave 8 PR8.5: pure state/category/row tests, no OS call (all three legs' OS-free parsers)
    'unit/test_privacy_permissions_local_dispatcher.cpp', # Wave 8 PR8.5: real plugin via LocalDispatcher, unguarded on every OS
    'unit/test_privacy_permissions_macos_internals.cpp',  # TU-inclusion seam over privacy_permissions_macos.cpp, Apple-only body, unguarded TU
    'unit/test_privacy_permissions_win_internals.cpp',    # TU-inclusion seam over privacy_permissions_win.cpp (Windows-only body, empty TU elsewhere)
    'unit/test_privacy_permissions_win_walk.cpp',  # fake-registry/fake-probe locks over privacy_permissions_win_walk.hpp + agents/shared/win_hive_file_guard.hpp, pure, every host
    'unit/test_posix_dir_walk.cpp',     # PR #4154 round-8 remediation: shared capped
                                        # directory-walk primitive (agents/shared/posix_dir_walk.hpp)
    'unit/test_posix_secure_read.cpp',  # shared O_NOFOLLOW dir-open + bounded no-follow file read (agents/shared/posix_secure_read.hpp), POSIX-only bodies
    'unit/test_local_path_policy.cpp',  # WP10: shared UNC/device/network-mount path refusal, resolve-once outbound address vetting, bounded regular-file hash, bounded_call_ex, helper budget, identity key, plan_target, ioc examined mapper; plus ioc/processes/procfetch/disk_space/http_client/windows_updates plugin round-trips (POSIX bodies)
    'unit/test_sha256.cpp',             # shared in-memory SHA-256 (agents/shared/sha256.hpp), portable
    'unit/test_hmac_sha256.cpp',        # H.5: shared HMAC-SHA-256 (RFC 4231 vectors) + the machine-id hash contract (agents/shared/machine_id_hash.hpp), portable
    'unit/test_hardware_estate_parsers.cpp', # H.5: pure chassis/baseboard/swap/machine_id row formatters + outcome contract (hardware_estate_parsers.hpp), portable
    'unit/test_hardware_macos_estate.cpp', # the pure macOS answers (hardware_macos_estate.hpp), portable
    'unit/test_base64.cpp',             # shared strict RFC 4648 base64 (agents/shared/base64.hpp), portable
    'unit/test_email_redaction.cpp',    # shared [redacted-email] helper (agents/shared/email_redaction.hpp), portable
    'unit/test_wire_utf8.cpp',          # shared strict-UTF-8 scrubber (agents/shared/wire_utf8.hpp), portable
    'unit/test_row_byte_budget.cpp',    # shared row/byte budget (agents/shared/row_byte_budget.hpp), portable
    'unit/test_wall_clock_step.cpp',    # #4503: shared consecutive-sample wall-vs-monotonic clock-step guard (agents/shared/wall_clock_step.hpp), portable
    'unit/test_smbios_parsers.cpp',     # H.1: shared bounds-checked SMBIOS walker (agents/shared/smbios_parsers.hpp) + firmware_posture adapter differential, portable
    'unit/test_binary_header_reader.cpp',  # shared bounded byte reader + endian loads (agents/shared/binary_header_reader.hpp), portable
    'unit/test_binary_header_pe.cpp',      # shared PE version-resource reader (agents/shared/binary_header_pe.hpp): synthesised images + a real capture, portable
    'unit/test_binary_header_elf.cpp',     # shared ELF header/program-header/note/SONAME reader (agents/shared/binary_header_elf.hpp): synthesised images + a real capture, portable
    'unit/test_binary_header_macho.cpp',   # shared Mach-O thin/universal header + load-command reader (agents/shared/binary_header_macho.hpp): synthesised images + real captures, portable
    'unit/test_binary_version.cpp',        # shared version/product adapter over the three readers (agents/shared/binary_version.hpp): real captures patched in memory, portable; [binary_version]
    'unit/test_printing_identity.cpp',           # #4679: getpwuid_r-shaped, ERANGE-growing, fail-closed identity lookup (POSIX)
    'unit/test_printing_parsers.cpp',            # Wave 9 PR9.1b
    'unit/test_printing_local_dispatcher.cpp',   # Wave 9 PR9.1b
    'unit/test_browser_policy_parsers.cpp',         # Wave 10 PR10.2-b: pure policy-row model (every OS) + injected-root Linux JSON walk (POSIX-only bodies)
    'unit/test_browser_policy_local_dispatcher.cpp',  # Wave 10 PR10.2-b: real browser_policy dylib/.so/.dll via LocalDispatcher, unguarded on every OS
    'unit/test_update_source_trust_parsers.cpp',        # Wave 10 PR10.1-d: pure apt/deb822 row parsers, portable
    'unit/test_update_source_trust_linux_parsers.cpp',  # Wave 10 PR10.1-d: injected-root apt walk + rpm-planned tripwire over committed fixture trees (bodies POSIX-only)
    'unit/test_update_source_trust_local_dispatcher.cpp',  # Wave 10 PR10.1-d: real update_source_trust dylib/.so/.dll via LocalDispatcher, unguarded on every OS
    'unit/test_mgmt_posture_parsers.cpp',           # mgmt_posture: pure sssd/ipa/profiles parsers, plane classifier, row formatters; portable
    'unit/test_mgmt_posture_legs.cpp',              # mgmt_posture: OS-free posture_linux/posture_macos decision seams over injected fakes; portable
    'unit/test_mgmt_posture_local_dispatcher.cpp',  # mgmt_posture: real plugin via LocalDispatcher + execute seam, unguarded on every OS
    'unit/test_shares_parsers.cpp',                 # shares: pure exports/smb.conf/BSD exports/sharing JSON parsers + row formatters over labelled fixtures; portable
    'unit/test_shares_legs.cpp',                    # shares: OS-free list_linux/list_windows/list_macos decision seams over injected fakes; portable
    'unit/test_shares_posix_fs.cpp',                # shares: the real POSIX fs binding under a TempDir (symlink/FIFO/cap/dirfd); body #if !defined(_WIN32)
    'unit/test_shares_local_dispatcher.cpp',        # shares: real plugin via LocalDispatcher + execute seam, unguarded on every OS
    'unit/test_virtualization_parsers.cpp',         # virtualization: pure classifier/vendor tables/CPUID fact builder/row formatters over labelled fixtures; portable
    'unit/test_virtualization_local_dispatcher.cpp',  # virtualization: real plugin via LocalDispatcher + execute seam, unguarded on every OS
    'unit/test_imprint_local_dispatcher.cpp',   # imprint: real plugin via LocalDispatcher, configure + containment seam, unguarded on every OS
    'unit/test_san_inventory_local_dispatcher.cpp',   # san_inventory: real plugin via LocalDispatcher + execute seam, unguarded on every OS
    'unit/test_imprint_budget.cpp',                   # imprint: the pure byte-budget decisions (ceilings, admission target, floor, coalescing choice); portable
    'unit/test_imprint_db.cpp',                       # imprint: the store (open path, quarantine, schema, budget, eviction, coalescing, trim) over real temp files
    'unit/test_imprint_exclusions.cpp',               # imprint: the baseline's exclusion rules (operator list, wire spelling, component-boundary match, own store directory); pure, portable
    'unit/test_imprint_volumes.cpp',                  # imprint: the volume plan (POSIX mount table, device-independent key, unsupported volumes, incomplete reads); pure, portable
    'unit/test_imprint_baseline.cpp',                 # imprint: the baseline's mappings (walk gap to coverage, stamp to row, hash answer to verdict) and its slice and batch steps over a fake tree, clock and temp store
    'unit/test_imprint_evidence.cpp',                 # imprint: judge_unchanged, the one unchanged-since-last-seen decision (hash time and walk time); pure, portable
    'unit/test_imprint_verdict.cpp',                  # imprint: reconcile_due and the coverage verdict decisions; pure, portable
    'unit/test_imprint_find.cpp',                     # imprint: imprint.find and imprint.status, the pure core (request, rows, bounds, remainder, reading rule, lookup deadline and queue); portable
    'unit/test_utf8_path.cpp',                        # utf8_path.hpp: the one path <-> UTF-8 text conversion (agent.data_dir, the walk's paths); Windows-only cases are _WIN32-gated
    'unit/test_imprint_fs_posix.cpp',                 # imprint: the POSIX shell over a real temp directory (stamps, pruned mounts, the disk-priority scope); body POSIX-only
    'unit/test_imprint_fs_win.cpp',                   # imprint: the Windows shell over a real temp directory (stamps, links, placeholders, the thread scope); body Windows-only
    'unit/test_virtualization_runtime_parsers.cpp',  # virtualization runtime_posture: pure verb table/endpoint decision/JSON readers/field allow-lists/row formatters over labelled fixtures; portable
    'unit/test_virtualization_runtime_legs.cpp',    # virtualization runtime_posture: OS-free runtime_posture_linux seam over injected fakes (recording transport, fake clock); portable
    'unit/test_virtualization_wsl_parsers.cpp',     # virtualization wsl: Ops-faked Lxss walk + fake hive-access seam (live and offline outcomes) + budget + decide_wsl + row formatters, portable
    'unit/test_remote_access_audit_config_parsers.cpp',  # remote_access_audit: pure sshd_config/Include/service parsers over REAL CAPTURE + labelled fixtures; portable
    'unit/test_remote_access_audit_keys_parsers.cpp',    # remote_access_audit: pure authorized_keys/options/blob decoder/fingerprint over REAL ssh-keygen captures; portable
    'unit/test_remote_access_audit_legs.cpp',            # remote_access_audit: OS-free list_posix decision seam over injected fakes; portable
    'unit/test_remote_access_audit_posix_fs.cpp',        # remote_access_audit: the real POSIX fs binding under a TempDir (symlink/FIFO/cap/dirfd/mountinfo); body #if !defined(_WIN32)
    'unit/test_remote_access_audit_local_dispatcher.cpp',  # remote_access_audit: real plugin via LocalDispatcher + execute seam, unguarded on every OS
    'unit/test_sshd_config_lex.cpp',                     # shared sshd_config lexer + IncludeContext (Linux/macOS/Windows bases); pure, portable
    'unit/test_certificates_protocols_parsers_tls.cpp',               # certificates protocols: row model, value bound, sink stop rule + OS-level TLS parsers over labelled fixtures; pure, portable
    'unit/test_certificates_protocols_parsers_servers.cpp',           # certificates protocols: nginx/Apache/IIS(libxml2)/HTTP.sys/RDP/SQL Server parsers over labelled fixtures; pure, portable
    'unit/test_certificates_protocols_parsers_ssh.cpp',               # certificates protocols: sshd_config/ssh_config parser on the shared lexer (Match/Host scopes, first value wins, references); pure, portable
    'unit/test_certificates_protocols_parsers_ipsec.cpp',             # certificates protocols: swanctl/ipsec.conf/OpenVPN/NetworkManager/wpa_supplicant/WLAN and wired profile XML parsers + the secret non-disclosure checks; pure, portable
    'unit/test_certificates_protocols_legs.cpp',                      # certificates protocols: OS-free source plans + collect_source over fake file/dir/registry/clock boundaries; portable, and one Windows-only case lists a real drive root
    'unit/test_certificates_protocols_action.cpp',                    # certificates protocols action: the binding resolver and the paged driver over fake boundaries, injected clock, sealed cursor; pure, portable
    'unit/test_certificates_protocols_local_dispatcher.cpp',          # certificates protocols: real plugin via LocalDispatcher + execute seam (family=ssh: file sources only), unguarded on every OS
    'unit/test_process_introspect_parsers.cpp',          # process_introspect: pure /proc parsers, hidepid mount-table check, macOS pure core (facet answer table, boot-session prefix, start number, nice, sched row), Windows pure core (facet answers, priority token, CPU list, start-time token, sched row) and row formatters over REAL CAPTURE + labelled fixtures; portable
    'unit/test_process_introspect_legs.cpp',             # process_introspect: errno and Win32 classifiers + OS-free inspect_linux, inspect_macos and inspect_windows decision seams over an in-memory fake /proc, a fake libproc and a fake agent-core snapshot; portable
    'unit/test_process_introspect_local_dispatcher.cpp', # process_introspect: real plugin via LocalDispatcher, unguarded on every OS
    'unit/test_processes_local_dispatcher.cpp',        # processes: real plugin via LocalDispatcher, filters and detail on the test's own pid, unguarded on every OS
    'unit/test_firmware_posture_parsers.cpp',           # Wave 8 PR8.4: pure SMBIOS/DMI/fwupd/IODeviceTree decoders over REAL CAPTURE fixtures
    'unit/test_firmware_posture_local_dispatcher.cpp',  # Wave 8 PR8.4: real firmware_posture plugin via LocalDispatcher, unguarded on every OS
    'unit/test_hardware_local_dispatcher.cpp',  # H.2 scaffold: real hardware dylib/.so/.dll via LocalDispatcher, unguarded on every OS
    'unit/test_platform_security_parsers.cpp',            # Wave 8 PR8.1-a1: pure decoders/classifiers/status over REAL CAPTURE fixtures
    'unit/test_platform_security_win_parsers.cpp',        # Wave 8 PR8.1-a1: pure registry-state mappers + reg-export parser over the-rig REAL CAPTURE fixtures
    'unit/test_platform_security_local_dispatcher.cpp',   # Wave 8 PR8.1-a1: real platform_security dylib/.so/.dll via LocalDispatcher, unguarded on every OS
    'unit/test_browser_inventory_parsers.cpp',          # Wave 10 P2a: pure JSON row parsers, fixture-driven
    'unit/test_browser_inventory_linux_parsers.cpp',    # Wave 10 P2a: Linux leg walk over an injected root
    'unit/test_browser_inventory_local_dispatcher.cpp', # Wave 10 P2a: real plugin via LocalDispatcher, unguarded on every OS
    'unit/test_local_security_policy_parsers.cpp',          # Wave 8 PR8.3: pure PAM/login.defs/auditd/pwpolicy/sudoers/secedit parsers and the Windows scratch-sweep decisions, no process spawn (one real-filesystem case for the POSIX reader)
    'unit/test_local_security_policy_local_dispatcher.cpp', # Wave 8 PR8.3: real plugin via LocalDispatcher, unguarded on every OS
    'unit/test_asset_tags_parsers.cpp',   # #232: pure cap/escape/apply_sync/snapshot helpers (asset_tags_parsers.hpp)
    'unit/test_asset_tags_store.cpp',   # #232: atomic state-file lifecycle (asset_tags_store.hpp), TempDir-based
    'unit/test_asset_tags_actions.cpp',   # #232: real asset_tags dylib/.so/.dll via LocalDispatcher, unguarded on every OS
    'unit/test_wp12_lookup_helpers.cpp', # WP12: injected-lookup/fake-list tests for users_group_lookup.hpp, filesystem_posix_names.hpp, dns_cache_list.hpp
    'unit/test_ioc_domain_cap.cpp', # F66: real ioc plugin, `domains` cap of 100 per command via LocalDispatcher
    'unit/test_tags_concurrency.cpp', # F37: real tags plugin driven from concurrent threads via LocalDispatcher ([tsan])
    'unit/test_tags_plugin.cpp',   # #4728: TU-inclusion seam over tags_plugin.cpp -- save_tags() through the shared atomic write
    'unit/test_asset_tags_sync_lock.cpp', # #232: TU-inclusion seam over asset_tags_plugin.cpp -- sync writes under g_mu (a condition-variable seam, no per-OS body, runs on every OS)
    'unit/test_system_hardening_parsers.cpp',            # Wave 8 PR8.1-b: pure state mappers + errno classifier over REAL CAPTURE fixtures
    'unit/test_system_hardening_win_parsers.cpp',        # Wave 8 PR8.1-b: pure mitigation-registry decoder over the-rig REAL CAPTURE fixtures
    'unit/test_system_hardening_trace_parsers.cpp',      # PR13.2-b: pure trace_sessions allowlist, row grammar and status decision
    'unit/test_system_hardening_local_dispatcher.cpp',   # Wave 8 PR8.1-b: real system_hardening dylib/.so/.dll via LocalDispatcher, unguarded on every OS
    'unit/test_runtimes_parsers.cpp',            # Wave 10 PR10.1-b: pure parsers over REAL CAPTURE fixtures, unguarded on every OS
    'unit/test_component_zip.cpp',               # components: bounded zip reader (wave 1)
    'unit/test_component_java_parsers.cpp',      # components: Java manifest/pom parsers (wave 1)
    'unit/test_component_native_parsers.cpp',    # components: the native adapter over the shared binary_header readers (outcome mapping, universal slice choice), name and version rules, deterministic sweep (SAM-22)
    'unit/test_component_python_parsers.cpp',    # components: Python distribution metadata parsers over real captured METADATA, PKG-INFO and egg-info fixtures (SAM-49)
    'unit/test_component_node_parsers.cpp',      # components: Node package.json reader and node_modules path shape over real captured fixtures (SAM-49)
    'unit/test_component_walk.cpp',              # components: bounded walk policy over an in-memory tree and a fake clock, unguarded on every OS
    'unit/test_component_root.cpp',              # components: the operator root parse and the causes of a refused root, pure, unguarded on every OS
    'unit/test_fs_walk_ordered.cpp',             # walker seam (agents/shared/fs_walk.hpp): sorted depth-first resumable walk_ordered over MemTree and a fake clock, unguarded on every OS
    'unit/test_fs_walk_kept.cpp',                # walker seam (agents/shared/fs_walk_kept.hpp): KeptLeg keeps one walk leg between dispatches, fake clock, unguarded on every OS
    'unit/test_file_search_walk_win_macros.cpp', # file search core: the walker and the driver compile with min and max defined as function-like macros (the #8272 acceptance; the macros are Windows-only)
    'unit/test_network_fstype_mounts.cpp',       # shared mount-table entries + local filesystem allow-list (agents/shared/network_fstype.hpp), portable
    'unit/test_mount_table_read.cpp',            # shared mount-table read: the keep-and-bound rule and the stream readers (agents/shared/mount_table_read.hpp), body POSIX-only
    'unit/test_components_cursor.cpp',           # components: the plan hash and the sealed cc1 walk cursor (component_cursor.hpp), pure, unguarded on every OS
    'unit/test_file_search_cursor.cpp',          # file search core: walk position order + fs1 cursor codec (agents/shared/file_search_{position,cursor}.hpp), portable
    'unit/test_file_search_names.cpp',           # file search core: reversible name encoding, file identity, match row (agents/shared/file_search_names.hpp), portable
    'unit/test_file_search_query.cpp',           # file search core: leaf-name pattern + query hash (agents/shared/file_search_query.hpp), portable
    'unit/test_file_search_regex.cpp',           # file search core: the bounded name regex, compiler and simulation (agents/shared/file_search_regex.hpp), portable
    'unit/test_file_search_coverage.cpp',        # file search core: coverage envelope rows (agents/shared/file_search_coverage.hpp), portable
    'unit/test_file_search_governor.cpp',        # file search core: slice governor with injected clock and sleep (agents/shared/file_search_governor.hpp), portable
    'unit/test_file_search_load.cpp',            # file search core: device load limits, judgement and tracker (agents/shared/file_search_load.hpp), pure
    'unit/test_fs_read.cpp',                     # walker seam: the pure bounded content reader (agents/shared/fs_read.hpp) over a fake chunk function and clock, pure
    'unit/test_file_content_stream.cpp',         # streaming bounded content read and SHA-256 (agents/shared/file_content_stream.hpp) over a fake chunk function and clock, pure
    'unit/test_secret_bytes.cpp',                # agents/shared/secret_bytes.hpp: the wiping owner of secret bytes, observed through the wipe hook, pure
    'unit/test_file_search_resume_contract.cpp', # file search core: walk_ordered + cursor transitions + governor + coverage composed over MemTree (the resume contract), portable
    'unit/test_file_search_volumes.cpp',         # file search plugin: volume plan (agents/shared/file_search_volume_plan.hpp, re-exported by the plugin header), units and refused rows, fsv1 cursor and its transition rule, portable
    'unit/test_file_search_driver.cpp',          # file search plugin: request parsing, in-memory state and the one-slice driver over fakes (MemTree, fake clock, fake runner), portable
    'unit/test_file_search_start.cpp',           # file search plugin: the approval start token, its single-use ledger and the first-step wrapper over a fake slice (agents/plugins/files/src/file_search_start.hpp), portable
    'unit/test_file_search_ntfs_source.cpp',     # file search plugin: one slice over a volume's NTFS file records -- selection of names, resume position, timeouts and budgets, over fake pages, fake names and a fake clock (file_search_ntfs_source.hpp), portable
    'unit/test_file_search_package.cpp',         # file search plugin: the package_files request, path rules and one-call slice over fakes (agents/plugins/files/src/file_search_package.hpp)
    'unit/test_file_search_rows.cpp',            # file search plugin: row arity, budgets, extents model and the user-directory tag (agents/plugins/files/src), portable
    'unit/test_file_search_win_rules.cpp',       # file search plugin: every pure Windows decision -- root normaliser, label, entry classifier, extents decision and mapper, id policy, volume tokens (agents/plugins/files/src/file_search_win_rules.hpp), portable
    'unit/test_file_search_win_shell.cpp',       # file search plugin: the Windows shell over a salted temp tree -- listing, root check, facts and the two ioctls, volume reader, name rule, key, profile roots (body Windows-only)
    'unit/test_file_search_posix_shell.cpp',     # file search plugin: the POSIX shell's own pieces -- extents of real files, the macOS name rule and mount converter, the thread-capability planner (body POSIX-only; the capability syscalls Linux-only and root-only)
    'unit/test_file_search_local_dispatcher.cpp', # file search plugin: real plugin via LocalDispatcher, unguarded on every OS (one real slice over a fixture under the build root on POSIX)
    'unit/test_files_content_swap.cpp',          # files plugin: the hash actions against an ancestor or leaf swapped for a link, a directory, a junction or a FIFO, over the real bounded chunk reader
    'unit/test_component_scan.cpp',              # components: portable scan over an in-memory tree and a fake clock, archives built as bytes; one POSIX-only case through the real leg
    'unit/test_component_native_scan.cpp',       # components: native-library scan over an in-memory tree and a fake clock; one POSIX-only case through the real leg and parsers (SAM-22)
    'unit/test_component_pkg_scan.cpp',          # components: Python and Node scans over an in-memory tree and a fake clock (SAM-49)
    'unit/test_component_sweep.cpp',             # components: the shared walk and the sweep action over an in-memory tree and a fake clock
    'unit/test_component_fs_posix.cpp',          # components: candidate roots, mount-table planning, scan and sweep targets (body POSIX-only)
    'unit/test_fs_walk_posix.cpp',               # walker seam: the shared POSIX leg (agents/shared/fs_walk_posix.hpp) over a real temporary tree (body POSIX-only)
    'unit/test_component_fs_win.cpp',            # SAM-49: components Windows roots, exclusions and targets, live known-folder roots; root planning portable
    'unit/test_fs_walk_win.cpp',                 # walker seam: the shared Windows leg (agents/shared/fs_walk_win.hpp): WTF-8, walk paths, drive class, records and ranged reads portable; the leg over a salted real tree (reparse refusal, read_at, unchanged) and over a real drive root (the root open, its listing and page identity, the fixed-drive gate, a root is no file) Windows-only
    'unit/test_components_local_dispatcher.cpp',  # components: real plugin via LocalDispatcher, unguarded on every OS (scan and native are dispatched on Windows only, as a hidden host-walk entry)
    'unit/test_runtimes_linux_parsers.cpp',      # Wave 10 PR10.1-b: Linux walk over materialized tree manifests (REAL CAPTURE structure plus labelled reconstructions; walk bodies POSIX-only)
    'unit/test_runtimes_local_dispatcher.cpp',   # Wave 10 PR10.1-b: real plugin via LocalDispatcher, unguarded on every OS
    'unit/test_runtimes_python_parsers.cpp',     # runtimes python: pure python layer + macOS framework walk over a materialized fixture tree (walk body POSIX-only)
    'unit/test_runtimes_win_walk.cpp',           # runtimes python: PythonCore dual-view walk, FakeOps + salted scratch key (Windows-only; no-op TU elsewhere)
    'unit/test_runtimes_macos_dotnet_jvm.cpp',   # runtimes macOS dotnet/jvm legs: materialized fixture trees (walk bodies POSIX-only)
    'unit/test_hardware_drivers_inventory.cpp',  # hardware.drivers_inventory: pure builders + dispatcher grammar, every host
    'unit/test_pkg_inventory_parsers.cpp',          # Wave 10 PR10.1-c: pure row formatters/tokens + synthetic in-code macOS walk cases (no committed fixture)
    'unit/test_pkg_inventory_macos_parsers.cpp',    # Wave 10 PR10.1-c: injected-root Homebrew walk over a REAL CAPTURE Cellar tree
    'unit/test_pkg_inventory_linux_parsers.cpp',    # pkg_inventory Linux legs: injected-root Linux snap/flatpak/managers walk over a REAL CAPTURE tree manifest (body POSIX-only)
    'unit/test_pkg_inventory_win_parsers.cpp',      # pkg_inventory Windows legs: nuspec tag scanner, Appx PackageFullName parser, rows and the three legs over a FakeOps seam (REAL CAPTURE names/versions plus labelled synthetic cases; runs on every OS, RealOps cases Windows-only)
    'unit/test_pkg_inventory_local_dispatcher.cpp', # Wave 10 PR10.1-c: real pkg_inventory plugin via LocalDispatcher, unguarded on every OS
    '../agents/plugins/pkg_inventory/src/pkg_inventory_macos.cpp', # Wave 10 PR10.1-c: run_macos (the slot-guarded entry point execute() calls); self-gated to __APPLE__, empty elsewhere
    '../agents/plugins/pkg_inventory/src/pkg_inventory_linux.cpp', # pkg_inventory Linux legs: run_linux (self-gated to __linux__, empty elsewhere)
    'unit/test_middleware_parsers.cpp',   # SAM.2: product table, pure kv/file-name parsers and the generic runner over a FakeFs, unguarded on every OS
    'unit/test_middleware_linux_parsers.cpp',       # SAM.2: Linux leg over a materialized tree manifest (REAL registered-install capture plus labelled inline cases; body POSIX-only)
    'unit/test_middleware_win_parsers.cpp',         # SAM-47: Windows registry leg over FakeOps (dual-view merge, caps, tokens), unguarded on every OS
    'unit/test_middleware_local_dispatcher.cpp',    # SAM.2: real middleware plugin via LocalDispatcher and the table-generated descriptors, unguarded on every OS
    '../agents/plugins/middleware/src/middleware_linux.cpp', # SAM.2: run_linux (self-gated to __linux__, empty elsewhere)
    '../agents/plugins/components/src/component_fs_posix.cpp',  # SAM-16: the plugin's POSIX roots, planning and targets, over the shared leg in agents/shared (self-gated to non-Windows, empty on Windows)
    '../agents/plugins/components/src/component_fs_win.cpp',  # SAM-49: the plugin's Windows roots and targets, over the shared leg in agents/shared (self-gated to _WIN32, empty elsewhere)
    '../agents/plugins/files/src/file_search_shell.cpp',          # file search plugin: the OS-neutral shell (slot, stop flag, search state, cursor key, worker runner, live slice)
    '../agents/plugins/files/src/file_search_posix.cpp',          # file search plugin: the POSIX shell (self-gated to non-Windows, empty on Windows)
    '../agents/plugins/files/src/file_search_win.cpp',            # file search plugin: the Windows shell (self-gated to Windows, empty elsewhere)
    '../agents/plugins/files/src/file_search_extents_linux.cpp',  # file search plugin: FIEMAP shell (self-gated to __linux__, empty elsewhere)
    '../agents/plugins/files/src/file_search_extents_macos.cpp',  # file search plugin: F_LOG2PHYS_EXT shell (self-gated to __APPLE__, empty elsewhere)
    '../agents/plugins/imprint/src/imprint_db.cpp',                      # imprint plugin: the store (self-contained; the plugin's own TUs are not linked here)
    '../agents/plugins/imprint/src/imprint_baseline.cpp',                # imprint plugin: the baseline's slice and batch steps over an injected boundary
    '../agents/plugins/imprint/src/imprint_fs_posix.cpp',                # imprint plugin: the POSIX shell (self-gated to non-Windows, empty on Windows)
    '../agents/plugins/imprint/src/imprint_fs_win.cpp',                  # imprint plugin: the Windows shell (self-gated to Windows, empty elsewhere)
    '../agents/plugins/imprint/src/imprint_maintenance.cpp',             # imprint plugin: the worker thread and the tick (joined in its destructor)
  ),
  include_directories: [
    include_directories('../agents/plugins/vuln_scan/src'),  # cve_rules.hpp, config_checks.hpp
    include_directories('../agents/plugins/ioc/src'),  # ioc_examined.hpp (pure mapper)
    include_directories('../agents/plugins/netprobe/src'),   # netprobe_stats.hpp (pure helpers)
    include_directories('../agents/plugins/antivirus/src'),  # antivirus_parsers.hpp (pure helpers)
    include_directories('../agents/plugins/firewall/src'),   # firewall_parsers.hpp (pure helpers)
    include_directories('../agents/plugins/ioc/src'),        # ioc_parsers.hpp (pure helpers)
    include_directories('../agents/plugins/installed_apps/src'),  # installed_apps_registry_utf8.hpp (#1662 test)
    include_directories('../agents/plugins/disk_actions/src'), # disk_actions_legs.hpp (pure formatters)
    include_directories('../agents/plugins/printing/src'),  # printing_ipp.hpp / printing_parsers.hpp (pure helpers)
    include_directories('../agents/plugins/browser_policy/src'),  # browser_policy_*.hpp (Wave 10 PR10.2-b)
    include_directories('../agents/plugins/runtimes/src'),  # runtimes_*parsers.hpp / runtimes_legs.hpp (Wave 10 PR10.1-b pure helpers)
    include_directories('../agents/plugins/components/src'),  # component_walk.hpp / component_*.hpp (pure helpers)
    include_directories('../agents/plugins/files/src'),  # file_search_*.hpp and filesystem_*.hpp (pure helpers)
    include_directories('../agents/plugins/browser_inventory/src'),  # browser_inventory_*_parsers.hpp (pure helpers)
    include_directories('../agents/plugins/local_security_policy/src'),  # Wave 8 PR8.3
    include_directories('../agents/plugins/power_health/src'),  # power_health_parsers.hpp (pure helpers)
    include_directories('../agents/plugins/windows_optional_features/src'),  # windows_optional_features_plugin.cpp (Wave 9 PR9.2b)
    include_directories('../agents/plugins/peripherals/src'),  # peripherals_*_parsers.hpp (pure helpers)
    include_directories('../agents/plugins/update_source_trust/src'),  # update_source_trust_*.hpp (Wave 10 PR10.1-d)
    include_directories('../agents/plugins/mgmt_posture/src'),  # mgmt_posture_parsers.hpp / _legs.hpp
    include_directories('../agents/plugins/shares/src'),  # shares_parsers.hpp / _legs.hpp / _posix_fs.hpp
    include_directories('../agents/plugins/virtualization/src'),  # virtualization_parsers.hpp / _legs.hpp
    include_directories('../agents/plugins/san_inventory/src'),  # san_inventory_legs.hpp
    include_directories('../agents/plugins/imprint/src'),  # imprint_budget.hpp / imprint_db.hpp / imprint_maintenance.hpp
    include_directories('../agents/plugins/registry/src'),  # registry_parsers.hpp / registry_core.hpp (pure layer)
    include_directories('../agents/plugins/remote_access_audit/src'),  # remote_access_audit_*_parsers.hpp / _legs.hpp / _posix_fs.hpp
    include_directories('../agents/plugins/process_introspect/src'),  # process_introspect_parsers.hpp / _legs.hpp
    include_directories('../agents/plugins/firmware_posture/src'),  # firmware_posture_parsers.hpp (pure helpers)
    include_directories('../agents/plugins/platform_security/src'),  # platform_security_*parsers.hpp / _legs.hpp (pure helpers), Wave 8 PR8.1-a1
    include_directories('../agents/plugins/system_hardening/src'),  # system_hardening_*parsers.hpp (pure helpers), Wave 8 PR8.1-b
    include_directories('../agents/plugins/pkg_inventory/src'),  # Wave 10 PR10.1-c: pkg_inventory_*_parsers.hpp (pure helpers)
    include_directories('../agents/plugins/middleware/src'),  # middleware_parsers.hpp / middleware_runner.hpp (SAM.2 pure helpers)
    include_directories('../agents/plugins/autoruns/src'),  # Wave 7 PR7.1
    include_directories('../agents/plugins/app_usage/src'),  # Wave 7b PR7b.3: app_usage_parsers.hpp
    include_directories('../agents/plugins/execution_artifacts/src'),  # Wave 7b PR7b.1
    include_directories('../agents/plugins/privacy_permissions/src'),  # Wave 8 PR8.5
    include_directories('../agents/plugins/license_scan/src'),    # licensing_parsers.hpp / licensing_record.hpp (pure, SLE PR1)
    include_directories('../agents/plugins/wifi/src'),            # wifi_corewlan.hpp (pure connected-record formatter)
    include_directories('../agents/plugins/interaction/src'),     # interaction_parsers.hpp (pure helpers)
    include_directories('../agents/core/src'),               # dex_event.hpp (proto-aware mapping)
    include_directories('../agents/shared'),         # win_str.hpp (#1681, _WIN32-gated); also macos_console_user.hpp (test_certificates_macos.cpp)
    include_directories('../agents/plugins/hardware/src'),  # hardware_disks_macos.hpp (pure parser, PR1.8)
    include_directories('../agents/plugins/services/src'),      # services_macos_launchd.hpp (P8 test)
    include_directories('../agents/plugins/msi_packages/src'),  # msi_packages_macos.hpp (P8 test)
    include_directories('../agents/plugins/bitlocker/src'),     # bitlocker_macos_apfs.hpp (P8 test); Wave 3: bitlocker_windows_wmi.hpp, bitlocker_linux_parsers.hpp
    include_directories('../agents/plugins/http_client/src'),   # http_client_download.hpp (pure completeness/finalize rules)
    include_directories('../agents/plugins/event_logs/src'),    # event_logs_macos.hpp (BR-08)
    include_directories('../agents/plugins/certificates/src'),  # certificates_macos_parsers.hpp (Gate-7 FIX A: pure helpers shared with the plugin)
    include_directories('../agents/plugins/users/src'),         # users_macos_last.hpp (qe-M1 pure parser)
    include_directories('../agents/plugins/content_dist/src'),  # content_dist_upload_parsers.hpp (PR1.6b pure helpers)
    include_directories('../agents/plugins/http_client/src'),   # http_client_get_output.hpp (WP14-A pure get Content-Encoding refusal)
    include_directories('../agents/plugins/script_exec/src'),   # script_exec_parsers.hpp (Wave 5 PR5.1 pure helpers)
    include_directories('../agents/plugins/network_actions/src'), # network_actions_parsers.hpp (Wave 2 WP-D)
    include_directories('../agents/plugins/wol/src'),             # wol_check_plan.hpp (Wave 2 WP-E)
    include_directories('../agents/plugins/discovery/src'),      # discovery_parsers.hpp (Wave 2 WP-C pure parser)
    include_directories('../agents/plugins/network_config/src'), # network_config_parsers.hpp (PKG-NC pure parser)
    include_directories('../agents/plugins/wmi/src'),            # wmi_rows.hpp (WP11 pure row formatters)
    include_directories('../agents/plugins/procfetch/src'),      # procfetch_row.hpp (WP11 pure row formatter)
    include_directories('../agents/plugins/processes/src'),      # processes_rows.hpp (WP11 pure query-row formatter)
    include_directories('../agents/plugins/os_info/src'),        # os_info_macos.hpp (Wave 3 PR3.1 pure plist parser)
    include_directories('../agents/plugins/device_identity/src'), # device_identity_macos.hpp (Wave 3 PR3.2 pure parser)
    include_directories('../agents/plugins/netstat/src'),        # netstat_parsers.hpp (gate-2 remediation pure parser)
    include_directories('../agents/plugins/windows_updates/src'), # windows_updates_parsers.hpp (Wave 3 pure parser)
    include_directories('../agents/plugins/sccm/src'),           # sccm_parsers.hpp (Wave 3 PR33d pure parser)
    include_directories('../agents/plugins/software_actions/src'), # software_actions_parsers.hpp (Wave 4 PR4.3b pure parser)
    include_directories('../agents/plugins/filesystem_posture/src'), # filesystem_posture_parsers.hpp / _legs.hpp (Wave 6 PR6.1-b pure headers)
    include_directories('../agents/plugins/asset_tags/src'),     # asset_tags_parsers.hpp / asset_tags_store.hpp (#232)
    include_directories('../agents/plugins/tags/src'),           # tags_plugin.cpp (TU-inclusion, #4728)
  ],
  # agent_platform_args carries -DYUZU_HAVE_LIBSYSTEMD (Linux + libsystemd found)
  # so Linux real-mechanism Service spark tests can compile-gate on it, exactly
  # as agents/core/meson.build gates guard_systemd.cpp/spark_service.cpp.
  # agent_test_native_args carries darwin's -DYUZU_HAVE_SECURITY_FRAMEWORK
  # (Wave 4 PR4.3a) so test_installed_apps_macos_enrich.cpp compiles the real
  # SecStaticCode path instead of the header's no-op.
  # YUZU_AGENT_SRC_DIR (#2233 item 1 / #3831 source-tripwire tests): mirrors
  # YUZU_SERVER_SRC_DIR below - mechanically scans the real agents/core/src tree at
  # test run time rather than hand-copying a snippet that would go stale exactly like
  # the ordering property it proves. Same backslash-normalisation requirement as that
  # define: on Windows meson.project_source_root() is a native path, and unescaped
  # backslashes either fail to compile or silently mangle the path (see that define's
  # own comment for the full reasoning).
  cpp_args: test_partial_init_args + agent_platform_args + agent_test_native_args +
            netprobe_test_args + example_test_args +
            # This image is never unloaded, and its tests instantiate the bounded
            # single-flight driver over their own slots.
            ['-DYUZU_BOUNDED_DRIVER_TEST_IMAGE',
             '-DYUZU_AGENT_SRC_DIR="' +
             (meson.project_source_root() / 'agents' / 'core' / 'src').replace('\\', '/') +
             '"',
             # Wave 7 PR7.1: committed fixture root; autoruns' REAL CAPTURE tests
             # REQUIRE(exists), never skip. Wave 9 PR9.2a: test_windows_optional_features_parsers.cpp
             # reads the-rig REAL CAPTURE fixtures via this same define. Wave 9 PR9.1a:
             # test_peripherals_{macos,linux}_parsers.cpp read the-rig/this-Mac REAL
             # CAPTURE fixtures via this same define. Wave 9 PR9.1a2:
             # test_peripherals_win_parsers.cpp reads the-rig REAL CAPTURE fixtures too.
             # Wave 8 PR8.4: test_firmware_posture_parsers.cpp reads REAL CAPTURE fixtures via
             # this same define.
             # Wave 8 PR8.1-a1: test_platform_security_{parsers,win_parsers}.cpp read
             # Wave 8 PR8.1-b: test_system_hardening_{parsers,win_parsers}.cpp read
             # Docker/this-Mac/the-rig REAL CAPTURE fixtures via this same define.
             # Wave 10 PR10.1-c: test_pkg_inventory_macos_parsers.cpp reads the this-Mac REAL
             # CAPTURE tree manifest via this same define.
             '-DYUZU_TEST_FIXTURE_DIR="' +
             (meson.project_source_root() / 'tests' / 'unit' / 'fixtures').replace('\\', '/') +
             '"',
             # test_inventory_sync.cpp reads the plugins' REAL CAPTURE samples
             # (agents/plugins/*/docs/samples/*.txt) at run time via this define.
             '-DYUZU_PLUGIN_SRC_DIR="' +
             (meson.project_source_root() / 'agents' / 'plugins').replace('\\', '/') +
             '"'] +
            # /bigobj: test_spark_mechanism.cpp (about 33k lines since #7877 R3; it was 15k when this flag
            # was added) and test_guardian_spark_runtime.cpp
            # hit MSVC's hard C1128 limit (65,279 sections per object) in the nightly
            # windows-asan build. Same cliff, same fix as the yuzu_server_tests target
            # below. Free on every other compiler.
            (cxx.get_id() == 'msvc' ? ['/bigobj'] : []),
  # catch2_nomain_dep (#1648 diagnostic): yuzu_agent_tests supplies its own main()
  # via unit/test_runner_main.cpp, so it links Catch2 without Catch2Main.
  # spdlog_dep (brings fmt): test_thread_pool.cpp instantiates spdlog logging in
  # thread_pool.hpp directly in the test TU, so it needs fmt symbols linked here.
  # sqlite3_dep: test_kv_store.cpp opens a SECOND raw connection to the same file to
  # provoke a genuine SQLite failure (dropping the table so prepare fails), which is the
  # only way to exercise KvStore's fallible-read branches end to end rather than through
  # an injected stand-in. Already a transitive dep of yuzu_agent_core; naming it here is
  # what puts sqlite3.h on the test TU's include path (same shape as echo_test_deps).
  # libxml2_dep: test_autoruns_parsers.cpp #includes autoruns_parsers.hpp,
  # which parses Task Scheduler XML via real libxml2 unconditionally on
  # every platform -- this test TU needs it on its include/link path too.
  dependencies: [yuzu_agent_core_dep, yuzu_sdk_dep, agent_test_proto_dep, nlohmann_dep, catch2_nomain_dep, agent_test_openssl_dep, spdlog_dep, sqlite3_dep, libxml2_dep, components_zlib_dep] + agent_test_native_deps,
  # Ensure the fixture plugins are built before the test runs so the lookups
  # inside test_plugin_loader.cpp / test_capability_descriptor.cpp find them
  # under MESON_BUILD_ROOT/tests/.
  # users_plugin_lib (agents/plugins/users/meson.build): test_users_posix_actions.cpp
  # loads the real users plugin by path -- without this, the plugin build isn't
  # ordered ahead of the test binary, and a not-yet-built plugin makes those
  # cases WARN-and-skip instead of failing (code-review re-verification finding).
  # os_info_plugin_lib / processes_plugin_lib / network_diag_plugin_lib / ioc_plugin_lib:
  # same reasoning, for test_wave3_pr31_macos_actions.cpp (Wave 3 PR3.1 remediation).
  # hardware_plugin_lib / device_identity_plugin_lib (agents/plugins/{hardware,device_identity}/meson.build):
  # test_hardware_device_identity_posix_actions.cpp loads both real plugins by
  # path for the identical reason (Wave 3 PR3.2 gate-1 remediation).
  # netstat_plugin_lib (agents/plugins/netstat/meson.build): test_netstat_attribution.cpp
  # loads the real netstat plugin by path for the identical reason (gate-1 remediation,
  # #3403/#3404 netstat.attribution + hardware WMI bounded-migration test-coverage gap).
  # windows_updates_plugin_lib / sccm_plugin_lib: same reasoning for
  # test_windows_updates_{posix,win}_actions.cpp / test_sccm_win_actions.cpp
  # (Wave 3 PR33d code-review remediation).
  # wifi_plugin_lib (agents/plugins/wifi/meson.build): test_wifi_local_dispatcher.cpp
  # loads the real wifi plugin by path for the same reason (PKG-WIFI).
  # event_logs_plugin_lib: same reasoning for test_event_logs_{posix,win}_actions.cpp
  # (Wave 4 PR4.2 native-acquisition migration remediation).
  # installed_apps_plugin_lib / msi_packages_plugin_lib
  # (agents/plugins/{installed_apps,msi_packages}/meson.build):
  # test_installed_apps_actions.cpp / test_msi_packages_actions.cpp load both
  # real plugins by path for the identical reason (Wave 4 PR4.3a remediation).
  # network_config_plugin_lib (agents/plugins/network_config/meson.build):
  # test_network_config_local_dispatcher.cpp loads the real network_config
  # plugin by path for the identical reason (PKG-NC).
  # content_dist_plugin_lib / script_exec_plugin_lib: same reasoning, for
  # test_content_dist_actions.cpp / test_script_exec_actions.cpp.
  # agent_actions_plugin_lib (agents/plugins/agent_actions/meson.build):
  # test_log_handoff_multi_image.cpp's MI-3 loads the real agent_actions plugin by path
  # for the identical reason (#4666 PR-2 W3a macOS multi-image fixture).
  # echo_argv_fixture: test_content_dist_exec_seam.cpp's real B6 exec-verify
  # test stages and execs this fixture binary by path -- without it in
  # link_depends, a fresh build could leave the test executable built before
  # the fixture exists (build-ci B3's lesson: a fixture with no consumer in
  # the meson graph can silently stop building unnoticed).
  # One identifier per line, alphabetized: this array has been repeatedly
  # corrupted (a stray extra closing bracket followed by more list items,
  # breaking meson configure on every platform) by the automated dev-merge-
  # into-open-PR-branches bot's line-based 3-way merge -- two different PRs
  # each appending one plugin identifier to the same shared wrapped line look
  # like non-conflicting inserts to a line-based merge, but the combined
  # result is invalid. One-per-line makes two independent appends land as
  # two independent inserted lines, which merges cleanly. Do not repack this
  # onto fewer lines -- see the identical, already-safe shape in
  # scripts/ci/check-plugin-spawn-lexical.sh's GRANDFATHERED set.
  link_depends: [
                abi3_fixture_plugin,
                abi4_declared_fixture_plugin,
                abi4_frozen_fixture_plugin,
                agent_actions_plugin_lib,  # #4666 PR-2 W3a: MI-3 loads the real agent_actions plugin by path
                certificates_plugin_lib,
                content_dist_plugin_lib,
                discovery_plugin_lib,  # #8277: test_outbound_sinks_dispatch.cpp loads the real plugin by path
                netprobe_test_dep,  # #8277: test_netprobe_destination.cpp (skips when not built)
                network_actions_plugin_lib,  # #8277: test_outbound_sinks_dispatch.cpp
                wol_plugin_lib,  # #8277: test_outbound_sinks_dispatch.cpp
                disk_actions_plugin_lib,
                device_identity_plugin_lib,
                disk_space_plugin_lib,  # WP10: test_local_path_policy.cpp loads the real disk_space plugin by path
                echo_argv_fixture,
                event_logs_plugin_lib,
                filesystem_posture_plugin_lib,
                hardware_plugin_lib,
                http_client_plugin_lib,  # WP10: test_local_path_policy.cpp loads the real http_client plugin by path
                installed_apps_plugin_lib,
                invalid_name_fixture_plugin,
                ioc_plugin_lib,
                license_scan_plugin_lib,
                msi_packages_plugin_lib,
                netstat_plugin_lib,
                network_config_plugin_lib,
                network_diag_plugin_lib,
                os_info_plugin_lib,
                processes_plugin_lib,
                procfetch_test_dep,  # WP10: test_local_path_policy.cpp loads the real procfetch plugin by path
                reserved_name_fixture_plugin,
                retired_name_fixture_plugin,
                sccm_plugin_lib,
                script_exec_plugin_lib,
                session_fixture_plugin,
                session_invalid_fixture_plugin,
                software_actions_plugin_lib,
                unlisted_fixture_plugin,
                users_plugin_lib,
                wifi_plugin_lib,
                power_health_plugin_lib,
                autoruns_plugin_lib,  # Wave 7 PR7.1
                app_usage_plugin_lib,  # Wave 7b PR7b.3
                agent_logging_plugin_lib,  # test_agent_logging_local_dispatcher.cpp loads the real plugin by path
                example_test_dep,  # ADR-3011: test_command_secrets.cpp loads the real reference plugin by path
                echo_plugin_lib,  # #1567/#1846 real-plugin test
                execution_artifacts_plugin_lib,  # Wave 7b PR7b.1
                privacy_permissions_plugin_lib,  # Wave 8 PR8.5
                windows_optional_features_plugin_lib,  # Wave 9 PR9.2b
                app_control_plugin_lib,  # Wave 8 PR8.6
                platform_security_plugin_lib,  # Wave 8 PR8.1-a1
                peripherals_plugin_lib,  # Wave 9 PR9.1a
                windows_updates_plugin_lib,
                printing_plugin_lib,  # Wave 9 PR9.1b
                browser_policy_plugin_lib,  # Wave 10 PR10.2-b
                update_source_trust_plugin_lib,  # Wave 10 PR10.1-d
                mgmt_posture_plugin_lib,  # management-plane posture
                shares_plugin_lib,  # shares
                virtualization_plugin_lib,  # virtualization
                san_inventory_plugin_lib,  # san_inventory
                imprint_plugin_lib,  # test_imprint_local_dispatcher.cpp loads the real plugin by path
                registry_plugin_lib,  # test_registry_write_local_dispatcher.cpp loads the real plugin by path
                remote_access_audit_plugin_lib,  # remote_access_audit
                process_introspect_plugin_lib,  # process_introspect
                firmware_posture_plugin_lib,  # Wave 8 PR8.4
                browser_inventory_plugin_lib,  # Wave 10 P2a
                local_security_policy_plugin_lib,  # Wave 8 PR8.3
                tags_plugin_lib,  # F37: test_tags_concurrency.cpp loads the real plugin by path
                asset_tags_plugin_lib,  # #232: test_asset_tags_actions.cpp loads the real plugin by path
                system_hardening_plugin_lib,  # Wave 8 PR8.1-b
                runtimes_plugin_lib,  # Wave 10 PR10.1-b
                pkg_inventory_plugin_lib,  # Wave 10 PR10.1-c
                middleware_plugin_lib,  # SAM.2: test_middleware_local_dispatcher.cpp loads the real plugin by path
                components_plugin_lib,  # SAM-16: test_components_local_dispatcher.cpp loads the real plugin by path
                files_plugin_lib,  # the files and file_search dispatcher tests load the real plugin by path
                ],
)
# TWO agent tests are [tsan-heavy]: the #3848 concurrency soak against a BLOCKING Spark
# backend/send callback ("...TSan checkpoint, #3848)"; the only one as of #4153, down from
# three), and the #5766 S1 race of stop() against the drain worker's orphan probe with traffic
# on both lanes (test_guardian_outbox_drain_worker.cpp; a race test with no mutant, and a plain
# build has no instrumentation to find a race with, so it gains nothing from it there). The rest
# of this paragraph is about #3848.
# It is SQLite-free (FakeBackend + BlockingGate, no KvStore anywhere in it) but genuinely
# contention-dominated in the same way its two former siblings were - a real 60ms backend
# deadline, 30s watchdogs, a releaser pulsing sleep_for(1ms) - ~4-15s under TSan, and the
# reason it stays out of the plain/coverage suite: a PLAIN build has no instrumentation to
# find a race with, so the cost buys no signal there, and its concurrent code paths are
# line-covered by the sequential prune/page/gauge tests plus the cheap [tsan] cases below.
# It keeps its OWN test() with its own budget (below) so a stall here cannot time out the
# fast shards' other cases.
#
# The other two used to live here too - "concurrent pagers + a drainer" and QE-1 "concurrent
# persist + page + prune + drain" - and were genuinely SQLite-bound: four to five threads
# spinning UNTHROTTLED `while(!stop)` loops against a real on-disk KvStore (WAL, a 5s busy
# timeout), with termination depending on the MAIN thread winning lock races against those
# spinning workers. That starved under contention - it ballooned under Big Tam filesystem
# contention (four CI jobs sharing one host's /tmp), where one stalled ~8 minutes and timed
# out the whole agent suite (#2345), and the same mechanism recurred on Wee Tam/Windows under
# ASan (#4018, one run took 1010s, the other never finished in 1200s). #4153 redesigned both
# off SQLite entirely (an in-memory FakeJournalStore, IJournalStore seam) and off the
# stop-flag race (fixed per-thread iteration counts; a portable jthread-alike with fixed
# producer loops, latches, and bounded/stop-token-aware polling waits for the drainer and
# persister, replacing a spin) - termination now depends on fixed iteration counts and
# 30s-bounded main-thread waits, never on the main thread winning a lock race, so they
# moved to [tsan] (below with the other cheap cases) and run in EVERY build, not only
# sanitizer ones.
# #2373 (the split that first isolated [tsan-heavy] into its own budgeted entry, keeping a
# stall here from timing out the fast suite) is superseded for those two tests by #4153's
# redesign above; it remains the reason the #3848 survivor still gets its own entry. A
# wall-clock cap inside these tests was tried and backed out before either fix (a busy main
# thread starving the workers it waited on) - #4153's fixed iteration counts are a different
# shape, not a revival of that approach.
# ── #2270 allocation-budget probe (separate binary, deliberately) ────────────
# test_spark_alloc_budget.cpp REPLACES the global operator new/delete to count
# allocations, which is process-wide and cannot be scoped to one test. Two
# reasons it is not a source of yuzu_agent_tests:
#   * a sanitizer owns the allocator, so the replacement must be ABSENT from
#     those binaries, not merely disabled inside them;
#   * a global allocator replacement has no business in the agent test
#     binary that gates every push.
# Executable-side interposition for libyuzu_agent_core.so is an ELF/libstdc++
# property (measured on Linux, and it does hold) — not a portable contract, so
# the target is Linux-only and the cross-platform pin stays with the fault seams
# in test_spark_mechanism.cpp. See the file header.
if host_machine.system() == 'linux' and get_option('b_sanitize') == 'none'
  spark_alloc_budget_exe = executable(
    'yuzu_spark_alloc_budget_tests',
    files('unit/test_spark_alloc_budget.cpp'),
    include_directories: [include_directories('../agents/core/src')],
    cpp_args: test_partial_init_args + agent_platform_args,
    dependencies: [yuzu_agent_core_dep, yuzu_sdk_dep, agent_test_proto_dep, catch2_dep,
                   spdlog_dep],
  )
  test(
    'spark allocation budget',
    spark_alloc_budget_exe,
    # BR4-005 sibling (this executable is Linux-only, so the macOS branch
    # review never reached it): a plugin-scoped `--test-args '[tag]'` against
    # the agent suite appends that filter here too, where it never matches —
    # see the cert_store_fallback_test_exe comment below for the full
    # rationale.
    args: ['--allow-running-no-tests', '--durations=yes'],
    suite: 'agent',
    timeout: 60,
  )
endif

# ── #10874 disarm dispatch under allocation failure (separate binary, deliberately) ──
# test_guardian_spark_disarm_alloc.cpp replaces the global operator new to inject
# std::bad_alloc (see its header): same Linux, unsanitised condition as the probe above.
if host_machine.system() == 'linux' and get_option('b_sanitize') == 'none'
  guardian_disarm_alloc_exe = executable(
    'yuzu_guardian_disarm_alloc_tests',
    files('unit/test_guardian_spark_disarm_alloc.cpp'),
    include_directories: [include_directories('../agents/core/src')],
    cpp_args: test_partial_init_args + agent_platform_args,
    dependencies: [yuzu_agent_core_dep, yuzu_sdk_dep, agent_test_proto_dep, catch2_dep,
                   spdlog_dep],
  )
  test(
    'guardian disarm allocation failure',
    guardian_disarm_alloc_exe,
    args: ['--allow-running-no-tests', '--durations=yes'],
    suite: 'agent',
    timeout: 300,
  )
endif

# ── WP01 re-registration audit budget under allocation failure (separate binary, deliberately) ──
# test_reregistration_audit_budget_alloc.cpp replaces the global operator new to inject
# std::bad_alloc at every allocation point (see its header): absent under sanitizers and on Windows.
if host_machine.system() != 'windows' and get_option('b_sanitize') == 'none'
  reregistration_budget_alloc_exe = executable(
    'yuzu_reregistration_budget_alloc_tests',
    files('unit/server/test_reregistration_audit_budget_alloc.cpp'),
    include_directories: [include_directories('../server/core/src')],
    dependencies: [catch2_dep],
  )
  test(
    'reregistration audit budget allocation failure',
    reregistration_budget_alloc_exe,
    args: ['--allow-running-no-tests', '--durations=yes'],
    suite: 'server',
    timeout: 300,
  )
endif

# ── H.1 SMBIOS walker allocation budget (separate binary, deliberately) ──────
# test_smbios_alloc_budget.cpp replaces the global operator new/delete (see its header), so it is
# a separate binary: absent under sanitizers and on Windows.
if host_machine.system() != 'windows' and get_option('b_sanitize') == 'none'
  smbios_alloc_budget_exe = executable(
    'yuzu_smbios_alloc_budget_tests',
    files('unit/test_smbios_alloc_budget.cpp'),
    include_directories: [include_directories('../agents/shared')],
    dependencies: [catch2_dep],
  )
  test(
    'smbios allocation budget',
    smbios_alloc_budget_exe,
    args: ['--allow-running-no-tests', '--durations=yes'],
    suite: 'agent',
    timeout: 30,
  )
endif

# ── Plugin ABI containment under allocation failure (separate binary, deliberately) ──
# test_plugin_abi_oom_containment.cpp replaces the global operator new/delete and defines the
# yuzu_ctx_* host entry points itself (the real ones allocate), so it is not a source of
# yuzu_agent_tests and must be ABSENT from sanitizer builds (they own the allocator). Not
# built on Windows: plugin.h declares YUZU_EXPORT as dllimport there unless
# YUZU_AGENT_CORE_BUILDING, so a test exe cannot define yuzu_ctx_* without posing as agent
# core. Unlike the spark probe it is not Linux-only (header-inline seams, no .so
# interposition), so macOS runs it too. Same --allow-running-no-tests rationale as above.
if host_machine.system() != 'windows' and get_option('b_sanitize') == 'none'
  plugin_abi_oom_exe = executable(
    'yuzu_plugin_abi_oom_containment_tests',
    files('unit/test_plugin_abi_oom_containment.cpp'),
    include_directories: [include_directories('../agents/plugins/browser_policy/src'),
                          include_directories('../agents/plugins/mgmt_posture/src'),
                          include_directories('../agents/plugins/shares/src'),
                          include_directories('../agents/plugins/virtualization/src'),
                          include_directories('../agents/plugins/san_inventory/src'),
                          include_directories('../agents/plugins/imprint/src'),  # imprint_maintenance.hpp: execute_contained (header-only use)
                          include_directories('../agents/plugins/remote_access_audit/src'),
                          include_directories('../agents/plugins/process_introspect/src'),
                          include_directories('../agents/plugins/files/src'),
                          include_directories('../agents/plugins/update_source_trust/src'),
                          include_directories('../agents/core/include'),  # yuzu/agent/runner_status.hpp, subprocess_runner.hpp (mgmt_posture_legs.hpp; header-only use)
                          include_directories('../agents/shared')],
    cpp_args: test_partial_init_args,
    dependencies: [yuzu_sdk_dep, nlohmann_dep, sqlite3_dep, catch2_dep],  # sqlite3_dep: imprint_db.hpp, reached through imprint_maintenance.hpp
  )
  test(
    'plugin ABI containment under allocation failure',
    plugin_abi_oom_exe,
    args: ['--allow-running-no-tests', '--durations=yes'],
    suite: 'agent',
    timeout: 30,
  )
endif

# ── Agent unit tests: 6 tag-partitioned shards (#5073, #8852, #7877) ────────────────
# The single 'agent unit tests' entry (one Catch2 process, serial) was the
# Windows suite's longest and had no headroom left: 2026-10-01 case-level sum
# on real MSVC hardware (DGRHP, `-d yes`; 4134 cases in that timing record, while the
# later partition proof on the same rig counted 4141 in the reference set below; the
# 7-case gap is not explained here and was not re-run) was ~221s against its
# 240s budget, and CI had timed the entry out on Windows: 12 of the 59 agent-suite
# failures per the #5073 CI forensics over runs 2026-09-28..2026-10-01 (that per-job
# table is kept outside the repo, so this figure cannot be re-derived from the tree);
# the other 47 were ordinary test failures, which sharding does not touch. It is now
# six entries over the SAME binary (three from #5073, shard D from #8852, shard E from #7877 F2,
# shard F from #7877 R3 A-9), one positional tag spec each, so they run as concurrent OS processes.
#
# PARTITION RULE (shard order matters): a case runs in the LOWEST-numbered
# shard that holds any one of its tags, EXCEPT the dedicated shards D (#8852), E
# (#7877 F2) and F (#7877 R3 A-9), which are carved FIRST, in the order E, F, D: a case
# holding an E tag runs in E whatever other tags it has, a case holding an F tag and no E
# tag runs in F whatever other tags it has, and a case holding a D tag and no E or F tag
# runs in D whatever other tags it has.
# Shard A is the OR of its tags, each AND NOT every tag shards D, E and F hold; shard B is
# the OR of its tags, each AND NOT every tag shards A, D, E and F hold; shard C is the
# AND-NOT complement of every carved tag (A, B, D, E and F), so a NEW test, or a new tag,
# lands in shard C automatically and can never be silently dropped (it can only
# drift the balance). Shard D is the OR of its tags, each AND NOT every tag shards E and F
# hold; shard F is the OR of its tags, each AND NOT every tag shard E holds; shard E is the
# OR of its tags alone.
# In Catch2 a ',' inside ONE spec is OR, adjacent `[a][b]` is AND,
# `~` negates, and a second positional spec is ANDed (never ORed) but, measured,
# only onto the LAST comma-separated OR term: that is why each shard is exactly ONE
# positional spec, and why a `--test-args '[tag]'` appended by `meson test` does NOT
# AND against a whole comma-bearing shard (A and B); see --allow-running-no-tests
# below for the measured effect.
#
# SUFFIX: every INCLUSION term carries `~[.]~[tsan-heavy]~[flaky-4086]`
# (agent_shard_suffix), and the complement shard and the partition checker's
# reference spec carry the same `~[.]` explicitly. An exclusion-only spec drops
# hidden `[.]` cases by Catch2's own rule (Linux-verified), but an inclusion term does NOT, so
# without the suffix a carved tag pulls in cases the old single entry never ran.
# Linux, 2026-10-01: the one `[tsan-heavy]` case (the #3848 soak in
# test_guardian_spark_runtime.cpp, tagged [runtime][liveness], both carved here) would run
# twice, here and in 'agent tsan-heavy checkpoints'. On Windows the
# `[.][flaky-4086][guardian][guard]...` case (test_guard_file.cpp ~1110, under
# #ifdef _WIN32) carries [guard], which shard A carves, so there the suffix is what
# keeps it out; that Windows leak was reasoned from the tags, NOT observed. The
# `~[.]` on the complement is explicit because the exclusion-only hidden-case rule
# was not reliably observed on real Windows hardware (comment below).
# The #5766 S1 case, tagged [drain], is now a second [tsan-heavy] case (the sentence above
# describes the one case that existed on 2026-10-01) and takes the same path.
#
# EXACTNESS IS PROVEN, BALANCE IS NOT: 'agent shard partition invariant' (below)
# lists every shard with `--list-tests` against the real binary and fails on a
# case in no shard, in two shards, or outside the reference set
# `~[.]~[tsan-heavy]~[flaky-4086]`. It prints per-shard case counts as an
# informational notice only: count is not time, so there is no ratio gate. The
# drift signal is flake-retry.py's 80%-of-budget table (#2092/#2093); while the
# #7135 stopgap stands, shard C's mark is 384s, not 192s, so it is a late warning
# until #7177 rebalances C.
#
# MEASURED BALANCE (2026-10-01, case-sum predictions from per-case durations
# joined to tags, not CI measurements): Linux ~[30.6, 29.4, 29.9]s, Windows
# ~[74.0, 73.1, 74.2]s for A/B/C, against 89.9s / 221.3s for the old single
# entry. Linux binary, cases in the reference set `~[.]~[tsan-heavy]~[flaky-4086]`:
# 4228 re-counted at commit 79344ceae on 2026-10-01 (the 4227 / 3206 first recorded
# here predates the [progress_listener] case, which lands in C): 539 / 482 / 3207 per
# shard. Windows, same reference set, the author's run on the DGRHP rig (not re-run
# since): 4141 = 539 / 564 / 3038. Measured wall on a quiet 32-core Linux box,
# shards run 3-wide by `meson test`:
# 29.9 / 30.8 / 32.0s, against 92.6s for the old single-spec run of the same
# binary. Windows startup cost, and what concurrent shards cost each other under
# CI's smaller pools, were not measured. (All counts and times in this paragraph predate the
# 2026-10-04 re-balance below.)
# The carve uses only tags with >=25 cases (hand-pruned from a simulated-annealing
# fit that used tiny tags and was 1-3% tighter): A is guarded by [ack],[actions],
# [browser_policy],[drain],[execution_artifacts],[guard],[runtime] (and, until 2026-11-29, [7877]); B by [agent],
# [liveness],[mechanism],[trigger_engine] plus the tags the 2026-10-04 re-balance below added.
# agent_shard_a_tags / agent_shard_b_tags below are authoritative. Re-balance by moving a tag
# between the two variables, never by hand-editing a spec string.
#
# RE-BALANCE 2026-10-04: [log_handoff] and [posix_actions] moved from C to B. Shard C alone was
# the macOS "Test" step (~100s of case time against ~53s and ~10s for A and B once B's own fixed
# waits were gone); both tags move whole ([log_handoff] has 29 cases and [posix_actions] 37 on
# macOS; [posix_actions] has fewer on Windows, where its real-tool cases are not compiled). The
# before/after case-sums are in the message of commit d19658f2e, not here, because they rot.
# TO REGENERATE: run yuzu_agent_tests with YUZU_TEST_PROGRESS=1 YUZU_TEST_PROGRESS_FILE=<f>
# (the `[progress] ... END <case> <ms>` lines, tests/unit/test_progress_listener.cpp; CI
# uploads meson-logs/progress.log with a RED run's artifact), take each case's tags from
# `yuzu_agent_tests --list-tests -r xml '~[.]~[tsan-heavy]~[flaky-4086]'`, place it by the
# partition rule above, and sum per shard. Count is not time: use the sums, not the counts.
#
# RE-BALANCE 2026-11-26 (#7877 item 31, R1): tag [7877] (the Spark Registry rename-plus-recreate
# cases, 39 of them when it was placed, and since #7877 item 48 the File interval cases, all also
# tagged [mechanism]) is placed in shard A. The [mechanism] tag had
# put them in shard B, which on Windows then ran past its 50% budget
# (docs/testing/unit-test-conventions.md); [7877] is in A's tag list, so they run there instead
# and B drops back. The measured figures are not kept here because they rot: they are in the
# message of commit 689215c1bd and in docs/spark-flip-gate.md (R1 final rig run).
#
# RE-BALANCE 2026-11-29 (#7877 item 32/33, R2; #8852): [7877] had 84 cases (91 once dev's 7 File cases joined) and A grew from about
# 140s to about 190s standalone on the Windows rig (80% of its 240s limit), so [7877] moved out of A into a DEDICATED shard D
# (agent_shard_d_tags). The record is in the message of the commit that added D. Every other shard
# carries ~[7877], so a case tagged [7877] runs in D only, even when it also carries an A or B tag
# ([mechanism]). The [7877] cases compile on every platform (the cross-platform verdict and default
# cases), so D is non-empty on Linux and macOS too and the checker's 'matched ZERO cases' guard holds.
#
# SHARD F (#7877 R3 PR-A, the Registry ancestor-chain cases): tag [r3chain], a DEDICATED shard
# (agent_shard_f_tags), carved after E and before D. Shard D measured 118 s standalone on the
# Windows rig with 134 cases before the chain cases and grew to 163 s (176 cases) as they joined
# it. The budget is a trigger of 120 s standalone for D, which is the 50% rule
# (docs/testing/unit-test-conventions.md) applied to D's 240 s timeout: past it D is split, never
# given a longer timeout. A NEW REGISTRY CHAIN CASE MUST CARRY [r3chain]: a case without the tag
# runs in D, which has almost no headroom (the #9604 held-check cases are the deliberate
# exception: they carry [9604] and run in shard B). F holds the 71 Windows chain cases of
# test_spark_mechanism.cpp ("Registry chain (real mechanism)", all
# under #ifdef _WIN32) and the 59 cross-platform pure model cases of test_spark_registry_chain.cpp,
# so F is non-empty on Linux and macOS (the model cases) and the checker's 'matched ZERO cases'
# guard holds there; the chain cases keep their [7877] tag and every other tag, and D, A, B and C
# carry ~[r3chain], so a [r3chain] case runs in F only. The wall times of D and F standalone on
# the rig are in docs/ci-architecture.md, in the paragraph on shard F under "agent-shard"
# entries, because they rot; they are re-measured whenever a chain case is added.
# F IS ONE SHARD ON PURPOSE. A split into two concurrent chain shards was tried and reverted: the
# Windows chain cases write under the shared node HKCU\Software, and two shards doing so at the same
# time broke each other's exact-count checks. PR-B TRIGGER (a named precondition of PR-B): split F
# when a typical passing run exceeds 120 s (docs/ci-architecture.md holds the figures, including
# the one outlier of 146.8 s), or before PR-B adds cases; a split must keep the cases that write
# under that node in one shard, or give each shard its own sub-key.
#
# SHARD E (#7877 F2, the File parent-directory watch): tag [f2sentinel], a DEDICATED shard
# (agent_shard_e_tags) created together with the Windows cases that fill it. Shard D measured about
# 105s of its 240s on the Windows rig (44%, against the 50% budget rule); the F2 Windows cases
# hold floors of 300 ms to 2 s each and would take D past that rule, so they carry [f2sentinel]
# and NOT [7877], and run here. Every other shard carries ~[f2sentinel]. E holds the
# cross-platform pure cases of tests/unit/test_spark_file_sentinel.cpp (they compile on every
# platform, so E is non-empty on Linux and macOS and the checker's 'matched ZERO cases' guard
# holds) and, on Windows, the parent-watch mechanism cases of test_spark_mechanism.cpp. The
# Windows figure (cases, seconds, rig, date and the commit it was measured at) is in
# docs/ci-architecture.md, in the paragraph on shard E under "agent-shard" entries, because it
# rots; it is re-measured whenever a case is added to E. Budget: at most 100s standalone on the
# rig; past that, split E, never raise its timeout.
#
# SHARD G (the Imprint cases): tag [imprint], a DEDICATED shard (agent_shard_g_tags), carved ahead of
# E, F, D, A and B, which all carry ~[imprint], so an [imprint] case runs in G only, whatever else it
# is tagged (the plugin dispatcher cases also carry [actions]). Shard C is the AND-NOT complement and
# holds every other case; on the Windows MSVC debug leg it sat at 444 s to 480 s of its 480 s, so the
# Imprint cases, a set that opens a SQLite file per case and pays most for that on Windows, do not
# join it. G is non-empty on every platform. The Windows figure, with its case count and the commit
# it was measured at, belongs in docs/ci-architecture.md (paragraph on shard G) because it rots.
# Budget: at most 120 s standalone on the rig (50% of 240 s); past that, split G, never raise its timeout.
#
# SHARD H (the Echo plugin dispatcher cases): tag [echo], a DEDICATED shard (agent_shard_h_tags),
# carved ahead of G, E, F, D, A and B, which all carry ~[echo], so an [echo] case runs in H only. In
# yuzu_agent_tests the one source carrying [echo] is tests/unit/test_echo_local_dispatcher.cpp (15 cases,
# each starting the real Echo plugin over its own SQLite store); the other Echo sources are in the
# separate yuzu_echo_tests binary, suite 'echo'. Shard C is the AND-NOT complement and sat at its 480 s
# limit on the Windows MSVC debug leg with them, so they do not join it.
# H holds no machine-wide name another shard uses: stores are under TempDir, the Echo ETW sessions carry
# the process id, sockets bind a kernel-chosen port. H is non-empty on every platform. The Windows figure,
# with its case count and the commit it was measured at, belongs in docs/ci-architecture.md (paragraph on
# shard H) because it rots. Shard C keeps its 480 s (#7177 stays open).
#
# SHARD I (the certificates plugin's pieces cases): tag [pieces], a DEDICATED shard
# (agent_shard_i_tags), carved after H and J and ahead of G, E, F, D, A and B, which all carry ~[pieces], so a
# [pieces] case runs in I only, whatever else it is tagged (one carries [agent] and would otherwise run in
# B), unless it also carries [pieces_heavy], which is J's. Every case in it reads a certificate or a
# revocation list of 4 MiB or more, in pieces, or builds one to ask whether its opening is admitted (the four
# [cert_der][head] cases), and every object in it is the smallest that crosses its bound. Shard C is the
# AND-NOT complement and would carry all of it. I is non-empty on every platform (the cases compile on all
# three). The Windows MSVC debug figure, with its case count and the commit it was measured at, belongs in
# docs/ci-architecture.md (paragraph on shard I) because it rots. Budget: at most 120 s standalone on the
# slowest leg (50% of 240 s); past that, split I, never raise its timeout.
#
# SHARD J (the certificates plugin's heaviest pieces cases): tag [pieces_heavy], a DEDICATED shard
# (agent_shard_j_tags), carved after H and ahead of I, G, E, F, D, A and B, which all carry ~[pieces_heavy], so
# a [pieces_heavy] case runs in J only, whatever else it is tagged (each also carries [pieces], which I would
# otherwise take). It holds the six cases that each read an object of exactly 16 MiB, one per ceiling (the file
# leg, the scan, the keyed store, the PEM list, the Windows store page and the row rule), and the cases that
# read a file through the file leg (tests/unit/test_certificates_discover_legs.cpp and the [file] cases of
# tests/unit/test_certificates_discover.cpp): 24 cases. A new case that reads an object of 16 MiB, or that
# reads a file in pieces, MUST carry [pieces_heavy] beside [pieces]. J is non-empty on every platform. The
# per-leg figures, with their case counts and the commit they were measured at, belong in
# docs/ci-architecture.md (paragraph on shard J) because they rot. Budget: at most 120 s standalone on the
# slowest leg (50% of 240 s); past that, split J, never raise its timeout.
#
# [cert_bounds]: the certificates plugin's costliest bound and hostile-input cases (large store
# reads and joins, mutation and prefix sweeps), about 20 s on the Windows MSVC debug leg. They run
# in E, the lightest shard there, to keep them out of C, and count toward E's 100 s budget.
# [cert_request] and [cert_revocation] (the whole decoder groups, about 4.6 s on the same leg) run
# in A, not C and not E, which is near its budget.
#
# The real-DISM cases ([actions][windows_optional_features] in
# test_windows_optional_features_local_dispatcher.cpp ~157-237) stay in ONE shard
# (A, via [actions]): they share a process-wide DISM slot. The
# [windows_optional_features] tag itself is split (3 cases there, the slot unit
# tests in test_windows_optional_features_parsers.cpp land in C) but those C cases
# are not real-DISM.
#
# --allow-running-no-tests on EVERY shard. What it does: `meson test --suite agent
# --test-args '[tag]'` appends the tag as a SECOND positional spec, and the
# comma-free shard C (the AND-NOT complement) ANDs it with its whole spec, so C
# matches zero cases unless it holds the tag and would otherwise exit 2; the flag
# is what stops that. What it does NOT make true: `--test-args '[tag]'` is NOT a
# targeted run any more. The extra spec binds to the LAST OR term of A and B only,
# so those shards list a widened or unrelated set, and a mistyped tag no longer
# fails loudly (the old single entry matched zero cases and exited 2). Measured on
# build-linux's yuzu_agent_tests at HEAD 79344ceae, 2026-10-01, `<shard spec>
# '[nonexistent_zzz]' --list-tests --allow-running-no-tests`: A lists 319 cases, B
# 437 (B's count and last OR term changed in the 2026-10-04 re-balance; A's did
# not), C 0; appending '[spark]' to A still lists all 539 of A's cases (the
# reference set has 704 [spark] cases). So `--test-args '[tag]'` is exact
# only for the comma-free shards, C and (a single tag each) D and F. For a targeted run call the binary directly,
# `build-*/tests/yuzu_agent_tests '[tag]'` (docs/build-guide.md, "Direct binary
# invocation"). A genuinely empty shard is still caught loudly by the checker's
# 'matched ZERO cases' failure. flake-retry.py strips both the spec and this flag
# for an isolated case retry.
#
# NAMES: no shard entry name may be a substring of another entry name, and no two
# may be equal: flake-retry.py maps a junit name to its entry by LONGEST substring.
# Two EQUAL names are ambiguous; a contained name resolves correctly today (the
# longest match picks the right entry), but the checker also rejects it so this rule
# does not depend on the matcher. The shared prefix 'agent unit tests' is fine. The
# checker enforces the no-substring/no-duplicate rule among the agent-shard entries.
# suite 'agent-shard' is what the checker discovers by; 'agent' is what CI selects
# (ci.yml/nightly.yml select `--suite agent` on every leg, never these names).
#
# [tsan-heavy] is ALWAYS excluded from the shards (previously only in a plain build) - see
# the #2373/#4153 split comment above and the dedicated 'agent tsan-heavy checkpoints' entry
# below, which is the only place a sanitizer build runs the two [tsan-heavy] cases now.
#
# [flaky-4086] is excluded the same way: a single quarantined case (test_guard_file.cpp,
# "FileGuard rename: the compliant edge cache...") with a measured 9/10 standalone failure
# rate (issue #4086 - guard_win_handle.hpp's cancel_and_close_ doesn't drain a cancelled
# OVERLAPPED read before reuse). Its own [.] tag was NOT reliably observed to keep it out
# of the old single entry on its own - repeat real-hardware runs against its `~[tsan-heavy]`
# filter gave inconsistent results, so the exact Catch2 hidden-tag rule here is left
# unresolved. The explicit `~[flaky-4086]` exclusion is what's reliably, repeatedly
# verified to work (on the pre-shard single entry) - see the header comment on the TEST_CASE for detail.
# check-pg-shard-partition.py pins this same literal as AGENT_REF_SPEC and fails if any
# shard spec does not end with it, so edit both together (an edit to only one is caught).
agent_shard_suffix = '~[.]~[tsan-heavy]~[flaky-4086]'
agent_shard_a_tags = ['ack', 'actions', 'browser_policy', 'drain', 'execution_artifacts', 'guard', 'runtime', 'cert_request', 'cert_revocation']
agent_shard_b_tags = ['agent', 'liveness', 'mechanism', 'trigger_engine', 'log_handoff', 'posix_actions']
agent_shard_d_tags = ['7877']
agent_shard_e_tags = ['f2sentinel', 'cert_bounds']
agent_shard_f_tags = ['r3chain']
agent_shard_g_tags = ['imprint']
agent_shard_h_tags = ['echo']
agent_shard_i_tags = ['pieces']
agent_shard_j_tags = ['pieces_heavy']
_agent_h_terms = []
_agent_h_excl = ''
foreach t : agent_shard_h_tags
  _agent_h_terms += ['[' + t + ']' + agent_shard_suffix]
  _agent_h_excl += '~[' + t + ']'
endforeach
_agent_j_terms = []
_agent_j_excl = ''
foreach t : agent_shard_j_tags
  _agent_j_terms += ['[' + t + ']' + _agent_h_excl + agent_shard_suffix]
  _agent_j_excl += '~[' + t + ']'
endforeach
_agent_i_terms = []
_agent_i_excl = ''
foreach t : agent_shard_i_tags
  _agent_i_terms += ['[' + t + ']' + _agent_h_excl + _agent_j_excl + agent_shard_suffix]
  _agent_i_excl += '~[' + t + ']'
endforeach
_agent_g_terms = []
_agent_g_excl = ''
foreach t : agent_shard_g_tags
  _agent_g_terms += ['[' + t + ']' + _agent_h_excl + _agent_j_excl + _agent_i_excl + agent_shard_suffix]
  _agent_g_excl += '~[' + t + ']'
endforeach
_agent_e_terms = []
_agent_e_excl = ''
foreach t : agent_shard_e_tags
  _agent_e_terms += ['[' + t + ']' + _agent_h_excl + _agent_j_excl + _agent_i_excl + _agent_g_excl + agent_shard_suffix]
  _agent_e_excl += '~[' + t + ']'
endforeach
_agent_f_terms = []
_agent_f_excl = ''
foreach t : agent_shard_f_tags
  _agent_f_terms += ['[' + t + ']' + _agent_h_excl + _agent_j_excl + _agent_i_excl + _agent_g_excl + _agent_e_excl + agent_shard_suffix]
  _agent_f_excl += '~[' + t + ']'
endforeach
_agent_d_terms = []
_agent_d_excl = ''
foreach t : agent_shard_d_tags
  _agent_d_terms += ['[' + t + ']' + _agent_h_excl + _agent_j_excl + _agent_i_excl + _agent_g_excl + _agent_e_excl + _agent_f_excl + agent_shard_suffix]
  _agent_d_excl += '~[' + t + ']'
endforeach
_agent_a_terms = []
_agent_a_excl = ''
foreach t : agent_shard_a_tags
  _agent_a_terms += ['[' + t + ']' + _agent_h_excl + _agent_j_excl + _agent_i_excl + _agent_g_excl + _agent_d_excl + _agent_e_excl + _agent_f_excl + agent_shard_suffix]
  _agent_a_excl += '~[' + t + ']'
endforeach
_agent_b_terms = []
_agent_b_excl = ''
foreach t : agent_shard_b_tags
  _agent_b_terms += ['[' + t + ']' + _agent_h_excl + _agent_j_excl + _agent_i_excl + _agent_g_excl + _agent_a_excl + _agent_d_excl + _agent_e_excl + _agent_f_excl + agent_shard_suffix]
  _agent_b_excl += '~[' + t + ']'
endforeach
agent_shard_specs = {
  'A': ','.join(_agent_a_terms),
  'B': ','.join(_agent_b_terms),
  'C': _agent_h_excl + _agent_j_excl + _agent_i_excl + _agent_g_excl + _agent_a_excl + _agent_b_excl + _agent_d_excl + _agent_e_excl + _agent_f_excl + agent_shard_suffix,
  'D': ','.join(_agent_d_terms),
  'E': ','.join(_agent_e_terms),
  'F': ','.join(_agent_f_terms),
  'G': ','.join(_agent_g_terms),
  'H': ','.join(_agent_h_terms),
  'I': ','.join(_agent_i_terms),
  'J': ','.join(_agent_j_terms),
}
# firewall_plugin_lib (agents/plugins/firewall/meson.build): the [firewall_quarantine]
# action-boundary cases load the real plugin by path and FAIL when it is missing under
# `meson test`, so the shards must build it first.
agent_shard_deps = [reserved_name_fixture_plugin, invalid_name_fixture_plugin, retired_name_fixture_plugin, abi3_fixture_plugin, abi4_declared_fixture_plugin, abi4_frozen_fixture_plugin, session_fixture_plugin, session_invalid_fixture_plugin, unlisted_fixture_plugin, firewall_plugin_lib]
# Per-shard meson timeouts. Only shard C is raised (#7135); A, B, D, E and F keep the old single
# entry's 240s, because only C was measured to need more. E's 240s sits over a measured
# standalone case time under its 100s budget (see SHARD E above). F's 240s is sized for the
# chain cases' Windows case time (the measured figures are in docs/ci-architecture.md, Shard F
# paragraph, because they rot), and it stays 240s: past 120s standalone F is split, never given
# a longer timeout. D's 240s is sized against its
# measured case time, now 117 to 118 s for 100 cases on the Windows rig (49% of 240s, right at
# the 50% budget rule, so almost no headroom; it was about 105s for 84 cases, 44%, before the
# chain cases came and left); A's 240s sits over its ~98s once [7877]
# is out. The figure and its source are in the commit message that added D, because it rots.
#
# SHARD C's 480s IS A DELIBERATE, TEMPORARY EXCEPTION to docs/testing/unit-test-conventions.md
# ("an entry past 50% of its timeout is ported, split or host-gated, never given more time"),
# in the same shape as the #3582 shard bump (docs/ci-architecture.md): the split is tracked as
# #7177 and this value comes back down when it lands. Measured on the Windows MSVC debug leg:
# shard C ran 184.87s (run 41919798385 attempt 5; its echo entry passed in 51.04s), 211.54s,
# 210.55s and 206.28s (runs 42040619981, 42049202343, 42056811785: all three are jobs that
# FAILED, on the echo ETW case, so those are shard C passing inside a failed job), and it hit
# the 240s limit at 240.09s in the same job where echo hit its 90s limit (run 41919798385
# attempt 4, job 126911227871); both passed on the rerun with no code change, so the box was
# loaded, not hung. #7135 records ~222s for C alone on a 16-thread host. The worst case is at
# least 240s (a timeout is a floor, not a measurement) and the limit is 2x that. Shards A
# and B are under their 240s limits; their current figures are in docs/spark-flip-gate.md (the
# 2026-11-26 R1 rig record) because they rot here. Do not shorten tests to fit; split the shard instead
# (#7177). Side effect to know about: flake-retry.py's 80%-of-timeout warning mark for C moves
# from 192s to 384s, so C can grow ~80% before it warns; #7177 restores an early warning. The
# one other measured contention figure is for SERVER `~[pg]` (c0 289s -> c4 603s, ~2.1x,
# across jobs, on the pre-#3443 combined step; docs/ci-architecture.md "Windows test-phase
# concurrency gate"). A real hang is also bounded by the job-level timeouts.
agent_shard_timeouts = {'A': 240, 'B': 240, 'C': 480, 'D': 240, 'E': 240, 'F': 240, 'G': 240, 'H': 240, 'I': 240, 'J': 240}
foreach shard, spec : agent_shard_specs
  test(
    'agent unit tests shard ' + shard,
    agent_test_exe,
    args: [spec, '--allow-running-no-tests', '--durations=yes'],
    suite: ['agent', 'agent-shard'],
    timeout: agent_shard_timeouts[shard],
    depends: agent_shard_deps,
  )
endforeach

# The components dispatcher's Windows host walk (SAM-49). The case dispatches the real plugin's
# `scan`, `native` and `sweep` over this host's own Program Files; each walk ends only at the plugin's own
# budget (2,000,000 entries, 45 s), so three walks bound the case at about 135 s, under 50% of this
# entry's 300 s (docs/testing/unit-test-conventions.md "Budget rule"). No shard has that room (A
# measures 98-102 s on the Windows MSVC debug leg, above), so the case is hidden from every shard by
# its [.] tag and runs here alone. Windows only: the case does not exist elsewhere. No
# --allow-running-no-tests, so a renamed tag fails loudly, as on 'agent tsan-heavy checkpoints'.
if host_machine.system() == 'windows'
  test(
    'components windows host walk',
    agent_test_exe,
    args: ['[components_host_walk]', '--durations=yes'],
    suite: 'agent',
    timeout: 300,
    depends: agent_shard_deps,
  )
endif

# The process-detail handle-count case (#10690), hidden from every shard by its [.] tag. It opens
# eight descriptors and reads this process's count before, during and after, and asserts the exact
# figures; another test thread of the same process opening or closing one between those reads would
# move the count, so the case runs alone in its own process. Not on Windows: the case does not exist
# there. No --allow-running-no-tests, so a renamed tag fails loudly.
if host_machine.system() != 'windows'
  test(
    'process detail handle count',
    agent_test_exe,
    args: ['[process_detail_fd]', '--durations=yes'],
    suite: 'agent',
    timeout: 60,
    depends: agent_shard_deps,
  )
endif

# The open_files descriptor-count case, hidden by its [.] tag for the same reason: it counts this
# process's descriptors around a second open_files call and asserts them equal, which only holds
# while no other test thread opens or closes one. Not on Windows. No --allow-running-no-tests.
if host_machine.system() != 'windows'
  test(
    'processes open_files descriptor count',
    agent_test_exe,
    args: ['[open_files_fd]', '--durations=yes'],
    suite: 'agent',
    timeout: 60,
    depends: agent_shard_deps,
  )
endif

# The Registry sweeper scale cases (#10013), four hidden cases. They arm 257, 256 and 500 real
# registry watches and watch the sweeper's pass counter, which costs seconds per case, and agent
# shards B and D have almost no headroom (see the shard budget notes above), so the cases are hidden
# from every shard by their [.] tag and run here alone, the same pattern as the components
# entry above. Windows only: the cases do not exist elsewhere (the Registry mechanism is
# Windows-only). No --allow-running-no-tests, so a renamed tag fails loudly.
#
# Measured (author-reported, one Windows rig, release build, 3 of 3 runs; the evidence is local to
# the author and uncommitted): all four cases took 7.3 s wall together on 2026-12-10, at merged tip
# 3eb0b9925a (257 idle 1.63 s, the 256 control 1.63 s, the zero-progress case 1.67 s, the full
# rotation at 500 watches 2.27 s). An earlier run on 2026-12-09, on the test code of 505a539b90
# (before the RAII ScratchRegTree, the `passes > pre` guard and the fourth case), took about 5 s for
# the first three. The four cases compiled and ran on that rig; they have still never run on a CI
# Windows leg. On the unfixed spark_registry.cpp the 257, zero-progress and rotation cases failed
# and the 256 control passed (28.5 s wall for the entry), so the fails-on-unfixed property is
# observed on that rig, for those three cases. timeout is 60 s, so the measured 7.3 s is about 12
# percent of it, inside the 50 percent budget rule (docs/testing/unit-test-conventions.md); at the
# 6x I/O amplification that convention cites it would be about 44 s, still under 60 s. The figure
# is from an otherwise idle rig, not a CI runner. The 60 s was chosen against an earlier estimate
# and is kept; whether to raise it is the owner's decision (see the worst-case sum below). It is
# not tighter on purpose, and it is not a guarantee: the cases' own deadlines add up to more than 60
# s in the worst case (30 s to arm, then up to 10 s of settling in each of the 257 and 256 cases;
# the 500 case alone allows 30 s to arm and, per nudge attempt, 10 + 5 + 10 s of settling and
# waiting, for two nudges: 80 s in all), so on a pathologically slow runner meson can kill the
# process before a named CHECK fails,
# and the scratch tree of a killed process is leaked (no janitor covers the `SparkB1_*` keys under
# HKCU\Software\Yuzu). Both are tracked in #10096.
#
# The entry stays parallel (no is_parallel: false). Direction 1, other shards disturbing these
# cases: the cases run with the periodic path verification off (make_registry_mechanism() seeds it
# to 0), so the ancestor event chain is off too (chain_enabled() requires an interval above 0) and
# key churn elsewhere under HKCU\Software cannot wake these watches during the quiet windows.
# Direction 2, these cases disturbing other shards: this entry creates and deletes up to 500 child
# keys under HKCU\Software\Yuzu\SparkB1_<tag>_<pid>_<salt>_<n> (salted per process) while other
# shards create SparkB1_ siblings concurrently. The chain cases of shard F root their own salted
# trees at HKCU\Software\<salted> and watch their ancestors without the subtree flag, for name
# changes, so by reading the code the churn here, two levels below HKCU\Software, is not a
# direct-child change of the node every chain shares (the one exception is the first creation of
# HKCU\Software\Yuzu, if it does not yet exist). Shard F's notes say exact-count and quiet-window
# checks there have been broken by sibling writers under the shared node HKCU\Software. This is
# therefore not a new class of exposure, but it has not been run concurrently, and no claim is made
# that it is safe.
if host_machine.system() == 'windows'
  test(
    'agent spark registry sweeper scale (#10013)',
    agent_test_exe,
    args: ['[10013]', '--durations=yes'],
    suite: 'agent',
    timeout: 60,
    depends: agent_shard_deps,
  )
endif

# Structural partition-invariant check for the agent shards (#5073): proves, against
# the real compiled binary via --list-tests, that every case matched by
# `~[.]~[tsan-heavy]~[flaky-4086]` lands in EXACTLY ONE 'agent-shard'-suite entry. The
# SAME script as 'server pg shard partition invariant' (--family agent), not a fork. It
# is deliberately outside `if build_server`: the agent suite must be self-sufficient
# (windows-asan and the Linux sanitizer legs select `--suite agent`), and it depends
# only on the agent test binary. suite 'agent-checks' lets the Windows step's
# assert-suite-cover.py and `--suite agent` select it. Needs no fixtures: --list-tests
# never runs a test body. It tolerates the `--test-args '[tag]'` that meson appends to
# every test in the suite (the script ignores trailing extras in the agent family).
_agent_shard_python3 = yuzu_python
test('agent shard partition invariant',
  _agent_shard_python3,
  args: [files('../scripts/ci/check-pg-shard-partition.py'),
         '--family', 'agent', '--builddir', meson.project_build_root()],
  suite: ['agent', 'agent-checks'],
  depends: [agent_test_exe],
  timeout: 60,
)

if get_option('b_sanitize') != 'none'
  # #2373's split (below) still applies to the [tsan-heavy] cases: #3848 (a BLOCKING-backend
  # soak, SQLite-free but genuinely contention-dominated: a real 60ms backend deadline, 30s
  # watchdogs, a releaser pulsing sleep_for(1ms), ~4-15s under TSan uncontended) and the later
  # #5766 S1 (stop() against the orphan probe with traffic on both lanes; 10 iterations of about
  # 0.21 s; its fixture opens an on-disk KvStore but every wait is bounded and a watchdog covers
  # each iteration).
  # CORRECTION (#4153 round 3, governance-caught): #2345's ~8-minute Big Tam stall and #4018's
  # Wee Tam/Windows ASan recurrence were NEVER #3848 - #3848 wasn't added until 2026-09-04, six
  # weeks after #2345 merged, so it cannot have caused an incident that predates it. Both
  # incidents belonged to the two SQLite-bound [tsan-heavy] cases this entry ALSO held before
  # #4153 (below). This entry's own budget means a stall here times out AT ITS OWN BUDGET,
  # classifiably, instead of either being absorbed into the (then single) fast entry's tight
  # 240s ceiling (windows-asan's prior state, #4018) or dragging that whole entry down with it.
  # #4153 redesigned the OTHER two former [tsan-heavy] cases off real on-disk SQLite entirely
  # (an in-memory FakeJournalStore) and off the unbounded stop-flag race that caused #2345/
  # #4018's stalls - they moved to [tsan] and now run in the fast shards above, in every build.
  # 600s here was ORIGINALLY sized off the measured ~480s (8-minute) stall when this entry held
  # all three cases; #4153 removed the two tests that stall belonged to, so #3848 alone then
  # runs against this budget with generous headroom (measured ~3s uncontended, within the ~4-15s
  # range above once real contention is added, both well under 600s) -
  # left unchanged rather than tightened. The entry is no longer a single-test entry: #5766 S1
  # shares it, and S1's watchdog (yuzu::test::must_return_within, test_bounded_return.hpp) ENDS
  # THE WHOLE PROCESS on a hang, so a hang in either case loses the other's result for that run
  # (one blast radius, not two). S1's whole-iteration bound is 60s x kSpinScale (360s under a
  # sanitizer), below this 600s, so a hang is reported by name rather than by this timeout.
  # Measured under TSan, uncontended: both cases together 4.9s wall; the retained S1 timings are
  # its TSan iterations of 0.207 to 0.213s each (about 2.1s for ten), so no per-case split of
  # the 4.9s is stated. 4.9s is far below half of this 600s budget (300s). #3848's own 30s watchdogs still bound its own worst case.
  # Not the fast shards' budget above; nightly's own --timeout-multiplier 2
  # (Linux legs) / the windows-asan job's now-added multiplier scale 600s to 1200s under
  # sanitizer instrumentation plus contention. Do NOT replace this with a wall-clock cap inside
  # the tests themselves -
  # that was tried and backed out (comment above): a busy main thread starves the worker
  # threads whose progress it is waiting on. #4153's fixed-iteration-count redesign of the two
  # moved-out tests is a DIFFERENT shape, not a revival of that approach - see their own
  # comments in test_guardian_spark_runtime.cpp.
  #
  # is_parallel: false on Windows ONLY (governance Gate 4/6, #4018 hardening round):
  # neither this entry nor the 'agent unit tests shard' entries cap --num-processes, so
  # meson's own scheduler is free to run them as concurrent OS processes sharing suite:
  # 'agent' - exactly the shared-disk/Defender-minifilter contention docs/ci-architecture.md's
  # "Windows test-phase concurrency gate" measures as real ACROSS jobs, now possible
  # WITHIN one job between these sibling entries. The agent shards (#5073) are NOT given
  # this barrier: they are concurrent with each other by design, and this flag only keeps
  # THIS entry from overlapping them. The barrier's cost on windows-asan is the drain of
  # the four shards under instrumentation, which was not measured; it must NOT apply on
  # Linux's unfiltered `meson test` (sanitize-asan/tsan):
  # forcing a full drain-then-run-alone there adds real critical-path time to legs
  # already sized close to their timeout-minutes budget.
  tsan_heavy_checkpoints_is_parallel = host_machine.system() != 'windows'
  test(
    'agent tsan-heavy checkpoints',
    agent_test_exe,
    args: ['[tsan-heavy]'],
    suite: 'agent',
    timeout: 600,
    is_parallel: tsan_heavy_checkpoints_is_parallel,
    depends: agent_shard_deps,
  )
endif

# ── cert_store macOS honest-unsupported unit test (A-1.20 / P8; BR-001/BR-003
#    branch-review fix) ────────────────────────────────────────────────────
# cert_store.cpp's __APPLE__ branch unconditionally returns an honest
# "unsupported" CertStoreResult (the macOS agent runs as a root LaunchDaemon
# with no user login keychain — see the file header comment on
# read_cert_from_store() there). This dedicated executable recompiles that
# SAME cert_store.cpp source standalone — no Security/CoreFoundation
# frameworks, not linked against the rest of yuzu_agent_core — purely to
# check the contract in isolation. macOS only: on Linux/Windows
# cert_store.cpp's OTHER branches are the real (non-stub) implementations,
# which this target is not meant to probe.
if host_machine.system() == 'darwin'
  cert_store_fallback_test_exe = executable(
    'yuzu_cert_store_fallback_tests',
    files(
      'unit/agent/test_cert_store_fallback.cpp',
      '../agents/core/src/cert_store.cpp',
    ),
    include_directories: [
      include_directories('../agents/core/include'),  # yuzu/agent/cert_store.hpp
    ],
    # spdlog_dep only for the header include path (cert_store.cpp's
    # unconditional #include <spdlog/spdlog.h>); the macOS stub never
    # actually calls into it.
    dependencies: [yuzu_sdk_dep, spdlog_dep, catch2_dep],
  )
  # BR4-005 (branch-review round 4): `meson test --suite agent --test-args
  # '[some-tag]'` appends that tag filter to EVERY test in the agent suite,
  # including this standalone executable — which has no tag matching a
  # plugin-specific filter like `[autoruns]`/`[app_usage]`. Catch2 exits 2 on
  # a zero-match tag filter by default, so a plugin-scoped `--test-args`
  # invocation (it appends the filter to every entry in the suite; note it is no
  # longer a targeted run for the sharded agent entries, see the agent-shard block)
  # deterministically fails this ENTIRELY UNRELATED test. --allow-running-no-tests
  # makes a zero-match filter here report success (0 run) instead, matching
  # what the caller actually meant: "run autoruns's tests", not "fail
  # anything that isn't autoruns's tests".
  test('cert_store macOS honest-unsupported', cert_store_fallback_test_exe,
       args: ['--allow-running-no-tests', '--durations=yes'], suite: 'agent', timeout: 30)
endif

# ── Echo plugin unit tests ────────────────────────────────────────────────────
echo_test_deps = [yuzu_agent_core_dep, yuzu_sdk_dep, nlohmann_dep, spdlog_dep, sqlite3_dep, catch2_dep]
echo_test_cpp_args = []
echo_test_objcpp_args = []
if host_machine.system() == 'windows'
  # echo_perf.cpp (compiled directly into this exe) → GetIfTable2 / FreeMibTable
  echo_test_deps += cxx.find_library('iphlpapi')
  echo_test_deps += cxx.find_library('tdh') # echo_proc_etw.cpp / echo_module_etw.cpp ETW decode
  echo_test_deps += cxx.find_library('wintrust') # echo_module_etw.cpp WinVerifyTrust
  echo_test_deps += cxx.find_library('crypt32')  # echo_module_etw.cpp CertGetNameStringW (signer from the WinVerifyTrust chain)
  # advapi32, declared deliberately: echo_db.cpp's owner-only DACL
  # (ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, GetSecurityInfo) and
  # the test_echo_store.cpp DACL readback/owner calls.
  echo_test_deps += cxx.find_library('advapi32')
  echo_test_deps += cxx.find_library('version')  # echo_proc_perf.cpp GetFileVersionInfoW
  echo_test_deps += cxx.find_library('wevtapi')  # echo_netconn_win.cpp EvtQuery/EvtRender
  echo_test_deps += cxx.find_library('ws2_32')   # winsock2 symbols the iphlpapi/netioapi headers in echo_netqual_boot.cpp pull in
  echo_test_deps += cxx.find_library('mpr')      # echo_mapdrive_collector.cpp WNet outbound
  echo_test_deps += cxx.find_library('powrprof') # echo_power_collector.cpp PowerRegisterSuspendResumeNotification
elif host_machine.system() == 'linux'
  # echo_power_collector.cpp is compiled DIRECTLY into this exe, and its Linux
  # sleep/wake leg is compile-gated on YUZU_HAVE_LIBSYSTEMD. That define was
  # added to the plugin's args only, so the whole sd-bus leg -- and the two test
  # cases that exercise it -- compiled OUT of this binary on Linux, where the
  # #else branch SUCCEEDs with a "skipped" message. The suite stayed green while
  # testing nothing, on the one platform that is this leg's enforcement point.
  # Mirror the plugin's block (agents/plugins/echo/meson.build) so the tests
  # compile in wherever the plugin's leg does.
  libsystemd_test_dep = dependency('libsystemd', required: get_option('systemd_guard'),
                                   include_type: 'system')
  if libsystemd_test_dep.found()
    echo_test_deps += libsystemd_test_dep
    echo_test_cpp_args += '-DYUZU_HAVE_LIBSYSTEMD'
  endif
elif host_machine.system() == 'darwin'
  # echo_proc_es.cpp (compiled directly into this exe) → Endpoint Security client +
  # audit-token helpers, gated on the ES SDK being present (lib+header pair,
  # present in both the Command Line Tools SDK and the full Xcode SDK --
  # "needs full Xcode" is a myth, see docs/darwin-compat.md's ES row).
  # The live client never starts in CI (unentitled) so the pure-mapping + clean-
  # fallback tests run regardless. Threads the SHARED top-level probe
  # (meson.build's endpoint_security_dep/_deps/_args) through -- governance
  # A0 fix round: a second, independent ES probe here duplicated the single
  # top-level one this exe otherwise shares with agent-core and Echo.
  echo_test_deps += endpoint_security_deps
  echo_test_cpp_args += endpoint_security_args
  # Wave 6 PR6.3: test_echo_removable.cpp calls make_removable_cursor_source(), so
  # this exe compiles the removable collector — which on darwin needs its
  # DiskArbitration Objective-C++ TU and framework, exactly as the plugin does.
  echo_test_deps += dependency('appleframeworks', modules: ['DiskArbitration', 'Foundation'],
                              include_type: 'system')
  echo_test_objcpp_args += apple_objcpp_args
endif

echo_test_removable_darwin_sources = []
if host_machine.system() == 'darwin'
  echo_test_removable_darwin_sources = files('../agents/plugins/echo/src/echo_removable_diskarb.mm')
endif

echo_test_exe = executable(
  'yuzu_echo_tests',
  files(
    'unit/test_echo_diff.cpp',
    'unit/test_echo_netconn.cpp',
    'unit/test_echo_software.cpp',
    'unit/test_echo_store.cpp',
    'unit/test_echo_schema_registry.cpp',
    'unit/test_echo_capability_table.cpp',
    'unit/test_echo_retention_tiers_table.cpp',
    'unit/test_echo_warehouse.cpp',
    'unit/test_echo_aggregator.cpp',
    'unit/test_echo_usage.cpp',
    'unit/test_echo_perf.cpp',
    'unit/test_echo_proc_perf.cpp',
    'unit/test_app_perf_rollup_query.cpp',
    'unit/test_echo_proc_etw.cpp',
    'unit/test_echo_proc_es.cpp',
    'unit/test_echo_netqual_nstat.cpp',
    'unit/test_echo_module_stream.cpp',
    'unit/test_echo_module_etw.cpp',
    'unit/test_echo_mapdrive.cpp',
    'unit/test_echo_service.cpp',   # Wave 5 PR5.2: pure systemctl/launchctl list parsers (fixture-fed, no spawn)
    'unit/test_echo_arp.cpp',       # Wave 5 PR5.2: pure /proc/net/arp parser + macOS record mapping (fixture-fed)
    'unit/test_echo_capture_status.cpp', # BR-001 remediation: pure subprocess-capture completeness predicate
    'unit/test_echo_source_health.cpp', # #1846: pure per-source health ledger (registry-name keyed)
    'unit/test_echo_win_raii_guards.cpp', # Gate 3 remediation: injectable-closer RAII guard coverage (Windows-only body, empty TU elsewhere)
    'unit/test_echo_cursor.cpp',                  # Wave 6: cursor-source seam — lifecycle + persistence, atomic event+cursor commit, record_key dedupe, ack-by-sequence incl. the R-005 overflow regression (on-disk EchoDb via unique_temp_path)
    'unit/test_echo_power.cpp',                   # Wave 6 PR6.2-b: pmset parser + exact-tail cursor/gap decisions, REAL-CAPTURE fixtures, RunFn-injected
    'unit/test_echo_removable.cpp',               # Wave 6 PR6.3: event-log channel parsers + identity + per-channel cursors, REAL-CAPTURE fixtures
    'unit/test_echo_registry_source.cpp',         # PR11.8: registry source -- pure core (diff/dirty table/codecs) + injected-reader lifecycle + [windows] live cases
    'unit/test_echo_registry_bam_live.cpp',       # #6898: [windows][bam] live check of the bam\State exclusion (empty TU off Windows)
    'unit/test_echo_fold.cpp',                    # roll-up substrate: bucket math, deltas, merge ops, DDL/view parity, fold writer, replay ring, GC, authorizer
    'unit/test_echo_fold_sizing.cpp',             # roll-up substrate: bytes-per-row ceilings ([fold_sizing], split into its own test() below)
    'unit/test_echo_v10_migration.cpp',           # schema v10: seeded v9 database over all 17 sources, differential per-source check, rollback, free-space refusal, retired names
    'unit/test_echo_open_retry.cpp',              # #7290: open-retry back-off, v10 deadline, offline-reason classification, status lines, the stoppable retry loop
    'unit/test_fleet_snapshot.cpp',
    '../agents/plugins/echo/src/echo_db.cpp',
    # Wave 6: the cursor seam's factory AND lookback_seconds_or_forward_only,
    # the fail-closed reader for the lookback privacy control (echo_cursor.hpp
    # rule 5). Linking it also means the suite exercises the real factory
    # rather than a test-local stand-in.
    '../agents/plugins/echo/src/echo_cursor_sources.cpp',
    '../agents/plugins/echo/src/echo_sql_executor.cpp',
    '../agents/plugins/echo/src/echo_diff.cpp',
    '../agents/plugins/echo/src/echo_software_core.cpp',
    '../agents/plugins/echo/src/echo_schema_registry.cpp',
    '../agents/plugins/echo/src/echo_fold_schema.cpp',
    '../agents/plugins/echo/src/echo_fold.cpp',
    '../agents/plugins/echo/src/echo_db_v10_migration.cpp',  # schema v10: the one-transaction roll-up flip (test_echo_v10_migration.cpp drives it)
    '../agents/plugins/echo/src/echo_aggregator.cpp',
    '../agents/plugins/echo/src/echo_usage.cpp',
    '../agents/plugins/echo/src/echo_perf.cpp',
    '../agents/plugins/echo/src/echo_proc_perf.cpp',
    '../agents/plugins/echo/src/echo_proc_stream.cpp',
    '../agents/plugins/echo/src/echo_module_stream.cpp',
    '../agents/plugins/echo/src/echo_proc_etw.cpp',
    '../agents/plugins/echo/src/echo_proc_es.cpp',
    '../agents/plugins/echo/src/echo_module_etw.cpp',
    '../agents/plugins/echo/src/echo_netqual_boot.cpp',
    '../agents/plugins/echo/src/echo_netqual_nstat.cpp',
    '../agents/plugins/echo/src/echo_netconn_win.cpp',
    '../agents/plugins/echo/src/echo_mapdrive_collector.cpp',
    '../agents/plugins/echo/src/echo_arp_collector.cpp',     # Wave 5 PR5.2 Finding 4: real enumerate_arp() macOS smoke test
    '../agents/plugins/echo/src/echo_service_collector.cpp', # Wave 5 PR5.2 Finding 3: real enumerate_services() argv-assertion tests
    '../agents/plugins/echo/src/echo_fleet_snapshot.cpp',
    # Wave 6 PR6.2-b: test_echo_power.cpp drives mac_power_collect_impl with an
    # injected runner, so the real collector links into this exe.
    '../agents/plugins/echo/src/echo_power_collector.cpp',
    # Wave 6 PR6.3: the TU exercises the real CursorSource via the factory.
    '../agents/plugins/echo/src/echo_removable_collector.cpp',
    # PR11.8: test_echo_registry_source.cpp drives the real source over an injected reader.
    '../agents/plugins/echo/src/echo_registry_source.cpp',
  ) + echo_test_removable_darwin_sources,
  include_directories: [
    include_directories('../agents/plugins/echo/src'),
    include_directories('../agents/shared'),  # win_str.hpp — echo_module_etw.cpp is compiled into this test exe (#1681, relocated plugins/shared -> agents/shared)
    include_directories('../agents/core/src'),        # sync_source_app_perf.hpp — app_perf rollup-query integration test
  ],
  cpp_args: echo_test_cpp_args,
  objcpp_args: echo_test_objcpp_args,
  link_args: host_machine.system() == 'darwin' ? apple_objcpp_link_args : [],
  dependencies: echo_test_deps,
)
# The sizing cases fold 20,000 distinct keys per source, so they run as their own test() with a
# longer timeout; the main run excludes them (the same filter-split shape as the server shards below).
# The schema-v10 migration cases ([v10]: a seeded v9 database folded over all 17 sources, chunked
# folds, rollbacks) also get a separate test() entry, because together with the main run they
# overran its limit on the Windows debug runner. The three filters cover every case exactly once.
#
# Limits, with the measurements they were set against. No limit changed in this block, and none is
# raised without a recorded measurement.
#  - echo unit tests, 180 s (#7135; was 90 s): 40.1-82.3 s over 17 Windows MSVC debug runs after
#    PR #8081 (2026-11-17, closing comment on #7135); the worst is 46% of 180 s. The 90 s limit is
#    history: it timed out at 90.09 s on a loaded runner (job 126911227871), having passed at
#    51.04 s on another attempt (run 41919798385 attempt 5) and 82 s on a standalone Windows host.
#    A failed live-registry case adds its own 15 s waits on top.
#  - echo v10 migration, 300 s: 10.1-38.8 s in the same 17 runs; the worst is 13% of 300 s. Before
#    PR #8081 it took 34-43 s on a quiet runner and 175-225 s when loaded.
#  - echo fold sizing, 300 s: 37.32 s on the slowest of those runs (job 133878633910, 2026-11-17),
#    12% of 300 s, and 40 s on run 42793514851 (2026-11-10).
test('echo unit tests', echo_test_exe, args: ['~[fold_sizing]~[v10]', '--durations=yes'], suite: 'echo', timeout: 180)
test('echo fold sizing', echo_test_exe, args: ['[fold_sizing]', '--durations=yes'], suite: 'echo', timeout: 300)
test('echo v10 migration', echo_test_exe, args: ['[v10]~[fold_sizing]', '--durations=yes'], suite: 'echo', timeout: 300)

# ── Server unit tests ─────────────────────────────────────────────────────────
if build_server
  server_test_exe = executable(
    'yuzu_server_tests',
    files(
      # Custom Catch2 entry point (#1648/#3507 diagnostic + Windows-only
      # hard_exit) — logs Session::run()'s real return value; see
      # unit/test_runner_main.cpp and catch2_nomain_dep above.
      'unit/test_runner_main.cpp',
      'unit/server/test_auth.cpp',
      'unit/server/test_auth_routes.cpp',
      'unit/server/test_auth_list_read_gate.cpp',
      'unit/server/test_auth_routes_mfa.cpp',
      'unit/server/test_auth_jit_elevation.cpp',
      'unit/server/test_auth_sso_identity.cpp',
      'unit/server/test_auth_routes_hardened.cpp',
      'unit/server/test_login_routes.cpp',          # landing + sign-in routes (GET /home, GET /login, logout); no PG
      'unit/server/test_sso_boot_guard.cpp',
      'unit/server/test_settings_routes_mfa.cpp',
      'unit/server/test_totp.cpp',
      'unit/server/test_mfa_step_up.cpp',
      'unit/server/test_step_up_policy.cpp', # MFA step-up policy table self-checks (pure, no PG)
      'unit/server/test_mcp_step_up_policy.cpp', # MCP step-up policy table vs the real MCP tool catalogue (L2; pure, no PG)
      'unit/server/test_step_up_route_inventory.cpp', # step-up policy table vs the registered routes: L1 compiled TestRouteSink registrations, L3 lexical source scan (no PG)
      'unit/server/test_route_inventory.cpp', # HttplibRouteSink records registrations in RouteInventory (bare httplib::Server, no listen)
      'unit/server/test_step_up_wiring.cpp', # step-up chokepoint wired as the post-read stage (registry + HttplibRouteSink wrapper), over a real httplib::Server (no PG)
      'unit/server/test_post_read_stage.cpp', # PostReadStageRegistry + HttplibRouteSink handler wrapper: order, short-circuit, install guards, unwrapped servers (no PG)
      'unit/server/test_outbound_http_client.cpp', # #8209: harden_outbound_client policy over a loopback httplib::Server (no PG)
      'unit/server/test_outbound_close_guard.cpp', # #9380: outbound close guard (SO_LINGER release decided at return) over loopback TCP; reads YUZU_SERVER_SRC_DIR (no PG)
      'unit/server/test_outbound_send_outcome.cpp', # #9380: outbound send outcome taxonomy + classify, exhaustive fact walk (pure, no socket, no PG)
      'unit/server/fake_vendor/fake_vendor.cpp', # #9380: loopback fake vendor fixture (raw sockets + OpenSSL server) for the outbound transport tests
      'unit/server/fake_vendor/test_fake_vendor.cpp', # #9380: [fake_vendor] fixture self-tests (no PG)
      'unit/server/test_outbound_transport.cpp', # #9380: outbound transport over the fake vendor, [outbound_transport] (no PG)
      'unit/server/test_outbound_transport_partb.cpp', # #9380: outbound transport Part B (N-run timing and fault runs), hidden tag [outbound_transport_partb][.] (no PG)
      'unit/server/test_outbound_token.cpp', # outbound REST engine (PR 3.1): OAuth2 client credentials token source over the fake vendor (no PG)
      'unit/server/test_outbound_prepare.cpp', # outbound REST engine (PR 1.1c-2): 0.2 adapter and result mapping, fake vendor round trip (no PG)
      'unit/server/test_outbound_injection.cpp', # outbound REST engine (PR 1.1c-2): credential injection (pure, no PG)
      'unit/server/test_http_response_policy.cpp', # HEAD refusal + measured-quality brotli composed into HttplibRouteSink (pure, no socket, no PG)
      'unit/server/test_model_param_to_params.cpp', # model_detail::to_params: key-sorted copy of httplib params for the pure parsers (no PG)
      'unit/server/test_step_up_null_store.cpp', # the two unwired-auth-store 503 sites (server.cpp step_up_fn, auth_routes elevation_step_up); [stepup][null_store] pure + [pg] route cases
      'unit/server/test_step_up_gate.cpp',   # step-up decide/render split + request chokepoint; [stepup][gate] pure, [pg][mfa][stepup] equivalence matrix
      'unit/server/test_mfa_qr.cpp',
      'unit/server/test_mfa_store.cpp',
      'unit/server/test_auth_lockout.cpp',
      'unit/server/test_auth_break_glass.cpp',
      'unit/server/test_auth_db_pg.cpp',
      'unit/server/test_pbkdf2_budget.cpp',    # WP03 perf-F1: lane/floor arithmetic of the PBKDF2 concurrency budget (no PG)
      'unit/server/test_auth_password.cpp',   # #5342/#5274: AuthManager password change/reset + DB-first credential read
      'unit/server/test_mfa_disable_owner.cpp', # #6079 PR 2c: MfaDisableOwner one-transaction factor clear + session end + outcome audit row
      'unit/server/test_auto_approve.cpp',
      'unit/server/test_cidr_match.cpp',
      'unit/server/test_client_key.cpp',       # #8307 part A: login client-key resolver + boot validation + real Pbkdf2Budget/RateLimiter occupancy (no PG)
      'unit/server/test_runtime_config_secret_redaction.cpp',
      'unit/server/test_runtime_config_store.cpp',
      'unit/server/test_nvd.cpp',
      'unit/server/test_cpe_identity_resolver.cpp',
      'unit/server/test_ota_signature_sidecar.cpp', # server half of OTA signature delivery (#416/#3807)
      'unit/server/test_update_registry.cpp',
      'unit/server/test_legacy_sqlite_probe.cpp',
      'unit/server/test_https_config.cpp',
      'unit/server/test_healthcheck_probe.cpp', # #5906: --healthcheck target/verdict rules + loopback TLS probe
      'unit/server/test_response_store.cpp',
      'unit/server/test_response_rows_floor.cpp', # #9407: the startup warning for a row cap below one certificate slice (pure)
      'unit/server/test_response_tier_filter.cpp', # #4990: the Forensics tier on response reads (filter type + catalogue-derived plugin set)
      'unit/server/test_forensics_ingest_leaks.cpp', # #4990: Forensics output outside the ResponseStore seam (live bus, tracker error_detail, policy evaluator, bundle collate, result-set materializer)
      'unit/server/test_response_provenance.cpp', # #4990 (UP-7): server-authored response provenance (the pure decision; both ingest paths against the real record, stores and sinks)
      'unit/server/test_dispatch_record_policy.cpp', # #4990: caller-keyed fast-fail + per-loop latch on the dispatch-record write
      'unit/server/test_response_routes.cpp', # #2542 PR-11: the 3-route legacy pre-v1 Responses API, extracted onto the HttpRouteSink seam
      'unit/server/test_query_int_parse.cpp', # #4644: the shared strict integer primitive (query_int_parse.hpp)
      'unit/server/test_preflight_parse.cpp',
      'unit/server/test_preflight_eval.cpp',
      'unit/server/test_preflight_run_store.cpp',
      'unit/server/test_preflight_runner.cpp',
      'unit/server/test_file_search_job_rules.cpp', # file search job: pure rules and the stored-answer reader (#8470)
      'unit/server/test_file_search_job_store.cpp', # file search job: born-on-Postgres store
      'unit/server/test_file_search_job_runner.cpp', # file search job: the runner and its production stored-answer read
      'unit/server/test_file_search_job_real_stack.cpp', # file search job: the production chokepoint, ingest and approval cover, end to end
      'unit/server/test_file_search_job_routes.cpp', # file search job: the REST routes (pure parse, refusal table, route matrix over fake ports)
      'unit/server/test_mcp_file_search_job.cpp', # file search job: the MCP call sequences over fake ports. Tags [mcp][file_search_job]; no [pg].
      'unit/server/test_preflight_routes.cpp',
      'unit/server/test_deployment_parse.cpp',
      'unit/server/test_deployment_run_store.cpp',
      'unit/server/test_deployment_engine.cpp',
      'unit/server/test_deployment_routes.cpp',
      'unit/server/test_deployments_render.cpp',
      'unit/server/test_bundle_service.cpp',
      'unit/server/test_bundle_orchestrator.cpp',
      'unit/server/test_rest_bundle.cpp',
      'unit/server/test_audit_store.cpp',
      'unit/server/test_background_jobs.cpp',
      'unit/server/test_pg_retention_guard.cpp',
      'unit/server/test_pg_collation_check.cpp',
      'unit/server/test_pg_server_encoding.cpp', # WP07: boot-time UTF8 database-encoding check (warn-only)
      'unit/server/test_pg_server_floor.cpp', # #9101: the ONE PostgreSQL version floor (predicate + message)
      'unit/server/test_pg_collation_recheck.cpp',
      'unit/server/test_audit_retention_rules.cpp',
      'unit/server/test_log_token.cpp',
      'unit/server/test_audit_token_hostile_bytes.cpp',
      'unit/server/test_sqlite_raii.cpp',
      'unit/server/test_rest_audit_sample.cpp',
      'unit/server/test_rest_audit_query.cpp',
      'unit/server/test_rest_audit_helper.cpp',
      'unit/server/test_rest_scope_v1_routes.cpp', # #2146 Batch B2: POST /api/v1/scope/validate + /preview
      'unit/server/test_tag_store.cpp',
      'unit/server/test_tag_routes.cpp', # #2542 PR-11: the 4-route Tags API, extracted onto the HttpRouteSink seam
      'unit/server/test_scope_engine.cpp',
      'unit/server/test_web_utils.cpp',
      'unit/server/test_secret_file.cpp', # #5272 --postgres-dsn-file / --oidc-client-secret-file
      'unit/server/test_mcp_body_cap.cpp',
      'unit/server/test_dispatch_target_shape.cpp',
      'unit/server/test_instruction_param_schema.cpp',
      'unit/server/test_instruction_param_golden.cpp', # golden accept/reject table over the shipped definitions
      'unit/server/test_instruction_canonical_schema.cpp', # canonicalise_param_schema: the discovery input_schema source
      'unit/server/test_sensitive_instruction_params.cpp',
      'unit/server/test_approval_continuation.cpp', # one approval for a whole multi-slice read: pure subject/token/row rules
      'unit/server/test_workflow_routes.cpp',
      'unit/server/test_compliance_routes.cpp',
      'unit/server/test_compliance_fragments.cpp', # pure renderers for the Compliance page fragments + tag table
      'unit/server/test_policy_admin_routes.cpp', # ADR-0031 WS-A4 Task B: policy/fragment mutator routes
      'unit/server/test_compliance_model.cpp',
      'unit/server/test_verify_routes.cpp',
      'unit/server/test_notification_routes.cpp',
      'unit/server/test_command_routes.cpp',
      'unit/server/test_page_routes.cpp',
      'unit/server/test_swagger_page.cpp',
      'unit/server/test_dialog_module.cpp',
      'unit/server/test_dashboard_api_routes.cpp',
      'unit/server/test_developer_render.cpp', # System > Developer and API: pure renderers
      'unit/server/test_developer_routes.cpp', # System > Developer and API: page + fragment gates
      'unit/server/test_access_render.cpp', # Access pages (Phase 2): Users list + Account panel renderers
      'unit/server/test_access_routes.cpp', # Access pages: /access/users + fragments + static glue (gate order, degraded states)
      'unit/server/test_access_js.cpp', # Access pages: string pins on the template and yuzu-access.js
      'unit/server/test_access_golden.cpp', # Access pages: rendered-fragment goldens
      'unit/server/test_access_authz.cpp', # Users and roles page: [pg] persona matrix through the real gates
      'unit/server/test_access_tokens_render.cpp', # Tokens and principals page: pure renderers
      'unit/server/test_access_tokens_routes.cpp', # Tokens and principals page: routes, gates, audit, degraded states
      'unit/server/test_access_tokens_js.cpp', # Tokens and principals page: string pins on template and glue
      'unit/server/test_access_tokens_authz.cpp', # Tokens and principals page: [pg] persona matrix through the real gates
      'unit/server/test_rest_me.cpp',               # /api/v1/me session self-description + admin_gate_verdict
      'unit/server/test_me_response.cpp',           # shared /api/v1/me + /api/me + MCP get_me builder (pure, injected RBAC read)
      'unit/server/test_access_tokens_writes_render.cpp', # Tokens and principals page: write controls per caller and row, hostile ids
      'unit/server/test_access_tokens_actions_js.cpp', # Tokens and principals page: string pins on the write glue and reveal strip
      'unit/server/test_access_audit_render.cpp', # Audit and reviews page: pure renderers (log, sample, retention)
      'unit/server/test_access_audit_routes.cpp', # Audit and reviews page: routes, gates, bounds, degraded states
      'unit/server/test_access_audit_js.cpp', # Audit and reviews page: string pins on template and glue
      'unit/server/test_access_audit_authz.cpp', # Audit and reviews page: [pg] persona matrix through the real gates
      'unit/server/test_access_reviews_render.cpp', # Audit and reviews page: Access reviews renderers (campaigns, campaign, grants)
      'unit/server/test_access_reviews_routes.cpp', # Audit and reviews page: Access reviews fragments, gates, audit tuples
      'unit/server/test_access_reviews_js.cpp', # Audit and reviews page: Access reviews string pins on template and glue
      'unit/server/test_access_reviews_authz.cpp', # Audit and reviews page: Access reviews [pg] persona matrix through the real gates
      'unit/server/test_nvd_routes.cpp',
      'unit/server/test_result_set_routes.cpp',
      'unit/server/test_approval_routes.cpp', # #2542 PR-9: the 4-route Approval API, extracted onto the HttpRouteSink seam
      'unit/server/test_config_write.cpp', # config_write.hpp: the transport-free core shared by the config routes and the MCP runtime-config tools
      'unit/server/test_config_routes.cpp', # #2542 PR-12: the 2-route Runtime Configuration API (7.3), extracted onto the HttpRouteSink seam
      'unit/server/test_legacy_diagnostic_routes.cpp', # #2542 PR-12: the 5-route Chargen + Procfetch diagnostic API (diagnostics_routes.cpp), extracted onto the HttpRouteSink seam -- named away from test_diagnostics_*/test_chargen_*/test_procfetch_* to avoid a plugin_doc_gen.py filename collision with the agent plugins of those names
      'unit/server/test_legacy_events_routes.cpp', # #2542 PR-12: the legacy GET /events SSE stream, extracted onto the HttpRouteSink seam
      'unit/server/test_instruction_fragment_routes.cpp', # #2542 PR-12: the 2-route Instructions HTMX fragment pair, extracted onto the HttpRouteSink seam
      'unit/server/test_instruction_extras_render.cpp', # Instructions extras: pure merge + fragment helpers
      'unit/server/test_instruction_extras_ui.cpp', # Instructions extras UI: nothing-lost pins, controller CSP pins, sets/templates renderers
      'unit/server/test_approvals_fragment_routes.cpp', # #2542 PR-12: the Approvals HTMX fragment, extracted onto the HttpRouteSink seam
      'unit/server/test_mcp_disabled_routes.cpp', # #2542 PR-12: the 3-route MCP-disabled stub triple, extracted onto the HttpRouteSink seam
      'unit/server/test_agent_service_impl.cpp',
      'unit/server/test_analytics_event.cpp',
      'unit/server/test_agent_health_store.cpp',
      'unit/server/test_dedup_fleet_tags.cpp', # #3663: pure parse/classify of the yuzu.dedup_* heartbeat tags (the 10-char wrap cap is only observable here)
      'unit/server/test_instruction_store.cpp',
      'unit/server/test_instruction_store_signing.cpp',
      'unit/server/test_instruction_yaml.cpp',
      'unit/server/test_instruction_routes.cpp', # #2542 PR-7: the 13-route Instruction Definitions + Instruction Sets API, extracted onto the HttpRouteSink seam
      'unit/server/test_execution_tracker.cpp',
      'unit/server/test_execution_routes.cpp', # #2542 PR-7: the 7-route legacy pre-v1 Executions API, extracted onto the HttpRouteSink seam
      'unit/server/test_health_routes.cpp', # #2542 PR-10: the 6-route Health/Infra cluster, extracted onto the HttpRouteSink seam
      'unit/server/test_home_panels_render.cpp', # HM-2: pure Dashboard panel renderers
      'unit/server/test_home_panels_routes.cpp', # HM-2: Dashboard policies + events fragments
      'unit/server/test_leader_elector.cpp',
      'unit/server/test_leader_gate.cpp',
      'unit/server/test_leader_metrics.cpp', # HA WS-11 (#4014): yuzu_server_leader_* seed + scrape-time publisher
      'unit/server/test_coord_dsn.cpp',
      'unit/server/test_pg_reachability_probe.cpp', # HA WS-8: /readyz pg_reachable rule + probe
      'unit/server/test_multi_host_dsn.cpp', # HA WS-8: multi-host DSN target_session_attrs guard
      'unit/server/test_command_outbox_store.cpp', # WS-3 3.3: transactional command outbox
      'unit/server/test_command_outbox_delivery.cpp', # WS-3 3.3: leader-gated delivery loop
      'unit/server/test_command_replay_horizon.cpp', # #3678: outbox redelivery horizon < agent dedup ring (compile-time cross-component pin)
      'unit/test_status_tag_digest.cpp', # ADR-0073 D1/D3: the agent suite's file, compiled here too so the server checks the same golden vectors
      'unit/server/test_status_tag_classes_server_pins.cpp', # ADR-0073 D1: interval keys == kPerfTag*/kNetTag* (compile-time pin)
      'unit/server/test_gateway_route_store.cpp', # HA WS-4 4.1: fenced agent->cluster routing directory
      'unit/server/test_gateway_route_reap_rules.cpp', # HA WS-4 4.2a: PURE decide_reap decision set (PR #4299 round-3 decide/apply split)
      'unit/server/test_guardian_directory_route.cpp', # HA WS-5 #5685: the route-directory decision behind the Guardian reconcile send (real registry + real GatewayRouteStore)
      'unit/server/test_gateway_route_wiring.cpp', # HA WS-4 4.1: GatewayUpstreamServiceImpl wiring onto GatewayRouteStore (re-announce-vs-fresh, connect/disconnect/heartbeat, fail-open)
      'unit/server/test_gateway_mgmt_stub_pool.cpp', # HA WS-4 4.3: parse_gateway_cluster_addrs + GatewayMgmtStubPool resolution (cross-cluster fan-out)
      'unit/server/test_gateway_forward_guard.cpp', # #2146 D7: forward_gateway_pending spawn/setup guard seam (resolve-once, flag ordering, loop continues)
      'unit/server/test_response_frame_budget.cpp', # per-agent response frame budget before the ingest gate (pure)
      'unit/server/test_gateway_forward_batch.cpp', # batched gateway forwarding: planner, per-batch tally, executor against an in-process fake gateway
      'unit/server/test_checked_pending_count.cpp', # #2146 D7: MCP approval mint pending-count throw-folding wrapper

      'unit/server/test_execution_event_bus.cpp',
      'unit/server/test_sse_blocked_writer.cpp', # a slow SSE client's socket write must not hold a publisher: shared provider, take_queued_events, execution bus sweep
      'unit/server/test_approval_manager.cpp',
      'unit/server/test_approval_manager_bound.cpp', # #6062: origin-declared consume, bound request, excluded roots
      'unit/server/test_approval_read_tier.cpp', # #4654: the approval read tier (full vs reduced) pure rule
      'unit/server/test_approval_read_admission.cpp', # #4654 R8: owner admission order (fake closures)
      'unit/server/test_approval_dormant_code_tripwire.cpp', # #6062: lexical tripwire, ADR-1009 accepted dormant code
      'unit/server/test_schedule_engine.cpp',
      'unit/server/test_schedule_routes.cpp',
      'unit/server/test_schedule_runner.cpp',
      'unit/server/test_rbac_store.cpp',
      'unit/server/test_rbac_admin_predicate.cpp', # A2: is_rbac_administrator/is_self_target
      'unit/server/test_rbac_admin_hint.cpp', # #6034: rbac_admin_hint == the real POST assign / PUT enforcement answer, per persona
      'unit/server/test_rbac_role_assignment.cpp', # A2: POST/DELETE .../rbac/roles/{name}/assignments + MCP twins
      'unit/server/test_rbac_assignment_chaos.cpp', # Gate 5 chaos: concurrent unassign / enforcement flip / identity-row faults
      'unit/server/test_rbac_enforcement_toggle.cpp', # A1: PUT /api/v1/rbac/enforcement + MCP twin
      'unit/server/test_rbac_enforcement_read.cpp', # #6033: GET /api/v1/rbac/enforcement (REST twin of the enforcement fragment)
      'unit/server/test_rbac_enforcement_read_mcp.cpp', # #6033: MCP get_rbac_enforcement
      'unit/server/test_guardian_generation_raise.cpp', # POST .../guaranteed-state/policy-generation/raise + MCP twin raise_guardian_policy_generation
      'unit/server/test_guardian_baseline_lifecycle_metric.cpp', # yuzu_server_guardian_baseline_lifecycle_total: 30 seeded series + per-surface hook
      'unit/server/test_revocation_source_surface.cpp', # ADR-0070 R1: /api/v1/crypto/revocation-sources + MCP twins + service validation
      'unit/server/test_rbac_account_lifecycle_guard.cpp', # #4966: last-Administrator guard for account lifecycle (deactivate_account / set_local_role / would_strand)
      'unit/server/test_list_read_confinement.cpp',
      'unit/server/test_response_execution_scope_authz.cpp', # #1634: response/execution fleet-read confinement
      'unit/server/test_legacy_executions_scope_authz.cpp', # #3789: legacy /api/executions* fleet-read confinement
      'unit/server/test_execution_owner_key.cpp', # #5557: ExecutionOwnerKey / execution_owner_key() derivation per session class (pure)
      'unit/server/test_execution_owner_rig_smoke.cpp', # #5557: smoke test of the shared real-gate execution-visibility rig
      'unit/server/test_execution_owner_legacy.cpp', # #5557: legacy /api/executions* exact-set cases under service-scoped credentials
      'unit/server/test_execution_owner_rest_v1.cpp', # #5557: REST v1 execution reads and /api/v1/events exact-set cases under service-scoped credentials
      'unit/server/test_execution_owner_dashboard.cpp', # #5557: dashboard execution fragments and /sse/executions exact-set cases under service-scoped credentials
      'unit/server/test_session_sign_out_activity.cpp', # sign-out, idle timeout and ended sessions, as the event-stream recheck and /logout see them
      'unit/server/test_service_scope_refusal.cpp', # #5557: service-scoped refusal counter seed + plugin-config list-read consumer (corrupted engine row)
      'unit/server/test_stream_authority_watch.cpp', # #7815: StreamAuthorityWatch state machine (injected clock, no store, no sleeps)
      'unit/server/test_stream_authority.cpp', # #7815: AuthRoutes::stream_authority (credential + fleet-read scope of a held-open stream), no idle slide, no audit row, injection cannot leak
      'unit/server/test_stream_authority_api.cpp', # #7815: StreamAuthorityApi seam + the shared close helper (frame bytes, audit policy, counters), production adapters on the real-gate rig
      'unit/server/test_stream_events_api.cpp', # #7815: GET /api/v1/events stream authority recheck (unwired seam is 503; recheck cases follow)
      'unit/server/test_stream_executions_sse.cpp', # #7815: GET /sse/executions/{id} stream authority recheck (unwired seam is 503; recheck cases follow)
      'unit/server/test_request_credential_pin.cpp',   # #7815: one credential per HTTP request
      'unit/server/test_stream_legacy_events.cpp', # #7815: legacy GET /events stream authority recheck (unwired seam is 503; recheck cases follow)
      'unit/server/test_execution_mutation_owner_key.cpp', # #5557: cancel/rerun admission keys on ExecutionOwnerKey; username stays the audit principal
      'unit/server/test_workflow_executions_list_authz.cpp', # #3526: /fragments/executions real fleet-read confinement
      'unit/server/test_workflow_executions_real_gate_authz.cpp', # GET /api/v1/workflow-executions real fleet-read confinement
      'unit/server/test_compliance_legacy_real_gate_authz.cpp', # S3 (#4041): GET /api/compliance/{id} (legacy) real fleet-read confinement, audit and denial row
      'unit/server/test_guardian_guard_page_real_gate_authz.cpp', # S3 (#4041): GET /fragments/guardian/guard/{id}/page real list-read confinement (incl. the not-implemented fold) and golden for a global caller
      'unit/server/test_oidc_principal_key.cpp',
      'unit/server/test_oidc_principal.cpp',
      'unit/server/test_oidc_provider.cpp',
      'unit/server/test_oidc_https.cpp', # #5692: discovery + JWKS over TLS, incl. the handler-thread leg
      'unit/server/test_egress_classifier_parity.cpp', # WP10: server oidc_egress_policy.hpp vs the agent twin outbound_address_policy.hpp over one address table
      'unit/server/test_analytics_sink_destination.cpp', # #8277: ClickHouse sink destination guard (parse table, vetted refusal, pin, over-cap, redirect, log hygiene)
      'unit/server/test_directory_sync_tenant.cpp', # #8277: Entra tenant id shape check (pure)
      'unit/server/test_outbound_destination_guard.cpp', # (#4816): pure webhook/offload destination-address guard (refused tier, resolve-once pin)
      'unit/server/test_outbound_encoders.cpp', # outbound REST engine (PR 1.1a): position-specific encoders + path canonicalisation (pure, no PG)
      'unit/server/test_outbound_strict_json.cpp', # outbound REST engine (PR 1.1a): strict JSON parser cases (pure, no PG)
      'unit/server/test_outbound_registry.cpp', # outbound REST engine (PR 1.1b): closed registry vocabulary, names, contract rows, reserved headers (pure, no PG)
      'unit/server/test_outbound_definition_validate.cpp', # outbound REST engine (PR 1.1b): request definition model and load-time validation (pure, no PG)
      'unit/server/test_outbound_render.cpp', # outbound REST engine (PR 1.1c-1): request renderer, digest bytes, sweeps (pure, no PG)
      'unit/server/test_outbound_retry_after.cpp', # outbound REST engine (PR 1.1c-1): Retry-After delta and HTTP-date forms, horizon (pure, no PG)
      'unit/server/test_outbound_outcome_rules.cpp', # outbound REST engine (PR 1.1c-2): response rules, unmatched tables, A3 (pure, no PG)
      'unit/server/test_outbound_extraction.cpp', # outbound REST engine (PR 1.1c-2): value and header extraction (pure, no PG)
      'unit/server/test_outbound_pack.cpp', # outbound REST engine (PR 1.2): pack format v1, caps, evidence, boot-load refusal (pure, no PG)
      'unit/server/outbound_contract/test_outbound_contract.cpp', # outbound REST engine (PR 1.11): vendor contract suite, pure layer and loopback wire layer (no PG)
      'unit/server/test_outbound_connection.cpp', # outbound REST engine (PR 1.3): connection types and write rules (pure, no PG)
      'unit/server/test_outbound_connection_store.cpp', # outbound REST engine (PR 1.3): connection store, [pg][outbound_connection] (one case needs no PG)
      'unit/server/test_outbound_request.cpp', # outbound REST engine (PR 1.5): request state table, refusals, digests (pure, no PG)
      'unit/server/test_outbound_enqueue_service.cpp', # outbound REST engine (PR 1.5): enqueue service over a fake backend (no PG)
      'unit/server/test_outbound_sender.cpp', # outbound REST engine (PR 1.6): the sender over fakes (no PG)
      'unit/server/test_outbound_sender_token.cpp', # outbound REST engine (PR 3.1): the sender with an OAuth2 token source over fakes (no PG)
      'unit/server/test_outbound_credential_rotation.cpp', # outbound REST engine: a credential switched while requests are sent
      'unit/server/test_outbound_submitter_authority.cpp', # outbound REST engine (PR 1.8): the send-time submitter check over fakes (no PG)
      'unit/server/test_outbound_submitter_authority_reads.cpp', # outbound REST engine (PR 1.8): the production reads behind that check over a real AuthDB + RbacStore, [pg][auth_db][outbound_authority_reads]
      'unit/server/test_outbound_backoff.cpp', # outbound REST engine (PR 1.7): retry delay (pure, no PG)
      'unit/server/test_outbound_connection_health.cpp', # outbound REST engine (PR 2.7): per-connection health view (pure, no PG)
      'unit/server/test_outbound_circuit_breaker.cpp', # outbound REST engine (PR 2.2): circuit breaker (pure, no PG)
      'unit/server/test_outbound_send_pacer.cpp', # outbound REST engine (PR 1.7): per-connection spacing (pure, no PG)
      'unit/server/test_outbound_quota_groups.cpp', # outbound REST engine (PR 2.1): quota group holds, learned budgets, tickets, bounds (pure, no PG)
      'unit/server/test_outbound_audit_reconciler.cpp', # outbound REST engine (PR 1.7): audit_owed reconciler over a fake store (no PG)
      'unit/server/test_outbound_resolution_service.cpp', # outbound REST engine (PR 1.9): operator cancel and resolve service over a fake store (no PG)
      'unit/server/test_outbound_replay_preview.cpp', # outbound REST engine (PR 2.4): the preview of a request's next send over a fixture catalogue (pure, no PG)
      'unit/server/test_outbound_request_store_resolution.cpp', # outbound REST engine (PR 1.9): cancel, resolve, attempts, gauges, [pg][outbound_resolution]
      'unit/server/test_outbound_request_store_claim.cpp', # outbound REST engine (PR 1.6): claim, intent, settle, reclaim, [pg][outbound_claim]
      'unit/server/test_outbound_request_store_probe.cpp', # outbound REST engine: the check of an unclear send, [pg][outbound_request][outbound_probe]
      'unit/server/test_outbound_request_store_ordering.cpp', # outbound REST engine (PR 2.3): ordering key claim rule, release, caps, [pg][outbound_ordering]
      'unit/server/test_outbound_ordering_property.cpp', # outbound REST engine (PR 2.3): ordering rule under random fault schedules, [pg][outbound_ordering_property]
      'unit/server/test_outbound_request_store.cpp', # outbound REST engine (PR 1.5): request store, [pg][outbound_request] (some cases need no PG)
      'unit/server/test_outbound_request_retention.cpp', # outbound REST engine (PR 1.10): row and tombstone retention, [pg][outbound_retention] (some cases need no PG)
      'unit/server/test_outbound_connection_admin.cpp', # outbound REST engine (PR 1.4): body reading, views, destination check, audit detail (pure, no PG)
      'unit/server/test_outbound_connection_routes.cpp', # outbound REST engine (PR 1.4): /api/v1/outbound/connections, [pg][outbound_connection_routes]
      'unit/server/test_outbound_request_routes.cpp', # outbound REST engine (PR 1.8): /api/v1/outbound/requests over fakes (no PG)
      'unit/server/test_outbound_request_visibility.cpp', # outbound request reads: the read-scope resolver, own or every submitter's
      'unit/server/test_outbound_resolution_routes.cpp', # outbound REST engine (PR 1.9): cancel and resolve routes over a fake service (no PG)
      'unit/server/test_outbound_panel_render.cpp', # outbound REST engine (PR 2.7): the panel renderer (pure, no PG)
      'unit/server/test_outbound_panel_routes.cpp', # outbound REST engine (PR 2.7): the panel fragment, script route and script pins (TestRouteSink, no PG)
      'unit/server/test_mcp_tools_outbound.cpp', # outbound REST engine (PR 1.4): list/get_outbound_connection MCP tools
      'unit/server/test_outbound_submit_ticket.cpp', # outbound REST engine (PR 1.8): MCP submit arguments, ticket subject, gate checks (pure, no PG)
      'unit/server/test_oidc_egress_policy.cpp', # #5692: pure address-class policy for OIDC fetches
      'unit/server/test_oidc_egress.cpp', # #5692: the policy applied to real fetches (pin, refusal, cross-host)
      'unit/server/test_bounded_resolver.cpp', # bounded resolver + resolver error classifier
      'unit/server/test_resolver_host_admission.cpp', # #7153: the lookup admission in front of the OIDC name lookup: refusal memory (keys, TTL, caps, which outcomes arm a name), per-name limit, lease lifetime, and the doc-figure pin
      'unit/server/test_resolver_pool_metrics.cpp', # #7153 PR-4b: resolver pool metrics: register pre-seeds all five outcomes at 0, publish mirrors deltas, a baseline hides earlier history, a reset never goes negative
      'unit/server/test_oidc_scim_link.cpp',
      'unit/server/test_sha256_steps.cpp',
      'unit/server/test_oidc_routes.cpp',
      'unit/server/test_saml_principal.cpp',
      'unit/server/test_saml_provider.cpp',
      'unit/server/test_saml_routes.cpp',
      'unit/server/test_saml_scim_link.cpp',
      'unit/server/test_error_codes.cpp',
      'unit/server/test_result_envelope.cpp',
      'unit/server/test_legacy_shim.cpp',
      'unit/server/test_management_group_store.cpp',
      'unit/server/test_dashboard_echo_retention.cpp',
      'unit/server/test_dashboard_echo_fragments.cpp',
      'unit/server/test_dashboard_group_from_results.cpp',
      'unit/server/test_dashboard_results_columns.cpp', # PR1.7 remediation: resolve_render_columns/render_results
      'unit/server/test_dashboard_results_fragment.cpp', # #1712 / #3290 Phase 2: /fragments/results fleet-read gate
      'unit/server/test_route_sink_harness.cpp',
      'unit/server/test_rest_echo_purge.cpp',
      'unit/server/test_api_token_store.cpp',
      'unit/server/test_token_issuance_hardening.cpp', # token issuance hardening: cross-replica recheck under the principal lock, lineage lifetime, degraded paths, v5 migration
      'unit/server/test_token_issuance_gate.cpp', # pre-lock principal-state gate + IssuanceCaller (pure + [pg][scim])
      'unit/server/test_service_minter_authority.cpp', # a service-scoped token's minting account: active and holding the pair (pure + [pg][authz])
      'unit/server/test_exec_visible_facts.cpp', # the reads behind a session's Execution:Execute visible set ([pg][authz])
      'unit/server/test_token_lifetime_policy.cpp', # pure lineage-lifetime decision code
      'unit/server/test_rotation_sweep_naming.cpp', # P2 #11: sweep-driver metric/audit family discrimination by principal_kind
      'unit/server/test_rotation_warn_dedup.cpp', # P2 #11: successor-unused log/count/audit cadence (audit is once per state, never per tick)
      'unit/server/test_engine_principal_store.cpp',
      'unit/server/test_engine_principal_integration.cpp',
      # #2367: test-only definition of EngineLivenessTestAccess::revalidate,
      # kept OFF the production link line so the private cached path has no
      # public trampoline in server_core.
      'unit/server/engine_liveness_test_access.cpp',
      # PR1.9c: same #2367 pattern for ClassifiedCommandTestAccess::make — the
      # ONLY definition, deliberately off the production link line so a
      # production caller that tries to forge a ClassifiedCommand (bypassing
      # classification and authorization) fails to LINK rather than compiling.
      'unit/server/classified_command_test_access.cpp',
      'unit/server/test_rest_engine_principal_roles.cpp',
      'unit/server/test_mcp_engine_principal_roles.cpp',
      'unit/server/test_engine_principal_lifecycle.cpp',
      'unit/server/test_engine_store_error_class.cpp',
      'unit/server/test_engine_no_admin_audit.cpp',
      'unit/server/test_rotation_confirm_state.cpp',
      'unit/server/test_access_review_model.cpp',
      'unit/server/test_access_review_store.cpp',
      'unit/server/test_access_review_grant_owner.cpp',
      'unit/server/test_session_store.cpp',
      'unit/server/test_session_dbclock.cpp',
      'unit/server/test_auth_session_store.cpp',
      'unit/server/test_session_account_active.cpp',
      'unit/server/test_clock_drift_monitor.cpp',
      'unit/server/test_dispatch_chokepoint.cpp',
      'unit/server/test_four_eyes_gate.cpp', # four-eyes P1: the chokepoint matrix while enforcing (pure)
      'unit/server/test_four_eyes_state.cpp', # four-eyes P1: durable flag state (PG-executed) + boot/stale rules
      'unit/server/test_four_eyes_automation.cpp', # four-eyes P2: the automation refusal header (pure)
      'unit/server/test_dispatch_secrets.cpp', # ADR-3011: the server seam of per-command secret delivery (pure)
      'unit/server/test_capability_catalogue.cpp',
      'unit/server/test_operator_surface_twins.cpp',
      'unit/server/test_arming_param_escalation.cpp', # sg10: schedule/outbox arming judges the parameter-escalated securable
      'unit/server/test_api_parity_ledger_catalogue.cpp', # every API-parity ledger mcp_twin claim vs the compiled kTools[]/kResources[]
      'unit/server/test_twin_completeness.cpp', # every registry MCP tool is a ledger mcp_twin and has a kExpectedTwins row (shrink-only backfill sets)
      'unit/server/test_schedule_params.cpp',
      'unit/server/test_plugin_config_parsers.cpp',
      'unit/server/test_enablement_resolver.cpp',
      'unit/server/test_enablement_units.cpp',
      'unit/server/test_plugin_config_store_pg.cpp',
      'unit/server/test_echo_rename_migration_pg.cpp',   # Echo rename: ten stores' tar -> echo data migrations (seeded legacy rows)
      'unit/server/test_enablement_state_core.cpp',
      'unit/server/test_enablement_store_pg.cpp',
      'unit/server/test_plugin_config_routes.cpp',
      'unit/server/test_upload_grant_parsers.cpp',
      'unit/server/test_upload_grant_store_pg.cpp',
      'unit/server/test_file_retrieval_routes.cpp',
      'unit/server/test_command_capability.cpp',
      'unit/server/test_dex_obs_table.cpp',
      'unit/server/test_rest_access_review.cpp',
      'unit/server/test_secure_random.cpp',
      'unit/server/test_quarantine_store.cpp',
      'unit/server/test_quarantine_dispatch_decision.cpp', # #3127: pure write/response classification — no Postgres, no MCP transport, no agent
      'unit/server/test_quarantine_release_decision.cpp',  # #7585b: pure release-half decision tables, the bounded reply wait and the reply-retention rule — no Postgres
      'unit/server/test_quarantine_dispatch_gate.cpp',     # #881: containment gate at the dispatch chokepoint — pure arm/degradation logic, no store
      'unit/server/test_plugin_presence_dispatch_gate.cpp', # #3424/#3511: plugin-presence filter at the dispatch chokepoint — mirrors test_quarantine_dispatch_gate.cpp
      'unit/server/test_os_kill_switch_dispatch_gate.cpp', # #5294: per-OS kill-switch filter at the dispatch chokepoint — mirrors test_plugin_presence_dispatch_gate.cpp
      'unit/server/test_protective_action_dispatch_gate.cpp', # protective actions are never refused by enablement - exact send-set, mirrors test_os_kill_switch_dispatch_gate.cpp
      'unit/server/test_quarantine_reapply.cpp',           # #3425: shared stored-containment re-dispatch recipe (Layer A) — pure, no store
      'unit/server/test_quarantine_containment_reconciler.cpp', # #3425: reconnect re-application state machine — real store/registry, mock dispatch
      'unit/server/test_result_set_store.cpp',
      'unit/server/test_result_set_matcher.cpp',
      'unit/server/test_rest_result_sets_async.cpp',
      'unit/server/test_rest_result_sets_tier_policy.cpp', # #5047: cross-transport MCP-tier belt on the 4 /api/v1/result-sets write routes
      'unit/server/test_chrome_ir_chain.cpp',
      'unit/server/test_result_sets_ui.cpp',
      'unit/server/test_scope_walking_authz.cpp',
      'unit/server/test_scope_preview.cpp', # #4981 PR-2: scope_preview.hpp's ladder-backed rewrite
      'unit/server/test_scope_yaml.cpp',
      'unit/server/test_yaml_scan.cpp',
      'unit/server/test_policy_store.cpp',
      'unit/server/test_policy_evaluator.cpp',
      # G01: the refusal seam policy evaluation applies before it dispatches a pair (pure, no store, no [pg])
      'unit/server/test_policy_dispatch_seam.cpp',
      'unit/server/test_policy_restricted_verdict.cpp', # #9402: restricted-row predicate, fixed token, authoring decision (pure, no store, no [pg])
      'unit/server/test_guaranteed_state_store.cpp',
      'unit/server/test_census_ordering_store.cpp', # #5690 PR2a-1: census ordering key, durable pending evidence, schema v4
      'unit/server/test_census_pair_order.cpp', # #5690 UP-14 PR B: census order decision on the agent's (boot_epoch, emit_seq) pair
      'unit/server/test_census_pair_harness.cpp', # #5690 UP-14 PR B (B4): randomised schedule exploration of that decision against the plan model
      'unit/server/test_guardian_ingest.cpp',
      'unit/server/test_gateway_guardian_forward.cpp', # what ForwardGuardianMessage answers per class of frame (gateway store-error fix)
      'unit/server/test_guardian_insert_permanent.cpp', # store `permanent` flag + SQLSTATE classifier (gateway store-error fix)
      'unit/server/test_baseline_store.cpp',
      'unit/server/test_guardian_push_builder.cpp',
      'unit/server/test_guardian_resilience_schema.cpp',
      'unit/server/test_guardian_rule_body_shape.cpp', # SG-5: the shared Guardian rule type table and value sets
      'unit/server/test_guardian_routes.cpp',
      'unit/server/test_dex_routes.cpp',
      'unit/server/test_dex_dashboard_golden.cpp', # WS-A4 PR-1: pins /dex fragment HTML before the DexApi rewire
      'unit/server/test_device_ui.cpp',
      'unit/server/test_device_routes.cpp',
      'unit/server/test_device_lens_routes.cpp', # ADR-0031 WS-A4 wave 2: DEX/Guardian device lenses (no public twin — outside the seam)
      'unit/server/test_hardware_list_model.cpp', # round-3: Hardware CI list/record pure model
      'unit/server/test_hardware_derived_facts.cpp', # pure device type / CPU lineage / marketing name derivation
      'unit/server/test_hardware_actions_model.cpp', # the action catalogue shared by the lens and its twins
      'unit/server/test_bulk_ci_page_model.cpp', # bulk device-CI keyset page: params, cursor, scope walk, JSON
      'unit/server/test_device_removals_page_model.cpp', # device removals feed page model: params, cursor, page walk, refusals, JSON
      'unit/server/test_device_removals_feed_pg.cpp', # [pg] the removals feed over a real store: decommission, then read it back
      'unit/server/test_removals_epoch_bump.cpp', # [pg] the removals feed's operator epoch bump: store method, REST route, MCP twin
      'unit/server/test_hardware_ci_read_cap_pg.cpp', # #7949: [pg] the cap keeps pool connections free for authz + audit
      'unit/server/test_response_ingest_gate.cpp', # response ingest admission bound (no drop, re-entrant, half the pool)
      'unit/server/test_bulk_read_slots.cpp', # #7949/#7951: bulk device-CI read concurrency cap (slots, boot arithmetic, read_page)
      'unit/server/test_quarantine_read_model.cpp', # Seam PR2: shared quarantine list JSON builder (key order, escaping)
      'unit/server/test_hardware_ui.cpp',         # round-3: Hardware CI list/record HTML fragment
      'unit/server/test_hardware_routes.cpp',     # round-3: Hardware CI list/record routes + REST twin
      'unit/server/test_hardware_actions_routes.cpp', # GET /api/v1/hardware/{id}/actions: fake gates + [pg] real scoped gate
      'unit/server/test_mcp_hardware_actions.cpp', # MCP list_device_actions: same object as the REST route, fake gates + [pg] real scoped gate
      'unit/server/test_mcp_tools_hardware.cpp',  # Seam PR2: list_hardware_ci / get_hardware_ci MCP twins (REST byte identity, fail-closed audit, confinement)
      'unit/server/test_software_sync_decision.cpp', # Software "Sync now": pure request grammar, partition, fleet-administrator and confirm rules, run key, join, cooldown, audit wording
      'unit/server/test_software_sync_runner.cpp',   # Software sync: the shared Runner (REST + MCP) - run key and join, cooldown, pacing ledger, live-send bound, audit-before-send
      'unit/server/test_software_sync_pacing.cpp',   # Software sync: the pure pacing/admission rule (budget, spread, busy, too large)
      'unit/server/test_hardware_sync_routes.cpp', # Software "Sync now": POST /api/v1/hardware/sync route matrix (HwHarness pattern)
      'unit/server/test_home_render.cpp',         # Dashboard summary: pure renderers, partitions, states
      'unit/server/test_home_routes.cpp',         # Dashboard summary: gates, scope, degrade, caller matrix
      'unit/server/test_dashboard_ui.cpp',        # Dashboard page: row order, moved placeholders, controls, part pins
      'unit/server/test_home_ui.cpp',             # Home: page pins
      'unit/server/test_unauthenticated_response.cpp', # the unauthenticated answer's response, per enumerator
      'unit/server/test_device_containment.cpp',  # es-1: quarantine read/renderers/fragments + estate JS pins
      'unit/server/test_device_data_render.cpp',  # Hardware record: custom properties + schemas panels
      'unit/server/test_device_data_routes.cpp',  # Hardware record: properties fragment gates and states
      'unit/server/test_inventory_routes.cpp',
      'unit/server/test_software_page_ui.cpp',
      'unit/server/test_auto_fragments_ui.cpp',
      'unit/server/test_inventory_store.cpp',
      'unit/server/test_inventory_model.cpp', # pure shared generic-inventory read model
      'unit/server/test_data_inventory_routes.cpp', # #2542 PR-11: the 3-route generic plugin-data Inventory API, extracted onto the HttpRouteSink seam
      'unit/server/test_sle_routes.cpp',
      'unit/server/test_inventory_ci_join.cpp',
      'unit/server/test_software_catalog_rollup.cpp',
      'unit/server/test_software_normalization_job.cpp',
      'unit/server/test_echo_process_tree.cpp',
      'unit/server/test_echo_timeline_render.cpp', # Echo timeline: pure renderer, goldens, CSS pin
      'unit/server/test_echo_timeline_page.cpp', # Echo timeline page: shell pins, flag default, escaping, script pins
      'unit/server/test_echo_tree_routes.cpp',
      'unit/server/test_dex_perf_model.cpp',
      'unit/server/test_live_model.cpp', # #2146: pure live-read kind table + parsers (live_model)
      'unit/server/test_live_outcome.cpp', # live read: closed outcome/surface/kind token vocabulary
      'unit/server/test_live_result_json.cpp', # live read: the shared REST+MCP `data` JSON builder
      'unit/server/test_live_read_poll.cpp', # live read: pure reduce_rows + the poll loop seams
      # #1845 registry tripwire: pins detail::dex_perf_os_collects to the echo plugin's
      # capture_sources() perf row. Registry TU compiled in here; NO echo include dir
      # (see the include-path constraint below) - the test includes the header by
      # relative path.
      '../agents/plugins/echo/src/echo_schema_registry.cpp',
      '../agents/plugins/echo/src/echo_fold_schema.cpp', # the registry's roll-up tiers are declared there
      'unit/server/test_dex_app_perf_model.cpp',
      'unit/server/test_dex_app_perf_failures.cpp', # pure per-version crash/hang join + shared versions[] serializer - no store, no PG
      'unit/server/test_dex_apps_stability.cpp', # pure application/version stability assembly + shared apps JSON serializer - no store, no PG
      'unit/server/test_dex_usage_model.cpp', # pure fleet usage read model: matching, cells, disclosure, exposure rate, builder - no store, no PG
      'unit/server/test_dex_apps_usage_ui.cpp', # Apps tab Usage view: pure renderer, payload parity, gates, audit and refusals - no store, no PG
      'unit/server/test_app_perf_compare.cpp',
      'unit/server/test_dex_app_perf_ui.cpp',
      'unit/server/test_dex_app_perf_version_table.cpp', # per-version crash/hang table renderer + fragment route over the FnDexPerfApi double - no store, no PG
      'unit/server/test_dex_stability_score.cpp', # pure application/version stability score (dex_stability_score.hpp) - no store, no PG
      'unit/server/test_dex_stats.cpp', # pure known-answer statistics (dex_stats.hpp): no store, no I/O, no [pg]
      'unit/server/test_dex_score_policy.cpp', # pure DEX score policy + resolver (dex_score_policy.hpp): no store, no I/O, no [pg]
      'unit/server/test_network_perf_model.cpp',
      'unit/server/test_network_api.cpp', # ADR-0031 WS-A4: the first per-family in-process API seam pilot
      'unit/server/test_verify_api.cpp', # ADR-0031 WS-A4: the second per-family in-process API seam
      'unit/server/test_compliance_api.cpp', # ADR-0031 WS-A4: the third per-family in-process API seam
      'unit/server/test_device_api.cpp', # ADR-0031 WS-A4: the fourth per-family in-process API seam
      'unit/server/test_dex_api.cpp', # ADR-0031 WS-A4: the fifth per-family in-process API seam (DEX signals)
      # pure DEX score policy JSON: parse, canonical, revision, in-force resolution - no store, no I/O, no [pg]
      'unit/server/test_dex_score_policy_json.cpp',
      # bounded-refresh score policy provider over injected read/clock fns - no store, no sleeps, no [pg]
      'unit/server/test_dex_score_policy_provider.cpp',
      # apply_dex_score_policy over fake read/CAS/audit closures and a real provider - no store, no sleeps, no [pg]
      'unit/server/test_dex_score_policy_writer.cpp',
      # GET/PUT/DELETE /api/v1/dex/score-policy route shell through TestRouteSink - no store, no [pg]
      'unit/server/test_dex_score_policy_routes.cpp',
      # pure form <-> document, renderer, tier preview (dex_score_policy_form.hpp) - no store, no I/O, no [pg]
      'unit/server/test_dex_score_policy_form.cpp',
      'unit/server/test_dex_catalogue.cpp', # ADR-0031 WS-A4 PR-1: the Catalogue View 1 read model + FnDexApi double
      'unit/server/test_dex_perf_api.cpp', # ADR-0031 WS-A4: the sixth per-family in-process API seam (DEX app-perf-over-time)
      'unit/server/test_dex_app_usage_owner.cpp', # DexAppUsageOwner: the one-statement fleet usage + exposed-events read ([pg][dex_usage])
      'unit/server/test_schedule_api.cpp', # ADR-0031 WS-A4: the seventh per-family in-process API seam (schedule read)
      'unit/server/test_workflow_api.cpp', # ADR-0031 WS-A4: the eighth per-family in-process API seam (workflow read)
      'unit/server/test_list_keyset.cpp', # pure keyset cursor/int primitives (workflow-execution list)
      'unit/server/test_workflow_execution_list_model.cpp', # pure shared REST+MCP list model (parse/rows/cursor)
      'unit/server/test_workflow_execution_list_routes.cpp', # GET /api/v1/workflow-executions via TestRouteSink (no PG)
      'unit/server/test_workflow_execute_twins.cpp', # #2146 batch B: POST /api/v1/workflows/{id}/execute + the shared sequence (no PG)
      'unit/server/test_guardian_baseline_model.cpp', # pure shared Baseline read model
      'unit/server/test_guardian_baseline_ops.cpp', # shared Baseline write sequences (create, update, deploy, delete): pure parse + Postgres-backed statuses, hook order, the lifecycle failure map and the policy-generation raise
      'unit/server/test_guardian_api.cpp', # ADR-0031 WS-A4: the ninth per-family in-process API seam (Guardian read)
      'unit/server/test_spark_fleet_tags.cpp',
      'unit/server/test_guardian_journal_fleet_tags.cpp',
      'unit/server/test_guardian_arm_fleet_tags.cpp', # rung 9c PR-3 — arm-ledger + io-ceiling fleet rollup pin
      'unit/server/test_guardian_baseline_fleet_tags.cpp', # #5605: baseline-persistence fleet rollup pin (real agent emitters)
      'unit/server/test_guardian_reconcile_budget.cpp', # #5513: reconcile admission budget (leaky bucket)
      'unit/server/test_guardian_reconcile_gate.cpp', # #5513: reconcile claim map + admit-before-claim ordering
      'unit/server/test_server_guardian_reconcile_options.cpp', # #5513: reconcile budget flags: names, defaults, env, validation
      'unit/server/test_guardian_generation_cache.cpp', # #5513: TTL-cached policy-generation read
      'unit/server/test_guardian_rule_bundle.cpp', # #5513: per-generation rule-bundle memo
      'unit/server/test_guardian_reconcile_flow.cpp', # #5513: the heartbeat reconcile control flow (GuardianReconcileFlow::run)
      'unit/server/test_guardian_rule_scope_preflight.cpp', # #5610: the fan-out resolves every rule scope before sending and aborts on a transient failure
      'unit/server/test_agent_registry_scope_for_agent.cpp', # #5513: single-agent scope evaluator
      'unit/server/test_guardian_health_fleet_tags.cpp', # #2298 gate 3 item 6d — M1 health-stream fleet rollup pin
      'unit/server/test_guardian_backend_fleet_tags.cpp', # #2240: yuzu.guardian_backend writer/reader pin
      'unit/server/test_dex_alert_router.cpp',
      'unit/server/test_dex_blast_radius.cpp',
      'unit/server/test_guardian_form_render.cpp',
      'unit/server/test_heartbeat_ingestion.cpp',
      'unit/server/test_compliance_eval.cpp',
      'unit/server/test_cel_eval.cpp',
      'unit/server/test_custom_properties_store.cpp',
      'unit/server/test_custom_properties_routes.cpp', # #2542 PR-4: the 5-route Custom Properties API (7.6), extracted onto the HttpRouteSink seam
      'unit/server/test_props_scope_authz.cpp',
      'unit/server/test_tag_scope_authz.cpp',
      'unit/server/test_notification_store.cpp',
      'unit/server/test_webhook_store.cpp',
      'unit/server/test_webhook_routes.cpp',
      'unit/server/test_integrations_url_policy.cpp', # SYS-5: outbound URL policy + mapping audit detail (pure)
      'unit/server/test_integrations_sync_render.cpp', # SYS-5: webhook / offload / directory-sync panel renderers (pure)
      'unit/server/test_integrations_sync_routes.cpp', # SYS-5: the six fragments + controller script pins (TestRouteSink)
      'unit/server/test_migration_runner.cpp',
      'unit/server/test_rate_limiter.cpp',
      'unit/server/test_cert_reloader.cpp',
      'unit/server/test_x509_ca.cpp',
      'unit/server/test_ca_store.cpp',
      'unit/server/test_agent_reregistration_gate.cpp', # WP01: re-registration proof-of-identity decision
      'unit/server/test_agent_witnessed_leaf.cpp', # WP01: witnessed-gateway-leaf proof predicate (real certs)
      'unit/server/test_ca_routes.cpp',
      'unit/server/test_crl_publisher.cpp', # HA WS-6 CRL follow-ups (#4828/#4831)
      'unit/server/test_kek_routes.cpp', # #2395 track D — KEK rotation REST surface
      'unit/server/test_developer_writes.cpp', # System > Developer and API: Load generator Start/Stop script pins
      'unit/server/test_plugin_page_model.cpp', # System > Plugins and updates: pure panel goldens
      'unit/server/test_settings_plugins_page.cpp', # System > Plugins and updates: page pins and fragment gates
      'unit/server/test_settings_plugins_authz.cpp', # System > Plugins and updates: [pg] the fragments through the REAL probe gates (denial rows: token yes, cookie no)
      'unit/server/test_settings_engine_panel_authz.cpp', # #5882: [pg] Settings Engine Principals panel vs its REST twin through the REAL gates (RBAC off/on personas)
      'unit/server/test_settings_access_review_engine_authz.cpp', # #6744: [pg] Settings Access reviews fragments refuse an engine session (custom-role AccessReview:Read), as the REST twins do
      'unit/server/test_ca_panel_render.cpp', # System > Certificates and secrets: pure CA panel goldens
      'unit/server/test_kek_panel_render.cpp', # System > Certificates and secrets: pure KEK status panel goldens
      'unit/server/test_settings_pki_page.cpp', # System > Certificates and secrets: page pins, page gate, KEK fragment
      'unit/server/test_kek_op_lock_holder.cpp', # #2530 B6 — advisory-lock holder query
      'unit/server/test_pg_session_advisory_lock.cpp', # #2964 round 3 — PgAdvisoryLockKey + aborted-txn unlock recovery
      'unit/server/test_kek_rotate_control.cpp', # #2530 B3/B4 — rotate control-flow ordering + half-commit classification
      'unit/server/test_secret_column_registration_tripwire.cpp', # #2530 C3 — registered-column trip-wire
      'unit/server/test_key_provider.cpp',
      'unit/server/test_rest_mgmt_group_roles_floor.cpp', # #2376: the mgmt-group role graph needs the floored UserManagement:Read
      'unit/server/test_rest_mgmt_group_audit_first.cpp', # #7074: REST group create, add member and remove member store their `attempted` audit row first
      'unit/server/test_rest_mgmt_group_audit_real_auth.cpp', # #7074: the same routes through the production AuthRoutes + AuditStore wiring (no stub in the identity path)
      'unit/server/test_mgmt_group_agent_known.cpp', # #6967/#7074: add member flags an unknown agent id (pure classification, no PG)
      'unit/server/test_rest_guardian_baseline_writes.cpp', # POST/PUT/DELETE /api/v1/guaranteed-state/baselines and POST .../deploy over stub gates: statuses, bodies, attempted/closing audit rows, version tokens, bounds, step-up, same-site
      'unit/server/test_rest_guardian_baseline_writes_real_gate_authz.cpp', # the create/update routes and the deploy/delete routes over the real gates: global-only Write, Push and Delete, service-scoped refusal, MCP-tier refusal, tiers, engine principal
      'unit/server/test_rest_guardian_baselines_real_gate_authz.cpp', # GET /api/v1/guaranteed-state/baselines[/{id}] over the real gates: global-only Read, service-scoped refusal, fail-closed detail audit
      'unit/server/test_rest_rbac_role_reads.cpp', # PR-0b: GET /rbac/roles + /rbac/roles/{role}/permissions fail closed (503) and 404 an unknown role
      'unit/server/test_rest_management_group_detail_degrade.cpp', # #1762 governance round-1: GET /management-groups/{id} fails closed on a degraded member read
      'unit/server/test_engine_aware_visibility.cpp', # #6204: the engine rule in the username-keyed visibility/dispatch resolvers, against real stores
      'unit/server/test_authz_model.cpp', # PR1.4: registry-independent authz model + #1788 per-device visibility (all four arms)
      'unit/server/test_group_role_authority_filter.cpp', # #7858: a group role row the store refuses to create confers no device visibility or dispatch reach (visibility/dispatch resolvers, real stores)
      'unit/server/test_authz_gates.cpp', # service-scope-confinement PR2: require_fleet_read / confine_agent_target
      'unit/server/test_fleet_read_ceiling_routes_authz.cpp', # #3526: ITServiceOwner ceiling through real fleet-read routes (Execution x3, Enrollment, a four-securable table, and the Policy and Workflow sites)
      'unit/server/test_upload_grants_service_scope.cpp', # #3526: GET /api/v1/upload-grants refuses a service-scoped token (real AuthRoutes)
      'unit/server/test_agent_properties_scope_authz.cpp', # #3700: require_scoped_permission on /api/agents/:id/properties
      'unit/server/test_authz_topology_floor.cpp', # #2376: the RBAC-off legacy-fallback topology floor (AccessReview/UserManagement/EnginePrincipal Read)
      'unit/server/test_body_cap_policy.cpp', # #2407: pre-auth request-body cap policy table (method+segment-boundary path -> cap/requires_measurable/metric label)
      'unit/server/test_body_cap_route_inventory.cpp', # #2407: architect-mandated route-inventory coverage — every ACTUALLY REGISTERED POST/PUT/PATCH route resolves to a deliberate class, mechanically scanned from server/core/src at test run time
      'unit/server/test_same_site_write_policy.cpp', # cookie-session writes require a same-site Origin or Referer: pure decision truth table and gate exception-path contract
      'unit/server/test_same_site_write_gate.cpp', # same-site gate behaviour through the real pre-routing pipeline
      'unit/server/test_same_site_write_gate_pg.cpp', # same-site gate over the real session resolver (Postgres-gated)
      'unit/server/test_same_site_exempt_inventory.cpp', # same-site gate exemption inventory, scanned from server/core/src at test run time
      'unit/server/test_mcp_dispatch_coverage.cpp', # Seam PR1: every served MCP tool has a handler; no orphan or dead tool_name branch in mcp_server.cpp (scanned from server/core/src at run time)
      'unit/server/test_mcp_tools_containment.cpp', # Seam PR2: list_quarantined_devices registry tool (gate, scope, degrade, audit, byte identity with the REST body)
      'unit/server/test_mcp_tools_crypto.cpp',     # #6558 PR2: the seven /crypto MCP tools (gate, confinement, audit-first layout write, retry hints, unwired providers)
      'unit/server/test_mcp_tools_dex.cpp',        # #6087: get/set/reset_dex_score_policy registry tools (gates, tiers, approval, If-Match/dry_run, audit-first, audit_persisted, retry hints, unwired providers)
      'unit/server/test_mcp_tools_guardian_baseline.cpp', # create/update/deploy/delete_guardian_baseline registry tools (tier, service scope, RBAC, bounds, rule ids, conflict, approval gate and tickets, attempted-first audit, audit_persisted, retry hints, unwired closures)
      'unit/server/test_revocation_source_degrade_wiring_lexical.cpp', # #7153: LEXICAL check (not behaviour) that server.cpp pre-seeds the CRL source degrade reasons (dns_busy included) and increments the counter under the reason it is handed, and that the service spells dns_busy for both lookup refusals, scanned from the sources at test run time
      'unit/server/test_delivery_pool_metrics_wiring_lexical.cpp', # #7153: LEXICAL pin (not behaviour) that server.cpp registers the delivery pool metrics once and publishes each store under its own label from its own accessors, and that the OIDC resolver pool publisher is registered once and published once on the same tick and `bounded_resolve` counts through `note_outcome` once, scanned from server.cpp and bounded_resolver.hpp at test run time
      'unit/server/test_hw_ci_detail_wiring_lexical.cpp', # #7163: LEXICAL pin (not behaviour) that the hw_ci_detail_fn closure in server.cpp is the one handed to the REST routes and the MCP tools, and that CiRead::WithSections selects get_device_ci_with_sections, scanned from server.cpp at test run time
      'unit/server/test_fleet_read_scope_wiring_lexical.cpp', # S3 (#4041): LEXICAL pin (not behaviour) that the legacy /api/compliance/{id} and the guard page sit on the fleet-read / list-read gate, and that server.cpp wires the guard page's list-read closure once before register_routes
      'unit/server/test_store_wiring_order.cpp', # #3261: every agent_service_/gateway_service_ store setter runs after its member's construction, mechanically scanned from server.cpp at test run time
      'unit/server/test_presence_departure.cpp', # #5678: the one departure->presence mirror both disconnect paths share (pure helper cases)
      'unit/server/test_shutdown_join_order.cpp', # #3495: agent_server_->Shutdown(deadline) runs before the policy-eval/pre-flight/quarantine/schedule joins + the heartbeat fn-null wait, mechanically scanned from server.cpp at test run time
      'unit/server/test_store_worker_pool.cpp', # #3261: StoreWorkerPool submit/quiesce/backpressure/exception-firewall, no HTTP (avoids the unrelated TSan/glibc crash #2504)
      'unit/server/test_dispatch_confined_arms.cpp', # PR1.4: the production per-arm intersection, bound by exact-send-set assertions
      'unit/server/test_command_v1_routes.cpp', # POST /api/v1/commands (#2146): exact send sets over a real AgentRegistry, destructive gate, zero-reach table, audit fail-closed
      'unit/server/test_instruction_execute.cpp', # #2146: the shared instruction-definition execute core + the v1 REST twin; every store is a Ports seam (the [pg]-tagged wedge cases alone use a real ExecutionTracker + reaper)
      'unit/server/test_instruction_authoring_routes.cpp', # #2146 batch C: the v1 instruction-definition and instruction-set authoring twins + the shared request builders (the [pg]-tagged cases use a real InstructionStore)
      'unit/server/test_mcp_instruction_authoring.cpp', # #2146 batch C: the nine MCP authoring twins via tools/call on a real McpServer (the [pg]-tagged cases use a real InstructionStore + ApprovalManager)
      'unit/server/test_dispatch_zero_reach.cpp', # classify_zero_reach: pure cause priority, protective suppression, tokens, retryable (new v1 routes / MCP tools)
      'unit/server/test_dispatch_destructive_gate.cpp', # #3685: Destructive targeting gate — pure verdict + confinement + refusal-string pins
      'unit/server/test_plugin_result_audit.cpp', # registry.write audit extraction from mutating-action output frames (pure) + live ingest on both frame paths
      'unit/server/test_rundown_gate.cpp', # the shutdown rundown behind the registry.write hook (pure): enter/close/drain, the wake-up, a latch race against one close
      'unit/server/test_patch_connectivity_param_gate.cpp', # sg10: patch_connectivity securable follows the `targets` parameter (Infrastructure vs SoftwareDeployment)
      'unit/server/test_printing_clear_queue_gate.cpp', # Wave 9 PR9.1b: printing.clear_queue against the same Destructive targeting gate + AdminOrApproval chokepoint
      'unit/server/test_dashboard_destructive_gate.cpp', # PR6.0b: the same gate wired into POST /api/dashboard/execute
      'unit/server/test_default_certs.cpp',
      'unit/server/test_mcp_route_registration.cpp', # #2542 PR-6: McpServer register_routes(HttpRouteSink&, ...) seam — registration shape + kill-switch-before-auth ordering + server.cpp wiring tripwire
      'unit/server/test_mcp_admission.cpp', # #4309: /mcp/v1/ refuses an empty-tier credential - predicate matrix, admit() effects, and the real routes behind make_admission_auth_fn on all three verbs
      'unit/server/test_mcp_gate_refusal.cpp', # #10831: the pure rewrite of a REST gate refusal into a JSON-RPC error on /mcp/v1/ - id, status to code, carried fields, answers left alone
      'unit/server/test_mcp_server.cpp',
      'unit/server/test_mcp_session.cpp',
      'unit/server/test_mcp_stream.cpp',
      'unit/server/test_mcp_stream_bridge.cpp',
      'unit/server/test_sse_saturation.cpp',
      'unit/server/test_stream_budget.cpp',
      'unit/server/test_mcp_transport.cpp',
      'unit/server/test_process_health.cpp',
      'unit/server/test_patch_manager.cpp',
      'unit/server/test_workflow_engine.cpp',
      'unit/server/test_workflow_wait.cpp', # #2146: the interruptible retry wait (pure, fake clock)
      'unit/server/test_inventory_eval.cpp',
      'unit/server/test_execution_statistics.cpp',
      'unit/server/test_device_token_store.cpp',
      'unit/server/test_device_token_rejection.cpp',
      'unit/server/test_agent_registry_token_revocation.cpp',
      'unit/server/test_software_deployment_store.cpp',
      'unit/server/test_license_store.cpp',
      'unit/server/test_rest_api_t2.cpp',
      'unit/server/test_rest_api_tokens.cpp',
      'unit/server/test_rest_api_tokens_rotation.cpp',   # P2 #11: human token-keyed rotate/confirm REST surface
      'unit/server/test_token_rotation_lookup.cpp',   # P2 #11: derive_rotation_successor, DB-free unit coverage
      'unit/server/test_rest_tag_routes.cpp',   # K-05: REST tag-route authz wiring (CDX-03/CDX-R4-02/B4)
      'unit/server/test_rest_quarantine_routes.cpp',   # CDX-P1-02: REST quarantine-route authz wiring
      'unit/server/test_rest_quarantine_create_gate.cpp', # #6065 PR-Q: REST create gate composed with the real chokepoint + reconciler
      'unit/server/test_rest_api_events.cpp',
      'unit/server/test_openapi_spec_completeness.cpp',   # #3991 F1: ADR-0031 INV-31-4 / #842 unit-test half
      'unit/server/test_rest_software_packages.cpp',
      'unit/server/test_rest_inventory_software.cpp',
      'unit/server/test_rest_inventory_real_gate_authz.cpp', # the four generic inventory reads over the real fleet-read gate: confinement, full pages, deny-first service-token refusal, degrade
      'unit/server/test_rest_inventory_reads.cpp',      # REST v1 generic inventory reads on the shared model: parse, projection, cursor/next_cursor, poison, degrade
      'unit/server/test_rest_software_catalogue.cpp',   # GET /api/v1/inventory/software/catalogue[/versions]
      'unit/server/test_rest_software_components.cpp',  # GET /api/v1/inventory/software/components (SAM-17)
      'unit/server/test_rest_software_curation.cpp',    # software normalisation curation REST routes
      'unit/server/test_rest_dex_app_perf_devices.cpp',   # version-row "which devices" drill: GET /api/v1/dex/perf/app/devices
      'unit/server/test_rest_devices.cpp',   # #4033 (#2146 Batch A): GET /api/v1/devices[/{id}] + agent-count-preview
      'unit/server/test_group_agent_count_preview.cpp',   # #4033: pure shared create-group-preview model
      'unit/server/test_rest_sessions.cpp',
      'unit/server/test_rest_password_routes.cpp',   # #5342: POST /api/v1/users/me/password + /users/{name}/password
      'unit/server/test_rest_guaranteed_state.cpp',
      'unit/server/test_deployment_store.cpp', # ADR-0043: deployment_jobs Postgres migration
      'unit/server/test_discovery_routes.cpp', # A2 discovery surface (Issue 17.1)
      'unit/server/test_enrollment_directory_routes.cpp', # #4031: enrollment/directory/OIDC-config read twins
      'unit/server/test_security_headers.cpp',
      'unit/server/test_on_behalf_guard.cpp', # ADR-1005 PR 1.1 reserved-key guard
      'unit/server/test_principal_quota.cpp', # PR 4.4 per-principal quota cap primitive
      'unit/server/test_ota_transfer_watchdog.cpp', # OTA transfer deadline watchdog (#911 UP-101)
      'unit/server/test_ota_download_bound.cpp', # OTA admission + identity gates over real gRPC (#913/#416)
      'unit/server/test_ota_transfer_rules.cpp', # OTA chunk-write outcome decision (#911/#934/#941)
      'unit/server/test_ota_total_admission.cpp', # server-wide OTA gate occupancy (#913)
      'unit/server/test_ota_audit_key.cpp', # OTA identity-deny audit bucket key (#416/#913)
      'unit/server/test_ota_identity_mtls.cpp', # OTA identity audit bound over real mTLS (#416)
      'unit/server/test_agent_register_mtls_proof.cpp', # WP01: direct-path proof derivation over real mTLS (PG-backed enrollment)
      'unit/server/test_gateway_peer_policy.cpp', # gateway-upstream peer authorization: certificate facts, pin set, admission policy
      'unit/server/test_gateway_peer_guard.cpp', # gateway-upstream peer authorization: guard over real mTLS, descriptor sweep, audit budget
      'unit/server/test_gateway_peer_resolution.cpp', # gateway-upstream peer authorization: boot resolution matrix + boot pin set
      'unit/server/test_server_gateway_peer_options.cpp', # gateway-upstream peer authorization: CLI/env contract
      'unit/server/test_grpc_tls_policy.cpp', # #4722: TLS 1.2 floor + cipher allow-list over REAL handshakes against the production builders
      'unit/server/test_ota_stalled_write.cpp', # TryCancel unblocks a stalled sync Write (#911 UP-101)
      'unit/server/test_server_ota_options.cpp', # OTA CLI/env contract + gRPC bound derivation (#913/#911)
      'unit/server/test_principal_quota_denial.cpp', # PR 4.4 dual-transport classifier lock (#2291)
      'unit/server/test_principal_quota_chokepoint.cpp', # PR 4.4 chokepoint wiring coverage
      'unit/server/test_grpc_on_behalf_enforce.cpp', # ADR-1005 PR 1.1 gRPC end-to-end enforcement
      'unit/server/test_principal_class.cpp', # ADR-1005 PR 1.2 actor-class label
      'unit/server/test_insecure_tls_gate.cpp',
      'unit/server/test_settings_routes_users.cpp',
      'unit/server/test_enrollment_cfg_import.cpp', # WS-6 6.2 one-time legacy enrollment .cfg -> Postgres import
      'unit/server/test_settings_routes_enrollment.cpp', # WS-6 6.2 enrollment mutations: audit rows, atomic bulk, fail-closed
      'unit/server/test_settings_routes_dex_alerts.cpp',
      # Scoring tab routes over TestRouteSink with fake writer deps and apps fn; REST-vs-fragment equivalence - no store, no [pg]
      'unit/server/test_settings_routes_dex_scoring.cpp',
      'unit/server/test_settings_routes_ota_audit.cpp',
      'unit/server/test_settings_routes_cert_upload.cpp', # TLS server key created 0600 / dir 0700, symlink replaced not followed
      'unit/server/test_settings_routes_management_groups.cpp', # stored-XSS regression (mgmt-group name/id escaping)
      'unit/server/test_settings_routes_oidc.cpp',
      'unit/server/test_settings_model.cpp',        # #4028 — pure Settings read-twin builder unit tests
      'unit/server/test_settings_read_twins.cpp',   # #4028 — REST v1 read-twin route coverage
      'unit/server/test_echo_retention_tiers.cpp',   # Echo retention tier TSV parser + depth arithmetic (pure)
      'unit/server/test_settings_page_ui.cpp',      # pure-string pins: 21 panels + static h1 on the /settings page
      'unit/server/test_settings_general.cpp',      # System General page: runtime/events renderers, routes, page pins
      'unit/server/test_plugin_signing_helpers.cpp',
      'unit/server/test_store_errors.cpp',
      'unit/server/test_static_js_bundle.cpp',
      'unit/server/test_settings_security_ui.cpp', # Security and sign-in page: pure panel renderers + page pins + no-PG route cases
      'unit/server/test_groups_enrolment_render.cpp', # Groups and enrolment page: pure enrolment fragment renderers
      'unit/server/test_groups_render.cpp', # Groups and enrolment page: pure group tree / detail / members renderers
      'unit/server/test_groups_page.cpp', # Groups and enrolment page: /groups gate, headers, template contract
      'unit/server/test_groups_js.cpp', # Groups and enrolment page: string pins on yuzu-groups.js
      'unit/server/test_nav_shells.cpp',            # app shell: nav model, renderer, marker swap, per-page active item
      'unit/server/test_integrations_panels.cpp',   # System Integrations: MCP/Gateway panels, MCP form parser + POST handler
      'unit/server/test_integrations_page.cpp',     # System Integrations: page route, page + script pins
      'unit/server/test_name_lookup_memo.cpp',      # Operate O1: the per-render definition-name memo (stop on first read failure)
      'unit/server/test_approvals_page_render.cpp', # Operate O1: the Approvals page's pure list renderer
      'unit/server/test_executions_page_render.cpp', # Operate O1: the Executions page's pure list and panel renderers
      'unit/server/test_operate_pages_ui.cpp',      # Operate O1: CSP/token/literal-bound pins for the Operate page templates, CSS and controller
      'unit/server/test_workflows_page_render.cpp', # Operate WF-A: the Workflows page's pure definitions/schedules renderers
      'unit/server/test_workflows_page_routes.cpp', # Operate WF-A: the Workflows page fragments (fake gates, no PG)
      'unit/server/test_workflows_page_authz.cpp',  # Operate WF-A: the Workflows page fragments over the real gates ([pg])
      'unit/server/test_dashboard_scope_expression.cpp', # operate-extras E-1: scope_expression on /api/dashboard/execute
      'unit/server/test_scope_attribute_guard.cpp', # operate-extras E-1: attribute allow-check for expression-targeted Send
      'unit/server/test_operate_extras_ui.cpp',     # operate extras: ox- CSS chunk, Dashboard helper markup, controller script pins
      'unit/server/test_result_parsing.cpp',
      'unit/server/test_visualization_engine.cpp',
      'unit/server/test_rest_visualization.cpp',
      'unit/server/test_rest_executions_v1_twins.cpp',
      'unit/server/test_rest_executions_v1_targets.cpp', # GET /api/v1/executions/{id}/targets: per-target list incl. never-reached devices ([pg])
      'unit/server/test_execution_targets_twin.cpp', # get_execution_targets: the shared page body builder and the argument parser (pure, no PG)
      'unit/server/test_execution_cancel_rerun_twins.cpp', # #2146 batch B: cancel/rerun REST v1 + shared sequence, no Postgres
      'unit/server/test_rest_responses_v1_twins.cpp', # #2146 A2-R2: GET /api/v1/responses{,/aggregate,/export}
      'unit/server/test_response_templates_engine.cpp',
      'unit/server/test_rest_response_templates.cpp',
      'unit/server/test_rest_instructions_productpacks.cpp', # #4029: GET /api/v1/instructions*, /api/v1/product-packs*
      'unit/server/test_offload_target_store.cpp',
      'unit/server/test_rest_offload_targets.cpp',
      'unit/server/test_directory_sync.cpp', # ADR-0063: directory_sync Postgres migration
      'unit/server/test_fleet_topology_store.cpp',
      'unit/server/test_viz_routes.cpp',
      'unit/server/test_product_pack_store.cpp',
      'unit/server/test_pg_raii.cpp',
      'unit/server/test_pg_pool.cpp',
      'unit/server/test_pg_exec_params.cpp',
      'unit/server/test_pg_migration_runner.cpp',
      'unit/server/test_pg_hardening.cpp',
      'unit/server/test_pg_migration_skip_predicate.cpp',
      'unit/server/test_pg_template_cleanup.cpp',
      'unit/server/test_offline_endpoint_store.cpp',
      'unit/server/test_agent_registry_presence.cpp',
      'unit/server/test_agent_registry_stream_write.cpp',   # command writes on agent streams: lock scope, write deadline, stream detach (fake stream, no [pg])
      'unit/server/test_agent_registry_log_neutralisation.cpp',   # #5513: register_agent log lines neutralised
      'unit/server/test_agent_registry_plugin_meta.cpp',   # WP06 F31: agent-reported plugin metadata bounded at ingest, never served as docs
      'unit/server/test_secret_codec.cpp',
      'unit/server/test_software_inventory_store.cpp',
      'unit/server/test_software_inventory_reads_v3.cpp', # SAM-33 reads: hosts, change feed, facet health, summary ([pg][software_inventory][reads_v3], shard E)
      'unit/server/test_inventory_blob_v3.cpp',          # pure blob-v3 grammar + install-type table
      'unit/server/test_purl_compose.cpp',               # pure purl composer (purl-spec vectors)
      'unit/server/test_software_catalog_rules.cpp',
      'unit/server/test_software_catalogue_model.cpp',   # pure shared REST+MCP catalogue model
      'unit/server/test_software_list_model.cpp',        # pure SAM-17 lookup list model (totals, status, range)
      'unit/server/test_software_hosts_model.cpp',       # SAM-33 pure hosts model
      'unit/server/test_software_changes_model.cpp',     # SAM-33 pure change-feed model
      'unit/server/test_software_plugin_health_model.cpp', # SAM-33 pure plugin-health model + gauges
      'unit/server/test_vers_range.cpp',                 # pure vers: parser + interval core (SAM-43)
      'unit/server/test_crypto_cbom.cpp',                # /crypto CBOM export: CycloneDX 1.7 shaper + goldens
      'unit/server/test_crypto_library_model.cpp',       # /crypto slice 1: curated table + shared model
      'unit/server/test_crypto_api.cpp',                 # /crypto slice 1: local CryptoApi over the real store
      'unit/server/test_crypto_routes.cpp',              # /crypto slice 1: CryptoRoutes over a fake seam + gate
      'unit/server/test_crypto_widget_catalogue.cpp',    # /crypto widgets: pure catalogue, D13 windows, parsers
      'unit/server/test_crypto_dashboard_layout_store.cpp', # /crypto widgets: layout store (born-on-PG)
      'unit/server/test_revocation_source_store.cpp',   # ADR-0070 R1: registered CRL sources (born-on-PG)
      'unit/server/test_vuln_finding_store.cpp',
      'unit/server/test_vuln_finding_store_adversarial.cpp',
      'unit/server/test_product_normalize.cpp',
      'unit/server/test_product_registry_store.cpp',
      'unit/server/test_software_normalization_pack.cpp',
      # SAM-23 lifecycle: pure evaluator + rule-file parser + embedded seed (no store, no [pg])
      'unit/server/test_software_lifecycle_rules.cpp',
      # SAM-23 lifecycle store (born-on-PG, [pg][store][lifecycle])
      'unit/server/test_software_lifecycle_store.cpp',
      # SAM-24 lifecycle import parsers (csv dispatch, CLE ECMA-428 1.0.0): pure, no store, no I/O
      'unit/server/test_software_lifecycle_import.cpp',
      # SAM-24 lifecycle rules REST routes: fake gates (no PG) + [pg][lifecycle][routes] over the real store
      'unit/server/test_software_lifecycle_routes.cpp',
      # pure per-group collection settings resolver (collection_settings_resolve.hpp): no store, no I/O, no [pg]
      'unit/server/test_collection_settings_resolve.cpp',
      # per-group collection settings store (born-on-PG, [pg][store])
      'unit/server/test_software_collection_settings_store.cpp',
      'unit/server/test_collection_settings_orphan_owner.cpp', # #7274: CollectionSettingsOrphanOwner sweep, guard variants, cap, targeted cleanup, wiring
      # collection-settings REST routes: null-dep shapes (no PG) + [pg][routes] real AuthRoutes gate over ManagementGroupStorePg/RbacStorePg
      'unit/server/test_software_collection_settings_routes.cpp',
      # heartbeat-driven settings push: decide_push table, snapshot and memo rules, golden vectors (fake reads, clock and send)
      'unit/server/test_collection_settings_push.cpp',
      # SAM-33 read routes (hosts, host detail, change feed, summary, plugin health) over injected store reads: no store, no [pg]
      'unit/server/test_software_read_routes.cpp',
      # SAM-36 streamed export: pure parse/chunk/clamp core, then the route over fake page readers (no store, no [pg], no sleeps)
      'unit/server/test_software_export_stream.cpp',
      'unit/server/test_software_export_routes.cpp',
      # SAM-36b XLSX writer: real (tiny) workbooks in a yuzu_test_ dir, read back through minizip; the sheet-byte accounting, the read-back check (damaged zips, and failed writes made with RLIMIT_FSIZE), the pure disk budget, exclusive file creation
      'unit/server/test_software_export_xlsx.cpp',
      'unit/server/test_software_title_dimension.cpp',
      'unit/server/test_software_licensing_store.cpp',
      'unit/server/test_software_licensing_ingestion.cpp',
      'unit/server/test_app_usage_store.cpp',       # Wave 7b PR7b.2
      'unit/server/test_protection_store.cpp',      # protection daily-sync source: Postgres store
      'unit/server/test_certificate_inventory.cpp',  # slice-2 PR 2a-2a: store, ingest seam, lint
      'unit/server/test_app_usage_ingestion.cpp',   # Wave 7b PR7b.2
      'unit/server/test_protection_ingestion.cpp',  # protection daily-sync source: parser and ingest seam
      'unit/server/test_app_usage_routes.cpp',      # Wave 7b PR7b.2
      'unit/server/test_device_inventory_store.cpp',
      'unit/server/test_device_ci_write_pause.cpp', # #7730: write pause + ingest-seam gate
      'unit/server/test_device_ci_read_gate.cpp', # #7730: read gate (pure mapping, bulk page refusal, roster degrade)
      'unit/server/test_agent_decommission.cpp',
      'unit/server/test_app_perf_daily_store.cpp',
      'unit/server/test_app_perf_ingestion.cpp',
      'unit/server/test_app_perf_rollup.cpp',
      'unit/server/test_app_perf_group_reader.cpp',
      'unit/server/test_app_perf_cohort_reader.cpp',
      'unit/server/test_pg_array.cpp',
      'unit/server/test_scim_store.cpp',
      'unit/server/test_scim_store_pg.cpp',
      'unit/server/test_scim_json.cpp',
      'unit/server/test_scim_routes.cpp',
      'unit/server/test_discovery_store.cpp',
      'unit/server/test_discovered_devices.cpp', # Estate E-2: discovered-devices read twin (pure)
      'unit/server/test_discovery_scan_route.cpp',
    ),
    include_directories: [
      include_directories('../server/core/src'),  # private headers (nvd_db.hpp, web_utils.hpp, etc.)
      # C3b cross-check: test_guardian_resilience_schema.cpp includes the agent's
      # resilience_strategy.hpp for resilience_keys to assert the server param-spec
      # table matches the agent parser (contract G9 drift guard). Header-only
      # constexpr — no link to yuzu_agent_core, just the include path.
      include_directories('../agents/core/include'),
      include_directories('../agents/shared'),  # test_egress_classifier_parity.cpp: the agent outbound_address_policy.hpp twin
      # Tag-key pins: test_spark_fleet_tags.cpp includes the agent's
      # spark_heartbeat.hpp (emit_spark_heartbeat_tags),
      # test_guardian_journal_fleet_tags.cpp includes guardian_journal_heartbeat.hpp
      # (emit_guardian_journal_heartbeat_tags), test_guardian_health_fleet_tags.cpp
      # includes guardian_health_heartbeat.hpp (emit_guardian_health_heartbeat_tags,
      # #2298 gate 3 item 6d), and test_guardian_arm_fleet_tags.cpp (rung 9c PR-3)
      # includes guardian_arm_heartbeat.hpp + guardian_io_ceiling_heartbeat.hpp - each
      # asserting the agent's actual emitted keys equal the
      # matching server-side *_fleet_tags.hpp table - a full writer↔reader compile/run
      # bind, no silent zero-reporting drift. Header-only templates - no link to
      # yuzu_agent_core, just the include path.
      #
      # #2240: test_guardian_backend_fleet_tags.cpp includes guardian_backend.hpp
      # (emit_guardian_backend_heartbeat_tag), the first server test TU to pull in
      # guardian_engine.hpp. Its include chain is <yuzu/plugin.h>, kv_store.hpp,
      # guard.hpp and guardian_preserved_tally.hpp (-> common/include/yuzu/log_token.hpp)
      # and spark.hpp: all header-only, found through this block plus the common/include
      # root that yuzu_server_core_dep already carries (server/core/meson.build,
      # its include_directories('include') and '../../common/include'); no link to
      # yuzu_agent_core.
      #
      # #5605: test_guardian_baseline_fleet_tags.cpp is the second such TU: it includes
      # guardian_baseline_heartbeat.hpp (the agent's real baseline emitters) to bind them to the
      # server's guardian_baseline_fleet_tags.hpp table.
      #
      # CONSTRAINT (governance Gate-3 architect). This puts every PRIVATE agent header
      # (78 `agents/core/src/*.hpp` files when #5605 was written, not the 47 this comment once
      # gave) on the include path of every server test TU. It is safe TODAY only because there is
      # zero CASE-INSENSITIVE basename collision (APFS/NTFS resolve case-insensitively,
      # so a Linux-only case-sensitive check under-detects) between agents/core/src/*.hpp
      # and server/core/src/*.hpp,
      # and because server/core/src is listed FIRST so it would win a future clash. A
      # same-named header added on both sides later SILENTLY SHADOWS — there is no
      # diagnostic. Do NOT add a private-agent-src include for any other target, and do
      # NOT solve a future collision by having server PRODUCTION code include an agent
      # header: that would be an upward dependency edge (server → agent), which the build
      # graph does not have and must not gain. The durable fix is to hoist the shared tag
      # keys into one source of truth. NOTE THE SCOPE: that hoist is triggered by spark's
      # rung 2, "when the wire contract changes anyway" - but the GUARDIAN JOURNAL and
      # GUARDIAN HEALTH keys are not part of that wire-contract change, so a rung-2 hoist
      # sweeping only spark would leave the 33 yuzu.guardian_* journal-family counters and 3
      # yuzu.guardian_unhealthy_*/guardian_priority_demoted literals behind while this
      # comment still read as though it covered them. ALL THREE key families must move
      # together; the journal and health sides must be added to #2298's cutover-gate
      # list (not yet filed there as of this commit). Concrete target when it
      # happens: a hand-written header carried by proto/meson.build's
      # yuzu_proto_headers_dep - a DOWNWARD edge for both server and agent, no cycle, no
      # new build-graph node. NOT sdk/, which is the public plugin ABI surface.
      include_directories('../agents/core/src'),
      # test_plugin_result_audit.cpp includes registry_parsers.hpp, whose OS-free includes (user_profile_model.hpp,
      # wire_utf8.hpp) live in agents/shared. WHY it is on the whole executable: include_directories is per target,
      # not per source, so every TU of this executable now sees agents/shared too. The risk is real and silent: a
      # header of the same name in two include dirs is resolved by include-directory order, never a compile error. So a
      # new agents/shared header needs a name no server test header or other include dir of this executable uses
      # (none collide today).
      include_directories('../agents/shared'),
    ],
    # httplib.h is header-only and its Client/Server class layout depends on
    # CPPHTTPLIB_OPENSSL_SUPPORT — yuzu_server_core compiles every TU with
    # https_cpp_args, so any test TU that includes <httplib.h> (directly or
    # via test_route_sink.hpp / workflow_routes.hpp) MUST match or MSVC emits
    # C4743 (vtable size mismatch) and the linked binary crashes with
    # STATUS_STACK_BUFFER_OVERRUN (0xC0000409) on first httplib::Server /
    # ::Client construction. LISTEN_BACKLOG kept aligned for completeness.
    #
    # YUZU_TEST_ENABLE_PG exposes the PostgresTestDb fixture in
    # test_helpers.hpp — only the server suite links libpq, so the guard
    # keeps the agent/echo suites (which share the header) libpq-free.
    # /bigobj: yuzu_server_core_lib already carries it; this target did not, and it
    # links test_mcp_server.cpp (10k+ lines, 263 TEST_CASEs) plus
    # test_mcp_stream_bridge.cpp. Catch2 emits per-TEST_CASE COMDAT sections and
    # MSVC's C1128 limit is a hard 65,279 - so the gap is a build-time cliff on one
    # platform only, with no runtime component. Free on every other compiler.
    cpp_args: https_cpp_args + test_partial_init_args +
              ['-DCPPHTTPLIB_LISTEN_BACKLOG=128', '-DYUZU_TEST_ENABLE_PG',
               # #2407 route-inventory test (test_body_cap_route_inventory.cpp):
               # mechanically scans the real server/core/src tree at test run
               # time rather than hand-copying a route list that would go
               # stale exactly like the thing it's testing.
               '-DYUZU_SERVER_SRC_DIR="' +
               # Backslashes MUST be normalised before this lands in a C string
               # literal. On Windows meson.project_source_root() is a native path
               # (D:\ci\work-0\...), and `\c`/`\w` are invalid escape sequences —
               # the TU either fails to compile or, worse, compiles to a MANGLED
               # path, scans zero files and the inventory passes vacuously. The
               # REQUIRE_FALSE(files.empty()) floor in the test catches the second
               # case, but there is no reason to rely on it. std::filesystem and
               # the Win32 API both accept forward slashes.
               (meson.project_source_root() / 'server' / 'core' / 'src').replace('\\', '/') +
               '"',
               # WS-A4 /dex golden files (test_dex_dashboard_golden.cpp): the build
               # runs out-of-tree, so the committed `tests/unit/server/golden/`
               # directory (one .html per rendered matrix cell) is located via a
               # source-root-relative define, same backslash-normalisation
               # requirement as YUZU_SERVER_SRC_DIR above.
               '-DYUZU_TEST_GOLDEN_DIR="' +
               (meson.project_source_root() / 'tests' / 'unit' / 'server' / 'golden').replace(
                   '\\', '/') +
               '"',
               # test_api_parity_ledger_catalogue.cpp and test_twin_completeness.cpp read the committed API-parity
               # ledger (scripts/ci/api-parity/*.json) at run time; same
               # backslash-normalisation requirement as YUZU_SERVER_SRC_DIR above.
               '-DYUZU_API_PARITY_LEDGER_DIR="' +
               (meson.project_source_root() / 'scripts' / 'ci' / 'api-parity').replace('\\', '/') +
               '"',
               # test_product_normalize.cpp reads the committed normaliser fixture
               # (tests/unit/fixtures/software-estate/normaliser/normaliser_cases.tsv) at run time; same
               # backslash-normalisation requirement as YUZU_SERVER_SRC_DIR above.
               '-DYUZU_TEST_FIXTURE_DIR="' +
               (meson.project_source_root() / 'tests' / 'unit' / 'fixtures').replace('\\', '/') +
               '"'] +
              (cxx.get_id() == 'msvc' ? ['/bigobj'] : []),
    # MSVC's default 1 MiB thread stack reserve is marginal for this binary's
    # deliberately re-entrant tests (e.g. test_mcp_server.cpp's "duplicate id
    # arriving MID-FLIGHT" SECTION, which calls back into the full streamed-POST
    # handler stack from INSIDE a dispatch callback already on that same stack -
    # two nested traversals of the JSON-RPC/session/stream-bridge/dispatch chain
    # in one thread, in an unoptimized debug build). Growing this file's tool
    # table (kTools[]) and test count over time has repeatedly pushed it closer
    # to Windows-specific limits (see the C1128 COMDAT-section-count comment
    # above) - a genuine EXCEPTION_STACK_OVERFLOW (0xC00000FD) here is a stack
    # headroom problem, not a test-logic bug, so the fix is headroom, not
    # touching the recursive test. 16 MiB is reserve only (Windows commits
    # pages on demand), so this costs no real memory unless the recursion
    # actually needs it. GCC/Clang are unaffected (larger default stacks,
    # and no /STACK equivalent needed here).
    link_args: (cxx.get_id() == 'msvc' ? ['/STACK:16777216'] : []),
    # Server unit tests #include <openssl/...> directly (e.g.
    # test_plugin_signing_helpers.cpp). yuzu_server_core_dep does not
    # propagate the OpenSSL include path, so declare it explicitly here
    # rather than relying on the transitive declare_dependency carry —
    # makes the dependency visible to Meson's graph and survives a
    # future static-merge refactor of yuzu_server_core (governance
    # hardening round 1, qe-B2).
    # catch2_nomain_dep (#1648/#3507): yuzu_server_tests supplies its own
    # main() via unit/test_runner_main.cpp (shared with yuzu_agent_tests), so
    # it links Catch2 without Catch2Main.
    # cli11_dep: test_server_ota_options.cpp parses real CLI::App argv in-process
    # to pin the OTA flag/env contract (header-only, no link cost).
    # minizip_dep (server/core/meson.build): test_software_export_xlsx.cpp and the XLSX cases of
    # test_software_export_routes.cpp read the finished workbook back through minizip's unzip API.
    dependencies: [yuzu_server_core_dep, catch2_nomain_dep, cli11_dep, dependency('openssl', required: true, include_type: 'system'), minizip_dep],
  )
  # Sharded 2026-07-13 (#2092 — the split the 2026-07-12 recalibration comment
  # promised): test() entries over the SAME binary, partitioned by Catch2
  # tag filter. '~[pg]' is everything not Postgres-backed; '[pg]' is the
  # Postgres-substrate cases. The complement is exact: every Postgres-touching
  # test carries [pg] and no [pg] test is hidden ([.]), so the shards partition
  # the visible case set with nothing lost or run twice (guard: --list-tests
  # counts, N_all == N_nonpg + N_pg).
  #
  # RE-SHARDED 2026-07-16 (auth.db -> Postgres migration, ADR-0006): that cutover
  # moved the entire auth/scim/mfa/route surface onto Postgres, ~doubling [pg]
  # from ~330 to ~660 cases. Two failure modes surfaced and are fixed here:
  #   (1) ~180 newly-Postgres route/store tests had been left UNTAGGED, so they
  #       ran in the ~[pg] shard — a partition violation (they only skip-not-run
  #       there when a DSN is absent; with a DSN, e.g. every CI leg, they RUN and
  #       inflate ~[pg]). Empirical fix: every case that skips a no-DSN run via
  #       the PG helper now carries [pg] (verified: ~[pg] no-DSN POSTGRES-skips == 0).
  #   (2) the single ~660-case [pg] entry blew the 900s budget on the slow
  #       GHA-hosted macos-15 runner. [pg] is now SPLIT into two balanced shards
  #       by a count-based discriminator (per-case CREATE DATABASE ... TEMPLATE
  #       clone cost is near-uniform, so case-count tracks wall time):
  #         shard A = [pg] AND (routes|store|token)   ~321 cases
  #         shard B = [pg] AND NOT (routes|store|token) ~338 cases
  #       Exact-partition guard: N([pg]) == N(A) + N(B). meson runs all three
  #       entries in parallel, so suite wall time is max(shard).
  # Budgets are sized for the *contended* Wee Tam box, not per-op cost:
  # ~[pg] = 600s (quiet Windows ~231s); each [pg] half = 600s (each is ~half the
  # old 900s full-[pg] load, so 600s is generous even under Wee Tam c4 contention).
  #
  # HISTORY / do-not-regress: [pg] was raised 600->900 on 2026-07-14 when the
  # fsync-bound CREATE DATABASE ... TEMPLATE + DROP DATABASE WITH (FORCE) (~20x
  # costlier on Windows) hit exactly-600s TIMEOUTs. The two fixes that pattern
  # blamed have since LANDED and are verified live on Wee Tam (2026-07-21):
  # per-agent Postgres (#2094; 4 clusters :5433-:5436) AND durability-off
  # (fsync/synchronous_commit/full_page_writes; scripts/ci/ensure-postgres.sh +
  # deploy/windows/Provision-Windows-Runner.ps1). Do NOT "return [pg] to 600":
  # the residual is NOT Postgres durability — it is box-wide concurrency
  # contention. Wee Tam runs 4 CCD-pinned runners on ONE host; affinity partitions
  # cores but not DRAM bandwidth, the shared disk, or the Defender minifilter, so
  # every heavy suite's wall time scales with how many Windows jobs share the box
  # (measured server ~[pg]: c0 289s -> c4 603s; [pg] up to 816s at c4). The real
  # fix is the Test-phase concurrency gate in ci.yml (scripts/ci/with-test-slot.sh
  # caps concurrent heavy Windows test phases per box), NOT a bigger budget —
  # raising a number just moves the cliff. A real hang is still bounded by the
  # job-level timeouts (90-120 min in ci.yml, 60 min in nightly.yml). The Catch2
  # cleanup/sweep listener (test_pg_template_cleanup.cpp) fires in all shards —
  # idempotent, harmless without a DSN. Constraints the shards must keep:
  #   - only tag-filter specs may appear as POSITIONAL args (flake-retry.py
  #     strips positional tag specs before an isolated case retry). Each [pg]
  #     half is ONE comma-OR spec (Catch2 ORs inside a single arg; multiple
  #     positional args AND, not OR).
  #     Catch2 OPTION flags (--long form, e.g. --allow-running-no-tests on an
  #     all-skip-on-macOS shard) are permitted: they are not positional, so
  #     the selftest exempts them from the tag-spec pin, and the whole-shard
  #     enumeration re-run preserves them (still needed for a DSN-less
  #     all-skip). The ISOLATED SINGLE-CASE retry does NOT preserve
  #     --allow-running-no-tests specifically — it strips that flag so a
  #     comma-containing case name can never silently zero-match-and-succeed
  #     (2026-08-17, see scripts/ci/flake-retry.py's _cmd_for_case_retry);
  #   - no entry name may be a substring of another (flake-retry maps
  #     meson-junit names by longest substring match) — 'shard A'/'shard B'/
  #     'shard C'/'shard D'/'shard E'/'shard F'/'shard G'/'shard H'/'shard I'/
  #     'shard K'/'shard L'/'shard M'/'shard N'/'shard O' (no J, no P: merged
  #     away 2026-10-11, see the priorities comment below), 'server pg smoke',
  #     and 'server unit tests' are
  #     pairwise non-substring. The Windows CI test-phase-split PR (#3443,
  #     2026-08-28) added a second non-pg 'shard C' ('server unit tests
  #     shard C', distinct from the pg 'server pg unit tests shard C') —
  #     the full prefixed names stay pairwise non-substring (checked: neither
  #     contains the other, since 'server pg unit tests shard C' never
  #     contains the contiguous text 'server unit tests shard C').
  #   - UPDATED Phase 2 (#3443) — this used to say ci.yml's Linux Test step
  #     hardcodes the full pg shard name list with "No automated check
  #     enforces this yet"; that was true before Phase 1 and is stale now.
  #     Since Phase 1, the 14 pg shards (A-O without J: the original ten,
  #     plus K, L, M, N, O added 2026-08-28 through 2026-10-11, minus J and P
  #     merged into I and M on 2026-10-11) are
  #     selected structurally via `--suite server-pg` — adding/splitting/
  #     rebalancing a shard needs only the right suite: kwarg here, ci.yml
  #     is untouched, and the partition invariant below proves the property.
  #     ci.yml DOES still hardcode BY NAME: the 4 non-pg server shards
  #     (A-D), 'mcp bridge teardown allocation budget', 'guardian cache
  #     allocation-failure sweep', 'outbound credential injection freed blocks',
  #     'server pg shard partition invariant', 'dex link no presentation
  #     symbols', 'reregistration audit budget allocation failure', and (Phase
  #     2) 'server pg smoke' — renaming any of those, adding a server entry
  #     outside the suites it selects, or adding a new top-level `suite:`
  #     anywhere in the build (tests/meson.build or the root meson.build —
  #     see the 'gateway' suite, registered there, not here), still needs a
  #     matching ci.yml update in two places: the test step and the selection
  #     check before it. A renamed entry fails LOUD (meson errors on an
  #     unmatched positional test name), and the check fails on a new entry
  #     that nothing selects — verify with meson test --list
  #     against each ci.yml invocation before trusting a change to either side.
  # If a quiet leg pushes a shard past the #2093 80%-of-budget warning, the first
  # move is the concurrency gate / per-op cost (Defender TEMP exclusion, RAM disk),
  # then split or rebalance — raising the number is the last resort, not the first.
  #
  # #2395 split the non-PG '~[pg]' entry, which had reached 603/600s (101%) on
  # Windows and tripped the #2092 unrecovered-timeout gate. The suite was already
  # AT budget: 18 added cases (~0.5%) were the straw, not the cause — at 100% any
  # PR adding a single test trips it. Split rather than a timeout bump, which is
  # what the warning itself asks for.
  #
  # Partition is by [auth]+[mcp] vs the rest, chosen by MEASURED TIME, not case
  # count: [auth] alone is ~14s of the ~35s local total and dominates everything
  # else ([mcp] 4.1s, [rest] 0.8s, [dex] 0.5s, the rest <0.5s each). The result is
  # lopsided by count (430 vs 3057 cases) and balanced by time (~17.5s vs ~26s) —
  # a timeout cares about seconds. Verified an exact partition: 430 + 3057 = 3487,
  # Catch2's own counts. Catch2's native --shard-count/--shard-index would be
  # tidier but is DELIBERATELY not used: those are options, not positional specs,
  # so flake-retry.py's _cmd_without_test_specs would keep them across an isolated
  # case retry and silently filter out the very case being retried.
  #
  # WINDOWS CI TEST-PHASE-SPLIT (#3443, 2026-08-28): two more carves, sized by
  # WINDOWS per-case time (0.34-1.40s/case across the old pg shards, so count
  # alone would misbalance) rather than by case count:
  #   pg: shard C (640 cases, the Windows makespan floor at 310s) split into
  #     C (320 cases, kept) + K (320 cases, carved: 10 named store tags —
  #     policy_store/instruction_store/ca_store/device_token/tag_store/bundle/
  #     pki/offload_store/webhook_store/baseline_store — none claimed by any
  #     other shard's filter). Exact partition verified locally against the
  #     real binary (640 = 320 + 320; re-verified governance 2026-08-28, the
  #     "832 = 406 + 426" figure this comment originally carried was wrong —
  #     see the shard-K-specific comment below for the same correction); a
  #     DSN-less run of K exits 0 (same as C's own precedent, no
  #     --allow-running-no-tests needed).
  #   non-pg: shard B split into B (kept, narrowed by excluding auth/mcp/cel/
  #     viz/scope/dispatch/nvd/dex, already carved to A/its own [auth][mcp]
  #     split earlier) + a NEW non-pg 'shard C' (the six excluded tag groups).
  #     Named 'shard C', not 'shard B2' — the pairwise-non-substring rule
  #     above rejects any name that is a substring of another live entry;
  #     'shard B2' is not itself a substring hazard, but 'shard C' keeps the
  #     single-letter-per-shard convention this file already uses everywhere
  #     else, and the pg/non-pg 'shard C' pair is proven non-colliding above.
  # This is shared infrastructure (`tests/meson.build` is not platform-gated),
  # so both new shards run on Linux too, not only Windows — Linux's own pg
  # shard count moves from 10 to 11 as a direct consequence; see the
  # "Worst-case job-budget arithmetic" note in docs/ci-architecture.md for
  # what that does to the Linux degenerate-case timeout ceiling.
  #
  # NON-PG SHARD D (staged Windows measurement follow-up, same date range as
  # PR #3677's own widening pushes): shard B's own [body_cap] tests carved
  # out, sized this time by LOCAL Linux per-case TIME (--durations yes), not
  # case count — the lesson from shard C above (case-count split "is the
  # starting point, not a tuned result") applied. [body_cap] is 20 of B's
  # then-1969 cases (1%) but 16.58s of B's 39.60s measured total (42%): real
  # httplib loopback round-trips (test_body_cap_policy.cpp,
  # test_body_cap_route_inventory.cpp) cost ~40x an average case here. This
  # is a FROZEN single-run measurement (case counts/times at the moment this
  # carve was made, before #3677's own fix round separately landed 2 new
  # untagged cases into B) — do not read "1969"/"1949" as current totals,
  # and do not bump them on a future shard-B change; check-pg-shard-
  # partition.py's live count against the real binary is the current-state
  # source of truth. Filter repeats B's own exclusion suffix rather than
  # bare [body_cap] (26 cases repo-wide; 6 already belong to shard A, via
  # [mcp], and must not be double-claimed — verified empirically, not shard
  # C, which claims none) — verified 20 + 1949 = 1969, exact partition of
  # B's pre-carve population AT THE TIME OF THIS CARVE.
  # 2026-10-22 (#4882, #2600; test hot spots): non-pg shards re-cut from MEASURED
  # per-case time, braga (macOS debug, --durations yes, one shard at a time).
  # Before: A 27.1 s, B 77.5 s, C 4.8 s, D 39.5 s. Shard D was 34 s of regular-
  # expression passes over every server source file (the route inventory's two
  # memoised passes, 24.2 s + 10.1 s); #4882 replaced them with linear finds
  # (tests/unit/server/route_registration_scan.hpp, source_scan.hpp), so D is
  # now 5.6 s and no longer a floor. B's four heaviest independent tags move to C
  # as `~[pg]~[auth]~[mcp][tag]` clauses and B and D gain the matching `~[tag]`
  # suffix: [oidc] 12.1 s, [retention] 8.0 s, [readyz] 5.6 s, [tls] 5.2 s.
  # After: A 14.3 s (filter untouched: the 27 s above included about 12 s of the idle, elevation
  # and posture sleeps that the seams removed), B 38.4 s,
  # C 37.9 s, D 5.6 s. --list-tests counts on one binary, before -> after this
  # filter edit: B 4783 -> 4493, C 1139 -> 1429 (+290 = the four tags), D 24, A
  # 786; the non-pg total (6732) is unchanged, no case lost or duplicated.
  # D's priority drops 48 -> 10 (now the lightest; A 20, C 45, B 50 stay distinct).
  # 2026-10-23 (dev merge): dev's step-up route-inventory test brought one case that still ran
  # two std::regex passes over the source tree ('kRequired labels equal the in-handler
  # step_up_fn labels', test_step_up_route_inventory.cpp): 19.7 s of D's 25.2 s on braga (macOS
  # debug, --durations=yes, one process). It now uses find_step_up_calls
  # (route_registration_scan.hpp, a literal find): 0.08 s. All four non-pg shards run together
  # (macOS debug, one run): A 17.1 s, D 7.9 s, C 38.2 s, B 46.7 s.
  # Windows MSVC debug (kingsley, 2026-10-22, one process per shard run back to
  # back, one sample): A 67.0 s, B 142.2 s, C 91.1 s, D 0.55 s; the four moved tags
  # alone: [oidc] 61.5 s, [retention] 8.2 s, [readyz] 4.5 s, [tls] 5.9 s (so
  # [oidc] is 5x its macOS cost and is most of C). D was 124-131 s on the Windows
  # build host before the scan change (#4882; a different harness, so not a
  # like-for-like delta). B is still the
  # non-pg floor. A candidate that also moves [rest] from B to C measured B 121.2 s,
  # C 110.5 s (max -15%); it is under the 25% bar (a re-cut must cut the longest shard by more than a
  # quarter to be worth its churn), so the tag set stays.
  test('server unit tests shard A', server_test_exe,
       args: ['~[pg][auth],~[pg][mcp]', '--durations=yes'], suite: ['server', 'server-nonpg'], timeout: 600,
       priority: 20)
  test('server unit tests shard B', server_test_exe,
       args: ['~[pg]~[auth]~[mcp]~[cel]~[viz]~[scope]~[dispatch]~[nvd]~[dex]~[body_cap]~[oidc]~[retention]~[readyz]~[tls]', '--durations=yes'],
       suite: ['server', 'server-nonpg'], timeout: 600, priority: 50)
  # server unit tests shard C — carved from shard B 2026-08-28 (Windows CI
  # test-phase restructuring, #3443): six tags whose combined case count
  # (820 of B's 3150) made B the floor of the Windows non-pg step. Case-count
  # split only — B's own per-case cost was measured uniform-ish on Windows
  # (0.05 s/case for the whole shard), but these six tags were never measured
  # INDIVIDUALLY before this split, so this is the starting point, not a
  # tuned result; the staged Windows measurement protocol
  # (docs/ci-architecture.md "PG coverage by platform") rebalances by
  # measured wall time, never by case count alone.
  test('server unit tests shard C', server_test_exe,
       args: ['~[pg]~[auth]~[mcp][cel],~[pg]~[auth]~[mcp][viz],~[pg]~[auth]~[mcp][scope],~[pg]~[auth]~[mcp][dispatch],~[pg]~[auth]~[mcp][nvd],~[pg]~[auth]~[mcp][dex],~[pg]~[auth]~[mcp][oidc],~[pg]~[auth]~[mcp][retention],~[pg]~[auth]~[mcp][readyz],~[pg]~[auth]~[mcp][tls]', '--durations=yes'],
       suite: ['server', 'server-nonpg'], timeout: 600, priority: 45)
  # server unit tests shard D — carved from shard B (staged Windows
  # measurement follow-up, see the PR #3677 comment thread): [body_cap]
  # alone, chosen by LOCAL Linux per-case TIME measurement (--durations
  # yes), not case count — 20 cases, 16.58s of shard B's then-39.60s
  # measured total (41.9%), by far the single largest tag by time despite
  # its small case count. FROZEN single-run measurement, taken before
  # #3677's own fix round separately landed 2 new untagged cases into B —
  # do not read these as current totals or bump them on a future shard-B
  # change; check-pg-shard-partition.py's live count against the real
  # binary is the current-state source of truth. These are real httplib
  # loopback round-trips (test_body_cap_policy.cpp,
  # test_body_cap_route_inventory.cpp), not pure in-process assertions, so
  # their per-case cost (~0.83s average) is ~40x the shard's own overall
  # per-case average (~0.02s) — exactly the kind of outlier case-count-based
  # splitting misses. The filter repeats shard B's own exclusion suffix
  # (not bare [body_cap], which matches 26 cases repo-wide — 6 of them
  # already belong to shard A via [mcp] and must not be double-claimed;
  # none land via shard C's tags): verified locally, 20 + 1949 = 1969,
  # exact partition of shard B's original population AT THE TIME OF THIS
  # CARVE.
  # A DSN-less run needs no --allow-running-no-tests: none of these are
  # [pg]-tagged (confirmed: '[pg][body_cap]' matches zero cases).
  # (Superseded 2026-10-22: D's priority is now 10, see the re-cut note above shard A.)
  # Priority 48 (between C's 45 and B's 50): even after this carve, B's
  # REMAINING population still measures larger than D (23.02s vs 16.58s,
  # both drawn from the same 39.60s baseline) — D isn't the new floor, B
  # still is. Not ranked against C's own priority precisely: C's 45 predates
  # any time measurement (case-count only, its own comment says so), and D's
  # 16.58s isn't on the same measured baseline as C's unmeasured population,
  # so this ordering is a reasonable placement, not a claimed comparison.
  # Shard D also holds six step-up route-inventory cases (test_step_up_route_inventory.cpp) that
  # carry [body_cap] only as a PLACEMENT tag: each walks the whole route-source tree (cached per
  # process; a pattern pass of ~10 s on Linux before #4882, a linear scan now, see the 2026-10-23 note
  # above), which kept them out of the heavier shard B. Tagging them
  # [body_cap] moves them with no change to either filter, so flake-retry.py's verbatim non-pg
  # spec pin and this partition are untouched; the file's header comment names them.
  test('server unit tests shard D', server_test_exe,
       args: ['[body_cap]~[auth]~[mcp]~[cel]~[viz]~[scope]~[dispatch]~[nvd]~[dex]~[oidc]~[retention]~[readyz]~[tls]', '--durations=yes'],
       suite: ['server', 'server-nonpg'], timeout: 600, priority: 10)
  # [audit_store] is in shard A's OR-list because ADR-0040 moved that whole file
  # onto PG in one change: without it, every one of its cases lands in B, which
  # is the heavier half already. MEASURED on Linux at that change's head, same
  # box, live PG: A 89.7s -> 95.8s, B 116.0s -> 113.4s. That is a ~3% shift, not
  # a rescue — the ~1.9x case-count drift between these two halves PREDATES this
  # change and is not addressed here. The partition is preserved
  # (N([pg]) == N(A) + N(B)); if you add a tag to one side, exclude it on the
  # other in the same edit.
  #
  # RE-BALANCED 2026-08-15: measured case counts had drifted to 586 (A) vs 1361
  # (B) — a 2.3x split, up from the ~1.9x already flagged above — and B was
  # TIMEOUT-ing at 600s on Linux and Windows both (#2092/#2093's own warning:
  # "split the suite or rebalance before this flakes"). [rbac_store],
  # [guaranteed_state_store] and [response_store] moved to A by the same
  # AUDIT_STORE precedent above — each is a dedicated store's own tag, confined
  # to that one test file, same shape as [audit_store] (verified: `grep -rl`
  # each tag matches exactly one file). Moves 207 cases (93+61+53), landing at
  # 793 (A) / 1154 (B) — better, not perfect; [custom_props] was considered and
  # left out because it also tags test_props_scope_authz.cpp (a scope-authz
  # suite, not pure store CRUD), so its per-case PG cost isn't confirmed uniform
  # with the others.
  #
  # PR1.6a review remediation (same day) additionally moved [operator_surface]
  # (the 3 new upload-grant MCP-twin PG integration tests) to A the same way —
  # untagged, all 3 would land in B, which is already the heavier half and had
  # separately reached 600.57/600s (killed by TIMEOUT) on CI before this move.
  # Partition preserved: N([pg]) == N(A) + N(B).
  #
  # RE-BALANCED (ADR-0048, LicenseStore, 2026-08-15/16): B kept growing as
  # sibling Wave 2 stores merged in and kept TIMEOUT-ing on Windows (and
  # eventually Linux) even after this store's own [license_store] (33 cases,
  # confined to test_license_store.cpp) was moved off it once already.
  #
  # RE-BALANCED AGAIN 2026-08-16 (PR #3156 review-response round, cherry-picked
  # here — 3f0796777, now also merged to dev via #3156 itself): the day after
  # the rebalance above, B TIMEOUT-ed again — 66 new/extended PG-backed cases
  # split 25/41, landing B's already-heavier share disproportionately. A
  # same-day two-shard fix (moving more tags onto A) was reviewed and rejected
  # before merge: A's own prior measurement (0.616s/case, already 84% of
  # budget) is a HIGHER per-case rate than B's, contradicting the
  # "near-uniform per-case cost" premise these rebalances lean on —
  # concentrating more cases onto the already-more-expensive shard projected
  # to ~577s (96%), likely relocating the timeout rather than fixing it.
  #
  # SPLIT INTO THREE SHARDS instead. The store-heavy tag set (expensive: real
  # CREATE DATABASE ... TEMPLATE clones per case, unlike lighter route/handler
  # tests) is itself split across two shards rather than concentrated in one:
  #   shard A = [routes]/[store]/[token]
  #   shard B = [audit_store]/[rbac_store]/[guaranteed_state_store]/
  #             [response_store]/[operator_surface]/[guardian_routes]/
  #             [workflow]/[deployment_store]/[license_store], minus anything
  #             already in A
  #   shard C = everything else [pg]-tagged
  # [license_store] folded into shard B's tag list on the cherry-pick (not
  # present on PR #3156's branch, which has no reason to know about this
  # store) — same confined-to-one-file precedent as every other tag in that
  # list, re-verified against this merge's actual case counts via --list-tests
  # on the built binary, not assumed from either side's pre-merge numbers.
  # Partition preserved: N([pg]) == N(A) + N(B) + N(D) + N(E) + N(I) + N(F) +
  # N(G) + N(J) + N(C) + N(H) (adversarial-review COD-P1-001/K5: an earlier
  # version of this comment omitted F and G, which don't appear until further
  # below in this file — the omission was prose-only, the filters and the
  # verified sum at line ~1062 were always correct). (shard B split into B+D
  # on 2026-08-16, shard C split further into C+E on 2026-08-17, shard A
  # split into A+H on 2026-08-22, shard E split into E+I and shard G split
  # into G+J on 2026-08-25 — see the blocks below.)
  #
  # SPLIT INTO A+H on 2026-08-22 (#2185-adjacent — same "reddening dev,
  # unclassifiable TIMEOUT, no failing case on enumeration re-run" signature
  # #3322 diagnosed for shard E on 2026-08-19): shard A reached 600.12/600s
  # TIMEOUT on Linux gcc-15/clang-21 across a whole day's worth of dev pushes
  # (confirmed via CI history: 549-580s on quiet runs, TIMEOUT under any
  # added load, unrelated to any single PR — a #2093-style creep from many
  # small additions, same as every prior split on this file). Per the
  # standing house rule ("if it warns, split shard C itself" — the C->C+E
  # precedent) and the "measure, don't just count" rule this file's own
  # history rejected an unmeasured split for once already: the boundary was
  # DESIGNED via an exhaustive tag-partition check (every candidate tag
  # cross-referenced against every OTHER file using it, so no case straddling
  # two shards, no case left in neither) and then VERIFIED on the built
  # binary both ways — exact partition (`--list-tests`: A 251 + H 313 = 564,
  # matching the pre-split undifferentiated shard A exactly; at the time of
  # the split, the full 8-shard sum A+B+D+E+F+G+C+H = 2270 matched the
  # binary's total [pg] case count — since risen to 2290 as later governance
  # rounds restored migration-only tests found to be sole regression coverage
  # for named catastrophic properties; re-verify the sum against --list-tests
  # rather than trusting either number as current) and real wall-time
  # against live Postgres, local :5433, quiet box:
  # A 89.6s (251 cases, 4296 assertions), H 102.4s (313 cases, 27707
  # assertions) — both ~15-17% of the 600s budget even before accounting for
  # CI's ~2x contention multiplier. H's per-case rate (0.327s) is slightly
  # CHEAPER than A's (0.357s) despite carrying more cases, consistent with
  # the "store-CRUD cases cost more than route-handler cases" premise below.
  #
  # shard H carves out four DOMAINS that were only in shard A because they
  # happen to carry the broad [routes]/[token] category tags shard A claimed
  # unconditionally BEFORE this split (shard A's pre-split clause had no
  # exclusions — everything HERE already only reached A because no OTHER
  # shard's clause tolerated routes/store/token; docs-writer, governance Gate
  # 2 2026-08-22 — the parenthetical previously read present-tense against
  # code that, three lines below, now plainly does carry exclusions):
  # SCIM routes (test_scim_routes.cpp, 208 cases),
  # DEX routes (test_dex_routes.cpp + one case in test_dex_perf_model.cpp:916
  # that also carries [pg][routes][dex], 37 — adversarial-review COD-P2-005/K4
  # caught the initial 36-only count; the partition was never affected, only
  # this prose), the whole MFA route surface (test_auth_routes_mfa.cpp +
  # test_settings_routes_mfa.cpp via the shared [mfa] tag, 34+14=48), and
  # token rotation (test_api_token_store.cpp's [rotation]-tagged subset +
  # test_rest_api_tokens_rotation.cpp + test_engine_principal_lifecycle.cpp +
  # test_mcp_server.cpp's [token][rotation] cases, 95+25+2+5=127) —
  # 101+37+48+127=313, matching H's verified --list-tests count exactly. Each
  # carve-out tag was checked
  # against every OTHER file using it to confirm the exclusion added to A
  # below can't orphan a same-tag case that belongs in a DIFFERENT shard
  # (e.g. [mfa] alone would be unsafe — test_mfa_step_up.cpp/test_mfa_qr.cpp/
  # test_mfa_store.cpp/test_totp.cpp also carry it but never with [routes],
  # so they were never in A and are untouched either way; [rotation] alone
  # would be unsafe too — test_rotation_sweep_naming.cpp/
  # test_rotation_warn_dedup.cpp carry it with no [pg] tag at all, never
  # shard candidates). H's own clauses require the SAME co-tag ([routes] or
  # [token]) shard A's own clause already required, so nothing changes
  # about which cases were ever reachable from A — only which of two A-side
  # shards now claims them. 313 cases, 55% of the pre-split 564 — the larger
  # half on a case-count basis but NOT the larger half on time (see the
  # measured numbers above: H's per-case rate is the cheaper of the two, so
  # 313 cases lands at 102.4s vs A's 251 at 89.6s — close to balanced by
  # wall-time despite the count skew). All of H's cases are [pg]-tagged
  # store/route behaviour tests with no non-DSN survivor — confirmed on the
  # built binary (no-DSN run: exit 4 without the flag, exit 0 with it) —
  # needs --allow-running-no-tests like shard D.
  # Priorities of the 14 server-pg shards (higher starts first, so the heaviest
  # shard is never left to start last). 2026-10-11 (maintainer limit: at most
  # 14 pg shards): shards J and P were merged into I and M on 2026-10-11 to
  # stay at 14 pg shards, so the names J and P no longer exist. The merge is
  # set-identical: the surviving entry's spec is the earlier shard's clause
  # list followed by the merged-away shard's clause list VERBATIM (M then P;
  # I then J), every clause keeping its own exclusions, so no case moved
  # between any other shards (proven with --list-tests on the built binary:
  # 4729 [pg] cases before and after, zero duplicates, merged M = old M + old
  # P = 278 cases, merged I = old I + old J = 550, every other shard identical).
  # Ranking basis: the MEASURED Windows per-shard times of the 16-SHARD
  # layout (weecolin, 4-wide, 2026-10-11, 23/23 OK; measured BEFORE the merge,
  # not on the merged layout): A 393s, F 347s, E 335s, D 287s, G 256s, O 247s,
  # H 246s, L 236s, N 228s, C 185s, K 176s, J 173s, I 169s, P 148s, B 140s,
  # M 83s. ESTIMATES for the merged shards (sums of those measured times;
  # they slightly overstate because process startup is shared): merged M
  # (M + P) 83 + 148 = 231s on Windows (Linux 135 + 100 = 235s, 16-shard Linux run), merged I
  # (I + J) 169 + 173 = 342s on Windows (Linux 119 + 119 = 238s); both below
  # shard A's measured 393s on Windows (estimates; MEASURED on the merged layout, Windows
  # 4-wide: I 398s, A 393s, M 239s; Linux: I 307s, A 284s, M 264s, so merged I is the
  # longest pole by a small margin and the top shards are within noise of each other). Linux ordering of the
  # 16-shard layout is similar (15-shard Linux times: A 258s, C 254s, E 243s,
  # F 234s, G 200s, D 194s, O 194s, L 170s, N 168s, H 165s, M 148s, I 136s,
  # J 133s, K 115s, B 113s; P 100s in the final run). Merged priorities
  # (all distinct): A 260, F 250, I 245, E 240, D 230, G 220, O 210, H 200,
  # L 190, B 186, M 185, N 180, C 170, K 215 (160 until the 2026-12-25 move
  # from F); the old values 150 (J), 140 (I), 130 (P) and 110 (M) are gone (B moved
  # from 120 to 186 on 2026-10-22, see below). Sparse scale, above the non-pg shards'
  # 20-50. Re-rank from fresh measurements of the merged layout when a shard
  # is rebalanced; priority only orders starts, it moves no case.
  test('server pg unit tests shard A', server_test_exe,
       args: ['[pg][routes]~[scim]~[dex]~[mfa],[pg][store],[pg][token]~[rotation]', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 260)
  # H's four clauses each add `~[store]` (fable review, structural hardening):
  # A's own `[pg][store]` clause carries NO exclusions, so any [pg][store]
  # case is unconditionally claimed by A regardless of what else it carries —
  # excluding `[store]` from H therefore can never orphan a case, only ever
  # remove a case H would otherwise have double-run with A. This closes the
  # largest of the two theoretical (currently empty, but not structurally
  # impossible) overlap classes a future case could fall into; the smaller
  # one is NOT closable this way without risking an orphan (Catch2's flat tag
  # algebra can't express "unless it's also elsewhere in H"), so it stays a
  # documented residual, not a bug. The actual hazard shapes (verified by
  # working the filter algebra, gov Gate 2 docs-writer — an earlier draft of
  # this comment named the wrong pairing, one that in fact matches ONLY H,
  # never A, since A's [routes] clause excludes every domain tag and A's
  # [token] clause excludes rotation): a bare [routes][token][rotation] case
  # with NO domain tag (matches A via its undomained-routes clause AND H via
  # its rotation clause), or a [routes]+{scim|dex|mfa}+[token] case with NO
  # [rotation] (matches A via its non-rotation-token clause AND H via that
  # domain's routes clause). Verify with --list-tests that no case matches
  # more than one of H's four clauses before adding a new routes+token-domain
  # tag to any surviving store file.
  test('server pg unit tests shard H', server_test_exe,
       args: ['[pg][routes][scim]~[store],[pg][routes][dex]~[store],[pg][routes][mfa]~[store],[pg][token][rotation]~[store]',
              '--allow-running-no-tests', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 200)
  # shard B SPLIT into B+D on 2026-08-16 (#2092/#2093): the store-tag half had
  # reached 600/600s (100%) and flaked. BALANCED BY TIME, NOT COUNT — case count
  # is not proportional to wall-time (shard C carries ~1082 cases comfortably;
  # this store-tag set of ~428 was timing out, because each store-behaviour case
  # does heavy per-test PG DDL / pre-migrated-template clones). Measured per-tag
  # wall-time (isolated, local :5433 — a proxy; CI under c4 contention is ~2x+):
  # [rbac_store] alone is the whale at ~57s, vs ~48s for the OTHER EIGHT tags
  # COMBINED. So shard B = [rbac_store] alone; shard D = the other eight. This is
  # count-lopsided (93 vs 335) ON PURPOSE — it is the time-balanced split (~57s
  # vs ~48s), and time is what blows the 600s ceiling. Each shard is a strict
  # SUBSET of the former at-600s run, so both are well under budget; B and D are
  # disjoint and together cover exactly the tag set shard C excludes, so the
  # partition N([pg]) == N(A)+N(B)+N(D)+N(C) is preserved (shard C UNCHANGED
  # at the time of THIS split — shard C was later split again into C+E on
  # 2026-08-17, see the shard-E block below).
  # When adding a new [pg] store tag: measure it, put it in whichever of B/D is
  # lighter by TIME, add it to shard C's exclusion list, AND add it to each of
  # shard E's, shard I's, shard G's AND shard J's per-clause exclusion suffixes
  # below (all of them or none — a tag added to D/C but not to every E/I/G/J
  # clause double-runs any future case that also carries one of their category
  # tags; E and I between them hold E's original ten since the 2026-08-25
  # split, G and J likewise hold G's original ten). If [rbac_store] itself
  # grows toward the ceiling, split IT next (it is already the single densest
  # tag).
  #
  # 2026-08-16 (ADR-0051, SoftwareDeploymentStore, PR #3174) followed exactly
  # that recipe for [software_deployment] (66 cases): measured in isolation on
  # this store's own dedicated Postgres container — [software_deployment]
  # 4.0s, vs. shard B ([rbac_store]) 55.2s and shard D (the other eight tags)
  # 31.5s on the same container — D is by far the lighter destination, so
  # [software_deployment] joins D, not B. Also added to shard C's exclusion
  # list per the same instruction (both or neither).
  # 2026-10-22 (#2600; test hot spots): shard M's `[pg][readyz]` clause moved onto
  # shard B VERBATIM, every exclusion kept. Measured on braga (macOS debug, one
  # shard at a time): M 208 s and B 109 s. M's readyz clause alone is about 65 s
  # (PgReachabilityProbe connect-deadline cases) and about 42 s of B was real sleeping
  # in [rbac_store] cases, which RbacStore::age_refresh_state_for_test (and the
  # other *_for_test deadline seams, see the test files) replaced. After: B 135.0 s,
  # M 119.8 s (A 82.5 s, H 116.6 s, K 32.9 s, N 97.8 s, whose filters are untouched). --list-tests:
  # B 131 -> 149, M 420 -> 402 (the 18 readyz cases); the [pg] total (5792) is
  # unchanged, zero duplicates. No new entry (maintainer cap: 14 pg shards). B does
  # not gain --allow-running-no-tests (it carries non-DSN cases, the reason A/B/C
  # survive an all-skip); M keeps its own. This departs from the docs'
  # pairing rule on purpose, see docs/ci-architecture.md (2026-10-22). Priority B
  # 120 -> 186 (above M's 185; all 14 stay distinct).
  # Windows MSVC (kingsley, 2026-10-22, one process per shard, one sample): B
  # 120.7 s, M 386.1 s. The pre-move shards were not re-run in that harness, so
  # the stated test (B and M within 25% of each other, both under the pre-move
  # Windows maximum, M 239 s in CI) cannot be passed or failed from this data:
  # B and M are 3.2x apart and 386 s is a serial wall on a different box than
  # the CI figure. A candidate that moves the [pg][auth_db] clause from M to B
  # measured B 205.4 s, M 319.0 s (max -17%, under the 25% bar), so the layout
  # stays. Priority only orders starts: nine pg shards outrank both B and M, which
  # start 10th and 11th at width 6, so whether M is the last finisher on Windows is
  # unmeasured; the per-case durations that PR #6324 added to the job summary are
  # what to re-cut from next.
  test('server pg unit tests shard B', server_test_exe,
       args: ['[pg][rbac_store]~[routes]~[store]~[token],[pg][readyz]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 186)
  # --allow-running-no-tests: shard D's tags are ALL DSN-gated store
  # behaviour tests, so on a DSN-less platform (macOS, ADR-0035) every case
  # SKIPs and Catch2 exits 4 on an all-skipped run — reddening the leg (#2092,
  # found on the B/D split's first CI). Shards A/B/C survive the same all-skip
  # only because each happens to carry a non-DSN case that runs to completion;
  # D has none, so it needs the flag explicitly. The flag is a no-op where PG is
  # present (Linux/Windows CI): the cases run normally. It is an OPTION, not a
  # positional tag spec — its hygiene selftest exempts --flags from the
  # tag-spec pin, and the whole-shard enumeration re-run preserves it (still
  # needed there for the DSN-less all-skip). The isolated SINGLE-CASE retry
  # strips it specifically, so a comma-containing case name can never
  # silently zero-match-and-succeed instead of honestly failing (2026-08-17,
  # see scripts/ci/flake-retry.py's _cmd_for_case_retry).
  test('server pg unit tests shard D', server_test_exe,
       args: ['[pg][audit_store]~[routes]~[store]~[token],[pg][response_store]~[routes]~[store]~[token],[pg][operator_surface]~[routes]~[store]~[token],[pg][guaranteed_state_store]~[routes]~[store]~[token],[pg][workflow]~[routes]~[store]~[token],[pg][license_store]~[routes]~[store]~[token],[pg][deployment_store]~[routes]~[store]~[token],[pg][guardian_routes]~[routes]~[store]~[token],[pg][software_deployment]~[routes]~[store]~[token]',
              '--allow-running-no-tests', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 230)
  # 2026-08-17 (PR #3174 CI, run 32004956605): shard C STILL TIMEOUT-ed at
  # 600.07/600s on the real contended Big Tam pool after the [software_deployment]
  # move above — the local-measurement projection (sre's own Gate 6 finding on
  # this PR) undersold the real contention multiplier. Per that finding's own
  # recommendation ("if it warns, split shard C itself, not a revert"): shard E
  # carves a further block of tags out of C, the same "broad category" shape
  # shard A already uses for routes/store/token — grep -rl checked before
  # picking the set: most of these 22 tags are multi-file, and the two that
  # are single-file ([agent_service], [notification_store]) are included
  # anyway, since file-confinement was never the safety property being relied
  # on here — the --list-tests case-count/partition verification below is.
  # Verified via --list-tests on the built binary: A 554 / B 93 / D 401 /
  # E 812 / C 271, summing to the unchanged 2131-case [pg] total. All five
  # shards passed a full run against a live Postgres database with zero
  # failures. Like shards A/B/C (but unlike shard D), shard E survives a
  # DSN-less all-skip without --allow-running-no-tests: it carries at least
  # one non-DSN-gated case (verified: no DSN set -> exit 0, 10 passed / 802
  # skipped, not the flag's exit-0-on-zero-match path).
  #
  # 2026-08-17 (PR #3216, service-scope-confinement Phase 0): dev's OWN CI
  # (run 32047363814, head f8c068fe3 — no PR-specific tests at all) TIMEOUT-ed
  # shard E at 600.11/600s on BOTH Linux legs (gcc-15, clang-21) — the E split
  # above already runs at its ceiling with zero of this PR's tests, confirmed
  # via `gh run view` against the dev run itself, not inferred. This PR's own
  # 19 new [pg][auth_routes] cases (test_authz_gates.cpp) then reproduced the
  # identical failure twice more (600.58s, 600.60s) on top of that pre-existing
  # saturation. Per the same "split, don't raise the timeout" house rule the
  # C->C+E split above already established: measured shard E's true LOCAL
  # (uncontended, single combined invocation — NOT summed per-tag runs, which
  # double-count the 275 cases carrying 2+ of E's 22 tags) wall time at 180.45s
  # against a live Postgres instance. [dex] and [mcp] measured as the two
  # heaviest individual tags (39.42s / 38.56s in isolation) and carry the
  # bulk of E's cross-tag overlap with each other and with [rbac]/
  # [guaranteed_state]/[discovery]/[audit] — carving BOTH out together (rather
  # than picking one) empirically confirmed via a real combined run: candidate
  # new-E (20 tags, excludes dex+mcp) = 139.09s local / 702 cases; candidate
  # shard F (dex+mcp) = 47.52s local / 159 cases. 702+159+3(non-DSN skip in E)
  # = 864, matching the unsplit shard E's own 864-case total exactly — zero
  # loss, zero duplication. Verified via a File:Line-identity set-equality
  # script against the built binary's `--list-tests -r xml` output (not case
  # counts alone, which can't detect a same-count swap): A 554 / B 93 / D 407
  # / E 705 / F 159 / C 271, summing to this branch's [pg] total of 2189 with
  # zero pairwise overlap and zero cases missing from every shard. (D/C's own
  # counts drifted from the 401/271 recorded when E was first split, and total
  # from 2131 — dev moved during the same day; this PR's own +19 [auth_routes]
  # cases account for part of the difference, the rest is unrelated same-day
  # merges, neither is this split's concern.) Both new shards passed a full
  # run against a live Postgres database with zero failures: E 138.58s, F
  # 48.30s. Shard E still survives a DSN-less all-skip the same way it
  # already did (the non-DSN cases it carries aren't dex/mcp-tagged). Shard F
  # was verified the same way: no DSN set -> exit 0, 3 passed / 156 skipped —
  # it does NOT need --allow-running-no-tests (unlike shard D, #2092).
  # 2026-08-19 (#3322): shard E timed out at its 600s ceiling on 10 of 14
  # consecutive Linux gcc-15 runs, reddening dev itself — Fail: 0 every time,
  # so nothing was failing, it simply did not finish. E held 608 of the 1876
  # [pg] cases (32%) in one of six shards; at the ~1.0 s/case this suite runs
  # at, that lands exactly on the ceiling.
  #
  # E had already been split TWICE that week (79040f7da carved it out of C,
  # 1a509645e split E into E+F, 0f5fa1638 split F out of E again) and came
  # straight back each time, because each split carved off a SMALL piece —
  # F is only 138 cases — and left E oversized. This one halves it: measured
  # E=329, G=278, against the same 607 distinct cases as before, with ZERO
  # cases in both halves.
  #
  # SPLIT AGAIN into E+I and G+J on 2026-08-25 (PR #3582), combined with a
  # 600->700s timeout bump on all four. Trigger: PR #3582's own real CI run
  # TIMEOUT'd E and G at 600.51s/600.54s with ZERO cross-job contention (the
  # cross-job slot gate acquired in 0s) — a direct diagnostic run on Big Tam
  # (--num-processes 1, no other job on the box) then measured shard E SOLO
  # at ~353-363s, essentially unchanged whether the box was quiet or under
  # deliberate concurrent load from 3 other PRs' full CI runs (within 3%) —
  # so this was never contention, and E's own local-uncontended baseline had
  # roughly DOUBLED since its 180.45s measurement at the 2026-08-19 split
  # (case count grew 329->405, +23%, which alone does not explain a 2x wall-
  # time increase — Big Tam's own per-op cost for this fsync-heavy DDL
  # workload also drifted up over the same window; not further diagnosed
  # here). G had grown 278->351 (+26%) over the same window.
  #
  # Split by case count as a TIME proxy (no live-PG isolated per-tag timing
  # taken this round — case count was treated as adequate given this
  # workload's fairly uniform per-case CREATE DATABASE/DROP DATABASE cost;
  # unlike the B/D split's [rbac_store] whale, no single tag here dominates).
  # Greedy-balanced each ten-tag set into two five/five-ish groups by raw
  # count: E keeps {scim, guaranteed_state, oidc, software_inventory} (193
  # cases); I takes {engine_principal, rbac, custom_props, quarantine,
  # management_group, notification_store} (212 cases) — I DEFERS TO E (each
  # I clause additionally excludes E's four remaining tags; the first
  # attempt without this deferral double-counted 12 cases carrying a tag
  # from each side, caught by --list-tests before trusting it: 193+224=417
  # raw vs 405 OR'd). G keeps {auth_routes, agent_service, authz, echo} (207
  # cases); J takes {saml, result_set, audit, access_review, secrets,
  # discovery} (144 cases) — J DEFERS TO G the same way (without it, 47
  # cases double-counted: 207+191=398 raw vs 351 OR'd). Verified via
  # --list-tests on the built binary: E 193 + I 212 = 405 (old E's total,
  # exact), G 207 + J 144 = 351 (old G's total, exact), all four combined =
  # 756 (old E+G total, exact) — zero cases lost, zero cases duplicated.
  # These four figures (193/212/207/144, and the 405/351/756 sums) are
  # SPLIT-TIME snapshots, not a maintained invariant — like the D/C counts
  # noted elsewhere in this file, they drift as the case population changes
  # and re-verifying them isn't this split's (or any single commit's)
  # concern. Post-#3626-prune (2026-08-26) actuals, for reference only:
  # I=181, E=188 — see the 2026-08-26 note below shard I's definition.
  # E and I both survived a DSN-less all-skip without --allow-running-no-tests
  # at split time (E: 6 non-DSN cases; I: 1) — G and J both needed it, same as
  # old G did (every one of G's original ten tags is DSN-gated;
  # subdividing a DSN-gated tag set keeps every piece DSN-gated). All four
  # ran clean against a live Postgres database with zero failures: local
  # (bigcolin, single container, quiet) wall time E 65.6s / I 34.4s / G(new)
  # 55.6s / J 35.8s — each roughly half its parent's own last-measured local
  # baseline, consistent with the case-count split ratio.
  #
  # The 600->700s timeout bump originally shipped E/I/G/J-only (PR #3582,
  # 2026-08-25) as a DELIBERATE, TEMPORARY exception to this file's own
  # "split, don't raise the timeout" house rule (the C->C+E and A->A+H
  # precedents above never raised it). EXTENDED to all remaining shards
  # (A/B/D/F/H/C) the same day, after dev's own CI (run 32833097478, merge of
  # PR #3466 — no PR-specific pg-shard changes) TIMEOUT'd shard E at 600.51s
  # AND landed shard G at 585-590/600s (97-98%) on all four Linux legs — live
  # confirmation that the 600s ceiling was already tight fleet-wide, not just
  # on the two shards #3582 happened to split. Justification, corrected after
  # Gate 2 governance review (2026-08-25) caught the original wording
  # overclaiming a settled near-term timeline: `docs/postgres-migration-ladder.md`
  # explicitly disclaims one ("mutable state that drains over time, not a
  # contract"), and completing that ladder is architecturally more likely to
  # GROW this population than shrink it — every store that migrates onto
  # Postgres adds its own [pg]-tagged CRUD/behaviour cases, while only each
  # store's narrow, already-thin migrate_from_sqlite backfill suite becomes
  # prunable. So this margin is NOT bought against an expected population
  # shrink — it is a plain safety cushion on top of whatever headroom each
  # shard's own split already earns. Revisit on a fixed cadence, not on an
  # assumed completion date — tighten back to 600, or drop, per shard, once
  # that shard is comfortably under budget. Tracked at issue #3443 (the
  # existing linked home for the pg-shard-reliability lineage) — a prose-only
  # "revisit later" with no dated/metric trigger has this file's own track
  # record of being forgotten until the next stale-pin incident forces it.
  test('server pg unit tests shard E', server_test_exe,
       args: ['[pg][scim]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp],[pg][guaranteed_state]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp],[pg][oidc]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp],[pg][software_inventory]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 240)
  # 2026-08-26 (#3626): shard I's one non-DSN survivor noted above --
  # NotificationStore's "migrate_from_sqlite returns false on an unopened
  # store" ([notification_store][pg], asserts against a deliberately
  # unreachable PgPool so it needs no real DSN) -- was removed as part of
  # this branch's backfill-test-suite pruning sweep (ADR-0009). That makes
  # every one of shard I's tags fully DSN-gated, same as G/J (J's clauses now live inside shard I): on a DSN-less
  # leg (the GHA-hosted macOS runner, no live Postgres) all matching cases
  # now skip, dropping the executed-case count to zero and tripping the
  # same "no tests ran" exit(4) shard E/I were split off to avoid needing
  # this flag for. Verified via --list-tests + a DSN-less local run before
  # trusting it (0/181 cases execute without the flag; --allow-running-no-tests
  # makes the identical filter exit 0). This branch's pruning sweep also
  # dropped shard B's own "RbacStore: migrate_from_sqlite returns false on
  # an unopened store" non-DSN case (its exact structural twin) -- B's
  # survivor count fell 4->3 but didn't reach zero, so B needed no flag
  # change. I was the only shard whose non-DSN survivor count reached zero;
  # verified empirically for every currently-flagless shard (A/B/C/E/F), not
  # just B, before trusting this claim.
  # MERGED 2026-10-11 (maintainer limit: at most 14 pg shards): shard J (the
  # entry that used to follow shard G below) was merged INTO this shard I. The
  # spec is I's six clauses followed by J's six clauses, verbatim (each clause
  # keeps its own exclusions); the membership proof and the estimates are in
  # the priorities comment above shard A. Shard J no longer exists as an entry.
  test('server pg unit tests shard I', server_test_exe,
       args: ['[pg][engine_principal]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[guaranteed_state]~[oidc]~[software_inventory],[pg][rbac]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[guaranteed_state]~[oidc]~[software_inventory],[pg][custom_props]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[guaranteed_state]~[oidc]~[software_inventory],[pg][quarantine]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[guaranteed_state]~[oidc]~[software_inventory],[pg][management_group]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[guaranteed_state]~[oidc]~[software_inventory],[pg][notification_store]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[guaranteed_state]~[oidc]~[software_inventory],[pg][saml]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[custom_props]~[engine_principal]~[guaranteed_state]~[rbac]~[oidc]~[management_group]~[software_inventory]~[notification_store]~[quarantine]~[auth_routes]~[agent_service]~[authz]~[echo],[pg][result_set]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[custom_props]~[engine_principal]~[guaranteed_state]~[rbac]~[oidc]~[management_group]~[software_inventory]~[notification_store]~[quarantine]~[auth_routes]~[agent_service]~[authz]~[echo],[pg][audit]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[custom_props]~[engine_principal]~[guaranteed_state]~[rbac]~[oidc]~[management_group]~[software_inventory]~[notification_store]~[quarantine]~[auth_routes]~[agent_service]~[authz]~[echo],[pg][access_review]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[custom_props]~[engine_principal]~[guaranteed_state]~[rbac]~[oidc]~[management_group]~[software_inventory]~[notification_store]~[quarantine]~[auth_routes]~[agent_service]~[authz]~[echo],[pg][secrets]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[custom_props]~[engine_principal]~[guaranteed_state]~[rbac]~[oidc]~[management_group]~[software_inventory]~[notification_store]~[quarantine]~[auth_routes]~[agent_service]~[authz]~[echo],[pg][discovery]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[custom_props]~[engine_principal]~[guaranteed_state]~[rbac]~[oidc]~[management_group]~[software_inventory]~[notification_store]~[quarantine]~[auth_routes]~[agent_service]~[authz]~[echo]',
              '--allow-running-no-tests', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 245)
  # G DEFERS TO E's original ten tags (unchanged from the 2026-08-19 split);
  # J additionally DEFERS TO G — see the shard-E comment block above for the
  # 2026-08-25 split rationale, measurements, and verification shared by all
  # four of E/I/G/J (J's clauses now live inside shard I's merged entry above).
  test('server pg unit tests shard G', server_test_exe,
       args: ['[pg][auth_routes]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[custom_props]~[engine_principal]~[guaranteed_state]~[rbac]~[oidc]~[management_group]~[software_inventory]~[notification_store]~[quarantine],[pg][agent_service]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[custom_props]~[engine_principal]~[guaranteed_state]~[rbac]~[oidc]~[management_group]~[software_inventory]~[notification_store]~[quarantine],[pg][authz]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[custom_props]~[engine_principal]~[guaranteed_state]~[rbac]~[oidc]~[management_group]~[software_inventory]~[notification_store]~[quarantine],[pg][echo]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[dex]~[mcp]~[scim]~[custom_props]~[engine_principal]~[guaranteed_state]~[rbac]~[oidc]~[management_group]~[software_inventory]~[notification_store]~[quarantine]',
              '--allow-running-no-tests', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 220)
  # WS-A4 PR-1 Gate 7 fix round build-ci review (ci-2, 2026-09-28): shard F
  # (dex+mcp) landed at 620/700s (89%) on the Windows MSVC debug leg (run
  # 36455943295) BEFORE this PR's own ~28 new [golden]/[catalogue] PG cases
  # (the dashboard-fragment golden-master suite, test_dex_dashboard_golden.cpp,
  # plus the REST catalogue-drill regression cases in
  # test_rest_guaranteed_state.cpp), which would have pushed it to ~97% —
  # both tags are dex-shaped test SUITES, not [dex]-tag-excluding store
  # behaviour, and F's own filter admits every [dex]/[mcp] case unconditionally,
  # so the new cases landed here by default. Per this file's "split, don't
  # raise the timeout" house rule, they instead join shard L's own "carved
  # from C, one clause per newly-heavy tag, deferring to L's shared exclusion
  # suffix" recipe (ADR-0065 note above) — L measured ~148s in that same CI
  # run, comfortably lighter than F. `~[golden]~[catalogue]` excludes them
  # from F's dex/mcp clauses; the two new L clauses below admit them.
  # Verified via --list-tests on the built binary: old F 517 - 28 = 489 at
  # the time of that split (exact); old L 284 + 28 = 312 (exact); the two
  # new L clauses (`[pg][golden]`/`[pg][catalogue]`, each reusing L's shared
  # suffix MINUS `~[dex]`, since every one of these cases carries the [dex]
  # tag) matched exactly 15 + 13 = 28 cases with zero overlap between them
  # and zero overlap against L's pre-existing six clauses. Re-measured
  # 2026-09-28 (Gate 7 fix round) after the same round's
  # confinement-test rewrite removed 13 now-inapplicable [dex]/[mcp] cases
  # (the retired fleet_read_fn-gate/real-RBAC-rig coverage for GET
  # /api/v1/dex/{signals/{obs_type},app,overview} + their MCP twins, whose
  # gate reverted to base's bare permission check): current F = 476, L
  # still 312 (unaffected — golden/catalogue cases are untouched by that
  # rewrite). Total [pg] population is 4273 (was 4286 before this round's
  # net -13) — a shard-count change here moves/removes cases, it is not a
  # partition defect.
  # Superseded 2026-10-11: [dex] moved to shard O (see the M/N/O block below),
  # so F is now [mcp]~[dex] and no longer admits every [dex] case; the
  # "(dex+mcp)" and "every [dex]/[mcp] case" wording above is the 2026-09-28
  # state, kept as history.
  # 2026-12-25: F took 606 s alone and passed 700 s with four shards running
  # (Rocky 9, 16 threads), so its [integration] cases moved to shard K (103 s,
  # the lightest). Both clauses are F's old clause with that one tag required or
  # excluded, so no other shard changes and the count stays at 14.
  test('server pg unit tests shard F', server_test_exe,
       args: ['[pg][mcp]~[dex]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[golden]~[catalogue]~[integration]',
              '--allow-running-no-tests', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 250)
  # server pg unit tests shard K — carved from shard C 2026-08-28 (Windows CI
  # test-phase restructuring, #3443): ten named store tags, none claimed by
  # any other shard's filter (grepped against every shard entry before this
  # split). Verified locally against the real binary: shard C's old filter
  # matched 640 cases; K matches 320, the new C 320 — an exact partition
  # (320 + 320 = 640), and a DSN-less run of K exits 0 (some cases assert
  # before reaching a PG-requiring line), so no --allow-running-no-tests,
  # matching shard C's own precedent. (Corrected 2026-08-28, governance
  # review: an earlier version of this comment said "832 cases (406 + 426)" —
  # wrong, measured against a since-changed intermediate state and never
  # re-verified against what actually shipped; the real binary has always
  # partitioned 640 = 320 + 320 for the filters below.)
  test('server pg unit tests shard K', server_test_exe,
       args: ['[pg][mcp][integration]~[dex]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[golden]~[catalogue],[pg][policy_store]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo],[pg][instruction_store]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo],[pg][ca_store]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo],[pg][device_token]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo],[pg][tag_store]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo],[pg][bundle]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo],[pg][pki]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo],[pg][offload_store]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo],[pg][webhook_store]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo],[pg][baseline_store]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 215)
  # server pg unit tests shard L — carved from shard C 2026-08-30 (ADR-0065
  # instruction-cluster migration, PR 5): seven tags newly heavy after
  # ExecutionTracker/ApprovalManager/ScheduleEngine moved to Postgres and
  # ~200 formerly non-pg cases across their dependent test files became
  # [pg]. Measured live (this box, warm cache, YUZU_TEST_POSTGRES_DSN set):
  # shard C's old filter matched 584 cases / 116.8s; the exact-tag-plus-
  # exclusion-suffix scoped shard L filter below matches 202 cases / 14.3s,
  # the new C filter (same additions to its own exclusion list) matches
  # 382 cases / 101.6s — an exact partition (202 + 382 = 584). The
  # exclusion suffix is shard C's own (same one shard K reuses) rather than
  # a bespoke list: [rest_api_t2] is a whole-file tag in test_rest_api_t2.cpp
  # also carried by 9 device_token/software_deployment cases already
  # claimed by shard K, and [events] is shared with 5 discovery-tagged
  # cases already claimed by shard J's [pg][discovery] positive branch —
  # reusing the identical suffix here excludes exactly those already-homed
  # cases from shard L instead of duplicating them, which a naive
  # `[pg][tag]` OR-list without the suffix would have done (verified: the
  # naive form matched 258, not 202). A DSN-less run of L exits 0 (some
  # cases assert before reaching a PG-requiring line), matching shard C/K's
  # own precedent.
  #
  # 2026-09-28 (WS-A4 PR-1 Gate 7 fix round, ci-2): two clauses added —
  # `[pg][golden]` and `[pg][catalogue]`, the DEX golden-master and
  # REST-catalogue-drill cases moved off shard F (see shard F's own comment
  # above for the trigger and the verified 517/489/284/312/28 counts). Both
  # reuse this shard's shared exclusion suffix EXCEPT `~[dex]` — every one
  # of these 28 cases carries the [dex] tag, so keeping that exclusion would
  # match zero of them.
  #
  # 2026-10-04 (#5342 Gate 7 fix round, E10): one clause added — `[pg][password]`
  # (the local-password change/reset suites: test_auth_password.cpp,
  # test_rest_password_routes.cpp, test_auth_db_pg.cpp's set_password cases),
  # moved off the comma-free complement shard C (888 cases on this branch, the
  # heaviest Windows shard) onto this light one. Same shared exclusion suffix,
  # so the [password] cases already homed elsewhere (e.g. the [audit]-tagged
  # rollback cases in shard J) stay there; shard C gains `~[password]`.
  #
  # 2026-10-20 (#6085, DEX score-policy write primitives): one clause added —
  # `[pg][runtime_config]` (the RuntimeConfigStore conditional-write cases in
  # test_runtime_config_store.cpp, tagged WITHOUT [store] so they home here and
  # not on shard A, whose unconditional `[pg][store]` clause keeps the existing
  # `[pg][runtime_config][store]` cases; off shard F, which requires [mcp]).
  # Same shared exclusion suffix, `~[store]` included. The clause also claims the
  # five pre-existing `[pg][runtime_config][secret]` cases of
  # test_runtime_config_secret_redaction.cpp, which the comma-free complement
  # shard C owned by default; C gains `~[runtime_config]`, so they MOVE C -> L
  # (store round-trips, light). Counts (--list-tests on the built binary, base
  # 7d23da86b + the seven new cases): before the edit A 692, C 466, L 407; after
  # A 692, C 454, L 419, [pg] total 5682 unchanged by the edit. C -12 = the 7 new
  # + the 5 moved [secret] cases; L +12; A set-identical.
  test('server pg unit tests shard L', server_test_exe,
       args: ['[pg][approval_manager]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store],[pg][execution_tracker]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store],[pg][execution_statistics]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store],[pg][schedule_engine]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store],[pg][schedule]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store],[pg][events]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store],[pg][rest_api_t2]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store],[pg][golden]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store],[pg][catalogue]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store],[pg][password]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store],[pg][runtime_config]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 190)
  # 2026-10-11 (Windows pg-shard timeout pressure): shards M and N carved from
  # shard C, shard O carved from shard F. The weecolin Windows runner's old
  # 895s (C) and 765s (F) came from re-running C and F alone with
  # --timeout-multiplier 3 (so the 700s per-test cap did not apply) before
  # that box's Postgres restart; after the restart the old 12-shard layout
  # ran C TIMEOUT at 700s and F 585s (4-wide, full server suite). On Linux
  # with 4-wide pg parallelism on a loaded box C measured 629s and F 470s,
  # profiled on the pr2-sweep binary, which carries 28 more C cases and 9 more
  # F cases than the dev base (C 914 against 886, F 541 against 532). The two
  # heaviest shards were the makespan floor on both platforms, so they are
  # split rather than their timeout raised (this file's standing rule).
  #
  # Shards M and N use the same recipe as K and L: one `[pg][tag]` clause per
  # carved tag, each reusing shard C's CURRENT exclusion suffix (every tag C
  # excluded before this change), so only cases C itself owned can move.
  #   M = [readyz] (18 cases in C, the heaviest per case: ~71s in the
  #       profile), [auth_db] (26, ~39s), [analytics_store] (13, ~20s),
  #       [directory_sync] (19, ~12.5s).
  #   N = [v1] (79, ~62s in the profile), [policy], [product_pack_store],
  #       [rbac_admin_predicate], [cold_cache], [ha], [gateway_route_wiring],
  #       [workflow_engine].
  # Each N clause also carries `~` for M's four tags (a later shard excludes
  # an earlier shard's tags; no C case carries both groups today, so this is
  # a guard for the future, not a present effect). Shard C gains `~[tag]` for
  # all twelve moved tags and stays the comma-free complement, so a new [pg]
  # test whose tags no shard owns still lands in C by default. The per-tag
  # seconds above come from one inflated 4-wide profiling run: they are
  # ESTIMATES of relative weight, not budgets.
  #
  # Shard O is shard F's [dex] clause moved VERBATIM. F keeps only its [mcp]
  # clause, which gains `~[dex]` so the 28 cases tagged both [dex] and [mcp]
  # are claimed by O alone, not by both. No later shard claims a dex or mcp
  # case: every later clause excludes ~[dex]~[mcp], and the two documented
  # exceptions (L's [golden]/[catalogue] clauses) are excluded from F's and
  # O's clauses by the `~[golden]~[catalogue]` suffix O retains verbatim.
  #
  # Counts from --list-tests on the yuzu_server_tests built at dev 66bdcd746
  # (the partition checker re-proves exactness on every CI build). Before:
  # C 886, F 532. After: C 542, M 76, N 268, F 418, O 114. 886 - 542 = 344 =
  # 76 + 268 (M and N disjoint); 532 - 418 = 114 = O. Every other pg shard is
  # untouched and the total [pg] population (4729) is unchanged.
  # Predicted wall times are ESTIMATES, not measurements: on Linux 4-wide C
  # should fall from ~629s toward the 400s range and F from ~470s toward the
  # 350s range, but M, N and O are first measured by the first CI run on each
  # platform. Re-profile then, and rebalance by moving a TAG between M and N
  # (or O and F) before touching any timeout.
  #
  # All three new entries here (M, N and O) carry --allow-running-no-tests: their cases are
  # DSN-gated, and a DSN-less leg (the GHA-hosted macOS runner) can skip every
  # match, which exits 4 ("no tests ran") without the flag (the same reason
  # D, H, I, G and J carry it). Shard F, now [mcp] only, gains the flag for
  # the same reason: its DSN-less behaviour after the split was not run (this
  # change is partition-verified only), and the flag only converts "all
  # skipped" from exit 4 to exit 0. A shard that matches NO case at all still
  # fails check-pg-shard-partition.py loudly. Four more shards in this change
  # (M, N, O here and P below; P has since merged into M) added four more process startups per full
  # run and, at Linux's then-current --num-processes 2, a longer worst-case round count
  # (see the 2026-10-11 paragraph in docs/ci-architecture.md).
  #
  # MERGED 2026-10-11 (maintainer limit: at most 14 pg shards): shard P (see
  # the history comment further below) was merged INTO this shard M. The spec
  # is M's four clauses followed by P's six clauses, verbatim; the membership
  # proof and the estimates are in the priorities comment above shard A. Shard
  # P no longer exists as an entry.
  test('server pg unit tests shard M', server_test_exe,
       args: ['[pg][auth_db]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password],[pg][analytics_store]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password],[pg][directory_sync]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password],[pg][rest]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync]~[v1]~[policy]~[product_pack_store]~[rbac_admin_predicate]~[cold_cache]~[ha]~[gateway_route_wiring]~[workflow_engine],[pg][auth]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync]~[v1]~[policy]~[product_pack_store]~[rbac_admin_predicate]~[cold_cache]~[ha]~[gateway_route_wiring]~[workflow_engine],[pg][dashboard]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync]~[v1]~[policy]~[product_pack_store]~[rbac_admin_predicate]~[cold_cache]~[ha]~[gateway_route_wiring]~[workflow_engine],[pg][adversarial]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync]~[v1]~[policy]~[product_pack_store]~[rbac_admin_predicate]~[cold_cache]~[ha]~[gateway_route_wiring]~[workflow_engine],[pg][authz_model]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync]~[v1]~[policy]~[product_pack_store]~[rbac_admin_predicate]~[cold_cache]~[ha]~[gateway_route_wiring]~[workflow_engine],[pg][app_perf]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync]~[v1]~[policy]~[product_pack_store]~[rbac_admin_predicate]~[cold_cache]~[ha]~[gateway_route_wiring]~[workflow_engine]',
              '--allow-running-no-tests', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 185)
  test('server pg unit tests shard N', server_test_exe,
       args: ['[pg][v1]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync],[pg][policy]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync],[pg][product_pack_store]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync],[pg][rbac_admin_predicate]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync],[pg][cold_cache]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync],[pg][ha]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync],[pg][gateway_route_wiring]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync],[pg][workflow_engine]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync]',
              '--allow-running-no-tests', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 180)
  test('server pg unit tests shard O', server_test_exe,
       args: ['[pg][dex]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[golden]~[catalogue]',
              '--allow-running-no-tests', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 210)
  # HISTORY: shard P was carved from C in the second Windows rebalance and then
  # MERGED INTO shard M the same day (14-pg-shard limit; see shard M above).
  # The text below describes P as carved and is kept as history; the P and
  # 16-shard figures in it were measured BEFORE the merge.
  # 2026-10-11 (second Windows rebalance, shard P carved from shard C): with the
  # intermediate 15-shard layout (never on dev; heavier box load) the healthy
  # Windows runner (4-wide) measured C at 542s, only
  # 23% under the 700s per-test timeout (F 552s, A 615s, E 535s, D 450s, O 424s;
  # M only 99s). One solo serial profile of C's 542 cases on Linux (durations
  # inflated by a shared box, used for RELATIVE weights only) summed to 148s and
  # was flat: no whale, mean 0.27s per case, so C's cost is per-test PG setup
  # (case count), not waits. Shard P moves the six C-resident tags below, 202
  # cases and 69.5s of the 148.2s profiled (46.9%), leaving C 340 cases and
  # 78.7s (53.1%). Per-tag profiled seconds (a case with several tags counts
  # toward each; the union is what moved):
  #   [rest] 93 cases 24.2s, [auth] 49 cases 18.3s (includes the two [slow]
  #   expiry-wait cases, 7.4s of real waiting that moves with it),
  #   [dashboard] 26 cases 10.5s, [adversarial] 20 cases 6.2s,
  #   [authz_model] 11 cases 5.6s, [app_perf] 8 cases 5.6s.
  # Predicted from that intermediate run (an estimate): scaling C's 542s by the
  # profiled share gave P about 254s and C about 288s. Measured on the
  # 16-shard layout (weecolin Windows, restarted Postgres, 4-wide, full server
  # suite, 23/23 OK, wall 1064s): predicted 288/254, measured C 185s and P
  # 148s; the intermediate run was under heavier box load, so this is not a
  # like-for-like comparison. The rest of that run: A 393s, F 347s, E 335s,
  # D 287s, G 256s, O 247s, H 246s, L 236s, N 228s, K 176s, J 173s, I 169s,
  # B 140s, M 83s. The tightest shards are now A (393s, 43.9% under the 700s
  # cap), F and E. P is a new shard rather than six more M clauses because the
  # same C-based scaling (an estimate) would put M at about 99 + 254 = 353s
  # (M measured 99s in the intermediate run); M's [readyz] cases are likely
  # wait-dominated and waits do not scale with setup cost (also an estimate).
  # Rebalance by moving a TAG between P and C before touching any timeout.
  #
  # Recipe is K/L/M/N's: one `[pg][tag]` clause per carved tag, each carrying
  # shard C's PREVIOUS exclusion suffix verbatim (every tag C excluded before
  # this change, M's and N's included), so only cases C itself owned can move,
  # and no case can be claimed by P and an earlier shard. Shard C gains `~[tag]`
  # for all six and stays the comma-free complement, so a new [pg] test whose
  # tags no shard owns still lands in C. No earlier shard needed editing: P is
  # the last carved shard, and a later shard excludes earlier shards' tags,
  # never the reverse. Like M, N and O, P carries --allow-running-no-tests
  # (its cases are DSN-gated; a DSN-less leg can skip them all and exit 4
  # without it). Shard C gains the flag too, because its DSN-less behaviour
  # after the move was not run (partition-only change) and the flag only turns
  # "all skipped" from exit 4 into exit 0; a shard matching NO case still fails
  # check-pg-shard-partition.py. Counts (--list-tests on the built binary, dev
  # 66bdcd746 + 6eb38494f): before C 542; after C 340, P 202; 542 - 340 = 202;
  # every other shard is set-identical and the [pg] total (4729) is unchanged.
  test('server pg unit tests shard C', server_test_exe,
       args: ['[pg]~[routes]~[store]~[token]~[audit_store]~[rbac_store]~[guaranteed_state_store]~[response_store]~[operator_surface]~[guardian_routes]~[workflow]~[deployment_store]~[license_store]~[software_deployment]~[engine_principal]~[auth_routes]~[scim]~[saml]~[oidc]~[access_review]~[management_group]~[rbac]~[audit]~[authz]~[mcp]~[dex]~[secrets]~[quarantine]~[agent_service]~[custom_props]~[guaranteed_state]~[notification_store]~[discovery]~[software_inventory]~[result_set]~[echo]~[policy_store]~[instruction_store]~[ca_store]~[device_token]~[tag_store]~[bundle]~[pki]~[offload_store]~[webhook_store]~[baseline_store]~[approval_manager]~[execution_tracker]~[execution_statistics]~[schedule_engine]~[schedule]~[events]~[rest_api_t2]~[password]~[readyz]~[auth_db]~[analytics_store]~[directory_sync]~[v1]~[policy]~[product_pack_store]~[rbac_admin_predicate]~[cold_cache]~[ha]~[gateway_route_wiring]~[workflow_engine]~[rest]~[auth]~[dashboard]~[adversarial]~[authz_model]~[app_perf]~[runtime_config]',
              '--allow-running-no-tests', '--durations=yes'],
       suite: ['server', 'server-pg'], timeout: 700, priority: 170)

  # #3443 Phase 2: PG portability smoke subset - runs INSTEAD of the 14 shards
  # above on the 3 non-primary Linux push legs (ci.yml pg_mode=smoke); the
  # gcc-15/debug leg (every PR, plus the primary push leg) keeps the full
  # server-pg suite unchanged. Membership is the [pg-smoke] tag, hand-picked
  # across 11 existing cases for libpq connection/RAII, migration, CRUD,
  # NULL-vs-empty, pool exhaustion/reconnect, GUC hardening, transaction
  # rollback, a real BYTEA+bigint wire round-trip, and UTF-8 truncation -
  # enough to prove libpq linkage + basic runtime behavior without paying
  # full PG-shard cost. Measured live (this box, warm cache): 280 assertions
  # in 11 cases, ~2.8s.
  #
  # 'server pg shard partition invariant' below proves this is a nonzero,
  # EXACT-count (SMOKE_EXACT_CASES in check-pg-shard-partition.py), correctly-
  # named, correctly-flagged subset of [pg] - not a hand-maintained duplicate
  # of the tag list, the exact defect class Phase 1 exists to cure.
  #
  # NOT in suite server-pg: the partition invariant above would see these 11
  # cases as double-claimed (already owned by their real shards). suite:
  # 'server-pg-smoke' is a dedicated suite so the smoke entry stays outside
  # that partition while still being --suite-selectable on its own.
  #
  # --allow-running-no-tests is REQUIRED here (unlike Correction 1's original
  # "no flag" wording): every [pg-smoke] case is all-DSN-gated, so a flagless
  # entry would exit 4 (Catch2's AllTestsSkippedExitCode) on every DSN-less
  # UNFILTERED `meson test` - local dev without Postgres, and any future
  # sanitizer/nightly leg that runs the whole suite - breaking the documented
  # skip contract in test_helpers.hpp. Loud-fail duty for a broken/missing DSN
  # moves to ci.yml's own "Resolve pg_mode + assert Postgres DSN" step instead
  # (checked BEFORE this or any other PG invocation runs) and to the checker's
  # exact-count + flag-present assertions below.
  #
  # Invoked BY NAME from ci.yml, not by --suite: meson's positional test-name
  # matching is an exact match (fnmatch with no glob characters in a literal
  # name, mtest.py's tests_from_args) - a rename that doesn't update the
  # ci.yml invocation errors loud ("test name does not match any test"), it
  # does not silently keep matching on a substring. A --suite typo, by
  # contrast, would exit 0 silently on a plain `meson test` RUN (mtest.py's
  # get_tests/doit print "No suitable tests defined" and return success) -
  # by-name selection is the one that fails safe on the real CI invocation.
  # NOTE (adversarial review, both reviewers independently probed this):
  # `meson test --list --suite <bad>` is a DIFFERENT code path and exits 1 -
  # only the plain run (what ci.yml actually invokes, no --list) exits 0.
  #
  # Runs REDUNDANTLY (harmless, ~11 cases/seconds) under any unfiltered
  # `meson test` - local dev, nightly.yml's 3 unfiltered legs,
  # sanitizer-tests.yml's 2 unfiltered legs - since every test() entry runs
  # once there regardless of suite; these 11 cases already run once via their
  # owning shard too. Not worth special-casing for that cost.
  #
  # timeout: 60s is ~20x the measured solo cost (2.8s, 280 assertions) -
  # generous margin for CI box contention (this step is deliberately UNGATED
  # by with-test-slot.sh, see ci.yml) while still catching a genuine hang.
  test('server pg smoke', server_test_exe,
       args: ['[pg-smoke]', '--allow-running-no-tests'],
       suite: ['server', 'server-pg-smoke'], timeout: 60)

  # Structural partition-invariant check (Phase 1, #3443). Proves every
  # [pg]-tagged case above lands in EXACTLY ONE 'server-pg'-suite shard --
  # against the real compiled binary via --list-tests, not a hand-maintained
  # pin of the filter strings above (the pin that replaced -- see
  # scripts/ci/flake-retry.py's own selftest -- had to be updated by hand on
  # every split/rebalance and was missed 3 times in as many weeks, each time
  # reddening CI unconditionally). Discovery is via `meson introspect --tests`
  # keyed on suite membership, so adding/splitting/rebalancing a shard needs
  # no update here: give the new/changed test() entry the right suite: kwarg
  # (['server', 'server-pg']) and this check verifies the rest on its own.
  # depends: ensures ninja builds the binary before this runs; it needs no
  # Postgres DSN (--list-tests only enumerates TEST_CASE macros, never runs
  # one).
  #
  # EXTENDED Phase 2 (#3443) to also prove 'server pg smoke' above (suite:
  # 'server-pg-smoke') is a genuine subset: exactly one entry, the expected
  # name, the expected exact case count, --allow-running-no-tests present,
  # and every matched case also carries [pg] (script's check_smoke()).
  _pg_shard_python3 = yuzu_python
  test('server pg shard partition invariant',
    _pg_shard_python3,
    args: [files('../scripts/ci/check-pg-shard-partition.py'),
           '--builddir', meson.project_build_root()],
    suite: ['server', 'server-checks'],
    depends: [server_test_exe],
    timeout: 60,
  )

  # ADR-0031 WS-A4 PR-1 F1 fix: check-seam-closure.py (docs-lint.yml, no build
  # dependency) enforces INCLUDE closure only, and is blind to a core TU
  # linking against a symbol only DEFINED in a presentation TU's own `.cpp`
  # (the `dex` family's exact defect — see check_core_presentation_link.py's
  # module docstring). This link-level twin needs compiled `.o` files, so it
  # runs as a build-and-test-gated meson test() instead of a docs-lint.yml
  # step — `depends:` on the static lib forces ninja to build every enrolled
  # family's core AND presentation objects first. `--build-dir` is threaded
  # explicitly (mirrors the pg-shard check above) rather than relying on the
  # script's own $MESON_BUILD_ROOT fallback, so this stays correct even if a
  # future harness stops setting that var for `meson test`-launched processes.
  # GCC/Clang only: the script reads `*.cpp.o` objects with `nm`; MSVC emits
  # `.obj` files and its runners ship no `nm`, so this test() entry does not
  # exist at all on that toolchain — the Windows leg adds nothing here. The
  # macOS leg ran it (no by-name filter, full `meson test`) until ADR-0035
  # made that leg agent-only (it no longer builds the server); the Linux
  # leg's own non-pg Test step selects `server-checks`-suite tests by an
  # explicit NAME list, which had never named this one (CI-2, 2026-09-28,
  # WS-A4 PR-1 Gate 7 fix round build-ci review) — this test silently never
  # ran on Linux despite existing in the build; fixed in ci.yml.
  if cxx.get_id() != 'msvc'
    test('dex link no presentation symbols',
      _pg_shard_python3,
      args: [files('../scripts/ci/check_core_presentation_link.py'),
             '--build-dir', meson.project_build_root(), '--verbose'],
      suite: ['server', 'server-checks'],
      depends: [yuzu_server_core_lib, yuzu_server_routes_lib],
      timeout: 60,
    )
  endif

  # 2026-08-20 (ADR-0056, PolicyStore, batch-6): PolicyStore moved off SQLite
  # onto Postgres, and test_policy_store.cpp / test_policy_evaluator.cpp went
  # from carrying zero [pg]-tagged cases to 57 ([policy_store][pg], one
  # holdout case tests an unreachable-pool failure path and stays untagged
  # on purpose — 58 [policy_store] cases total) + 11 ([pg][policy][evaluator])
  # = 68 new [pg] cases. Neither tag appears outside its one file (grep -rl
  # checked). No shard's tag list names [policy_store]/[policy]/[evaluator],
  # so — unlike every prior addition recorded above — this needed no
  # meson.build edit to land correctly: the 68 cases fall into shard C by the
  # catch-all's own exclusion list, automatically, same as any tag never
  # added to A/B/D/E/F/G.
  #
  # Measured whether that default placement was SAFE rather than assuming it
  # (per this file's own house rule) — isolated, live Postgres, this box:
  # [policy_store] 58 cases (57 [pg] + the 1 untagged) 2.9s; [pg][policy]
  # [evaluator] 11 cases 2.1s — cheap, ~0.07s/case, nothing like [rbac_store]'s
  # per-case outlier rate. Shard C itself, before vs after (--list-tests
  # case counts, then a full live-PG run of each): 336 cases/88.0s ->
  # 404 cases/92.7s (meson test: 92.69s) — a ~4.7s/5% shift tracking the
  # isolated measurement almost exactly. 92.69/600s is ~15% of budget, nowhere
  # near the ceiling that drove the [license_store]/[software_deployment]
  # dedicated-shard-D precedent (both of those reacted to a shard already AT
  # or OVER 600s) — so a dedicated [policy_store] tag on D was considered and
  # NOT taken; leaving both files' cases in shard C is correct as-is, no
  # rebalance needed. Revisit if shard C's own growth later pushes it toward
  # budget and this population no longer looks cheap in isolation.
  #
  # Partition reverified after the merge: A 559 / B 93 / D 410 / E 404 /
  # F 193 / G 351 / C 404, summing to the current whole-binary [pg] total of
  # 2414 exactly — zero double-counted, zero missing.

  # ── #2519 MCP bridge teardown allocation-budget probe (separate binary) ────
  # Same rationale as the #2270 spark probe above: a global operator new/delete
  # replacement is process-wide, so it cannot share the multi-thousand-case
  # server binary, and it must be ABSENT (not merely disabled) from sanitizer
  # builds, which own the allocator themselves. Linux-only for the same
  # ELF/libstdc++-interposition reason; see the file header.
  if host_machine.system() == 'linux' and get_option('b_sanitize') == 'none'
    mcp_bridge_alloc_budget_exe = executable(
      'yuzu_mcp_bridge_alloc_budget_tests',
      files('unit/server/test_mcp_bridge_alloc_budget.cpp'),
      cpp_args: https_cpp_args + test_partial_init_args +
                (cxx.get_id() == 'msvc' ? ['/bigobj'] : []),
      dependencies: [yuzu_server_core_dep, catch2_dep,
                     dependency('openssl', required: true, include_type: 'system')],
    )
    test(
      'mcp bridge teardown allocation budget',
      mcp_bridge_alloc_budget_exe,
      args: ['--durations=yes'],
      suite: ['server', 'server-checks'],
      timeout: 60,
    )

    # ── #5513 Guardian single-flight cache allocation-failure sweep ──────────
    # Fails every allocation inside GuardianGenerationCache / GuardianRuleBundleCache
    # get() (and GuardianReconcileGate::decide()) in turn and checks the NEXT call is not
    # wedged (FlightGuard / noexcept install / run_fetch / run_loader). Replaces the global
    # operator new, so: its own binary, absent from sanitizer builds, Linux-only (same
    # reasons as the probe above).
    # The caches, the budget and the gate are header-only and self-contained: nothing from
    # yuzu_server_core. The binary links only Catch2 and builds only because make_bundle
    # (inline, calls scope::parse from scope_engine.cpp) is never called here: do not call
    # make_bundle in this binary.
    guardian_cache_alloc_sweep_exe = executable(
      'yuzu_guardian_cache_alloc_sweep_tests',
      files('unit/server/test_guardian_cache_alloc_sweep.cpp'),
      cpp_args: test_partial_init_args,
      dependencies: [catch2_dep],
    )
    test(
      'guardian cache allocation-failure sweep',
      guardian_cache_alloc_sweep_exe,
      args: ['--durations=yes'],
      suite: ['server', 'server-checks'],
      timeout: 60,
    )

    # ── outbound credential injection freed-block scan (PR 1.1c-2) ───────────
    # Replaces the global operator new/delete and scans every block released during
    # inject_credential for the credential bytes (a hidden copy or a regrown block that is freed
    # unzeroed). Same reasons as the probes above: its own binary, absent from sanitizer builds,
    # Linux-only (malloc_usable_size). Pure: no socket, no PG.
    outbound_injection_freed_exe = executable(
      'yuzu_outbound_injection_freed_tests',
      files('unit/server/test_outbound_injection_freed.cpp'),
      include_directories: [include_directories('../server/core/src')],  # private header (outbound_credential_injection.hpp)
      cpp_args: https_cpp_args + test_partial_init_args +
                (cxx.get_id() == 'msvc' ? ['/bigobj'] : []),
      # yuzu_sdk_dep: outbound_credential_injection.hpp includes <yuzu/secure_zero.hpp>
      dependencies: [yuzu_server_core_dep, yuzu_sdk_dep, catch2_dep,
                     dependency('openssl', required: true, include_type: 'system')],
    )
    test(
      'outbound credential injection freed blocks',
      outbound_injection_freed_exe,
      args: ['--durations=yes'],
      suite: ['server', 'server-checks'],
      timeout: 60,
    )
  endif
endif

# ── Proto codegen tests ────────────────────────────────────────────────────
_python3_test = yuzu_python
test('macOS Endpoint Security app packaging',
  _python3_test,
  args: [files('test_macos_app_packaging.py')],
  suite: 'agent',
  # 45 s measured on a Mac at load average 6 with 159 cases, and 86 s with 157 cases at load average 22.
  # #10962 added 14 cases, harness self-tests that spend about 15 s in deliberate timeouts. The bound
  # leaves room for a loaded CI runner.
  timeout: 240,
)
# The user-session bridge's Objective-C++ targets must carry the project's deployment target (their
# link needs apple_objcpp_link_args, which the loose-lane package builder does not check): agent-core,
# the session helper and the interaction plugin, checked by build-app.py's own
# --check-deployment-target mode. No binary named is an error, never a pass (the second
# case must fail).
if host_machine.system() == 'darwin' and build_agent
  test('macOS deployment target of the session bridge binaries',
    _python3_test,
    args: [files('../deploy/packaging/macos/build-app.py'), '--check-deployment-target', yuzu_agent_core_lib,
           yuzu_session_helper_exe, interaction_plugin_lib],
    depends: [yuzu_agent_core_lib, yuzu_session_helper_exe, interaction_plugin_lib],
    suite: 'agent',
    timeout: 30,
  )
  test('macOS deployment target check refuses an empty list',
    _python3_test,
    args: [files('../deploy/packaging/macos/build-app.py'), '--check-deployment-target'],
    should_fail: true,
    suite: 'agent',
    timeout: 30,
  )
endif
test('macOS development foundation checks',
  _python3_test,
  args: [files('test_macos_foundation.py')],
  suite: 'agent',
  timeout: 30,
)
test('proto gen_proto version check',
  _python3_test,
  args: [files('test_gen_proto_version.py')],
  suite: 'proto',
  timeout: 30,
)

# ── Gateway build wrapper ──────────────────────────────────────────────────
# scripts/build_gateway.py (+ the shared erlang_toolchain.py) driven with a
# fake Python child — no Erlang needed, so it runs on every leg, including the
# Windows one whose stdio/timeout/Ctrl-C behaviour it mostly pins. ~51s
# measured (Windows and Linux); several cases deliberately wait out a
# grandchild to prove the whole tree was killed, so the timeout leaves room
# for a loaded shared runner box.
# platform: OS-contract test, runs on every leg (docs is OS-independent and Linux-only since 2026-10-21).
test('gateway build wrapper',
  _python3_test,
  args: [files('test_build_gateway.py')],
  suite: 'platform',
  timeout: 180,
)

# OTP pin resolution (scripts/erlang_toolchain.py find-otp): the selection
# rules Meson relies on at configure time, against fake installs. Hermetic.
# platform: OS-contract test, runs on every leg (docs is OS-independent and Linux-only since 2026-10-21);
# it pins the `erl.exe` resolution scripts/erlang_toolchain.py branches on for win32.
test('gateway OTP pin resolution',
  _python3_test,
  args: [files('test_erlang_toolchain_otp.py')],
  suite: 'platform',
  timeout: 120,
)

# Entries below default to suite 'docs': OS-independent, Linux leg only. One that
# pins OS behaviour takes suite 'platform' (marked `# platform:`) and runs on every
# leg; see docs/testing/unit-test-conventions.md.
#
# scripts/ensure-erlang.sh sourced under `set -euo pipefail`, as
# release-preflight.sh and integration-test.sh do, from bash and (where zsh is
# installed) from zsh. Skips itself on Windows. The Linux CI pool has no zsh,
# so the zsh cases skip there; YUZU_REQUIRE_ZSH_TESTS=1 makes that a failure.
test('ensure-erlang strict-mode callers',
  _python3_test,
  args: [files('test_ensure_erlang.py')],
  suite: 'docs',
  timeout: 180,
)

# Light colour schemes (yuzu.css): WCAG 4.5:1 for text, chart series and on-accent pairs.
test('theme contrast gate',
  _python3_test,
  args: [files('test_theme_contrast.py')],
  suite: 'docs',
  timeout: 30,
)

# docs/ build inputs of Meson targets are re-included in /.dockerignore (the image
# builds `COPY . .` with docs/ otherwise excluded).
test('docker context re-includes embedded docs inputs',
  _python3_test,
  args: [files('test_docker_context_embeds_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# Every script target uses yuzu_python (no ad-hoc find_program for python).
test('meson python lookup is yuzu_python',
  _python3_test,
  args: [files('test_meson_python_lookup.py')],
  suite: 'docs',
  timeout: 60,
)

# /crypto CBOM export: the golden CycloneDX 1.7 documents (real cbom_json output, pinned by
# unit/server/test_crypto_cbom.cpp) validated against the vendored official bom-1.7 schema.
# Needs the jsonschema package; exit 77 (skip) when absent unless YUZU_REQUIRE_JSONSCHEMA=1.
test('crypto CBOM CycloneDX 1.7 schema validation',
  _python3_test,
  args: [files('test_cbom_schema.py')],
  suite: 'docs',
  timeout: 60,
)

# Gateway image guards (#2150): the Dockerfile.gateway abi-guard's real text
# run under sh against fake facts, and the gateway crash signatures in
# scripts/ci/qa-stack.sh. Hermetic, no Docker; the cases that need a POSIX sh
# skip themselves on Windows.
test('gateway abi-guard',
  _python3_test,
  args: [files('test_gateway_abi_guard.py')],
  suite: 'docs',
  timeout: 30,
)
# #6711: the Dockerfile.gateway platform marker + early arch guard, and the
# pinned-index lint (scripts/ci/check-gateway-base-index.py) against fixture
# indexes. Hermetic; the registry read runs in docker-healthcheck-invariants.yml.
test('gateway base index lint',
  _python3_test,
  args: [files('test_gateway_base_index.py')],
  suite: 'docs',
  timeout: 30,
)
test('qa-stack gateway crash signatures',
  _python3_test,
  args: [files('test_qa_stack_crash_pat.py')],
  suite: 'docs',
  timeout: 30,
)
# WP15/S9: the release image vulnerability gate (scripts/ci/image-vuln-gate.sh)
# fails closed, run against a stub trivy, a stub grype and a stub docker; the
# grype rules' mutants must be killed; plus lexical tripwires that every
# release.yml publish job runs it before its push and pre-release.yml scans
# every published image. Hermetic, no Docker; the bash cases skip on Windows.
test('image vulnerability gate',
  _python3_test,
  args: [files('test_image_vuln_gate.py')],
  suite: 'docs',
  # Many cases each run the gate script with its stubs. Before the grype path
  # it took 41 s on an idle workstation and 68-92 s on a loaded CI runner (CI
  # hit 60.02 s on PR #8315 with the old limit of 60); with it (WP15), 86 s on
  # the same workstation, so a loaded runner can need about 190 s. With the
  # provider-waiver cases and their mutants, 167 s on that workstation, so a
  # loaded runner can need about 370 s. Started early so the long serial run
  # overlaps the shorter tests of the suite.
  timeout: 720,
  priority: 10,
)

# WP15: deploy/docker/chisel-emit-status.py records a chiselled image's packages
# where the image scanners read them; its refusals and its four call sites.
test('chisel status.d emission',
  _python3_test,
  args: [files('test_chisel_emit_status.py')],
  suite: 'docs',
  timeout: 120,
)

# WP15/S9: the publish journal (scripts/ci/image-publish.sh). A table of gate
# outcomes x stop points x publish shapes runs release.yml's publish steps in
# the workflow's order against a stub registry and checks the journal never
# claims less than the registry holds; cross-attempt rows run the attach job;
# step-reorder and script mutants must be killed. Cancels are delivered to the
# step's PID only, as the Actions runner delivers them, and some rows wait out
# a stall or a cancelled run, hence the timeout. Bash + PyYAML, no Docker.
test('image publish journal',
  _python3_test,
  args: [files('test_image_publish.py')],
  suite: 'docs',
  timeout: 600,
)

# WP15/S9 (K14): scripts/ci/prune-buildcache.py, run by cache-prune.yml on the
# release publish jobs' buildx type=local caches, removes only unreferenced
# blobs and never leaves an index naming a removed blob. Synthetic layout.
test('buildx cache prune',
  _python3_test,
  args: [files('test_prune_buildcache.py')],
  suite: 'docs',
  timeout: 30,
)

# Release artifact gate (#5242): runs scripts/check-release-artifacts.sh
# against a synthetic complete artifacts directory, then with each expected
# SBOM removed, which must fail. Needs a POSIX bash; skips on Windows.
test('release artifact gate',
  _python3_test,
  args: [files('test_check_release_artifacts.py')],
  suite: 'docs',
  timeout: 120,
)

# Per-artifact SBOMs (supply-chain S8): scripts/ci/artifact-sbom.py, with syft
# stubbed. Pins the vcpkg closure (agent vs server, no test/helper/host ports),
# the artifact hash and name on the SBOM root, every artifact kind (the macOS
# .pkg in its shipped layout, the installer from its compiler's manifest), the
# incompleteness mark, and the release check's bound and forbidden paths. The
# generate tests skip on Windows (the stubs are #! scripts); the rest run. When
# jsonschema is importable, every generated SBOM is also validated against the
# vendored CycloneDX 1.7 and SPDX 2.3 schemas (YUZU_REQUIRE_JSONSCHEMA=1: required).
test('per-artifact SBOM generator',
  _python3_test,
  args: [files('test_artifact_sbom.py')],
  suite: 'docs',
  timeout: 60,
)

# The vendored-components manifest (server/core/vendored-components.json) that
# puts yuzu-server's web assets and QR-code library on its SBOMs: fails when a
# file under server/core/vendor/ or server/core/static/ is added or changed
# without a matching entry. Mutations run on a scratch copy.
test('vendored components manifest',
  _python3_test,
  args: [files('test_vendored_components.py')],
  suite: 'docs',
  timeout: 60,
)

# Agent-only Windows and macOS releases (ADR-0035 ladder step 2): release.yml's
# Windows/macOS jobs build no server and no server installer, the old archive
# names are gone, and every place that names a platform archive agrees on one
# set. Lints source text with a mutation self-test.
test('agent-only release lint',
  _python3_test,
  args: [files('test_release_agent_only.py')],
  suite: 'docs',
  timeout: 30,
)

# docker/metadata-action latest flavor (#9074): every metadata-action step in
# every workflow and composite action sets `flavor: latest=false`, so the
# explicit raw rule stays the one source of :latest. Parses with PyYAML, with a
# mutation self-test; exits 77 (SKIP) where PyYAML is absent. A server build
# already requires PyYAML at configure (server/core/meson.build), so the SKIP is
# reached only where the server is not built, or where PyYAML was removed after
# configure. Docs Lint runs it with
# YUZU_REQUIRE_PYYAML=1, so the gating copy cannot skip. Its git listing goes
# through scripts/ci/bounded_git.py (#9637). It takes about 1 s on Linux and
# 4 to 6 s on Windows; the timeout leaves room for one hung listing to be named
# (tests/test_bounded_git.py checks that).
test('metadata-action latest flavor lint',
  _python3_test,
  args: [files('test_metadata_action_flavor.py')],
  suite: 'docs',
  timeout: 30,
)

# The one bounded way the lints run git on the real repository (#9637):
# scripts/ci/bounded_git.py's self-tests (overrun, environment, fsmonitor,
# skip-worktree), and the check that every lint listing files with
# `git ls-files` uses it or records why not. The timeout leaves room for its
# overrun self-tests to retry under load, and the file checks that
# (test_overrun_budget_fits_meson_timeout).
test('bounded git helper',
  _python3_test,
  args: [files('test_bounded_git.py')],
  suite: 'docs',
  timeout: 60,
)

# Agent-bundle release verification (#7529): build-agent-bundle.sh must verify
# SHA256SUMS' cosign signature (exact identity per signing era) before use and
# match each file to its OWN line. Runs `--verify-only` against stub gh/cosign,
# asserts cosign's argv, and mutation-tests itself on a scratch copy of the script.
test('agent bundle release verification',
  _python3_test,
  args: [files('test_build_agent_bundle_verify.py')],
  suite: 'docs',
  timeout: 300,
)

# The `server` feature option (ADR-0035 ladder step 3): auto turns the server
# off on a non-Linux target, enabled there is an error, the deprecated
# `build_server` boolean stays declared and honoured. Lexical pins with a
# mutation self-test, plus a real configure of this tree for Windows, macOS
# and Linux targets (skipped without meson and a compiler).
test('server feature option lint',
  _python3_test,
  args: [files('test_server_feature_option.py')],
  suite: 'docs',
  timeout: 300,
)

# Six shards of one selftest: it runs the real runner in a fresh set of shells per case, which takes
# about 28 s in all on CI's idle Windows runner, and passed the 30 s limit as one test on a loaded one
# (#8207). The cases go to shards by measured cost (SHARD_COST and assign_shards in the test file;
# costliest first, each into the cheapest shard so far), not every third case by name, which put the
# costly Common Test cases in one shard (#8371). Six, not three: three balanced shards still timed out
# on a loaded Windows runner (at least 9 times the idle measurements); six took 7 to 13 s each there.
# 60 s, not 30: with four CI jobs on the Windows runner at once, three of the six ran past 30 s
# (2026-12-06, about 18 times the idle cost; owner waiver of #8371's keep-30 s acceptance).
# A new case needs a SHARD_COST entry or every shard fails.
test('local test runner platform selftest 1 of 6',
  _python3_test,
  args: [files('test_run_tests_platform.py'), '0/6'],
  suite: 'platform',
  timeout: 60,
)
test('local test runner platform selftest 2 of 6',
  _python3_test,
  args: [files('test_run_tests_platform.py'), '1/6'],
  suite: 'platform',
  timeout: 60,
)
test('local test runner platform selftest 3 of 6',
  _python3_test,
  args: [files('test_run_tests_platform.py'), '2/6'],
  suite: 'platform',
  timeout: 60,
)
test('local test runner platform selftest 4 of 6',
  _python3_test,
  args: [files('test_run_tests_platform.py'), '3/6'],
  suite: 'platform',
  timeout: 60,
)
test('local test runner platform selftest 5 of 6',
  _python3_test,
  args: [files('test_run_tests_platform.py'), '4/6'],
  suite: 'platform',
  timeout: 60,
)
test('local test runner platform selftest 6 of 6',
  _python3_test,
  args: [files('test_run_tests_platform.py'), '5/6'],
  suite: 'platform',
  timeout: 60,
)

# scripts/deploy_build_dlls.py (the Windows build's DLL deploy step) fails on
# a DLL copy that did not happen instead of swallowing it, warns on a locked
# destination that keeps an older copy, and copies the same DLLs as before.
test('deploy build DLLs selftest',
  _python3_test,
  args: [files('test_deploy_build_dlls.py')],
  suite: 'platform',
  timeout: 30,
)

# Windows agent installer trust-anchor lockdown (#5196): the .iss is compiled
# only by release.yml, so this lints its source text -- no /T on the icacls
# grant, a Constrained-Language-safe exact SDDL check, the user manual's copy of
# that check, and PsLit's quote escaping -- with a mutation self-test.
test('agent installer trust-anchor ACL lint',
  _python3_test,
  args: [files('test_agent_installer_acl_lint.py')],
  suite: 'docs',
  timeout: 30,
)

# The Windows agent installer writes the enrollment token to a file instead
# of the service command line. Lints the .iss source text the same way as the
# sibling ACL lint above (no compile).
test('agent installer enrollment-token lint',
  _python3_test,
  args: [files('test_agent_installer_token_lint.py')],
  suite: 'docs',
  timeout: 30,
)

# Every agent plugin meson.build produces has a Source line in the Windows
# agent installer, or a recorded `; plugin-not-installed:` exclusion (#4867).
# The plugin set is derived from the root meson.build, not hand-kept.
test('agent installer plugin coverage lint',
  _python3_test,
  args: [files('test_agent_installer_plugin_coverage_lint.py')],
  suite: 'docs',
  timeout: 30,
)

# The Windows deploy_dlls target depends on every plugin library, so it never
# copies a plugin DLL the linker still holds open (#8926). Every plugin the
# root meson.build builds must append its library to yuzu_plugin_libs.
test('deploy_dlls plugin depends lint',
  _python3_test,
  args: [files('test_deploy_dlls_plugin_depends_lint.py')],
  suite: 'docs',
  timeout: 30,
)

# The Windows agent payloads (zip and installer) ship the Visual C++ runtime
# app-local, and release.yml checks every shipped binary's DLL imports against
# each payload before ISCC runs. Behavioural over synthetic PE images (stdlib),
# the staging script under pwsh when present, plus lexical wiring pins with a
# mutation self-test.
test('windows payload import closure',
  _python3_test,
  args: [files('test_windows_payload_imports.py')],
  suite: 'docs',
  timeout: 300,
)

# Compose certs volume (#5370): every tracked compose that keeps Postgres on a
# volume must also keep the server's /etc/yuzu/certs (CA + the secrets KEK,
# registered in Postgres) on a named volume. Stdlib only, no Docker.
test('compose certs volume',
  _python3_test,
  args: [files('test_compose_certs_volume.py')],
  suite: 'docs',
  timeout: 30,
)

# Compose default credentials (#4817): no tracked compose may run Grafana with a
# known admin password - GF_SECURITY_ADMIN_PASSWORD must be the required
# ${YUZU_GRAFANA_ADMIN_PASSWORD:?...} - and the UAT launchers must load the
# password before every `docker compose` call. Stdlib + bash, no Docker.
test('compose default credentials',
  _python3_test,
  args: [files('test_compose_default_credentials.py')],
  suite: 'docs',
  timeout: 60,
)

# Gateway scrape (#5695): every Prometheus config under deploy/prometheus/ and
# every compose stack that runs a Prometheus next to a gateway scrapes the
# gateway's metrics port. Stdlib only, no Docker.
test('gateway prometheus scrape',
  _python3_test,
  args: [files('test_gateway_prometheus_scrape.py')],
  suite: 'docs',
  timeout: 30,
)

# Compose Wizard (#5420): every generated mode gives the server a writable,
# persistent /etc/yuzu/certs (KEK + internal CA), and Operator mode mounts the
# operator's PEMs read-only at /etc/yuzu/tls instead of over it. Runs the real
# tools/compose-wizard/js/generate.js under node; skips when node is absent.
test('compose wizard certs',
  _python3_test,
  args: [files('test_compose_wizard.py')],
  suite: 'docs',
  timeout: 60,
)

# Shell notifications bell: runs kBellScript (cut from server/core/src/app_shell.cpp) under
# node against a fake DOM/clock/fetch; skips (77) when node is absent.
test('shell bell script behaviour',
  _python3_test,
  args: [files('test_bell_script_behaviour.py')],
  suite: ['server', 'docs'],
  timeout: 60,
)

# Requests the dashboard makes by itself must not extend an idle session: the lexical tripwire
# over server/core plus the shell's marking script run under node; skips (77) without node.
test('session activity marker',
  _python3_test,
  args: [files('test_session_activity_marker.py')],
  suite: ['server', 'docs'],
  timeout: 60,
)

# Gateway kTLS fuzz script: no log it leaves carries a crashing input (redact()
# cut out of scripts/ci/gateway-ktls-fuzz.sh and run against a synthetic
# libFuzzer log, including the fail-closed path), plus lexical pins on the EXIT
# trap and the workflow's unconditional redaction.
test('gateway ktls fuzz redaction',
  _python3_test,
  args: [files('test_gateway_ktls_fuzz_redaction.py')],
  suite: ['docs'],
  timeout: 60,
)

# Hardware Actions tab Run button: runs hwRunAction (cut from
# server/core/src/guardian_page_ui.cpp) under node against a fake form and asserts the two
# refusals (unreadable number, blank required field) and what is sent; skips (77) without node.
test('hardware action run behaviour',
  _python3_test,
  args: [files('test_hw_run_action_behaviour.py')],
  suite: ['server', 'docs'],
  timeout: 60,
)

# Instructions executions drawer: runs the live-update functions cut from
# server/core/src/instruction_ui.cpp under node against a fake DOM, timers, EventSource and htmx
# (#3844: the final re-read after completion or a closed stream); skips (77) without node.
test('executions drawer script behaviour',
  _python3_test,
  args: [files('test_exec_drawer_behaviour.py')],
  suite: ['server', 'docs'],
  timeout: 60,
)

# #7815: the Executions console's live-stream retry and stream-closed handling, run under node
# against the real server/core/static/yuzu-operate.js; skips (77) without node.
test('operate console live retry behaviour',
  _python3_test,
  args: [files('test_operate_live_retry_behaviour.py')],
  suite: ['server', 'docs'],
  timeout: 60,
)

# #7815: the dashboard's re-read after `events-dropped`, run under node against the real
# server/core/src/dashboard_ui.cpp; skips (77) without node.
test('dashboard gap re-read behaviour',
  _python3_test,
  args: [files('test_dashboard_gap_reread_behaviour.py')],
  suite: ['server', 'docs'],
  timeout: 60,
)

# Tokens page Rotate dialogs: runs the real server/core/static/yuzu-tokens-actions.js under node
# against a fake DOM and a recording YuzuDialog, and asserts the overlap periods each dialog lists
# (finite life, never-expires "0", the principal detail's server clock); skips (77) without node.
test('tokens page rotate behaviour',
  _python3_test,
  args: [files('test_access_tokens_rotate_behaviour.py')],
  suite: ['server', 'docs'],
  timeout: 60,
)

# Result sets page, inventory query outcome: runs the real server/core/static/yuzu-operate-extras.js
# under node against a fake DOM and asserts the warning naming devices left out of the read; skips
# (77) without node.
test('result sets inventory warning behaviour',
  _python3_test,
  args: [files('test_result_sets_inventory_warning.py')],
  suite: ['server', 'docs'],
  timeout: 60,
)

# Echo timeline page script: runs server/core/static/yuzu-echo-timeline.js under node (pure helpers as
# tables; the DOM shell against a fake DOM, a recording fetch and a fake clock, never a sleep).
# Skips (77) without node.
test('echo timeline script behaviour',
  _python3_test,
  args: [files('test_echo_timeline_script_behaviour.py')],
  suite: ['server', 'docs'],
  timeout: 60,
)

# MCP stdio adapter (scripts/mcp-http-adapter.js, #4309): runs the real script under node against a
# stdlib HTTP stub on an ephemeral 127.0.0.1 port. Pins the id:null tier refusal re-addressed to the
# request id, the synthesized -32000 for non-JSON-RPC HTTP errors, one sanitised stderr line, no token
# or cookie leak, odd stdin lines, in-flight replies surviving stdin close, the total per-request
# deadline and the in-flight cap. ~8 s of real waits (SSE deadline, 40 slow requests). Skips (77) without node.
test('mcp http adapter behaviour',
  _python3_test,
  args: [files('test_mcp_http_adapter_behaviour.py')],
  suite: ['server', 'docs'],
  timeout: 120,
)

# README Docker Compose quickstart (#5419): the compose the README downloads must
# pull released images at ${YUZU_VERSION}, persist /etc/yuzu/certs, publish 8443,
# and take the headless admin seed at the image's --config path. Stdlib only;
# reuses test_compose_certs_volume.py's volume reader.
test('readme quickstart compose',
  _python3_test,
  args: [files('test_readme_quickstart.py')],
  suite: 'docs',
  timeout: 30,
)

# ── Repo hygiene tests ─────────────────────────────────────────────────────
# Changelog promote --append (#5221): folds post-promotion hotfix fragments
# into an already-promoted release section. Stdlib only.
test('changelog promote append',
  _python3_test,
  args: [files('test_assemble_changelog_append.py')],
  suite: 'docs',
  timeout: 60,
)
# scripts/whats-new.py: collated "what changed since my last pull" view (version bumps +
# changelog.d fragments). Builds throwaway git repositories. Stdlib only.
test('whats-new script',
  _python3_test,
  args: [files('test_whats_new.py')],
  suite: 'docs',
  timeout: 180,
)
test('changelog order',
  _python3_test,
  args: [files('test_changelog_order.py')],
  suite: 'docs',
  timeout: 10,
)

# PR1.9 data-gate: every plugin action has exactly one capability-catalogue row
# across the six fragment headers, and no fragment claims an action no plugin
# declares. Hermetic — parses sources, builds nothing.
test('capability catalogue completeness',
  _python3_test,
  args: [files('test_capability_catalogue_complete.py')],
  suite: 'docs',
  timeout: 30,
)

# ADR-3006: kUnitOs in enablement_units.hpp == the os-capability-matrix generated block,
# both directions. Hermetic - reads sources only.
test('enablement os applicability',
  _python3_test,
  args: [files('test_enablement_os_applicability.py')],
  suite: 'docs',
  timeout: 30,
)

# docs/os-capability-matrix.md has one row per key in each table, and no .md/.json/.yaml/.yml
# file under docs/, agents/plugins/ or content/ carries a leftover merge-conflict marker.
# Hermetic - reads sources only.
test('matrix duplicate rows',
  _python3_test,
  args: [files('test_matrix_duplicate_rows.py')],
  suite: 'docs',
  timeout: 30,
)

# Wave 11 PR11.2-a: the network_config `routes` instruction definition exists and matches the
# row the plugin emits (id, dispatch pair, approval mode, platforms, ordered columns). Hermetic.
test('network_config routes definition',
  _python3_test,
  args: [files('test_network_config_routes_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# ADR-3011 (#9310): static lexical gate over the secret-delivery wiring that no unit test can
# reach: the one caller of PluginConfigStore::open_secret_for_dispatch, the plugin-config codec's
# audit hook and its clear in stop(), the refusal before every gateway queue push, the identity flag
# passed to the one set_stream call, no log line that formats a value, the stale sentences, and the
# gateway's vendored proto not declaring the secrets field, and the secret-reference check ahead of
# every site that stores caller parameters (#9745). Carries its own mutation self-test.
test('secret delivery wiring lexical gate (ADR-3011)',
  _python3_test,
  args: [files('test_secret_delivery_wiring_lexical.py')],
  suite: 'docs',
  timeout: 120,
)

# #1398 data-gate: every capability-catalogue row's authored ExecuteGate
# matches the strictest approval.mode any shipped InstructionDefinition
# declares for that plugin.action pair, and a content-declared pair with no
# catalogue row is exempt from gating only when it is server-side (never
# agent-dispatched). Hermetic — parses sources, builds nothing.
test('capability gate consistency',
  _python3_test,
  args: [files('test_capability_gate_consistency.py')],
  suite: 'docs',
  timeout: 30,
)

# #5328: the installed-software kind/ecosystem vocabulary the agents emit is a subset of
# what MCP, OpenAPI and the manual publish, and the CPE Lane-3 predicate covers it.
# Hermetic — parses sources, builds nothing.
test('installed-software vocabulary consistency',
  _python3_test,
  args: [files('test_software_vocabulary_consistency.py')],
  suite: 'docs',
  timeout: 10,
)

# server/core/scripts/embed_content.py must not rewrite an unchanged
# bundled_content.cpp: the custom_target is build_always_stale, so a rewrite
# would recompile and relink the server on every ninja run. Runs the real
# generator against content/ into a temp dir; ~8 s, hence the wider timeout.
test('embed_content idempotent',
  _python3_test,
  args: [files('test_embed_content_idempotent.py')],
  suite: 'docs',
  timeout: 60,
)

# The /test --instructions gate broadcasts every default-risk definition; the server refuses a
# broadcast for any Destructive or Forensics capability row. This derives those rows from the
# capability_decls fragments and requires every matching definition to be classified into an
# opt-in risk class in scripts/test/instructions-risk-classification.json. Hermetic.
test('instructions risk table',
  _python3_test,
  args: [files('test_instructions_risk_table.py')],
  suite: 'docs',
  timeout: 30,
)

# The /test Instructions gate's parameter synthesis must satisfy every definition's
# validation.pattern (the server answers 400 otherwise). Hermetic — imports the
# runner and parses content/definitions/, starts no server.
test('instructions runner parameter synthesis',
  _python3_test,
  args: [files('test_instructions_runner_params.py')],
  suite: 'docs',
  timeout: 30,
)

# The same runner sends an explicit target for the destructive and forensic classes only, and
# refuses them without --target-agent-id or (off loopback) --allow-remote. Hermetic (fake client).
test('instructions runner explicit target',
  _python3_test,
  args: [files('test_instructions_runner_target.py')],
  suite: 'docs',
  timeout: 30,
)

# The destructive/forensic path end to end against an in-process fake Yuzu server on an
# ephemeral loopback port: override gate, target pre-flight and confirmation, manifest before
# each POST, proxy bypass, abort and error handling, strict grading. Hermetic; a few tests wait
# on a 1-2 s timeout, hence the longer limit: about 41 s on Linux, 45 s on Windows and 82 s on a
# loaded macOS arm64 host, so 300 s keeps a slow runner from reading as a hang.
# platform: OS-contract test, runs on every leg (docs is OS-independent and Linux-only since 2026-10-21).
test('instructions runner hardening',
  _python3_test,
  args: [files('test_instructions_runner_hardening.py')],
  suite: 'platform',
  timeout: 300,
)

# scripts/test/ensure-puppeteer.sh and ensure-gcovr.sh, the /test Phase 0b installers, run against
# stub node/npm/npx/python3 executables in a temp HOME (never the real HOME or repo tree): every
# ready / NOT READY branch, the hash-verified pip install, the interrupted-install repairs and the
# refuse-to-delete guards. Bash only; the gcovr cases skip off Linux (the script is Linux-only) and
# the whole file skips on Windows. Suite docs, which CI runs on the Linux leg and /test runs natively.
test('ensure install helpers',
  _python3_test,
  args: [files('test_ensure_install_helpers.py')],
  suite: 'docs',
  timeout: 120,
)

# The migration-drift log line's doc pointer (kDriftDocHeading in pg_migration_runner.cpp) names exactly
# one `## Behaviour change: ...` heading in docs/user-manual/upgrading.md (#7158); the negative cases
# run on in-memory mutated copies.
test('migration drift doc heading',
  _python3_test,
  args: [files('test_migration_drift_doc_heading.py')],
  suite: 'docs',
  timeout: 30,
)

# Description-quality ratchet over the shipped definitions (content/definitions and content/packs;
# scripts/ci/check-definition-descriptions.py): the self-test with seeded defects, plus the real
# script over the real tree against scripts/ci/definition-descriptions-baseline.json. Hermetic;
# needs PyYAML.
test('definition descriptions',
  _python3_test,
  args: [files('test_definition_descriptions.py')],
  suite: 'docs',
  timeout: 60,
)

# firmware_posture's definition-column contract (content/definitions/firmware_posture.yaml):
# row_kind must be the first result column and the order must match the wire row
# firmware_posture_parsers.hpp emits. Parses the YAML directly -- catches a reordered or
# renamed column the C++ test's hard-coded literal cannot.
test('firmware_posture definition columns',
  _python3_test,
  args: [files('test_firmware_posture_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# runtimes' definition-column contract (content/definitions/runtimes.yaml): row_kind first and the
# column order match the wire row runtimes_parsers.hpp emits; parses the YAML directly.
test('runtimes definition columns',
  _python3_test,
  args: [files('test_runtimes_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# The components definition-column contract (content/definitions/components.yaml):
# row_kind first and the column order match the comp wire row component_scan.hpp emits; parses the
# YAML directly.
test('components definition columns',
  _python3_test,
  args: [files('test_components_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# middleware's definition-column contract (content/definitions/middleware.yaml): row_kind first and the
# column order match the wire row middleware_parsers.hpp emits; parses the YAML directly.
test('middleware definition columns',
  _python3_test,
  args: [files('test_middleware_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# device.wifi.connected (content/definitions/wifi.yaml): row_kind first with the discriminator, then the seven cells
# format_connected_row writes.
test('wifi definition columns',
  _python3_test,
  args: [files('test_wifi_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# device.windows_updates.installed (content/definitions/windows_updates.yaml): row_kind first with the discriminator,
# then the four cells format_installed_row writes after it.
test('windows_updates definition columns',
  _python3_test,
  args: [files('test_windows_updates_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# The files definitions (content/definitions/files.yaml and search_dir in t2_capabilities.yaml):
# the search and package_files columns pinned to the wire rows the plugin and the shared coverage
# header emit (ten row kinds), the parameter grammar and its bounds, the approval modes against the
# catalogue gates, the never-disclosed wording, and the three declared columns of find_by_hash and
# search_dir that the declared-column result matcher binds to (the C++ matcher test keeps a copy).
test('files definition columns',
  _python3_test,
  args: [files('test_files_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# processes.detail's definition-column contract (content/definitions/processes.yaml): the columns
# are kDetailColumns from the plugin's rows header in order, row_kind first with the discriminator,
# and the server matcher test's literal schema has the same names.
test('processes definition columns',
  _python3_test,
  args: [files('test_processes_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# browser_policy's definition-column contract (content/definitions/browser_policy.yaml):
# row_kind first and the column order match the wire row browser_policy_parsers.hpp emits;
# parses the YAML directly -- catches a reordered or renamed column the C++ test's
# hard-coded literal cannot.
test('browser_policy definition columns',
  _python3_test,
  args: [files('test_browser_policy_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# update_source_trust's definition-column contract (content/definitions/update_source_trust.yaml):
# row_kind must be the first result column and the generic field_1..field_10 sequence is pinned to
# the wire row update_source_trust_parsers.hpp emits across its three row shapes (the test holds the
# expected literals; it does not read the C++). Parses the YAML directly -- catches a reordered or
# renamed column the C++ test's hard-coded literal cannot.
test('update_source_trust definition columns',
  _python3_test,
  args: [files('test_update_source_trust_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# mgmt_posture's definition-column contract (content/definitions/mgmt_posture.yaml): row_kind must be
# the first result column and the generic field_1..field_N sequence is pinned to the wire rows
# mgmt_posture_parsers.hpp emits (the test holds the expected literals; it does not read the C++).
test('mgmt_posture definition columns',
  _python3_test,
  args: [files('test_mgmt_posture_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# shares' definition-column contract (content/definitions/shares.yaml): row_kind first, then the
# generic field_1..field_7 sequence pinned to the wire rows shares_parsers.hpp emits (the test
# holds the expected literals), plus the macOS best-effort disclosure phrases (it reads
# shares_plugin.cpp as plain text for one of them, with no C++ parsing).
test('shares definition columns',
  _python3_test,
  args: [files('test_shares_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# virtualization's definition-column contract (content/definitions/virtualization.yaml): row_kind
# first, then the generic field_1..field_6 sequence pinned to the wire rows virtualization_parsers.hpp
# emits (the test holds the expected literals; it does not read the C++).
test('virtualization definition columns',
  _python3_test,
  args: [files('test_virtualization_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# hardware's planned-action definition contract (content/definitions/hardware.yaml): the four
# on-demand definitions (no gather block, row_kind first, the final column schema) and the
# columns appended to processors and memory (the test holds the expected literals; it does not
# read the C++).
test('hardware definition columns',
  _python3_test,
  args: [files('test_hardware_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# disk_actions' planned-action definition contract (content/definitions/disk_actions.yaml): the
# two on-demand definitions (no gather block, row_kind first, the final column schema; the test
# holds the expected literals; it does not read the C++).
test('disk_actions definition columns',
  _python3_test,
  args: [files('test_disk_actions_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# The gateway registry-cost EUnit suite registers an agent with every plugin directory of
# agents/plugins: its plugin list and the directories must agree.
test('gateway registry-cost plugin list',
  _python3_test,
  args: [files('test_gateway_registry_cost_plugins.py')],
  suite: 'docs',
  timeout: 30,
)

# san_inventory's definition-column contract (content/definitions/san_inventory.yaml): the two
# on-demand definitions (no gather block, row_kind first, the action row in wire order; the test
# holds the expected literals; it does not read the C++).
test('san_inventory definition columns',
  _python3_test,
  args: [files('test_san_inventory_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# imprint's definition contract (content/definitions/imprint.yaml): the four parameters and their
# patterns, the three result columns, the approval mode against the catalogue gate, and the
# documented defaults against imprint_budget.hpp.
test('imprint definition',
  _python3_test,
  args: [files('test_imprint_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# The files plugin's path actions: the front door is the first call that sees the caller's path, the
# reserved check is asked about a target only after the mount list, and files.exists refuses a
# network/device path up front and never falls back to the raw caller path. Also runs in
# .github/workflows/docs-lint.yml.
test('files exists no raw fallback',
  _python3_test,
  args: [files('test_files_exists_no_raw_fallback_lexical.py')],
  suite: 'docs',
  timeout: 10,
)

# disk_space `path` refuses a UNC / device spelling server-side (the agent refuses it too).
test('disk_space definition path pattern',
  _python3_test,
  args: [files('test_disk_space_definition_pattern.py')],
  suite: 'docs',
  timeout: 30,
)

# registry's definition contract (content/definitions/registry.yaml): ids, types, result columns, role gates.
test('registry definition columns',
  _python3_test,
  args: [files('test_registry_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# remote_access_audit's definition-column contract (content/definitions/remote_access_audit.yaml):
# row_kind first, then the generic field_1..field_7 sequence pinned to the wire rows
# remote_access_audit_*_parsers.hpp emit (the test holds the expected literals).
test('remote_access_audit definition columns',
  _python3_test,
  args: [files('test_remote_access_audit_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# process_introspect's definition contract (content/definitions/process_introspect.yaml): the
# row_kind-first field_1..field_4 columns pinned to the wire rows process_introspect_parsers.hpp
# emits, the pid/facet/start_time parameter grammar and the never-disclosed wording.
test('process_introspect definition columns',
  _python3_test,
  args: [files('test_process_introspect_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# process_introspect never requests a task port (a write-capable handle on the target): no
# task_for_pid or Mach VM call, no <mach/...> include, no ptrace, a libproc flavour allow-list
# and a single sysctlbyname name. The macOS leg reads through libproc only. The Windows leg opens
# one process handle with the limited rights, at one pinned site in agent-core.
test('process_introspect no-task-port lexical gate',
  _python3_test,
  args: [files('test_process_introspect_no_task_port_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# update_source_trust's failure-token contract (#4874): every `note_failure` literal and every
# errno_detail token in the plugin headers is named in the README's Result status row and gloss
# table, and nothing in those tables is undefined in the source.
test('update_source_trust failure tokens',
  _python3_test,
  args: [files('test_update_source_trust_tokens.py')],
  suite: 'docs',
  timeout: 30,
)

# Plugin README standard (docs/plugin-readme-standard.md): unit tests of the
# generator's pure functions, then the tree gate — README-existence ratchet,
# section contract, generated fences/index/nav/manifests byte-match the
# sources, every supported leg has a parseable capture with a current
# leg-hash. Hermetic — parses sources, builds nothing.
test('plugin doc-gen unit',
  _python3_test,
  args: [files('test_plugin_doc_gen.py')],
  suite: 'docs',
  timeout: 30,
)
test('plugin readme gate',
  _python3_test,
  args: [files('test_plugin_readmes.py')],
  suite: 'docs',
  # Measured ~25-31s standalone; the self-hosted runner pools share one OS
  # identity across 4 runner agents on one box (CLAUDE.md's documented
  # shared-runner-under-load invariant), and this test was observed hitting
  # the old 60s timeout under exactly that kind of concurrent docs-suite
  # load on this session's own Mac (governance Gate 3, build-ci finding).
  timeout: 120,
)

# #4398: every captured firewall state and rules block carries one ruleset row, and a privileged
# (Linux, Windows) capture carries a count and no error row. Parser-only, well under a second.
test('firewall sample shape gate',
  _python3_test,
  args: [files('test_firewall_sample_shape.py')],
  suite: 'docs',
  timeout: 30,
)

# Prometheus alert-rule unit tests (#2553). The same script the docs-lint
# workflow runs, so self-hosted legs and /test exercise the same code path CI
# does -- WHEREVER A USABLE PROMTOOL IS PRESENT. No CI leg sets the opt-in below
# and none is documented as carrying a 3.x promtool, so the realistic outcome on
# all three is SKIP; the authoritative run is the workflow job. Rationale for the
# tests themselves: tests/prometheus/run_promtool_tests.py.
#
# DOES NOT PULL A CONTAINER unless you opt in. `scripts/ci/flake-retry.py` runs
# `meson test` with NO --suite filter on three REQUIRED build legs, so a
# docker-dependent test registered here puts a container registry on all three;
# an earlier version of this wiring did exactly that and was reverted. Without
# YUZU_TEST_ENABLE_PROMTOOL_DOCKER the harness needs a native promtool of the
# pinned major and skips (77) otherwise.
#
# TIMEOUT (#2340 PR-4): the harness now runs TWO full gates per invocation -
# the shipped RULES/TESTS pair, then the marker-extracted yuzu-guardian-journal
# group (CH-2 + CH-5-PROM) - each up to 120 + 240 + 240 + 120 (check + test +
# the canary's own test + check; the two test calls were 120s until #7191)
# = 720s worst case, plus ~225s for the docker daemon probe and pull ladder
# under the opt-in (0 under a native promtool). Worst case is
# 225 + 720x2 = 1665s; 2000 keeps ~335s of margin over that, the same
# methodology run_promtool_tests.py's own pull_with_retry() comment uses for
# its ladder ("must fit inside the timeouts that enclose it") - see that
# comment for the full arithmetic and how it composes with the CI jobs' own
# `timeout-minutes` in docs-lint.yml. This entry runs the WHOLE suite in one
# invocation; only CI splits it into slices (`--slice`).
test('prometheus alert rules',
  _python3_test,
  args: [files('prometheus/run_promtool_tests.py')],
  suite: 'docs',
  timeout: 2000,
)

# Pure-logic selftest for the harness above (version-banner parsing, docker argv
# construction, the pin's own shape). No promtool, no docker, no network, so it
# runs everywhere -- mirroring the flake-retry and plugin-spawn selftests below.
# 60 s: the sharding, slicing, sliced-gate and run_gates rows launch 181
# short Python children as a fake promtool: measured about 4.8 s on an idle
# Linux box and 4.1 s pinned to 2 CPUs, 8.2 s on 2 CPUs kept busy by two
# spinning processes. CI runs this entry on the Linux leg only (the Windows
# and macOS legs exclude the docs suite); the margin covers a local run on a
# slow box.
test('prometheus harness selftest',
  _python3_test,
  args: [files('prometheus/run_promtool_tests.py'), '--selftest'],
  suite: 'docs',
  timeout: 60,
)

# Executes the workflow extractor against selected, missing and ambiguous steps;
# a uses-only step must never borrow a later step's shell body.
test('workflow step extractor selftest',
  _python3_test,
  args: [files('test_extract_run_block.py')],
  suite: 'docs',
  timeout: 30,
)

# #10137: the cflite workflows fetch corpora by name, and batch stops rather than
# overwrite a good one. Runs the real script against a local fake GitHub.
test('cflite corpus fetch',
  _python3_test,
  args: [files('test_cflite_fetch_corpora.py')],
  suite: 'docs',
  timeout: 60,
)

# #4800: pins scripts/test_gateway.py's summary/deadline guards and CT directory.
# Platform placement: native Windows process-tree termination and stdout encoding
# differ from POSIX. Hermetic children exercise both without needing Erlang.
test('gateway wrapper guard selftest',
  _python3_test,
  args: [files('test_gateway_test_summary.py')],
  suite: 'platform',
  timeout: 30,
)

# Pins the gateway eunit shard partition (scripts/gateway_eunit_shards.py):
# the root meson.build `gateway eunit shard <X>` tests together run every
# top-level apps/yuzu_gw/test module exactly once (what the old whole-suite
# `--dir` run did), a new module lands in one shard, and the meson shard
# table, scripts/ci/assert-gateway-tests.py and the wrapper's `--shard`
# handling agree. Hermetic (a fake rebar3; no Erlang), so every leg runs it.
test('gateway eunit partition selftest',
  _python3_test,
  args: [files('test_gateway_eunit_shards.py')],
  suite: 'docs',
  timeout: 60,
)

# #4853: pins the run-private epmd (scripts/gateway_epmd.py) the gateway test
# wrapper gives every eunit/ct run, so another job's end-of-job orphan cleanup
# on a shared self-hosted box cannot kill the epmd the multinode eunit modules'
# `peer` nodes depend on. Hermetic (injected seams, a few held sockets), so it
# runs on every leg, including ones without Erlang.
test('gateway private epmd selftest',
  _python3_test,
  args: [files('test_gateway_epmd.py')],
  suite: 'docs',
  timeout: 30,
)

# Audit-retention alert coverage manifest gate (#2854 rung B). Same
# SKIP-vs-FAIL contract as the entry above -- no CI leg here sets
# YUZU_TEST_ENABLE_PROMTOOL_DOCKER and none carries a 3.x native promtool, so
# the realistic local/CI-matrix outcome is SKIP (77); the authoritative run is
# the docs-lint.yml `prometheus-rules-sweep` job, which does set the opt-in.
# Timeout sized to the sweep's own worst-case ceiling, not typical runtime:
# with both scenarios' alerts shipped (#2854 rung D) all 6 (scenario,
# interval) measure() calls run for real -- pull ladder ~195s plus 6 x
# (30s check + 90s test) + the ~30s daemon probe = ~945s -- so 1200 keeps a
# real margin over that.
# A third sweep scenario adds another ~360s: re-derive, don't inherit.
test('audit retention alert coverage manifest',
  _python3_test,
  args: [files('prometheus/blind_band_sweep.py'), '--check'],
  suite: 'docs',
  timeout: 1200,
)

# Pure-logic selftest for the sweep (cycles_for, the seconds-resolution grid,
# extract()'s present/absent handling, the manifest compare()). No promtool,
# no docker, no network.
test('audit retention coverage sweep selftest',
  _python3_test,
  args: [files('prometheus/blind_band_sweep.py'), '--selftest'],
  suite: 'docs',
  timeout: 30,
)

# Tracker close-automation regression corpus (ADR-3001 A1 §11-§12): the frozen
# parser fixtures (incl. PR #1711, the canonical negated close) + the decision
# ladder's never-close/fail-closed/cap contracts. No network. scripts/ changes
# always run the heavy platform jobs, so meson coverage alone is sufficient.
test('close automation logic',
  _python3_test,
  args: [files('test_close_automation.py')],
  suite: 'docs',
  timeout: 30,
)

# The native Windows runner contract is pure PowerShell with injected fixture
# probes, so it is safe on every host that has pwsh. Keeping it in the platform
# suite makes deleted schema/probe coverage fail in CI instead of depending on
# an operator remembering the standalone command before provisioning.
_pwsh_test = find_program('pwsh', required: false)
if _pwsh_test.found()
  # platform: OS-contract test, runs on every leg with pwsh (docs is OS-independent and Linux-only since 2026-10-21).
  test('Windows toolchain contract',
    _pwsh_test,
    args: ['-NoProfile', '-File', files('../deploy/windows/Test-ToolchainContract.ps1')],
    suite: 'platform',
    timeout: 30,
  )
endif

# flake-retry's pure-logic selftest (tag-spec surgery, suite matching, junit
# parsing, budget rows). Wired here (#2092) so the shard-retry contract the
# server entries above rely on is enforced on every platform, not just when
# someone remembers to run it by hand.
test('flake-retry selftest',
  _python3_test,
  args: [files('../scripts/ci/flake-retry.py'), '--selftest'],
  suite: 'docs',
  timeout: 30,
)

# test-durations-summary's pure-logic selftest (#4884): Catch2 duration-line
# parsing, root-case-only aggregation, top-N and timeout-percentage rows. Wired
# beside flake-retry's selftest so the job-summary report cannot rot unnoticed.
test('test-durations-summary selftest',
  _python3_test,
  args: [files('../scripts/ci/test-durations-summary.py'), '--selftest'],
  suite: 'docs',
  timeout: 60,
)

# PR1.2 (ADR-3002 Decision-10a): pure-logic selftest of the lexical spawn gate —
# a seeded raw-spawn fixture must fail and the sanctioned-runner allowlist case
# must pass. Wired here so the gate's own matcher is enforced on every platform
# with bash, mirroring the flake-retry selftest above. The Windows test job's default
# shell is MSYS2 bash (set in ci.yml), so its Test step runs these bash tests there;
# `required: false` only lets a bash-less developer host configure cleanly.
_bash_test = find_program('bash', required: false)
if _bash_test.found()
  test('plugin-spawn lexical gate selftest',
    _bash_test,
    args: [files('../scripts/ci/check-plugin-spawn-lexical.sh'), '--selftest'],
    suite: 'docs',
    timeout: 60,
  )
  # #4262: -Dbuild_examples=false must keep configuring a real build.
  # Configure-only smoke test (no compile) so it stays cheap on every leg;
  # SKIPs cleanly when vcpkg_installed/<triplet> isn't populated yet, or holds only
  # host tools with no CLI11 (e.g. a sanitizer-triplet install, #6719).
  # platform: OS-contract test, runs on every leg (docs is OS-independent and Linux-only since 2026-10-21);
  # it selects the per-OS vcpkg triplet (`uname -s`).
  test('build_examples=false gating smoke test',
    _bash_test,
    args: [files('shell/test_build_examples_gating.sh')],
    suite: 'platform',
    timeout: 120,
  )
  # Registered off Windows only (#5428): both fork hundreds of subshells (about
  # 1-3 s on macOS/Linux, 28-98 s under MSYS2 on the shared 4-runner Windows box)
  # and exercise scripts that never run on Windows -- start-UAT.sh is the
  # macOS/Linux rig (Windows uses scripts/win-start-UAT.sh) and the README
  # touch rule runs on hosted Ubuntu (docs-lint.yml).
  if host_machine.system() != 'windows'
    # Exercise the actual measure-only gate with private DB/logs and fake CT.
    # A failed or empty requested scale run must not borrow ordinary perf metrics.
    test('performance gate verdict selftest',
      _bash_test,
      args: [files('shell/test_pr2_gates.sh'), 'CH-6', 'CH-25'],
      suite: 'docs',
      timeout: 60,
    )
    # docs/plugin-readme-standard.md rule 7 — the README touch rule's own
    # fixture run (a fake `git` on PATH; no repository, no network).
    test('plugin readme touch-rule selftest',
      _bash_test,
      args: [files('../scripts/ci/check-plugin-readme-touch.sh'), '--selftest'],
      suite: 'docs',
      timeout: 60,
    )
    # The pull_request diff base (merge commit's first parent) shared by the
    # README touch rule and the spawn scan; also pins both workflows to it.
    test('pr merge-parent base selftest',
      _bash_test,
      args: [files('../scripts/ci/pr-merge-parent.sh'), '--selftest'],
      suite: 'docs',
      timeout: 60,
    )
    # #6470: the bash-side exit codes (usage error, no working python) of the three
    # CI lints, which their own --selftest cannot reach. Off Windows only: the
    # no-python arm builds a PATH of symlinks, which MSYS2 turns into copies.
    test('ci lint bash-side exit statuses (#6470)',
      _bash_test,
      args: [files('shell/test_lint_exit_status.sh')],
      suite: 'docs',
      timeout: 60,
    )
    # #8231: the weekly test-database sweep against a fake psql that answers with
    # CRLF rows, as Windows psql.exe does: every listed name is dropped, and a name
    # the bash guard refuses turns the run red. The CRLF comes from the fake, so
    # Linux covers the logic; it was also run once under MSYS2 bash on a Windows
    # host. Needs python3 for a throwaway TCP listener (skips without it).
    test('db sweep CRLF psql output (#8231)',
      _bash_test,
      args: [files('shell/test_sweep_test_databases_crlf.sh')],
      suite: 'docs',
      timeout: 60,
    )
    # Gateway distribution-cookie policy (F24): the real container entrypoint and the real
    # systemd ExecStartPre string under bash, dash and busybox sh. Exit 77 (skip) when one
    # of the three shells is missing; CI's own step sets YUZU_REQUIRE_ALL_SHELLS=1.
    test('gateway cookie policy (entrypoint + ExecStartPre)',
      _bash_test,
      args: [files('shell/test_gateway_entrypoint_cookie.sh')],
      suite: 'docs',
      timeout: 120,
    )
    # The yuzu-server package upgrade pre-flight (RPM %pre / deb preinst): runs the
    # real scriptlet text against synthetic /etc trees under YUZU_PKG_ROOT. No built
    # binary, no Postgres, no root, no rpm/dpkg tooling.
    test('server package upgrade gateway-peer warning',
      _bash_test,
      args: [files('shell/test_server_package_upgrade_warning.sh')],
      suite: 'docs',
      timeout: 60,
    )
    # #7538: scripts/integration-test.sh's lost-port-race classifier (the bind errno, the
    # web-listener line with a foreign owner, or a foreign listener on a stack port after
    # start-up is a retryable lost race; a TLS/key start failure is not), the attempt loop,
    # its process-ownership guard and its monotonic clock. Hermetic: helpers
    # sourced from the script, fake ss, real throwaway sleep children; no stack, Postgres or
    # root. LINUX ONLY: its assertions read /proc and need GNU `timeout`, so several of them fail
    # by construction on macOS; the no-/proc path is covered on Linux through NOPROC_DIR.
    if host_machine.system() == 'linux'
      test('integration-test.sh port-retry classifier (#7538)',
        _bash_test,
        args: [files('shell/test_integration_port_retry.sh')],
        suite: 'docs',
        timeout: 120,
      )
    endif
    # #5333: start-UAT.sh kill_stale signals only PIDs it recorded and refuses on
    # foreign port holders. Sources the script with kill/ps/pgrep/lsof/docker
    # replaced by functions; spawns and signals nothing. The decoy command line
    # contains yuzu-agent, as the `meson compile` the old pgrep -f killed did.
    # platform: OS-contract test, runs on every leg that registers it, i.e. Linux and macOS (docs is
    # OS-independent and Linux-only since 2026-10-21); start-UAT.sh has Darwin-specific branches.
    test('start-UAT.sh kill_stale scoping (#5333)',
      _bash_test,
      args: [files('shell/test_start_uat_kill_stale.sh')],
      suite: 'platform',
      timeout: 60,
    )
  endif
endif

# QE-INFO / build-ci B3: tests/shell/test_capability_matrix_gate.sh (PR1.1
# finding F10 — see the abi4_declared_fixture_plugin comment near the top of
# this file) was wired ONLY as a separate post-build step in ci.yml, never as
# a meson test(), so a local `meson test` never ran it. Wiring it here also
# gives abi4_declared_fixture_plugin its first `depends:` entry anywhere in
# the meson graph: until now it built ONLY via build_by_default, so nothing
# noticed if it silently stopped building (build-ci B3).
#
# capmatrix-gen itself cannot be added to `depends:` here: the top-level
# meson.build subdirs `tools/capmatrix-gen` AFTER `tests`, so its
# executable() object is not yet in scope in this file — reordering that is
# a root-meson.build change outside this package. The script hard-requires
# the binary to already exist (`[ -e "$CAPGEN" ]`) and fails loudly, exactly
# as it does from its ci.yml step today, so a build that skipped it is still
# caught — just by this test failing rather than by the meson graph refusing
# to schedule it.
#
# CDX-P1-04/K-5: that "caught, not skipped" reasoning only holds when
# capmatrix-gen SHOULD have been built. Under `-Dbuild_agent=false` the
# top-level build deliberately never builds capmatrix-gen at all — there is
# no agent, no plugins, nothing for it to inspect — so this test's hard
# `[ -x "$CAPGEN" ]` requirement would fail loudly for a configuration that
# is correct by design, not broken. Gate registration on the SAME condition
# tools/capmatrix-gen's own build is gated on (root meson.build: `if
# build_agent`), so `-Dbuild_agent=false` (with -Dbuild_tests=true) gets a
# clean `meson test` rather than a false-red gate. `build_examples` is
# deliberately NOT part of this condition (#4262): every real plugin now
# builds unconditionally under build_agent regardless of build_examples, so
# capmatrix-gen always has something to inspect once build_agent is on.
#
# platform: OS-contract test, runs on every leg (docs is OS-independent and Linux-only since 2026-10-21);
# it picks .so/.dylib/.dll and loads the real fixture plugins through capmatrix-gen.
if _bash_test.found() and meson.can_run_host_binaries() and build_agent
  test('capability matrix gate shell tests (#2204 F10)',
    _bash_test,
    args: [files('shell/test_capability_matrix_gate.sh'), meson.project_build_root()],
    suite: 'platform',
    timeout: 120,
    depends: [
      abi3_fixture_plugin,
      abi4_declared_fixture_plugin,
      abi4_cpp_wrapper_fixture_plugin,
    ],
  )
endif

# #4666 PR-2 W3a: static lexical gate over main.cpp's and service_win.cpp's log-handoff
# wiring call sites (see the script's own header). No build required. Python, not bash:
# one process on every OS instead of a grep/head/tail pipeline per check (#5428). Never
# raise the budget -- port, split or host-gate instead.
test('log handoff wiring lexical gate (#4666 PR-2 W3a)',
  _python3_test,
  args: [files('test_log_handoff_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# WP07: static lexical gate that every Echo diff source scrubs its identity strings at collection
# (echo_plugin.cpp's scrub_wire_strings call sites); deleting one fabricates phantom events every
# tick and no unit test can reach the anonymous helpers. Source text only, so Python, no build needed.
test('Echo scrub-wiring lexical gate (WP07)',
  _python3_test,
  args: [files('test_echo_scrub_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# #8099: lexical pin over echo_plugin.cpp's do_collect_slow -- the slow-tick reconcile that
# publishes the rollback_wedged storage-offline tag or clears a stale one. The decision and the
# store seam have unit tests; EchoPlugin is TU-local, so the shell that calls the decision and does
# the storage_set / storage_delete is reachable by none. Carries its own in-memory mutation
# self-test. Source text only, so Python, no build needed.
test('Echo storage-offline reconcile wiring lexical gate (#8099)',
  _python3_test,
  args: [files('test_echo_storage_offline_reconcile_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# WP07: lexical pins for the agent's output-dropped counter increment and the server's boot call to
# pg::report_server_encoding (neither is reachable from a unit test). Source text only.
test('WP07 metrics wiring lexical gate',
  _python3_test,
  args: [files('test_wp07_metrics_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# #5291 / PR #6311: static lexical gate over Echo's Windows-only bounded hive-mount call site --
# the module must be pinned before the first mount and the walk must stop mounting after a timeout
# (a detached mount thread, abandoned or not, keeps running plugin code with nothing joining it).
# Source text only, so Python, no build needed.
test('Echo mapdrive hive-mount pin wiring lexical gate (#5291)',
  _python3_test,
  args: [files('test_echo_mapdrive_pin_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# firewall containment regression (privilege model step 6): the guards of
# scripts/test/instructions_firewall_containment.py -- the refusals (SSH, console flag, limit,
# agent, host binding, login), the status/answer parsing and the whole apply/release flow against a
# recording fake. No network and no firewall change; the live apply/release needs a UAT stack on a
# local host.
test('Firewall containment regression guards (privilege model step 6)',
  _python3_test,
  args: [files('test_firewall_containment_ceremony.py')],
  suite: 'agent',
  timeout: 30,
)

# virtualization `wsl`: static lexical gate over the Windows shell's wiring -- the one
# with_user_hive call (default-on hive-file guard, no check argument), no HKEY_USERS enumeration,
# REG_OPTION_OPEN_LINK on every registry open, and the SID-bearing mount name only in the agent
# log. Source text only (the Windows body cannot run in the unit suites), so Python, no build.
test('virtualization wsl Windows shell wiring lexical gate',
  _python3_test,
  args: [files('test_virtualization_wsl_pin_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# WP14-A: every httplib::Client / SSLClient built under agents/ calls set_decompress(false) (the
# agent build defines CPPHTTPLIB_BROTLI_SUPPORT globally, so a client otherwise decodes Brotli from
# an operator-chosen peer inside the long-lived agent process). Lexical; carries its own mutation self-test.
test('agent httplib clients disable response decompression lexical gate (WP14-A)',
  _python3_test,
  args: [files('test_agent_http_no_decompress_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# #8209: every httplib client built under server/core/src goes through harden_outbound_client
# (outbound_http_client.hpp), the one place decompression, Accept-Encoding and the response cap are
# set. Lexical; carries its own mutation self-test and imports the agent gate's blank()/sites().
test('server httplib clients use harden_outbound_client lexical gate (#8209)',
  _python3_test,
  args: [files('test_server_http_no_decompress_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# #8277: every outbound connection construct under server/core/src is classified (guarded by the
# shared destination guard, own policy, or intentionally fixed with a reason), and the guarded files
# call the guard, pin the connect and (ClickHouse sink) never follow redirects. Lexical; carries its
# own mutation self-test.
test('server outbound destination guard wiring lexical gate (#8277)',
  _python3_test,
  args: [files('test_server_outbound_destination_wiring_lexical.py')],
  suite: 'docs',
  timeout: 120,
)

# #9380: the outbound transport (outbound_transport.{hpp,cpp}) keeps httplib out of its header,
# lets only outbound_transport.cpp and the outcome unit test include outbound_send_classify.hpp,
# lets no other file under server/core/src include the transport header except the engine files
# outbound_prepare.hpp, outbound_credential_injection.hpp, outbound_sender.{hpp,cpp} and
# outbound_token.hpp (unit tests include it too),
# has one hardened client site with set_path_encode(false), cuts only through the close
# guard and never follows a redirect. Lexical; carries its own mutation self-test.
test('outbound transport lexical gate (#9380)',
  _python3_test,
  args: [files('test_outbound_transport_lexical.py')],
  suite: 'docs',
  timeout: 120,
)

# #8277: every outbound connection construct under agents/ is classified (guarded by the shared
# destination guard, or intentionally fixed/local with a reason), guarded files call the guard, and
# content_dist's clients never follow redirects. Lexical; carries its own mutation self-test.
test('agent outbound destination guard wiring lexical gate (#8277)',
  _python3_test,
  args: [files('test_outbound_destination_wiring_lexical.py')],
  suite: 'agent',
  timeout: 120,
)

# Outbound REST engine (PR 1.1a, extended by 1.1b, 1.1c-1 and 1.1c-2): the request-seam gate. The
# gate fails if a 1.1 file (the encoders, strict JSON, the registry, the definition model, the
# renderer, the Retry-After reader, the response evaluator, the transport adapter, the credential
# injector and their tests) includes httplib, pg/, a *_store.hpp, secret_codec, secure_buffer or
# outbound_transport (the adapter and the injector may include the transport header; no other 1.1
# file may), or has a spdlog include or `spdlog::`; if an outbound_* file or test under the scopes
# in the gate names a listed vendor word; if the routed-concerns row for the engine is missing or
# does not cite its contract doc; if a contract-row test title in a 1.1 header is not a TEST_CASE
# title; or if a header name the transport refuses is not reserved by the registry. Lexical;
# carries its own mutation self-tests.
test('outbound REST engine seam lexical gate (PR 1.1a)',
  _python3_test,
  args: [files('test_outbound_seam_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# Outbound REST engine (PR 3.1): the token module gate. outbound_token.{hpp,cpp} logs nothing,
# has no HTTP client of its own (the one call is OutboundTransport::send), reads one JSON document
# through the strict parser and names only access_token, token_type and expires_in, keeps its one
# send and one credential open outside the cache lock, has no unbounded wait or thread, wipes the
# request and the response body, builds the Authorization header only through the injector, never
# puts the token in a URL and keeps every literal ASCII. Lexical; carries its own mutation
# self-tests.
test('outbound REST engine token lexical gate (PR 3.1)',
  _python3_test,
  args: [files('test_outbound_token_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# Outbound REST engine (PR 1.10): the retention gate. Rows of the request, attempt and dedup tombstone
# tables leave only through the two shared clock-guarded passes, the attempt cascade and the store's
# tombstone trigger (no hand-written DELETE); both passes keep the pinned windows, caps, Decline policy,
# distinct advisory and meta keys and no process clock; the prunable-at expression and the migration
# index share one text and list exactly the five ended states and both audit flags; the tombstone
# window covers the longest dedup window a pack may declare; the key lookup is one statement; and
# server.cpp runs the passes only under the background-job assertion with a stop check, and resets
# the retention object after the preflight thread is joined and before the request store. Lexical;
# carries its own mutation self-tests.
test('outbound REST engine retention lexical gate (PR 1.10)',
  _python3_test,
  args: [files('test_outbound_retention_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# Outbound REST engine (PR 2.3): the ordering key gate. The blocking states have one live spelling
# (the constant the claim and the read of `blocked_by` use; migration 5 keeps its own frozen copy,
# equal to it today); the claim holds the ordering predicate over the same connection, submitter and
# key with a strictly earlier position; the prune and payload-drop expressions let no keyed `dead`
# request through while the texts migrations 3 and 4 applied are unchanged; the key's value reaches
# no log line or audit detail; and the ordering sequence is created with CACHE 1 and probed for it
# at open. Lexical; carries its own mutation self-tests.
test('outbound REST engine ordering key lexical gate (PR 2.3)',
  _python3_test,
  args: [files('test_outbound_ordering_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# Outbound REST engine (PR 2.4): the replay gate. The preview includes no transport, credential or
# store header and names no `open_credential`, `inject_credential` or `send(`; the replay UPDATE
# moves only a `dead` request that still holds its payload, raises the generation and never assigns
# the ordering position; the replay route has a fresh-MFA step-up row; the credential header of a
# preview carries only the fixed `[credential]` text; and the replay audit action has one spelling.
# Lexical; carries its own mutation self-tests.
test('outbound REST engine replay lexical gate (PR 2.4)',
  _python3_test,
  args: [files('test_outbound_replay_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# The outbound circuit breaker (PR 2.2): the breaker files are a pure leaf (no I/O, no clock read,
# no thread), its defaults and names are pinned, and the sender admits each send through it before
# the send intent and leaves open connections out of the claim. Lexical; carries its own mutation
# self-tests.
test('outbound REST engine circuit breaker lexical gate (PR 2.2)',
  _python3_test,
  args: [files('test_outbound_circuit_breaker_lexical.py')],
  suite: 'docs',
  timeout: 60,
)
# The Outbound connections panel (PR 2.7): includes, escaping, script, gate order, securables, docs.
# Lexical; carries its own self-tests.
test('outbound REST engine connections panel lexical gate (PR 2.7)',
  _python3_test,
  args: [files('test_outbound_panel_lexical.py')],
  suite: 'docs',
  timeout: 60,
)
# Whose outbound requests a read returns: the `RequestReadScope::all(` sites are frozen by file and
# count, the scope has no default, the store applies it in SQL before the order and the limit, one
# resolver is wired once for REST and MCP, and the health, panel and securable lists name
# OutboundRequestAll. Lexical; carries its own self-tests.
test('outbound REST engine request read scope lexical gate',
  _python3_test,
  args: [files('test_outbound_read_scope_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# The shipped outbound packs' content rules (PR 1.11): strict JSON, every mutation declares class
# none with no repeat_safe, no credential-named key or URL in a pack, plain path segments. Lexical;
# carries its own self-tests.
test('outbound REST engine pack content lexical gate (PR 1.11)',
  _python3_test,
  args: [files('test_outbound_pack_content_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# Outbound REST engine (PR 2.1): the quota engine stays pure of I/O, clock and threads, calls nothing
# out under its one lock, names no vendor rate-limit header (the sender included), keeps its three
# counters label-safe and documented, and holds the table bounds and the 72 hour cap. Lexical;
# carries its own mutation self-tests.
test('outbound REST engine quota lexical gate (PR 2.1)',
  _python3_test,
  args: [files('test_outbound_quota_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# The device tag key's custody rules (tag_key_store.hpp): no accessor returns the key bytes, every log
# call in its files is a frozen bare literal, no privilege is named or enabled, no file outside the key's
# own names the store, TagMacCheck has exactly two answers, and the Windows leg creates the key file with
# its owner-only descriptor and applies the DACL by handle before any key byte is written. Lexical; carries
# its own planted-violation self-test.
test('agent tag key custody lexical gate',
  _python3_test,
  args: [files('test_tag_key_custody_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# ADR-3008: plugin code makes no direct call to the Windows APIs agent-core bounds, never includes
# the single-flight driver or names a win_*.hpp test seam, and its bounded_call sites are frozen
# file by file. Lexical; carries its own mutation self-test.
test('plugin bounded OS call lexical gate (ADR-3008)',
  _python3_test,
  args: [files('test_bounded_os_call_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# ADR-3020: the app_usage foreground collector reads no window text or class name, sends no message
# to another window, starts no thread of its own, and builds every row in one function. Lexical;
# carries its own mutation self-test.
test('app_usage foreground no-window-text lexical gate (ADR-3020)',
  _python3_test,
  args: [files('test_app_usage_no_window_text_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# ADR-3019 / ADR-3008: Imprint's own text has no directory walker, no process spawn, no detached
# thread, exactly one std::thread (the worker's, which joins), and no file open but its store.
# Lexical; carries its own mutation self-test.
test('imprint source tripwire',
  _python3_test,
  args: [files('test_imprint_source_tripwire.py')],
  suite: 'agent',
  timeout: 30,
)

# The full-listing process detail reader looks at every process: one limited open, three token queries
# (integrity level, elevation, user) on that process's own token, no account lookup, a libproc
# flavour allow-list, the no-follow /proc route and no plugin include are pinned in source text.
# Lexical; carries its own mutation self-test.
test('process detail reader lexical gate',
  _python3_test,
  args: [files('test_process_detail_read_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# The account-name lookup behind processes.detail: where an account is looked up by id in agent
# core, its one bounded read and the buffers of its two OS calls are pinned in source text. Lexical;
# carries its own mutation self-test.
test('account name read lexical gate',
  _python3_test,
  args: [files('test_account_name_read_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# The open-descriptor reader (agent core) describes what a process has open and never reads it: the
# libproc flavours on macOS, the held-descriptor /proc route with one readlinkat and one statx on
# Linux, the two process rights, the access-free duplicate and the three queries of the Windows
# listing, one bounded read on its own slot, the public header's six includes and no seam, and no
# plugin naming the test seam are pinned in source text. Lexical; carries its own mutation
# self-test.
test('open descriptor reader lexical gate',
  _python3_test,
  args: [files('test_open_descriptors_lexical.py')],
  suite: 'agent',
  timeout: 120,
)

# #8985: the Spark mechanism test-control exports (`*_for_test` in spark_mechanism.hpp) are
# YUZU_EXPORT; no production file may name one except the three that define them. Lexical; carries
# its own mutation self-test.
test('spark test-control export lexical gate (#8985)',
  _python3_test,
  args: [files('test_spark_test_control_export_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# ADR-3008: the NTFS volume reads are agent-core code, outside the files search tripwire's scope (that
# tripwire pins only the plugin's calls to them). This pins the control codes, the two path opens and the rights
# win_ntfs_enum.cpp may spell. Lexical; the second entry runs its own mutation self-test.
test('agent-core NTFS volume read lexical gate (ADR-3008)',
  _python3_test,
  args: [files('test_win_ntfs_enum_lexical.py')],
  suite: 'agent',
  timeout: 30,
)
test('agent-core NTFS volume read lexical gate selftest (ADR-3008)',
  _python3_test,
  args: [files('test_win_ntfs_enum_lexical.py'), '--selftest'],
  suite: 'agent',
  timeout: 30,
)

# #7035: static lexical gate over the Windows callers of the checked HKEY_USERS listing -- each
# call tests `hku.error.empty()` before it reads `hku.names` and reports `hku_list_incomplete`, and
# a new caller must be listed. Source text only (the callers cannot run in the unit suites).
test('HKEY_USERS listing callers refuse a failed listing lexical gate (#7035)',
  _python3_test,
  args: [files('test_hku_listing_pin_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# Mount-table consumers: source-text gate that remote_access_audit, virtualization, runtimes,
# middleware and files each read the mount table through the shared reader composition and hold no
# reader of their own, and that the three Linux certificates shells bind the strict read and hand its
# optional on unchanged (the unit tests rebuild the composition, so only this gate fails when a binding changes).
# It also pins the direct calls of the shared reader and matchers (agent core's own_proc_visibility,
# disk_actions, the virtualization matchers, the ioc and procfetch checked opens built from the guard's
# refused mounts), the macOS reader (privacy_permissions' seam, and the one getmntinfo_r_np call), and scans
# agents/, server/, sdk/ and common/ for any other direct mount-table read against a frozen, shrink-only list.
test('mount-table consumers read through the shared reader lexical gate (ADR-3013)',
  _python3_test,
  args: [files('test_mount_guard_sibling_pin_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# #7877 Registry R2 (D17): the two hive pseudo-handle guards of the Registry mechanism -- the
# ancestor walk (`probe_once`) never opens the hive root with a null subkey, and RegKeyHandle::reset
# never closes a predefined HKEY (opening or closing the shared root handle signals every pending
# notify on it, so a root-sheltered watch re-arms in a loop). Windows-only text the Linux and macOS
# unit suites cannot execute, so lexical; carries its own in-memory mutation self-test. A failure
# means a guard was removed, inverted or restructured, and the root-sheltered notify loop is back
# (the guard pins source text only; the exact-count proof of the guards is rig-only).
test('Registry hive pseudo-handle guards lexical gate (#7877 R2, D17)',
  _python3_test,
  args: [files('test_registry_root_guard_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Pins kLiveReadProcessesTimeoutRetryMs (mcp_retry.hpp) to the processes plugin's kActionBudget,
# which no static_assert can link (the plugin is a separate DSO). Carries its own in-memory self-test.
# No build required; one process, well under a second.
test('live-read processes timeout hint equals the plugin action budget (#2146)',
  _python3_test,
  args: [files('test_live_retry_budget_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# #2146: pins that server.cpp wires the service-token ceiling function onto the REST live read, the
# MCP get_device_live tool and the dashboard "Get live info" route, and that each handler decides it
# before it dispatches. No unit test builds ServerImpl, so a removed call leaves every test green.
# Carries its own in-memory mutation self-test over the real sources. No build required; one
# process, about ten seconds (the lexer runs over mcp_server.cpp once per mutation), so the timeout
# leaves a wide margin for a slow runner.
test('live service ceiling wiring lexical gate (#2146)',
  _python3_test,
  args: [files('test_live_service_ceiling_wiring_lexical.py')],
  suite: 'docs',
  timeout: 90,
)

# #9162: pins that the bundle surfaces carry the service-token ceiling: the stamp in
# derive_dispatch_caller, the orchestrator's pass-through, both binder uses, the REST pre-check and
# the MCP execute_bundle ceiling-before-precheck order. Own in-memory mutation self-test, no build.
test('bundle service ceiling wiring lexical gate (#9162)',
  _python3_test,
  args: [files('test_bundle_service_ceiling_wiring_lexical.py')],
  suite: 'docs',
  timeout: 90,
)

# Four-eyes P1 (ADR-1009): every production chokepoint call passes four_eyes_mode(), the replay
# provenance is stamped once (the quarantine reconciler's closure), a null state reads as
# StateUnknown. Own in-memory mutation self-test, no build.
test('four-eyes chokepoint wiring lexical gate (#6498)',
  _python3_test,
  args: [files('test_four_eyes_chokepoint_wiring_lexical.py')],
  suite: 'docs',
  timeout: 90,
)

test('four-eyes CODEOWNERS coverage (#6498)',
  _python3_test,
  args: [files('test_codeowners_four_eyes_coverage.py')],
  suite: 'docs',
  timeout: 60,
)

# #9193: every DispatchCaller construction site under server/core/src is a recorded decision, stamped
# with `service_scoped` or knowingly not. A new site (or a half-stamped one, or a stale row) fails, so
# a hand-built caller cannot silently skip the service-token ceiling. Own in-memory mutation
# self-test, no build.
test('dispatch caller stamping sites lexical gate (#9193)',
  _python3_test,
  args: [files('test_dispatch_caller_stamping_sites_lexical.py')],
  suite: 'docs',
  timeout: 90,
)

# #2182: static lexical gate pinning that agent.cpp still CALLS the tested OtaUpdateThread /
# CtxSlot stop_seen() primitives (no AgentImpl seam exists to test that, #1492) and keeps the
# flag-then-cancel_ctx() teardown order. Carries its own in-memory mutation self-test. No build
# required. Python, not bash: one process (well under a second on every OS) instead of ~500-750 grep/tr/perl/cmp
# forks that timed out at 90 s on the Windows CI leg (#5428). Never raise the budget -- port,
# split or host-gate instead.
test('agent OTA/ctx-slot wiring lexical gate (#2182)',
  _python3_test,
  args: [files('test_agent_ota_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Static lexical gate pinning that agent.cpp's yuzu_register_trigger still returns -5 when the
# trigger engine reports a full table (no unit test can call the bridge: PluginContextImpl is
# TU-local, no seam) and that TriggerEngine::register_trigger keeps its bool return. Carries its
# own in-memory mutation self-test. No build required; one process, well under a second.
test('agent trigger-register bridge wiring lexical gate',
  _python3_test,
  args: [files('test_agent_trigger_register_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# UP-8 (firewall containment): static lexical gate pinning how agent.cpp publishes the live control
# peer to plugins as "agent.server_peer" (PluginContextImpl and AgentImpl are TU-local, no seam): the
# atomic member, the get_config branch that reads it (never the unsynchronised config map), the
# conversion of ClientContext::peer() through grpc_peer_literal before any per-plugin store, and the
# Register-success call. Carries its own in-memory mutation self-test. No build required; one process,
# well under a second.
test('agent server-peer publish wiring lexical gate (UP-8)',
  _python3_test,
  args: [files('test_agent_server_peer_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Firewall containment (packaged-Linux privilege refusal): static lexical gate pinning that each of
# do_quarantine / do_release / do_quarantine_allow / do_repair evaluates privilege_refusal() and
# returns its refusal BEFORE constructing Containment, and that privilege_refusal()'s Linux branch
# still calls fq::linux_privilege_refusal with the euid and PR_GET_NO_NEW_PRIVS reads. The helper is
# `#if defined(__linux__)`, so no macOS or Windows build observes a dropped or reordered call. Carries
# its own in-memory mutation self-test. No build required; one process, well under a second.
test('firewall privilege-refusal call-site wiring lexical gate',
  _python3_test,
  args: [files('test_firewall_privilege_refusal_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Firewall containment (Windows release guard): static lexical gate pinning that WinLeg::remove()
# returns release_incomplete when a profile's default action did not restore BEFORE it deletes the
# allowance rules (a host left block/block with no allowance otherwise). The guard sits in the
# `_WIN32` COM leg, so no macOS or Linux build observes it deleted or moved below the removal loop.
# Carries its own in-memory mutation self-test. No build required; well under a second.
test('firewall Windows release-guard wiring lexical gate',
  _python3_test,
  args: [files('test_firewall_release_guard_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Firewall containment (Windows apply): static lexical gate pinning where WinLeg sets
# StepResult::untouched: the wrapper line, and `wrote = true` ahead of each first write, the second
# one outside the `if` that stores the disabled-rules list. The leg is `_WIN32` COM code, so no
# macOS or Linux build observes an assignment deleted or moved. Carries its own in-memory mutation
# self-test. No build required; well under a second.
test('firewall Windows apply-untouched wiring lexical gate',
  _python3_test,
  args: [files('test_firewall_apply_untouched_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Firewall state and rules reads: static lexical gate over the OS-specific wiring that only that OS
# compiles. macOS: every pf read is run_bounded_subprocess(sudo_wrap(fq::pfctl_*_argv())) with stderr
# unmerged and no /sbin/pfctl literal (a bare pfctl exits 1 for the least-privilege account).
# Windows: every per-rule property read lands in an HRESULT that reaches the pure row builder (no
# FAILED() decides a field) and neither skip site drops a rule without its row. Linux: the ladder
# firewalld -> nftables -> root snapshot broker -> ufw -> iptables (a partly read firewalld is held
# behind the broker, which replaces it only with an active ruleset), the broker reader's bounds and the
# installer-helper transport. Broker units: the shipped socket, template service and snapshot script,
# what the deb and rpm install, the agent unit's untouched sandbox, and `systemd-analyze verify` of the
# three units where that tool exists (only the lines it prints about the unit under test count). Carries
# its own in-memory mutation self-test. No build required; measured at about 4 s on a developer Mac
# without systemd-analyze and 3.9 s on Ubuntu 26.04 with it.
test('firewall read-path wiring lexical gate',
  _python3_test,
  args: [files('test_firewall_read_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# UP-14: static lexical gate pinning WHERE the Guardian wire emit pair (boot_epoch, emit_seq) is
# stamped: every Spark outbox enqueue is preceded by stamp_seq_locked() under outbox_mu_, the
# page-time stamp is the only wire_ordered=false call, stamp_emit_pair() has exactly two homes
# (executor offer(), outbox set_common), agent.cpp passes the claimed boot epoch as the 4th
# GuardianEngine argument, and both executor construction paths share the engine's emit source.
# Carries its own in-memory mutation self-test (one or more per rule, plus comment/string
# stripping proofs). No build required. Python, one process, ~5 s on Linux and ~7 s on an M1
# (the mutation self-test re-scans the large agent.cpp once per mutation; the helpers are memoised
# so a rule scan of an unchanged source is not repeated). The 60 s timeout leaves headroom on a
# loaded self-hosted runner; the gate took 24-35 s, past the old 30 s limit, before it was memoised.
test('guardian emit-pair stamp wiring lexical gate (UP-14)',
  _python3_test,
  args: [files('test_guardian_emit_stamp_lexical.py')],
  suite: 'agent',
  timeout: 60,
)

# ADR-0016 components sweep: the collection's cursor is never logged. The log line cannot be read
# by a unit test, so this pins that no spdlog statement in the sync source or the components
# plugin names a cursor. Carries its own in-memory mutation self-test. No build required.
test('components sweep cursor never logged lexical gate',
  _python3_test,
  args: [files('test_components_cursor_never_logged_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Command-dedup claim wiring (#3668): the claim decision is a pure function with its own unit
# tests; this pins that agent.cpp's Subscribe loop still CALLS it and acts on every field of the
# answer (no gRPC seam to test the loop, #1492). Carries its own in-memory mutation self-test.
# No build required.
test('agent command-dedup wiring lexical gate (#3668)',
  _python3_test,
  args: [files('test_agent_command_dedup_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# The yuzu.kv_store_reset and yuzu.kv_store_unavailable heartbeat tags: the heartbeat loop has no
# unit seam (#1492), so this pins the one guarded write of each in agent.cpp. Carries its own
# in-memory mutation self-tests. No build required.
test('agent kv_store heartbeat tags wiring lexical gate',
  _python3_test,
  args: [files('test_kv_store_heartbeat_tags_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# The clock-offset heartbeat wiring (ADR-0076): the disable flag on all three sites, the step
# check (flush on any step) at the tag build and before and after the RPC, the per-connection
# window and its interval-scaled age limit, the send-time reads before the RPC, the sample under
# the status.ok() guard and the catch-path tag erase. No unit seam in the heartbeat loop (#1492).
# Carries its own in-memory mutation self-tests. No build required.
test('agent clock-offset heartbeat wiring lexical gate',
  _python3_test,
  args: [files('test_clock_offset_heartbeat_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Windows-only statements in kv_store.cpp, the shared permissions pass and the owner probe, pinned
# lexically so they are checked on every host. (1) The positive owner test's two callers (the
# probe file KvStore creates before a move, and the pass's main-file check): no unit seam makes
# the owner read fail at either, so this pins both statements and refuses a negated
# foreign_owner( call in either file. (2) The call of that probe ahead of the move. (3) The
# refusal for a kv_store.db name the pass could not examine: its three call sites, and the tests
# after the second pass and in the end-of-open pass. (4) The pass's test of the main file ahead of
# a sidecar's removal, for which there is no unit case. (5) The owner probe's volume check ahead
# of its owner read. The gate's own banner lists each pin. Carries its own in-memory mutation
# self-test. No build required.
test('agent kv_store owner test wiring lexical gate',
  _python3_test,
  args: [files('test_kv_store_owner_test_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# ADR-0073 D1 completeness: every `"yuzu.` key literal in agents/core is listed in
# common/include/yuzu/status_tag_classes.hpp (exactly, or as a declared dynamic prefix), so the
# STATE default never hides a core key. Carries its own in-memory mutation self-test. No build
# required.
test('status-tag class table completeness lexical gate (ADR-0073 D1)',
  _python3_test,
  args: [files('test_status_tag_classes_complete.py')],
  suite: 'agent',
  timeout: 30,
)

# Guardian empty-rule_id sender refusal: the helper sits on two private AgentImpl send paths with
# no gRPC seam (#1492); this pins that both still call it before the Write, return the
# disposed-by-design outcome, tokenise the logged id and keep T_wire honest. Carries its own
# in-memory mutation self-test. No build required.
test('agent guardian sender-refusal wiring lexical gate (#5690)',
  _python3_test,
  args: [files('test_agent_guardian_refusal_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Guardian forward wire answer (docs/yuzu-guardian-design-v1.1.md 7.4, ruling 119): the server's
# ForwardGuardianMessage handler never answers INVALID_ARGUMENT, answers in one place, asks for a
# retry (acknowledged=false) at exactly the two ruled sites, and guardian_ingest.* names no gRPC
# status. Lexical over gateway_service_impl.cpp and guardian_ingest.*; carries its own in-memory
# mutation self-test. No build required.
test('guardian forward never answers INVALID_ARGUMENT lexical gate',
  _python3_test,
  args: [files('test_guardian_forward_no_invalid_argument_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# Registry path verification is OFF unless the operator opts in (REG-15-I2, #7836): the Catch2 cases
# observe the factory default and the Config field and clamp, but nothing unit-tests that main.cpp
# defaults the option to 0 with a post-parse range check (not a CLI11 validator, which drops an env
# value silently) or that agent.cpp passes the clamped operator value to the two-argument factory.
# Carries its own in-memory mutation self-test. No build required.
test('registry path-verification default-off wiring lexical gate (REG-15-I2, #7836)',
  _python3_test,
  args: [files('test_registry_verify_default_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# File path verification stays ON at 5 s unless the operator sets it (#7877 item 48): the Catch2
# cases observe the factory default, the Config field and the clamp, but nothing unit-tests that
# main.cpp defaults the option to 5 with a post-parse range check (not a CLI11 validator, which
# drops an env value silently) or that agent.cpp passes the clamped operator value to the
# two-argument factory. Carries its own in-memory mutation self-test. No build required.
test('file path-verification default-on wiring lexical gate (#7877 item 48)',
  _python3_test,
  args: [files('test_file_verify_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# The File parent-watch floor is independent of the periodic check (#7877 F2): the pure
# functions of spark_file_sentinel.hpp take the floor as a parameter, so the Catch2 cases cannot
# see where a caller gets it from. This pins that the header never names the periodic check's
# setting (comments included), declares the floor once as a positive literal with its
# static_assert, and stays portable; and that spark_file.cpp's sentinel_floor() accessor returns
# its own atomic and nothing else, with one guarded store. Carries its own in-memory mutation
# self-test. No build required.
test('file parent-watch floor lexical gate (#7877 F2)',
  _python3_test,
  args: [files('test_file_sentinel_floor_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# __sync__.now parameter wiring: decide_sync_now is a pure function with its own unit tests; this
# pins that agent.cpp's Subscribe loop still reads the `source` and `delay_max_s` keys and passes
# both in (no gRPC seam to test the loop, #1492). Carries its own in-memory mutation self-test.
# No build required.
test('agent __sync__.now wiring lexical gate',
  _python3_test,
  args: [files('test_agent_sync_now_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Installed-software worker drain (SAM-15): the collector's detached workers must be drained
# before any plugin is shut down, on BOTH agent.cpp teardown paths, and the single-flight state
# must be the agent-owned object the factory receives. The unit tests cover the drain helper;
# nothing runs the teardown, so this pins the call sites and the ownership. Carries its own
# in-memory mutation self-test. No build required.
test('agent installed-software drain wiring lexical gate',
  _python3_test,
  args: [files('test_installed_software_drain_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Installed-apps Windows Uninstall roots (SAM-15): windows_roots() is a function-local table in a
# _WIN32 block and its only unit test is a Windows-only TU, so on any other host nothing observes
# the absent_ok / degrades_walk flags (the row 1.4 degraded-case rule). This pins the three rows.
# Carries its own in-memory mutation self-test. No build required.
test('installed_apps windows roots lexical gate',
  _python3_test,
  args: [files('test_windows_uninstall_roots_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Installed-apps package-database wiring (SAM-45): the Linux actions read the dpkg and rpm databases
# in-process, never through dpkg-query or rpm. Parity is the design, so no output assertion can tell
# the two acquisitions apart and the Linux block is `#ifdef __linux__`; this pins that no literal
# names those executables, that each Linux collector calls the bounded read once and keeps only the
# pacman and apk legs, and the guard / stop flag / shutdown quiesce / init re-arm of the bounded
# read. Carries its own in-memory mutation self-test. No build required.
test('installed_apps package-database wiring lexical gate',
  _python3_test,
  args: [files('test_installed_apps_pkgdb_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Command-dedup fleet telemetry (#3663): the agent's `yuzu.dedup_*` heartbeat tags and the
# server's yuzu_fleet_agents_dedup_* table share no header (no upward server -> agent edge), so
# nothing in the compiler binds them. This pins that every emitted tag has a server row and vice
# versa, plus the HELP registration, metrics.md, and the YuzuDedupStoreDegraded alert + its
# promtool case. Carries its own in-memory mutation self-test. No build required.
test('agent command-dedup fleet telemetry drift gate (#3663)',
  _python3_test,
  args: [files('test_dedup_fleet_tags_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Guardian baseline-persistence fleet signal (#5605): the agent's `yuzu.guardian_baseline_*`
# heartbeat tags, the server's kGuardianBaselineMetrics table, the describe loop in server.cpp, the
# agent.cpp Group D2 call sites, the YuzuGuardianBaselineUnpersisted alert (its expr must name row
# 0's gauge; no alert may read the monitor-only rows), its promtool cases and the metrics.md table
# rows. The C++ pin test (test_guardian_baseline_fleet_tags.cpp) binds the emitters to the table but
# stays green under a coordinated agent+table rename; this gate catches that, the alert and the call
# site. Carries its own in-memory mutation self-test. No build required. Suite 'docs', like the
# other server-source lexical gates (see the guardian_backend gate below).
test('guardian baseline fleet signal drift gate (#5605)',
  _python3_test,
  args: [files('test_guardian_baseline_fleet_tags_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# #10620: drift gate for the YuzuGuardianFixWritesStalled alert. promtool feeds a rule a hand-typed
# series name, so a server-side rename of yuzu_fleet_guardian_fix_writes_stalled (or its heartbeat
# tag) leaves every promtool case green while the alert can never fire. This gate binds the alert's
# expr to the table row's gauge, pins "no for:", the severity, the runbook anchor and heading, the
# metrics.md mention and a minimum promtool case count. Carries its own in-memory mutation
# self-test. No build required.
test('guardian fix writes stalled alert drift gate (#10620)',
  _python3_test,
  args: [files('test_guardian_fix_writes_stalled_alert_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# #7658: drift gate for the Guardian Spark fault-counter fleet signal. The agent's three catch-counter
# tags (written by emit_guardian_spark_fault_tags) must equal the server's count-of-agents table in
# both directions, the two routine tags must be SUM-table rows, server.cpp must register HELP by
# looping the table, agent_registry.cpp must clear, read and PUBLISH (os-labelled, gated on
# reporting > 0) from it, agent.cpp must keep its one call site, metrics.md must have a row per
# gauge and tag, and no alert may read them. The C++ pin test stays green under a coordinated
# rename; this gate does not. Carries its own in-memory mutation self-test. No build required.
test('guardian spark fault fleet signal drift gate (#7658)',
  _python3_test,
  args: [files('test_guardian_spark_fault_fleet_tags_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# File mechanism verification stats surface (#7658): lexical pins for what no Linux or macOS build
# can see, because spark_file.cpp is Windows-only. The stats() fill (six values from their own
# atomics, behind the engagement latch, no lock), the latch store (once, after the registration
# block, never reset) and the launch-class counting (by the class recorded at staging). Carries its
# own in-memory mutation self-tests. No build required. Suite 'docs', like the other source-text
# gates: a 'server'-only label is covered by neither the Windows --suite list nor its
# --exclude-suite list (assert-suite-cover.py).
test('file mechanism verification stats surface drift gate (#7658)',
  _python3_test,
  args: [files('test_spark_file_verify_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# Registry mechanism verification stats surface and fleet export (#7658 PR 3): the same kind of
# lexical pins for spark_registry.cpp (Windows-only): the stats() fill (seven counts from their own
# atomics plus the lane read, behind the interval AND the engagement latch, no lock), the latch store
# (once, in commit_locked after the no-wait return, never reset), the heartbeat emitter (its own
# contained call after File's, the presence row last, the frozen value domains), the server table,
# accumulate step and ordered publisher, the HELP ASCII list, and the lane cap against the server's
# MAX ceiling and the alert threshold (R15). Carries its own in-memory mutation self-tests (130,
# about 26 s in total on the author's machine). No build required. Suite 'docs', for the same reason
# as the File gate above.
test('registry mechanism verification export drift gate (#7658)',
  _python3_test,
  args: [files('test_spark_registry_export_lexical.py')],
  suite: 'docs',
  timeout: 120,
)

# guardian_backend reader wiring (#2240): lexical pins for what no unit test can see. Every
# health-store freshness read (sweep, perf/net snapshot, both device accessors) passes the ONE
# kAgentHealthStaleness constant (the tests only ever use windows of 0 and 300 s); the field is
# absent from AgentRegistry::to_json_obj(), server.cpp, the legacy /api/agents routes and the
# dashboard row (HARD RULE); and ServerImpl::health_store_ is declared before every DeviceApi
# holder (destruction order). Carries its own in-memory mutation self-test. No build required.
# Suite 'docs', like the other server-source lexical gates: a 'server'-only label is covered by
# neither the Windows --suite list nor its --exclude-suite list (assert-suite-cover.py).
test('guardian_backend reader wiring lexical gate (#2240)',
  _python3_test,
  args: [files('test_guardian_backend_wiring_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# DEX Apps page wiring (#7520, #7519): server.cpp hands DexRoutes the DexApi make_local_dex_api returned,
# and that call passes an observer provider reading health_store_.dex_observer_for. Static lexical gate
# with its own in-memory mutation self-test; no build required. Suite 'docs' for the same reason as the
# gate above.
test('DEX Apps wiring lexical gate (#7520, #7519)',
  _python3_test,
  args: [files('test_dex_apps_wiring_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# Agent-decommission cascade wiring (#5675): every field of AgentDecommissionStores must be handed a
# live store pointer in ServerImpl::decommission_agent (server.cpp). A store registered in the
# cascade but never wired there is Skipped for every operator decommission, and no unit test sees
# it (the route test injects its own decommission_fn; the drift guard pins only the COUNT).
# Carries its own in-memory mutation self-test. No build required. Suite 'docs' for the same
# reason as the gate above.
test('agent decommission cascade wiring lexical gate (#5675)',
  _python3_test,
  args: [files('test_decommission_wiring_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# AM-12 wiring pin for the `protection` daily-sync source: both ReportInventory handlers call the
# ingest helper behind an open-store guard and nack a throw, the store's replace and delete take the
# per-agent advisory lock once each (the touch never), boot refuses a store that does not open and
# readiness reports it, and the agent looks the antivirus and bitlocker plugins up and registers
# the source once. Every unit test builds its own seam, so none sees a production seam left
# unconnected. Carries its own in-memory mutation self-test. No build required. Suite 'docs'.
test('protection source wiring lexical gate (AM-12)',
  _python3_test,
  args: [files('test_protection_wiring_lexical.py')],
  suite: 'docs',
  timeout: 60,
)

# Echo rename upgrade window: static lexical gate pinning that agent.cpp still CALLS the tested
# tar.db adoption helper and the KV re-key after KvStore::open( and before the first plugin
# init (no Agent::run() seam exists to test that, #1492). Carries its own in-memory mutation
# self-test. No build required.
test('Echo adoption boot wiring lexical gate',
  _python3_test,
  args: [files('test_echo_adoption_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# Access Users page: pins the production wiring in server.cpp (the real require_admin gate and the
# AuthDB::list_users() account source), which every route test stubs. Source-text only, so Python.
# Suite 'docs': scripts/ci/assert-suite-cover.py has no bare 'server' entry in its --suite lists, so a
# no-build gate labelled 'server' fails that check on the Windows legs.
test('access users production wiring lexical gate',
  _python3_test,
  args: [files('test_access_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# #6744: the engine-session belt of the Settings fragments (engine-principals, access-reviews and its
# campaign view). Pins that is_engine() is called once (inside refuse_engine_session), that each of the
# three handlers calls the belt in the order permission gate, auth_fn_, belt, render, and that no second
# copy reappears. The unit tests need Postgres; this one needs nothing. Source-text only, so Python.
test('settings engine session belt lexical gate',
  _python3_test,
  args: [files('test_settings_engine_belt_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# 2a-1b: the typed-source purge thread must start inside run()'s own body, after the
# startup_failed_ recheck that follows start_web_server() -- not in the ServerImpl constructor
# and not inside start_web_server(). Source-text only; carries move-mutation self-tests.
test('typed-source purge wiring lexical gate (2a-1b)',
  _python3_test,
  args: [files('test_typed_purge_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# The PostgreSQL collation version check must stay wired in at both ends: the constructor-time call
# in the ServerImpl constructor's substrate block (fed by the check, guarded by the probe, not tied
# to startup_failed_) AND the recheck's construction, start and stop (run() / stop(), before
# pg_pool_.reset()). Source-text only; suite 'docs' as the gates above; carries delete/move/`#if 0`
# self-tests. Remaining limit: it cannot see `if (false)`, an uncalled lambda, or a start() in a
# branch that never runs.
test('pg collation check wiring lexical gate',
  _python3_test,
  args: [files('test_pg_collation_check_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# Blob v3: the section counter is read through increase(), so server.cpp must pre-seed its closed
# facet x outcome series at boot. Source-text only; suite 'docs' as the gate above.
test('section ingest series seed wiring lexical gate',
  _python3_test,
  args: [files('test_section_ingest_seed_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# #2146: the workflow-run families are seeded by server.cpp, counted by both twins, and the four
# alert rules name only series and label values the source exports. Source-text only; suite 'docs'.
test('workflow run metrics wiring lexical gate',
  _python3_test,
  args: [files('test_workflow_run_metrics_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# #2146: the stand-in and real-engine replay-parity matrices run the scenarios one shared table
# (tests/unit/server/workflow_parity_scenarios.hpp) names. Source-text only; suite 'docs'.
test('workflow replay parity scenario table lexical gate',
  _python3_test,
  args: [files('test_workflow_parity_scenarios_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# Audit and reviews page: pins the production wiring in server.cpp (the loud perm_fn gate, the
# audit store read that returns nullopt for a closed store). Source-text only, so Python.
# Suite 'docs' for the same reason as the Users page gate above.
test('access audit production wiring lexical gate',
  _python3_test,
  args: [files('test_access_audit_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# Cookie-session writes require a same-site Origin or Referer: pins the one gate call site in the
# pre-routing lambda in server.cpp (source-text only, so Python; suite 'docs' like the gates above).
test('same-site gate production wiring lexical gate',
  _python3_test,
  args: [files('test_same_site_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# ManagementGroupStore::set_commit_fault_for_test is a test-only fault injection into the group
# delete transaction: nothing outside tests/ may call it (source-text only, so Python; carries its
# own self-test).
test('management group commit fault hook has no production caller lexical gate',
  _python3_test,
  args: [files('test_commit_fault_hook_callers_lexical.py')],
  suite: 'docs',
  timeout: 60,
)
# The files plugin's reserved-path decision keeps its NUL, /dev/fd, macOS /.vol/ and re-resolution
# calls (not reachable through the plugin seam on Linux): source-text only, so Python.
test('files reserved path wiring lexical gate',
  _python3_test,
  args: [files('test_files_reserved_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# The agent's reserved-path key list: every path-like `agent.*` key agent.cpp publishes to plugins
# must be classified in agents/shared/agent_reserved_path_keys.hpp (source-text only, so Python).
test('agent reserved path keys lexical gate',
  _python3_test,
  args: [files('test_agent_reserved_path_keys.py')],
  suite: 'docs',
  timeout: 30,
)
# WP03: both second-factor code verifiers are called only from the two budgeted handlers
# (source-text only, so Python; suite 'docs').
test('mfa failure budget wiring lexical gate',
  _python3_test,
  args: [files('test_mfa_budget_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# #8307: ONE login client-key resolver, two call sites (limiter + PBKDF2 budget), never req.remote_addr
# for the budget (source-text only, so Python; suite 'docs').
test('login client key wiring lexical gate',
  _python3_test,
  args: [files('test_client_key_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# WP13 F21: the installer sets no file capability and strips any it finds (lexical + executed
# `--dry-run` with tool stubs + in-memory mutants; nothing runs as root).
test('agent installer no file capabilities (WP13/F21)',
  _python3_test,
  args: [files('test_agent_installer_no_file_caps.py')],
  suite: 'docs',
  timeout: 90,
)
# WP13 UP14: the /proc walkers declare a refused read as CONSTRAINED (source-text only).
test('proc access status lexical gate (WP13/UP14)',
  _python3_test,
  args: [files('test_proc_access_status_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# WP13: the shared C++ tokenizer used by the lexical gates: direct self-test of the shapes they
# rely on (escaped-quote and raw strings, comment forms, #if 0 forms).
test('cpp lex helper self-test (WP13)',
  _python3_test,
  args: [files('cpp_lex_helper.py')],
  suite: 'docs',
  timeout: 30,
)
# WP13: pins that Linux set_start_mode judges the readback with start_mode_readback_matches, runs
# it with stderr unmerged and reports the state (source-text only).
test('services set_start_mode readback wiring lexical gate (WP13)',
  _python3_test,
  args: [files('test_services_readback_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# WP13: pins that the Echo $Module drain passes the real file-version stamp (read from the open
# image) into SigningCache (source-text only; nothing builds the Windows leg here).
test('echo module signing wiring lexical gate (WP13)',
  _python3_test,
  args: [files('test_echo_module_signing_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# WP13/F52: pins that agent.cpp runs the allowlist startup decision (refuse to start) before
# PluginLoader::scan and passes allowlist_required (source-text only, so Python).
test('plugin allowlist startup wiring lexical gate',
  _python3_test,
  args: [files('test_plugin_allowlist_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# WP13/F19: the root macOS agent must never exec Homebrew's user-owned brew (source-text only).
test('installed_apps no-brew lexical gate',
  _python3_test,
  args: [files('test_installed_apps_no_brew_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# The pkg_inventory plugin (which reads Homebrew prefixes, user-owned ones included, as root) never runs brew or any subprocess (source-text only).
test('pkg_inventory no-brew lexical gate',
  _python3_test,
  args: [files('test_pkg_inventory_no_brew_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# #8159: the agent's Registered line logs session_fp, and no script parses session= from it.
test('agent session id log wiring lexical gate',
  _python3_test,
  args: [files('test_agent_session_log_wiring_lexical.py')],
  suite: 'docs',
  timeout: 60,
)
# #8159: the session_fp -> session id join in scripts/lib/agent-session-fp.sh, on LF and CRLF fixtures.
test('agent session fp shell join',
  _python3_test,
  args: [files('test_agent_session_fp_shell.py')],
  suite: 'docs',
  timeout: 60,
)
# F56: yuzu_pg_canary prints a fixed cause on a connect failure, never libpq's text. Server-only.
if is_variable('pg_canary_exe')
  test('pg canary connect failure line',
    _python3_test,
    args: [files('test_pg_canary_connect_failure.py'), pg_canary_exe],
    suite: 'docs',
    timeout: 60,
  )
endif
# WP04-X: the readiness probe's query-phase sites never use the connect classifier.
test('pg probe query-phase classifier lexical gate',
  _python3_test,
  args: [files('test_pg_probe_query_phase_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# #4160: pins the sso-only runtime-wiring check + provider gauges in ServerImpl (source-text only;
# its own in-file selftest mutates each pinned statement, so no separate selftest entry).
test('sso-only runtime wiring lexical gate',
  _python3_test,
  args: [files('test_sso_runtime_wiring_lexical.py')],
  suite: 'docs',
  timeout: 60,
)
# #7175: pins the Windows job's wiring of scripts/ci/stop-dead-etw-sessions.ps1 (step order, the post-test
# step's always(), pwsh, and that the script can never fail the job); source-text only, so Python.
test('windows etw cleanup wiring lexical gate',
  _python3_test,
  args: [files('test_etw_cleanup_wiring.py')],
  suite: 'docs',
  timeout: 30,
)
# Agent stop/reconnect path: a stagger sleep is sliced and stop-aware, the closing flag is set before the pool
# is destroyed, an unstarted command is rejected (source-text only; in-file selftest).
test('agent stagger stop wiring lexical gate',
  _python3_test,
  args: [files('test_agent_stagger_stop_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# sg10: both server.cpp arming_check lambdas forward `parameters` (source-text only; in-file selftest).
test('arming parameter wiring lexical gate',
  _python3_test,
  args: [files('test_arming_param_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
test('same-site gate production wiring lexical selftest',
  _python3_test,
  args: [files('test_same_site_wiring_lexical_selftest.py')],
  suite: 'docs',
  timeout: 60,
)

# WP12: the tags/users/filesystem agent plugins must not call the non-reentrant getpwuid/getpwnam/
# getgrnam/getgrgid (concurrent dispatch pool). Source-text only; the ONLY plain-build regression
# check for those call sites (the race itself is caught only by the nightly TSan job).
test('plugin reentrant libc lookups lexical gate',
  _python3_test,
  args: [files('test_plugin_reentrant_libc_lexical.py'), meson.current_source_dir() / '..'],
  suite: 'docs',
  timeout: 30,
)

# A unit-test file marked "Whole file compiled out under TSan" must have nothing after its
# `#ifndef YUZU_TSAN_BUILD` guard's closing `#endif`: no PR job builds with TSan, so a case added
# there compiles everywhere except the nightly's TSan leg (#6419). Source-text only, so Python.
test('TSan whole-file guard lexical gate',
  _python3_test,
  args: [files('test_tsan_whole_file_guard.py'), meson.current_source_dir()],
  suite: 'docs',
  timeout: 30,
)

# Every repository-markdown runbook_url in the shipped alert rules that carries a #fragment names a
# heading that exists in that file (source-text only, stdlib Python).
test('alert runbook anchors resolve',
  _python3_test,
  args: [files('test_alert_runbook_anchors.py')],
  suite: 'docs',
  timeout: 30,
)

# HA WS-11 (#4014): the leader-election alerts, their promtool cases and the metrics reference may
# name only series leader_metrics.hpp really exports (promtool cannot know the exporter), and the
# reference must document every exported name and cause label. Source-text only, so Python.
test('leader alert metric names match the exporter',
  _python3_test,
  args: [files('test_leader_alert_metric_names.py')],
  suite: 'docs',
  timeout: 30,
)

# Outbound request alert rules: every metric an outbound alert references must be an exported name.
# Source-text only, so Python.
test('outbound alert metric names match the exporter',
  _python3_test,
  args: [files('test_outbound_alert_metric_names.py')],
  suite: 'docs',
  timeout: 30,
)

# Access reviews: pins the production wiring in server.cpp (the loud perm_fn gate, the scratch-response
# Attest probe, the fail-closed store reads, the grant-table read). Source-text only, so Python.
test('access reviews production wiring lexical gate',
  _python3_test,
  args: [files('test_access_reviews_wiring_lexical.py')],
  suite: 'docs',
  timeout: 120, # 29 s alone on a 16-thread Rocky 9 host (2026-12-25)
)

# #5678: static lexical gate pinning that BOTH disconnect paths (direct Subscribe in
# agent_service_impl.cpp, gateway DISCONNECTED in gateway_service_impl.cpp) mirror a departure into
# durable presence only through mirror_departure_to_presence() with the real gate; the direct path
# has no unit harness (bidi stream). Carries its own in-memory mutation self-test. No build required.
# Suite 'docs': scripts/ci/assert-suite-cover.py has no bare 'server' entry in its --suite lists, so a
# no-build gate labelled 'server' fails that check on the Windows legs (see the gateway-upstream gate below).
test('presence departure wiring lexical gate (#5678)',
  _python3_test,
  args: [files('test_presence_departure_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# Response ingest admission (response_ingest_gate.hpp): both ingest paths in agent_service_impl.cpp
# take a permit before their store/tracker writes; the direct Subscribe loop has no unit harness, so
# this pin is its coverage. Self-testing, no build required. Suite 'docs' for the reason above.
test('response ingest gate wiring lexical gate',
  _python3_test,
  args: [files('test_response_ingest_gate_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# ServerImpl::stop() stops the gateway forwarder (its workers reach the tracker and the stores)
# before any of them is nulled or released; ServerImpl's teardown has no unit harness. Self-testing.
test('gateway forward stop order lexical gate',
  _python3_test,
  args: [files('test_gateway_forward_stop_order_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# The operator repair statement of the device removals feed is printed once in the review record and
# copied into the [clock-repair] unit case; a C++ test cannot read docs/, so this pins the two together.
test('removals repair statement pin (#8842)',
  _python3_test,
  args: [files('test_removals_repair_statement_pin.py')],
  suite: 'docs',
  timeout: 30,
)

# registry.write audit wiring: static lexical gate pinning that agent.cpp stamps the dispatched action
# on every output frame and its terminal frame (the command loop is not constructible from a test), and
# that each of the four frame-storing sites in agent_service_impl.cpp writes the audit row BEFORE the
# execution advances (the Subscribe arms and the gateway terminal arm have no runtime ordering test),
# that the hook reads the store only through its weak reference, and that server.cpp wires it exactly
# once.
# Carries its own in-memory mutation self-test. No build required. Suite 'docs' for the same reason as
# the presence gate above.
test('audit action stamp wiring lexical gate',
  _python3_test,
  args: [files('test_audit_action_stamp_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# Gateway-upstream peer authorization: static lexical gate pinning that server.cpp registers
# the gateway-upstream service ONLY through GatewayPeerGuardedService (nothing constructs
# ServerImpl, so no unit test can see the registration site). Carries its own negative-control
# self-test (in-memory mutated copies, plus benign controls). No build required. Python, not
# bash, like the OTA gate above (#5428): one process on every OS. Suite 'docs', like the
# tier-policy wiring gate below: scripts/ci/assert-suite-cover.py has no bare 'server' entry in
# its --suite lists, so a no-build gate labelled 'server' fails that check on the Windows legs.
test('gateway-upstream guard registration lexical gate',
  _python3_test,
  args: [files('test_gateway_peer_registration_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# Static lexical gate: every raw-string segment of the OpenAPI document literal in
# rest_api_v1.cpp stays under 15,000 bytes (MSVC C2026 rejects a string token over 16,380; the
# Linux and macOS compilers do not, so only the Windows leg would notice). Carries its own
# in-memory self-test. No build required. Suite 'docs' for the same reason as the gates above.
test('OpenAPI literal segment size lexical gate',
  _python3_test,
  args: [files('test_openapi_literal_segments.py')],
  suite: 'docs',
  timeout: 30,
)

# Lexical gate: the OpenAPI authoring mistakes test_openapi_spec_completeness.cpp reports one kind
# per full build (no operationId, an ill-formed or duplicate one, the operationId checksum pin, a
# success response left untyped and not in kUntyped) are all reported together, before any build.
# Reads the same literal chain as the segment gate above and the constants out of the C++ test.
# Carries its own in-memory mutation self-test. No build required. Suite 'docs' as above.
test('OpenAPI operation authoring lexical gate',
  _python3_test,
  args: [files('test_openapi_operation_authoring.py')],
  suite: 'docs',
  timeout: 30,
)

# Lexical gate: the OpenAPI x-yuzu-unavailable markers agree with the stores server.cpp passes to
# register_routes (a store passed as nullptr <=> its group is marked). Carries its own in-memory
# mutation self-test. No build required.
test('OpenAPI unavailable markers match store wiring lexical gate',
  _python3_test,
  args: [files('test_unavailable_store_wiring.py')],
  suite: 'docs',
  timeout: 30,
)

# The /swagger page's renderer, run under node against a fake DOM and a queued fetch: panels and rows,
# the typed / untyped / unavailable pills, guides built on demand, oneOf tables, hostile spec text kept as
# text, a malformed URL fragment, the v2 curl path and the failure view with Retry. Skips (77) without node.
test('swagger page behaviour',
  _python3_test,
  args: [files('test_swagger_page_behaviour.py')],
  suite: ['server', 'docs'],
  timeout: 60,
)

# #6016: static lexical gate pinning that only default_certs.cpp mints the server identity URI
# (`yuzu://<install>/server`) the gateway management plane will admit by: no other file names
# server_identity_uri() or the "/server" suffix literal, issue_leaf() has one production caller,
# and sign_csr() has a closed, reviewed set of call sites. Carries its own in-memory mutation
# self-test. No build required. Suite 'docs' for the same reason as the gateway-upstream gate above.
test('server identity URI minting lexical gate (#6016)',
  _python3_test,
  args: [files('test_server_identity_uri_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# #5513: static lexical gate pinning that agent.cpp's heartbeat still calls
# guardian_->generation_report() and feeds BOTH fields to emit_guardian_generation_heartbeat_tags()
# (the boot re-arm companion tag) inside a contained try, after journal_maintenance_tick(), and
# that the emitter inserts the companion before yuzu.guardian_generation. AgentImpl::run's
# heartbeat loop has no unit-drivable seam (#1492), so deleting that call site would leave every
# other test green while restoring the never-retry bug. Carries its own in-memory mutation
# self-test. No build required. Python, not bash, for the same reason as the OTA gate above
# (#5428). Never raise the budget -- port, split or host-gate instead.
test('guardian heartbeat generation wiring lexical gate (#5513)',
  _python3_test,
  args: [files('test_guardian_heartbeat_wiring_lexical.py')],
  suite: 'agent',
  timeout: 30,
)

# #5513: static lexical gate pinning the Guardian heartbeat reconcile flow
# (guardian_reconcile_flow.hpp: admission gate, rule-bundle cache, per-agent scope evaluator,
# abort on a degraded scope store) and its wiring in server.cpp. The flow is also unit tested
# (test_guardian_reconcile_flow.cpp); the wiring lives inside ServerImpl, which no unit test
# constructs. Carries its own in-memory mutation self-test. No build required. Suite 'docs', like the
# gateway-upstream gate above: assert-suite-cover.py has no bare 'server' entry for no-build gates.
# Run as three parts (LEXICAL_GATE_PART) so each stays under 50% of the 30 s budget on the slowest CI
# host (docs/testing/unit-test-conventions.md budget rule): 'heavy' and 'heavy2' are the two halves of
# the sweep over every server.cpp wiring mutation (about 8 s each of 16 s), 'light' is everything else
# (about 7 s). The file's _PART_TESTS table assigns every test method to exactly one part and fails
# every part when a test is in none, so a new test method must be added to the table by hand.
# test_meson_blocks_match_the_parts (light) also fails when a block below names a part that is not a
# table key, or a table key has no block here, so a mistyped LEXICAL_GATE_PART cannot drop a part from CI.
test('guardian reconcile wiring lexical gate (#5513)',
  _python3_test,
  args: [files('test_guardian_reconcile_wiring_lexical.py')],
  env: {'LEXICAL_GATE_PART': 'light'},
  suite: 'docs',
  timeout: 30,
)
test('guardian reconcile wiring lexical gate, server.cpp mutations (#5513)',
  _python3_test,
  args: [files('test_guardian_reconcile_wiring_lexical.py')],
  env: {'LEXICAL_GATE_PART': 'heavy'},
  suite: 'docs',
  timeout: 30,
)
test('guardian reconcile wiring lexical gate, server.cpp mutations part 2 (#5513)',
  _python3_test,
  args: [files('test_guardian_reconcile_wiring_lexical.py')],
  env: {'LEXICAL_GATE_PART': 'heavy2'},
  suite: 'docs',
  timeout: 30,
)

# #4666 PR-2 W3a MI-2: report-only symbol-binding probe over the built exe/core-lib/
# agent_actions plugin (see the script's own header for what it does and does not prove).
# Gated on build_agent the same way the capability matrix gate above is -- nothing to
# inspect without a real agent build.
if _bash_test.found() and meson.can_run_host_binaries() and build_agent
  test('spdlog registry identity symbol-binding report (#4666 PR-2 W3a MI-2)',
    _bash_test,
    args: [files('shell/test_spdlog_registry_identity.sh'), meson.project_build_root()],
    suite: 'agent',
    timeout: 60,
    depends: [
      yuzu_agent_exe,
      yuzu_agent_core_lib,
      agent_actions_plugin_lib,
    ],
  )
endif

# #5906: `yuzu-server --healthcheck` CLI contract against the real binary (no listener, no
# Postgres): the unit suite covers the probe's rules and transport, only this proves main.cpp
# runs it before any server init. `yuzu_server_exe` is bound in server/core/meson.build.
# platform: OS-contract test (docs is OS-independent and Linux-only since 2026-10-21). It is registered
# only when build_server is on, which since ADR-0035 ladder step 3 means a Linux target only (the
# `server` feature option is off for any other target), so it runs on the Linux legs only; its `.exe`
# probe, MSYS2_ARG_CONV_EXCL and cygpath handling serve no supported build now and can go when the
# server's Windows code is removed (ADR-0035 step 4). Suite 'platform', not a bare 'server':
# scripts/ci/assert-suite-cover.py has no bare 'server' entry in its --suite lists, so a gate labelled
# only 'server' would fail that check on any leg that registers it.
if _bash_test.found() and meson.can_run_host_binaries() and build_server
  test('healthcheck CLI contract (#5906)',
    _bash_test,
    args: [files('shell/test_healthcheck_cli.sh'), meson.project_build_root()],
    suite: ['server', 'platform'],
    timeout: 60,
    depends: [yuzu_server_exe],
  )
endif

# #4666 PR-2 acceptance-evidence harness: formalizes the hand-verified manual
# repro of the blocked-log-sink SIGTERM scenario (main.cpp's async log
# hand-off, log_handoff.hpp) into a committed, repeatable shell test against
# the real yuzu-agent binary. Linux-only -- the blockage-detection mechanism
# reads /proc/<pid>/task/*/wchan, which has no equivalent on macOS/Windows.
# `yuzu_agent_exe` (agents/core/meson.build) is named specifically so this
# depends: entry can pin the real agent binary as a build dependency.
if (_bash_test.found() and meson.can_run_host_binaries() and build_agent
    and host_machine.system() == 'linux')
  test('blocked log sink SIGTERM harness (#4666 PR-2)',
    _bash_test,
    args: [files('shell/test_blocked_log_sink_sigterm.sh'), meson.project_build_root()],
    suite: 'agent',
    timeout: 300,
    depends: [yuzu_agent_exe],
  )
endif

# #2181: boot-window SIGTERM fuzz - Agent::stop() on the watcher thread vs run()'s boot block.
# The race is only VISIBLE to ThreadSanitizer (the sanitizer legs run this entry with their
# TSAN_OPTIONS; raise YUZU_BOOT_SIGTERM_FUZZ_ITERS there or for a soak); on a plain build it
# only asserts the bounded, exit-code-0 shutdown that must hold wherever the signal lands.
# Linux-only (/proc/<pid>/status). Default 4 iterations per mode, 2 modes, 2-6 s per iteration
# (the agent's uninterruptible cloud-identity probes dominate): far under the timeout.
# Depends on the plugins too: the script symlinks every built plugin into its farm.
if (_bash_test.found() and meson.can_run_host_binaries() and build_agent
    and host_machine.system() == 'linux')
  test('agent boot-window SIGTERM fuzz (#2181)',
    _bash_test,
    args: [files('shell/test_agent_boot_window_sigterm.sh'), meson.project_build_root()],
    suite: 'agent',
    timeout: 300,
    depends: [yuzu_agent_exe] + yuzu_plugin_libs,
  )
endif

# WP13/F52 EXECUTED refusal: the real yuzu-agent with a missing/empty/junk --plugin-allowlist must
# log the refusal and exit non-zero without loading a plugin (the lexical test cannot see a lost
# async log line or an exit code).
if (_python3_test.found() and meson.can_run_host_binaries() and build_agent
    and host_machine.system() == 'linux')
  test('agent plugin allowlist refusal (executed, WP13/F52)',
    _python3_test,
    args: [files('test_agent_allowlist_refusal_executed.py'), yuzu_agent_exe],
    suite: 'agent',
    timeout: 180,
    depends: [yuzu_agent_exe],
  )
endif

# #7877 item 48 EXECUTED test: the real yuzu-agent must accept 0..86400 for
# --spark-file-path-verify-interval / its env var, refuse -1 and 86401 from either source, treat an
# empty env value as unset, let the command line beat the environment, report a malformed value as a
# parser error, and log one effective-state line. The lexical test pins the source text and cannot
# see how CLI11 reads an environment value.
if (_python3_test.found() and meson.can_run_host_binaries() and build_agent
    and host_machine.system() == 'linux')
  test('file path-verification flag executed (#7877 item 48)',
    _python3_test,
    args: [files('test_file_verify_cli_executed.py'), yuzu_agent_exe],
    suite: 'agent',
    timeout: 240,
    depends: [yuzu_agent_exe],
  )
endif

# End-to-end fake-Meson contract. In particular, an expired/malformed flake
# registry must fail before the real test runner could be invoked. The script
# uses POSIX executable fakes and returns a clean platform skip on Windows.
test('flake-retry integration selftest',
  _python3_test,
  args: [files('../scripts/ci/test_flake_retry.py')],
  suite: 'docs',
  timeout: 30,
)

# check-pg-shard-partition.py's own detection logic (#3443 Phase 1, governance
# Gate 3/4: shipped with no permanent regression test, only ad-hoc uncommitted
# manual mutation testing). Pure-function unit test against synthetic
# `meson introspect`/Catch2-XML fixtures -- no real build needed, matching why
# this lives in the cheap docs suite alongside flake-retry's own selftests
# rather than needing a real yuzu_server_tests binary the way the checker's
# OWN meson test() entry (search 'server pg shard partition invariant') does.
test('check-pg-shard-partition selftest',
  _python3_test,
  args: [files('../scripts/ci/test_check_pg_shard_partition.py')],
  suite: 'docs',
  timeout: 30,
)

# assert-suite-cover.py's own detection logic (#3443 Windows restructuring,
# governance Gate 3: shipped with no permanent regression test, the same gap
# check-pg-shard-partition.py had before the entry above closed it). Pure-
# function unit test against synthetic `meson introspect --tests` fixtures,
# same cheap-docs-suite precedent as its sibling above.
test('assert-suite-cover selftest',
  _python3_test,
  args: [files('../scripts/ci/test_assert_suite_cover.py')],
  suite: 'docs',
  timeout: 30,
)

# Issue-lifecycle hygiene (ADR-3001 A1): CLAUDE.md character budget,
# do-not-close.txt parses clean (the never-close guard every automated close
# path reads), and issue-standard.md keeps its never-close section.
test('issue lifecycle docs',
  _python3_test,
  args: [files('test_issue_docs.py')],
  suite: 'docs',
  timeout: 30,  # room for one bounded git listing (tests/test_bounded_git.py)
)

# The old standalone containment agent plugin is removed and nothing names it again (device
# containment is the firewall plugin's four actions): no tracked file outside the history
# allowlist names its files, actions, rule or chain prefixes or definition ids. The same file runs
# the Linux firewall helper (its containment words and its `snapshot` word) under every POSIX shell on
# the host, and the broker script's own cases (argument refusal, standard input, the cap, one whole
# reply) once under each; the script's functions are the helper's byte for byte, so the shell matrix of
# their branches runs once, on the helper. That is thousands of short processes, so its budget is wider
# than the source-text gates around it. Measured under sh, dash and bash on 2026-11-23: about 38 to
# 46 s on a developer Mac at load averages between 2.7 and 3.8, and 8.4 s on Ubuntu 26.04 (134
# cases), where CI runs it. The budget is 120 s.
test('removed containment plugin lexical gate',
  _python3_test,
  args: [files('test_legacy_quarantine_plugin_removed_lexical.py')],
  suite: 'docs',
  timeout: 120,
)

# Two quarantine facts no behavioural test can fail on: the apply claim is stamped and tested on the
# database clock (quarantine_store.cpp never binds a replica clock reading into it), and server.cpp
# seeds the reconciler's metric families at boot exactly once. Source-text only; carries its own
# in-memory mutation self-test.
test('quarantine wiring lexical gate',
  _python3_test,
  args: [files('test_quarantine_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# The Windows package-sources upgrade note states the fresh-deployment contract (routed
# Forensics clause 8): its opening sentence is present and the in-place-upgrade phrasing is absent.
test('upgrade notes contract',
  _python3_test,
  args: [files('test_upgrade_notes_contract.py')],
  suite: 'docs',
  timeout: 10,
)

# Code-to-docs drift gate (docs/docs-drift-gate.md): REST routes, MCP tools
# and CLI flags named in the user manual, ratcheted by name; the
# self-test drives every failure branch and also runs the gate on the tree.
# Hermetic — parses sources and throwaway git repos, builds nothing.
test('docs drift gate',
  _python3_test,
  args: [files('../scripts/ci/check-docs-drift.py')],
  suite: 'docs',
  timeout: 30,
)
test('docs drift gate self-test',
  _python3_test,
  args: [files('test_docs_drift_selftest.py')],
  suite: 'docs',
  # ~3s standalone, but it builds git repos and spawns the gate and the hook
  # repeatedly; under a full parallel `meson test` on a shared runner box it
  # has run past 30s (same shared-runner-under-load reasoning as the plugin
  # readme gate above).
  timeout: 120,
)

# Gateway-upstream peer authorization docs lint: every place that tells an operator to restart the
# gateway after a refusal carries its #5183 caveat and a conditional marker in the same paragraph,
# and the expiry runbook says a gateway redial is required. No build required.
test('gateway peer restart-advice docs lint',
  _python3_test,
  args: [files('test_gateway_peer_restart_advice_lint.py')],
  suite: 'docs',
  timeout: 30,
)

# RBAC doc/seed parity (#480): rbac.md's system-role, securable-type, operation
# and authorization-topology-floor tables must match rbac_store.cpp's seed
# arrays and authz_topology_floor.hpp's kTopologyFloor. Also runs in
# .github/workflows/docs-lint.yml on every PR; registered here for local
# `meson test --suite docs` parity with the sibling python doc-tests.
test('rbac doc counts',
  _python3_test,
  args: [files('test_rbac_doc_counts.py')],
  suite: 'docs',
  timeout: 10,
)

# ADR-0032 split interlock merge-gate: the tripwire (no engine-path symbol may
# merge while the gate is red) and its self-test (the ledger's load-bearing
# constants are pinned so the gate cannot be silently neutered). Both also run in
# .github/workflows/docs-lint.yml on every PR; registered here for local `meson
# test --suite docs` parity with the sibling python doc-tests.
test('split interlock tripwire',
  _python3_test,
  args: [files('test_split_interlock_tripwire.py')],
  suite: 'docs',
  timeout: 30,
)
test('split interlock tripwire selftest',
  _python3_test,
  args: [files('test_split_interlock_tripwire_selftest.py')],
  suite: 'docs',
  timeout: 30,
)

# #4990: stored-response reads and the Forensics tier. The tripwire pins the exact set of
# ResponseStore read methods (each must take a ResponseTierFilter) and the exact set of
# unrestricted_internal_consumer() call sites; the self-test proves it fails on each mutation. Both
# also run in .github/workflows/docs-lint.yml on every PR; registered here for local `meson test
# --suite docs` parity with the sibling python doc-tests.
test('response store read tripwire',
  _python3_test,
  args: [files('test_response_store_read_tripwire.py')],
  suite: 'docs',
  timeout: 30,
)
test('response store read tripwire selftest',
  _python3_test,
  args: [files('test_response_store_read_tripwire_selftest.py')],
  suite: 'docs',
  # Runs the scan over a mutated copy of the whole server tree once per mutation. Memoised per file
  # it takes a few seconds; the headroom is for a loaded shared CI box, not for the work.
  timeout: 120,
)

# Which stored rows are in the Forensics read tier: the interaction and certificates flags, the ordinary
# file_search rows, no second tier or audit verb, and `job_match`'s one reader. The self-test mutates the
# sources in memory and requires each mutation to be named. Both also run in
# .github/workflows/docs-lint.yml on every PR.
test('stored row tier tripwire',
  _python3_test,
  args: [files('test_stored_row_tier_tripwire.py')],
  suite: 'docs',
  timeout: 30,
)
test('stored row tier tripwire selftest',
  _python3_test,
  args: [files('test_stored_row_tier_tripwire.py'), '--selftest'],
  suite: 'docs',
  timeout: 60,
)

# #7858: every reader of management_group_roles is classified as the allow-only visibility join
# (appends the one refused-role filter), the resolver input or a LISTING/WRITE (both must not); the
# resolver consults the refused-role predicate on its allow arm, and there is one list. The
# self-test mutates the sources in memory and requires each mutation to be named. Both also run in
# .github/workflows/docs-lint.yml on every PR.
test('group role authority filter lexical',
  _python3_test,
  args: [files('test_group_role_authority_filter_lexical.py')],
  suite: 'docs',
  timeout: 60,
)
test('group role authority filter lexical selftest',
  _python3_test,
  args: [files('test_group_role_authority_filter_lexical.py'), '--selftest'],
  suite: 'docs',
  timeout: 120,
)

# A user-session action reaches the bridge through ONE route: execute() is called from one place
# (route_execute), the helper mode is named in two files, the duplicate-delivery branch replays a
# stream's handle rows before its terminal answer, the bridge stops before both plugin shutdown
# loops, and RunEx, LookupAccountName and the pipe process-id call stay out of every other file. The
# self-test mutates the sources in memory and requires each mutation to be named.
test('session route wiring lexical',
  _python3_test,
  args: [files('test_session_route_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
test('session route wiring lexical selftest',
  _python3_test,
  args: [files('test_session_route_wiring_lexical.py'), '--selftest'],
  suite: 'docs',
  timeout: 60,
)

# The Linux user-session helper's units and the agent unit's runtime directory against the constants in
# agents/core/src/session_bridge_linux_rules.hpp: the path unit watches the daemon's per-user socket, the
# service switches its start limit off and holds one second after every exit, each unit has its closed key
# set, the agent unit makes the directory, and the build installs the helper where the service names it.
# The self-test mutates the files in memory and requires each mutation to be named.
test('linux session units',
  _python3_test,
  args: [files('test_linux_session_units.py')],
  suite: 'docs',
  timeout: 30,
)
test('linux session units selftest',
  _python3_test,
  args: [files('test_linux_session_units.py'), '--selftest'],
  suite: 'docs',
  timeout: 60,
)

# The certificates discover definition (content/definitions/certificates.yaml): the row_kind-first
# field_1..field_11 columns pinned to the eleven row shapes agents/shared/cert_rows.hpp writes, every
# parameter and its bound read from the headers that enforce them (the convenience table included), the
# approval mode against the catalogue gate, and the roadmap acceptance that nothing under content/ seeds a
# result set from the certificates plugin (its stored rows are Forensics-tier).
test('certificates definition',
  _python3_test,
  args: [files('test_certificates_definition.py')],
  suite: 'docs',
  timeout: 30,
)

# Certificate discovery never opens, decodes or exports a private key (ADR-3010): the discover sources, the
# two agent-core store reads and the shared extractor name no key API on any OS, the twelve refused Windows
# property ids appear only in the refusal table and its static_asserts, and macOS asks about keys for
# attributes only. The self-test plants each forbidden spelling and requires it be named.
test('certificates no key material lexical gate',
  _python3_test,
  args: [files('test_certificates_no_key_material.py')],
  suite: 'docs',
  timeout: 30,
)
test('certificates no key material lexical gate selftest',
  _python3_test,
  args: [files('test_certificates_no_key_material.py'), '--selftest'],
  suite: 'docs',
  timeout: 60,
)

# The five certificate actions (discover, protocols, scan, walk, delete) run through one pipeline: no run_protocols_slice,
# ProtoCursor, protocols_trailer_row or cp1 spelling and no name of a reader outside the driver's legs exists under agents/,
# and is_gap, trailer_row and status_source each have one definition in the certificate sources. `delete` has one act per
# place (one store delete call in agent core, one delete-certificate argv, one unlink_at call), never names discover_carry,
# and actions() lists exactly the five. The self-test plants each forbidden spelling, each second definition and each
# second act and requires it be named.
test('certificates one pipeline lexical gate',
  _python3_test,
  args: [files('test_certificates_one_pipeline_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# The files search sources spell no call that reads a matched file's bytes, writes, syncs or creates
# a file (the pinned spellings are listed in the script's docstring: the FIEMAP sync flag, the write,
# create, truncate and append open flags, write, sync, stdio, stream, vectored, receive, pread and mmap
# calls, the shared bounded readers, any read call beyond the mount table reader, and a second fm_flags
# assignment; on Windows the read, write, delete, move, map and set-information calls, every path-resolving
# open, every data access right, the backup and restore privileges, the process-wide error mode, every
# FSCTL_ and IOCTL_ name but the two the leg may spell, and a count rule of exactly two DeviceIoControl
# calls, only in file_search_win.cpp), and ApprovalManager::covers_continuation keeps its one production
# caller, the MCP execute_instruction arm. The self-test mutates the sources in memory and requires each mutation to be
# named. Both also run in .github/workflows/docs-lint.yml on every PR.
test('file_search source tripwire',
  _python3_test,
  args: [files('test_file_search_source_tripwire.py')],
  suite: 'docs',
  timeout: 30,
)
test('file_search source tripwire selftest',
  _python3_test,
  args: [files('test_file_search_source_tripwire.py'), '--selftest'],
  suite: 'docs',
  timeout: 60,
)

# #4990: server.cpp must keep wiring the Forensics plugin set and the visibility resolver into every
# surface that reads stored responses (a route class built without them fails CLOSED and would
# silently lose Forensics rows for every caller). Lexical gate + a selftest that deletes each
# required statement in memory; both also run in .github/workflows/docs-lint.yml.
test('forensics tier wiring lexical',
  _python3_test,
  args: [files('test_forensics_tier_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
test('mint reenrolment tokens',
  _python3_test,
  args: [files('test_mint_reenrolment_tokens.py')],
  suite: 'docs',
  timeout: 30,
)
# #2146: server.cpp's wiring of the device action list and its definition-parameter rule. Self-checks
# by deleting each pinned statement in memory; also runs in .github/workflows/docs-lint.yml.
test('device actions wiring lexical',
  _python3_test,
  args: [files('test_device_actions_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# WP01: the agent re-registration proof gate must stay wired into BOTH ingest paths, server.cpp
# must wire/clear the hooks, and the test seam must not leak into production. Unit tests use fake
# hooks, so only this lexical gate (plus its mutation selftest) guards the production wiring.
test('reregistration gate wiring lexical',
  _python3_test,
  args: [files('test_reregistration_gate_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
test('reregistration gate wiring lexical selftest',
  _python3_test,
  args: [files('test_reregistration_gate_wiring_lexical_selftest.py')],
  suite: 'docs',
  timeout: 30,
)
# WP01: the refusal message is copied byte for byte into the gateway (neutral for its circuit
# breaker), its eunit and the gateway manual; a drifted copy counts every refusal as a breaker failure.
test('reregistration refusal literal lexical',
  _python3_test,
  args: [files('test_reregistration_refusal_literal_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# SAM-34: the collection-settings routes must register ahead of the generic inventory GET, and the
# step-up, body-cap, OpenAPI and /readyz rows must exist.
test('collection settings wiring lexical',
  _python3_test,
  args: [files('test_collection_settings_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# SAM-23: the lifecycle store's refuse-to-start arms, /readyz row, Deps wiring and stop() reset.
test('software lifecycle wiring lexical',
  _python3_test,
  args: [files('test_software_lifecycle_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# Generic inventory fleet-read wiring: the legacy /api/inventory/* routes keep the loud fleet-read
# gate and the service-scope deny, and every production inventory-store read passes its scope
# through inventory_read::effective_agent_set except the one allow-listed unrestricted site (the
# Software page sources panel, behind a global Inventory:Read probe). Every unit test injects its
# own gate and scope, so a rewired closure or a `std::nullopt` scope leaves them green. Carries its
# own in-memory mutation self-test. No build required.
test('inventory scope wiring lexical',
  _python3_test,
  args: [files('test_inventory_scope_wiring_lexical.py')],
  suite: 'docs',
  timeout: 120,
)
# SAM-17: the software lookup routes' hostname roster must be handed to RestApiV1 before
# register_routes(); an unset function leaves every hostname null with no other signal.
test('software lookup wiring lexical',
  _python3_test,
  args: [files('test_software_lookup_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# SAM-33: the software v3 read routes must register ahead of the generic inventory route, and the
# fleet snapshot holder must be attached to the rollup before it starts and read by the routes;
# either gap leaves every test green and the routes or the alert gauges silently wrong.
test('software read wiring lexical',
  _python3_test,
  args: [files('test_software_read_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# #10137: every workflow upload sets a short retention-days, the PR fuzz job runs with the no-op
# ClusterFuzz deployment, and no script lists repository artifacts without name=. Both also run in
# .github/workflows/docs-lint.yml.
test('workflow artifact bounds',
  _python3_test,
  args: [files('test_workflow_artifact_bounds.py')],
  suite: 'docs',
  timeout: 30,
)
test('workflow artifact bounds selftest',
  _python3_test,
  args: [files('test_workflow_artifact_bounds_selftest.py')],
  suite: 'docs',
  timeout: 30,
)
test('forensics tier wiring lexical selftest',
  _python3_test,
  args: [files('test_forensics_tier_wiring_lexical_selftest.py')],
  suite: 'docs',
  timeout: 30,
)
# A service-scoped token stays bounded by the account that minted it: the admit gates and the
# dispatch-reach code keep asking the one minter check. The ServerImpl half has no behavioural unit
# test. Lexical gate + a selftest that mutates the sources in memory and requires every requirement
# id to go red; both also run in .github/workflows/docs-lint.yml.
test('service minter authority wiring lexical',
  _python3_test,
  args: [files('test_service_minter_authority_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
test('service minter authority wiring lexical selftest',
  _python3_test,
  args: [files('test_service_minter_authority_wiring_lexical_selftest.py')],
  suite: 'docs',
  # About eighty mutations, each re-reading only the file it changed.
  timeout: 180,
)
# G01: policy evaluation keeps applying the execute gate before it dispatches. server.cpp must hand
# the PolicyEvaluator its capability registry (an evaluator without one refuses every dispatch, so a
# dropped line stops every policy and no unit test notices), and policy_evaluator.cpp must reach
# dispatch_fn from one place only, after the seam. Lexical gate + a selftest that mutates each
# required statement in memory; both also run in .github/workflows/docs-lint.yml.
test('policy dispatch wiring lexical',
  _python3_test,
  args: [files('test_policy_dispatch_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
test('policy dispatch wiring lexical selftest',
  _python3_test,
  args: [files('test_policy_dispatch_wiring_lexical_selftest.py')],
  suite: 'docs',
  timeout: 30,
)

# Four-eyes P2: server.cpp keeps handing the five automations their four-eyes refusal seam (an
# automation built without one loses its early, typed refusal and is refused only at send, and
# every unit test builds its own seam). The --selftest run removes each required statement in
# memory; both also run in docs-lint.yml.
test('four-eyes automation wiring lexical',
  _python3_test,
  args: [files('test_four_eyes_automation_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
test('four-eyes automation wiring lexical selftest',
  _python3_test,
  args: [files('test_four_eyes_automation_wiring_lexical.py'), '--selftest'],
  suite: 'docs',
  timeout: 30,
)

# #9163: only the sanctioned sites read a dispatch record's owner; the gate scans the server tree and
# runs its own in-memory mutation self-test.
test('record owner read site lexical gate (#9163)',
  _python3_test,
  args: [files('test_record_owner_read_site_lexical.py')],
  suite: 'docs',
  # Reads every server/ and common/ source once, then about a dozen in-memory mutations.
  timeout: 120,
)
# #9163: the result polls bind a stored result to its dispatch record (plugin, action) and owner; the
# gate pins the wiring structure and runs its own in-memory mutation self-test.
test('poll owner binding wiring lexical gate (#9163)',
  _python3_test,
  args: [files('test_poll_owner_binding_wiring_lexical.py')],
  suite: 'docs',
  timeout: 120,
)

# WP06 F4: the authorised-pair snapshot. No production create_fragment caller passes an empty
# snapshot literal, policy_fragments has only the known writers, and server.cpp still hands the one
# authoriser closure to the fragment route and to pack install. Lexical gate; runs without a build.
test('policy snapshot wiring lexical',
  _python3_test,
  args: [files('test_policy_snapshot_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# #5557: ownership-based execution admission is keyed on ExecutionOwnerKey and neither list gate
# hands a service-scoped session unrestricted authority. Best-effort lexical tripwire over the server
# tree + a selftest that mutates the sources in memory and requires every mutation to fail; both also
# run in .github/workflows/docs-lint.yml.
test('execution owner key tripwire',
  _python3_test,
  args: [files('test_execution_owner_key_tripwire.py')],
  suite: 'docs',
  timeout: 60,
)
test('execution owner key tripwire selftest',
  _python3_test,
  args: [files('test_execution_owner_key_tripwire_selftest.py')],
  suite: 'docs',
  # One scan of the tree plus about a hundred mutations, each re-scanning only the file it changed.
  timeout: 300,
)

# Token issuance hardening: production API-token issuance goes through create_token_for /
# rotate_token_for with IssuanceCaller::from_session_fields, the pre-lock gate is wired in
# server.cpp, the recheck runs under the principal advisory lock. Best-effort lexical tripwire with
# an in-memory mutation selftest (--selftest); both also run in .github/workflows/docs-lint.yml.
test('token issuance tripwire',
  _python3_test,
  args: [files('test_token_issuance_tripwire.py')],
  suite: 'docs',
  timeout: 60,
)
test('token issuance tripwire selftest',
  _python3_test,
  args: [files('test_token_issuance_tripwire.py'), '--selftest'],
  suite: 'docs',
  # One scan of the tree plus a re-scan of just the pinned files per mutation: about 25 seconds on
  # an idle machine. It keeps the same generous bound as the owner-key selftest for a loaded runner.
  timeout: 300,
)

# yuzu_fleet_plugin_init_failed label catalogue: the one production set_known_plugins(...) line must
# exist exactly once and precede the health recompute thread (no unit test builds ServerImpl; an
# unwired store labels every real plugin "unknown"), and both metrics_.describe rows must exist.
# The selftest deletes each required statement in memory and requires the gate to name it.
test('plugin init failed wiring lexical',
  _python3_test,
  args: [files('test_plugin_init_failed_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
test('plugin init failed wiring lexical selftest',
  _python3_test,
  args: [files('test_plugin_init_failed_wiring_lexical_selftest.py')],
  suite: 'docs',
  timeout: 30,
)

# vuln_scan never executes Homebrew's brew (the macOS agent is root; a Homebrew prefix is
# user-owned). String-literal-aware lexical gate over agents/plugins/vuln_scan/src/**; the selftest
# injects each evasion shape (URL-in-string, "br" "ew", .mm, absolute path) and requires RED.
test('vuln_scan no-brew lexical',
  _python3_test,
  args: [files('test_vuln_scan_no_brew_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
test('vuln_scan no-brew lexical selftest',
  _python3_test,
  args: [files('test_vuln_scan_no_brew_lexical_selftest.py')],
  suite: 'docs',
  timeout: 60,
)
# WP11: the processes / network_config bypass / installed_apps user_app rows are built by the
# neutralising formatters at every site (best-effort lexical tripwire, self-checked in memory).
test('plugin row formatters wiring lexical',
  _python3_test,
  args: [files('test_plugin_row_formatters_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# #2146: the workflow-execute zero-reach status list lives in the header, the REST manual and the MCP
# manual, and an absent command_id is never said to prove a step unsent. Self-checks in memory.
test('workflow execute docs lexical',
  _python3_test,
  args: [files('test_workflow_execute_docs_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# #3619: every audit row DashboardRoutes writes has its persist outcome checked (ADR-0033 §9).
# Pins the bool AuditFn and the absence of direct sink calls; the script self-checks its detector.
test('dashboard audit checked lexical',
  _python3_test,
  args: [files('test_dashboard_audit_checked_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# #7075/#3864: the Echo process baseline codec and the capture-sources push's session-bound
# audit writer, both in files no Mac unit binary builds; the script self-checks its detector.
test('Echo security wiring lexical gate',
  _python3_test,
  args: [files('test_echo_security_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# Echo corruption-audit gate signals: server.cpp's pre-seeds of the three new counters (the
# quarantine alert's 0 sample), the wrote-guarded quarantine increment, the degraded-observer
# counter and the sweep gauge, plus DegradedCause vs its pre-seed list. server.cpp is built by no
# Mac unit binary; the script self-checks its detector.
test('Echo corruption-audit gate wiring lexical gate',
  _python3_test,
  args: [files('test_corruption_audit_gate_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
# The Echo test-writing standard (docs/testing/echo-test-standard.md): no sleeps, no std::async,
# no unguarded wait, no size CHECK before an index in tests/unit/**/test_echo*.cpp. In suite 'echo',
# not 'docs', because the docs suite is excluded on the Windows and macOS legs and echo runs on all.
test('Echo test standard lexical gate',
  _python3_test,
  args: [files('test_echo_test_standard_lexical.py')],
  suite: 'echo',
  timeout: 30,
)

# Personal-data commit guard (scripts/ci/check-personal-data.py) and its
# self-test. Both also run in .github/workflows/docs-lint.yml on every PR.
test('personal data guard',
  _python3_test,
  args: [files('../scripts/ci/check-personal-data.py')],
  suite: 'docs',
  timeout: 60,
)
test('personal data guard selftest',
  _python3_test,
  args: [files('test_check_personal_data_selftest.py')],
  suite: 'docs',
  timeout: 60,
)

# #1611 tripwire: the TSan suppression in unit/test_runner_main.cpp is honest
# only while no first-party code references the conn-less libpq escape APIs
# PQescapeString/PQescapeBytea (libpq's sole readers of the suppressed globals).
# Also runs in .github/workflows/docs-lint.yml on every PR.
test('no conn-less libpq escape references',
  _python3_test,
  args: [files('test_no_connless_pq_escape.py')],
  suite: 'docs',
  timeout: 30,
)

# ADR-0012 s3: the RBAC last-Administrator guard's cross-schema SQL lives only in the
# query owner, and its one shared SQL fragment has exactly one definition (PR #4985).
test('rbac cross-schema query-owner seam',
  _python3_test,
  args: [files('test_rbac_query_owner_seam.py')],
  suite: 'docs',
  timeout: 30,
)

# #5182: only auth_db.cpp writes the OIDC administrator-group fact columns on auth.users.
test('oidc admin-group fact write seam (#5182)',
  _python3_test,
  args: [files('test_idp_admin_fact_write_seam.py')],
  suite: 'docs',
  timeout: 30,
)

# #7223: the durable-session account gate wiring (the soft-delete literal, the owner's session
# generation bump, the mode ternary, the gate position and the cache epoch guard) keeps its shape.
test('session account gate wiring (#7223)',
  _python3_test,
  args: [files('test_session_account_gate_wiring.py')],
  suite: 'docs',
  timeout: 30,
)

# #7815: the stream-recheck session injection in auth_routes.cpp stays one function wide: the marker
# is set in one place, the injected session has one reader and one writer, the scope type stays
# file-local. Best-effort lexical tripwire plus a selftest that mutates the sources in memory.
test('stream authority injection lexical (#7815)',
  _python3_test,
  args: [files('test_stream_authority_injection_lexical.py')],
  suite: 'docs',
  timeout: 30,
)
test('stream authority injection lexical selftest (#7815)',
  _python3_test,
  args: [files('test_stream_authority_injection_lexical.py'), '--selftest'],
  suite: 'docs',
  timeout: 60,
)

# #7815: the three SSE execution streams stay wired to the stream authority seam: each route block
# opens with the fail-closed seam check (before the gate, the lease and the subscription), server.cpp
# builds the seam once and passes it at all three sites, the close frame has no id: line. The
# per-surface "contains the watch call" check is enabled by WATCH_CHECKED_SURFACES in the script.
# Best-effort lexical tripwire plus a selftest that mutates the sources in memory.
test('stream wiring lexical (#7815)',
  _python3_test,
  args: [files('test_stream_wiring_lexical.py')],
  suite: 'docs',
  timeout: 60,
)
test('stream wiring lexical selftest (#7815)',
  _python3_test,
  args: [files('test_stream_wiring_lexical.py'), '--selftest'],
  suite: 'docs',
  timeout: 120,
)

# #11004: the result-set sweep and the stale-claim release repeat their selection condition in the
# outer statement, so a row changed while the statement waited for its lock is left alone. Best-effort
# lexical check plus a selftest that mutates the sources in memory.
test('sweep recheck lexical (#11004)',
  _python3_test,
  args: [files('test_sweep_recheck_lexical.py')],
  suite: 'docs',
  timeout: 60,
)
test('sweep recheck lexical selftest (#11004)',
  _python3_test,
  args: [files('test_sweep_recheck_lexical.py'), '--selftest'],
  suite: 'docs',
  timeout: 120,
)

# #7815: every server-rendered legacy `/events` htmx SSE consumer carries sse-close="stream-closed",
# so the htmx SSE extension stops at the server's final frame instead of retrying a closed stream
# forever (backing off to once a minute). Best-effort lexical tripwire plus a selftest.
test('legacy events sse-close lexical (#7815)',
  _python3_test,
  args: [files('test_legacy_events_sse_close_lexical.py')],
  suite: 'docs',
  timeout: 60,
)
test('legacy events sse-close lexical selftest (#7815)',
  _python3_test,
  args: [files('test_legacy_events_sse_close_lexical.py'), '--selftest'],
  suite: 'docs',
  timeout: 60,
)

# #4665 lockstep: the #4606-pinned format_arm_committed_line shape
# (tests/unit/fixtures/spark/arm_committed_line.json) still parses through the #3990
# driver's own T2_RE, and the driver's evidence regexes still refuse a forged rule-id/Spark-key
# free-text injection. Also runs in .github/workflows/docs-lint.yml on every PR.
test('spark evidence format lockstep (#4665)',
  _python3_test,
  args: [files('test_spark_evidence_format_lockstep.py')],
  suite: 'docs',
  timeout: 30,
)

# #5047: static lexical gate over server.cpp's two TierPolicyFn wiring sites -- both
# must call AuthRoutes::gateless_tier_policy_fn(), never a re-inlined local lambda (see
# the script's own header for the clause-5 rationale). No build required, same class as
# the RBAC cross-schema query-owner seam check above. Python, one process (#5428).
# Never raise the budget -- port, split or host-gate instead.
test('tier policy wiring lexical gate (#5047)',
  _python3_test,
  args: [files('test_tier_policy_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# #4665 regression net: a position-aware lexical scanner over the Guardian/Spark
# subsystem (agents/core/src + server/core/src + common/include, filtered to the
# guardian_*/guard_*/spark_*/guaranteed_state* basename glob) that fails the moment
# a NEW spdlog:: call prints a rule-id/Spark-key-shaped argument unwrapped -- see the
# script's own module docstring for the full design (why position-aware, file scope,
# known limitations). Also runs in .github/workflows/docs-lint.yml on every PR.
test('guardian/spark log-injection tripwire (#4665)',
  _python3_test,
  args: [files('test_guardian_spark_log_injection_tripwire.py')],
  suite: 'docs',
  timeout: 30,
)

# #6086: the DEX score policy has ONE store writer. A write of the key anywhere but
# dex_api.cpp would skip apply_dex_score_policy's If-Match precondition, audit-first rows and
# the provider's commit-then-install order. Lexical; the script's docstring states its limits.
test('dex score-policy single-writer tripwire (#6086)',
  _python3_test,
  args: [files('test_dex_score_policy_key_writer_tripwire.py')],
  suite: 'docs',
  timeout: 30,
)

# BaselineStore::update_baseline writes every scalar column from the caller's copy of the row:
# it is for the store's own tests and fixtures, and no production source may call it.
test('baseline store update_baseline test-only lexical gate',
  _python3_test,
  args: [files('test_baseline_store_update_baseline_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# A members-replacing Baseline update must carry the version token on the REST and MCP twins.
test('baseline member precondition wiring lexical gate',
  _python3_test,
  args: [files('test_baseline_member_precondition_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# Every production write of a Baseline row (deploy, delete, update) passes the version token.
test('baseline write precondition wiring lexical gate',
  _python3_test,
  args: [files('test_baseline_write_precondition_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# Every surface that runs a Baseline deploy or delete counts its attempts (the lifecycle counter).
test('baseline lifecycle counter wiring lexical gate',
  _python3_test,
  args: [files('test_baseline_lifecycle_counter_wiring_lexical.py')],
  suite: 'docs',
  timeout: 30,
)

# Runner-local CI telemetry contract: schema upgrades preserve history,
# GitHub reruns remain distinct, and Meson suite durations/timeouts plus known
# flake recoveries land in the persistent per-runner test-runs.db.
test('ci telemetry selftest',
  _python3_test,
  args: [files('../scripts/ci/test_ci_telemetry.py')],
  suite: 'docs',
  timeout: 30,
)

# Windows SDK is selected at four independent boundaries: native MSYS2,
# runner provisioning/manifest, GHA environment activation, and documentation.
# Keep them exact and keep the GHA action itself visible to Dependabot.
# Budget: 4-5 s on a clean Windows runner, 7-8 s when other jobs share the box;
# the old 10 s limit tripped (#4164, #4171).
# platform: OS-contract test, runs on every leg (docs is OS-independent and Linux-only since 2026-10-21).
test('windows sdk contract',
  _python3_test,
  args: [files('test_windows_sdk_contract.py')],
  suite: 'platform',
  timeout: 30,
)

# The nightly TSan gdb capture's pure-logic selftest (#1038): junit -> failing
# entries, testlog.txt -> per-entry Catch2 seed, introspect -> binary + args, and
# the cancelled-path "which entry never finished" inference. It reuses
# flake-retry.py's junit-name -> introspected-entry mapping rather than keeping a
# second copy, so the shard-naming contract documented above now has two
# consumers — and this selftest is what makes a break in it loud. Wired here for
# the same reason flake-retry's is: the alternative to failing in `meson test` is
# failing silently at 06:00 UTC, in the one nightly that needed a stack trace.
test('tsan-gdb-capture selftest',
  _python3_test,
  args: [files('../scripts/ci/tsan-gdb-capture.py'), '--selftest'],
  suite: 'docs',
  timeout: 30,
)

# Migration pilots are opt-in: these are required executions, so missing live PG
# or compiled fixtures must fail rather than turn a default developer run green.
# The collector selftest exercises native process cleanup on every platform.
test('contract evidence selftest', _python3_test,
  args: [files('test_contract_evidence.py')], suite: 'platform', timeout: 30)
test('gateway contract wrapper selftest', _python3_test,
  args: [files('test_gateway_contract.py')], suite: 'docs', timeout: 30)
test('contract registry', _python3_test,
  args: [files('../scripts/test/contract-evidence.py'), 'check'], suite: 'docs', timeout: 30)
test('contract evidence CI step', _python3_test,
  args: [files('test_contract_evidence_ci_step.py')], suite: 'docs', timeout: 30)
# One CCACHE_MAXSIZE per self-hosted pool: a smaller cap trims the shared cache.
test('ci ccache cap', _python3_test,
  args: [files('test_ci_ccache_cap.py')], suite: 'docs', timeout: 30)
# Each vcpkg.json override has a row in docs/build-guide.md "Security dependency pins".
test('vcpkg overrides documented', _python3_test,
  args: [files('test_vcpkg_overrides_documented.py')], suite: 'docs', timeout: 30)
# Each SHA-256 a vendored *-NOTICE.txt records is the hash of the file it names.
test('vendored notice hashes', _python3_test,
  args: [files('test_vendored_notice_hashes.py')], suite: 'docs', timeout: 30)
if get_option('build_contract_tests')
  _contract_adapter = files('../scripts/test/contract-evidence.py')
  test('contract.plugin.loader.reserved-name.reject', _python3_test,
    args: [_contract_adapter, 'case', '--id', 'plugin.loader.reserved-name.reject', '--binary', agent_test_exe],
    depends: [agent_test_exe, reserved_name_fixture_plugin, abi3_fixture_plugin],
    suite: 'contracts', timeout: 120,
    env: {'MESON_BUILD_ROOT': meson.project_build_root()})
  test('contract.plugin.loader.duplicate-name.isolate', _python3_test,
    args: [_contract_adapter, 'case', '--id', 'plugin.loader.duplicate-name.isolate', '--binary', agent_test_exe],
    depends: [agent_test_exe, abi3_fixture_plugin, abi4_declared_fixture_plugin],
    suite: 'contracts', timeout: 120,
    env: {'MESON_BUILD_ROOT': meson.project_build_root()})
  if build_server
    test('contract.pg.baseline.members-atomic-replace', _python3_test,
      args: [_contract_adapter, 'case', '--id', 'pg.baseline.members-atomic-replace', '--binary', server_test_exe],
      depends: [server_test_exe], suite: 'contracts', timeout: 120)
    test('contract.pg.retention.cutoff-boundary', _python3_test,
      args: [_contract_adapter, 'case', '--id', 'pg.retention.cutoff-boundary', '--binary', server_test_exe],
      depends: [server_test_exe], suite: 'contracts', timeout: 120)
  endif
endif

# ── Script tests that only a workflow step, or nothing, used to run ───────────
test('gateway test artifacts', _python3_test,
  args: [files('test_gateway_test_artifacts.py')], suite: 'docs', timeout: 30)
# Known results for the case-result listener; some fail on purpose, so it is not an entry itself.
# Suite platform: how the listener opens its file differs per OS.
_case_log_fixture = executable('yuzu_case_log_fixture', 'unit/case_log_fixture.cpp',
  dependencies: catch2_dep, install: false)
test('ci case history', _python3_test,
  args: [files('test_ci_case_history.py')], suite: 'platform', timeout: 60, depends: _case_log_fixture,
  env: {'MESON_BUILD_ROOT': meson.project_build_root(),
        'YUZU_CASE_LOG_FIXTURE': _case_log_fixture.full_path()})
test('trial tests', _python3_test,
  args: [files('test_trial_tests.py')], suite: 'docs', timeout: 60,
  env: {'MESON_BUILD_ROOT': meson.project_build_root()})
test('run live', _python3_test,
  args: [files('test_run_live.py')], suite: 'docs', timeout: 60)
test('run hidden catch2', _python3_test,
  args: [files('test_run_hidden_catch2.py')], suite: 'docs', timeout: 30)
_script_tests = {
  'api token count': files('test_api_token_count.py'),
  'ha two replica probe contract': files('test_ha_two_replica_probe_contract.py'),
  'runner health check': files('../scripts/ci/test_runner_health_check.py'),
}
if host_machine.system() != 'windows'
  # They check the server's objects and sources, and compare paths with forward slashes.
  _script_tests += {
    'core presentation link selftest': files('test_core_presentation_link_selftest.py'),
    'seam closure selftest': files('test_seam_closure_selftest.py'),
  }
endif
if host_machine.system() == 'linux'
  # Its fixture is a file name that is not UTF-8, which APFS refuses.
  _script_tests += {'governance ledger check selftest': files('test_governance_ledger_check_selftest.py')}
endif
foreach _name, _file : _script_tests
  test(_name, _python3_test, args: [_file], suite: 'docs', timeout: 120)
endforeach
if _bash_test.found() and host_machine.system() != 'windows'
  _shell_tests = ['check_compose_versions', 'cla_environment', 'detect_code_change',
                  'fork_dynamic_review_validate', 'ghcr_auth', 'release_guard',
                  'review_driver_substitution', 'trusted_fork_purge',
                  'trusted_fork_validate_approval', 'trusted_inputs_validate']
  if host_machine.system() == 'linux'
    # GNU timeout, bash 4 on the system PATH, date %N, or ELF binutils.
    _shell_tests += ['check_elf_floor', 'codegate_push', 'linux_concurrent_step',
                     'release_legs_issue', 'release_tag_sha', 'vcpkg_baseline_bump']
  endif
  foreach _name : _shell_tests
    test('shell ' + _name.replace('_', ' '), _bash_test,
      args: [files('shell/test_' + _name + '.sh')], suite: 'docs', timeout: 240)
  endforeach
endif

# ── Live entries: opt in with YUZU_LIVE_TESTS=1 ───────────────────────────────
# Suite `server-live` starts real servers, creates and drops databases, and can use a
# passwordless sudo to add a system account or files below /opt and /srv. A test DSN alone must
# not start that (nightly, coverage and fork-review jobs export one and run every suite but `trial`), so
# tests/run_live.py skips (77) unless YUZU_LIVE_TESTS is set. Only ci.yml's trial steps set it; ci.yml
# also runs scripts/integration-test.sh and all but the first of these scripts directly, as gates.
_run_live = files('run_live.py')
_live_db_needs = ['--need-env', 'YUZU_TEST_POSTGRES_DSN', '--need-tool', 'psql',
                  '--need-tool', 'python3', '--need-tool', 'openssl', '--need-tool', 'curl']
if _bash_test.found() and meson.can_run_host_binaries() and build_server
  foreach _name : ['enrollment_import_relative_config', 'first_admin_bootstrap_refusal',
                   'gateway_peer_boot_refusal', 'generate_tokens', 'metrics_preauth_live',
                   'mfa_reset']
    test('live ' + _name.replace('_', ' '), _python3_test,
      args: [_run_live, _live_db_needs, '--deadline', '500', '--', _bash_test, files('shell/test_' + _name + '.sh')],
      env: ['YUZU_SERVER_BIN=' + yuzu_server_exe.full_path()],
      depends: [yuzu_server_exe], suite: 'server-live', timeout: 600)  # above the deadline plus run_live.py's 90 s for clean-up
  endforeach
endif

# ── Hidden Catch2 cases ───────────────────────────────────────────────────────
# Hidden Catch2 cases that need no more than a real host. They are hidden for their time or because they
# start a real tool, so no shard selects them and each family is its own entry. Still not entries: the
# `*-child` and `*_helper` cases, which their parent case starts by name.
# Suite `trial` holds entries that CI has not gated on before. CI runs it in a step that cannot fail the job
# (scripts/ci/trial-tests.py) and every other step leaves it out. To make an entry gate, give it its real
# suite: a failure then blocks a pull request, without a retry where its command is not a Catch2 binary. Not
# `live tools` or suite `server-live`: they would skip there, see docs/ci-architecture.md, "Tests on trial".
_hidden_agent_tests = {
  'outbox drain stress': ['[drain][.stress]', 180],
  'outbox drain chaos': ['[drain][.chaos]', 120],
  'fs walk big directory': ['[.fs_walk_bigdir]', 180],
}
if host_machine.system() == 'windows'
  test('echo process version live capture', echo_test_exe,
    args: ['[procperf][live]', '--durations=yes'], suite: 'trial', timeout: 60) # then 'echo'
endif
foreach _name, _spec : _hidden_agent_tests
  test('agent ' + _name, _python3_test,
    args: [files('run_hidden_catch2.py'), '-', agent_test_exe, _spec[0], '--durations=yes'],
    suite: 'trial', timeout: _spec[1], depends: agent_shard_deps,
    env: {'MESON_BUILD_ROOT': meson.project_build_root()})
endforeach

# Hidden cases that run only when the named variable is set: they need a file or volume of the host, are
# quarantined, or (firewall) change the machine's own firewall. Unset is a skip (77), never a pass.
# The firewall entry has a variable of its own on top of the one its cases check: a shell where
# YUZU_FIREWALL_QUARANTINE_LIVE is still exported must not turn a plain `meson test` into a firewall change.
_optin_agent_tests = {
  'firewall quarantine live': ['YUZU_MESON_FIREWALL_LIVE', '[firewall_quarantine_live]', 1800],
}
if host_machine.system() != 'windows'
  # #10244 hid these from CI on purpose: they run the host's real tools.
  _optin_agent_tests += {'live tools': ['YUZU_LIVE_TESTS', '[.live_tools]', 180]}
endif
if host_machine.system() == 'darwin'
  _optin_agent_tests += {'keychain probe': ['YUZU_KEYCHAIN_PROBE_PATH', '[keychain-probe]', 60]}
elif host_machine.system() == 'windows'
  _optin_agent_tests += {
    'cloud placeholder read': ['YUZU_TEST_CLOUD_PLACEHOLDER', '[.fs_read_placeholder]', 60],
    'file tag attribute volume': ['YUZU_TEST_FILE_EA_DIR', '[win_file_ea_volume]', 60],
    'file guard rename quarantined (#4086)': ['YUZU_RUN_FLAKY_4086', '[flaky-4086]', 120],
  }
endif
foreach _name, _spec : _optin_agent_tests
  test('agent ' + _name, _python3_test,
    args: [files('run_hidden_catch2.py'), _spec[0], agent_test_exe, _spec[1], '--durations=yes'],
    suite: _name == 'live tools' ? 'trial' : 'agent', timeout: _spec[2], depends: agent_shard_deps,
    is_parallel: _name != 'firewall quarantine live',
    # Meson drains every running test before a serial one, even one that only skips: go last.
    priority: _name == 'firewall quarantine live' ? -100 : 0,
    env: {'MESON_BUILD_ROOT': meson.project_build_root()})
endforeach

# Measurements, not gates: their figures depend on the machine, so they run only under
# `meson test --benchmark`.
if host_machine.system() == 'windows'
  benchmark('file tag attribute rate', agent_test_exe, args: ['[win_file_ea_measure]'],
    suite: 'agent', timeout: 600)
  benchmark('file hash rate', agent_test_exe, args: ['[win_file_hash_measure]'],
    suite: 'agent', timeout: 3600)
endif

# Hidden server cases (see the agent ones above). The fault cases run once per row, the first pass their file
# header asks for; raise YUZU_TEST_OUTBOUND_PARTB_N by hand for the full one. One malloc arena, because they
# bound VmSize growth and a second glibc arena reserves 64 MiB whenever two threads contend.
# The cases compile out under ThreadSanitizer and their memory bounds do not hold under any sanitizer.
if build_server and get_option('b_sanitize') == 'none'
  test('outbound transport faults', _python3_test,
    args: [files('run_hidden_catch2.py'), 'YUZU_LIVE_TESTS', server_test_exe, '[outbound_transport_partb]',
           '--durations=yes'],
    suite: 'server-live', timeout: 180, depends: [server_test_exe],
    env: {'YUZU_TEST_OUTBOUND_PARTB_N': '1', 'MALLOC_ARENA_MAX': '1'})
endif
if build_server
  benchmark('mfa arm refusal timing', _python3_test,
    args: [files('run_hidden_catch2.py'), 'YUZU_TEST_POSTGRES_DSN', server_test_exe, '[mfa-arm-timing-measure]'],
    depends: [server_test_exe], suite: 'server', timeout: 120)
endif
