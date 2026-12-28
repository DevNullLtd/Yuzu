project(
  'yuzu',
  'cpp',
  # Convention: plain X.Y.Z here, always — on dev this is the NEXT release's
  # base version. No -dev/-rcN suffix (operator ruling 2026-07-13): a suffix
  # once generated `int kVersionPatch = 1-dev;` and red-lined the whole C++
  # matrix (fca69e34). The suffix-tolerant split below (search
  # PROJECT_VERSION_PATCH) stays as defense-in-depth, not as licence.
  version: '0.17.0',
  license: 'AGPL-3.0-or-later',
  meson_version: '>=1.3.0',
  default_options: [
    # cpp_std is set per-compiler below: '/std:c++latest' for MSVC (meson's
    # cpp_std validation list has no 'vc++23' / 'c++23' entry for MSVC since
    # toolset 14.40 / meson 1.9), '-std=c++23' for GCC 13+ / Clang 18+ /
    # Apple Clang 15+. Setting cpp_std here makes `meson setup` fail on
    # Windows MSVC before per-compiler add_project_arguments runs.
    'warning_level=3',
    'werror=false',
    'default_library=shared',
    'b_pie=true',
  ],
)

# ── Compiler / host info ──────────────────────────────────────────────────────
cxx = meson.get_compiler('cpp')
host_os  = host_machine.system()   # 'linux', 'windows', 'darwin'
host_cpu = host_machine.cpu_family() # 'x86_64', 'aarch64', ...

# ── Python for build/test helper scripts ─────────────────────────────────────
# One interpreter for every custom_target, run_command and test that runs a
# repo script; use `yuzu_python`, never a fresh find_program for python
# (tests/test_meson_python_lookup.py fails the build tests if one appears).
# On Windows it is the interpreter running Meson itself (native CPython, per
# the runner toolchain contract): under MSYS2 bash a bare find_program for
# python3 resolves MSYS2's /usr/bin/python3 first, which cannot open the C:/ paths
# Meson passes it, so every script target fails in ~0.04s ("can't open file
# '/c/.../C:/...'"). Elsewhere it is unchanged: the first python3 on PATH, which
# carries the modules the scripts import (PyYAML etc.) where a pipx/venv Meson's
# own interpreter may not.
if build_machine.system() == 'windows'
  yuzu_python = import('python').find_installation()
else
  yuzu_python = find_program('python3', 'python')
endif
if cxx.get_id() == 'msvc'
  add_project_arguments(
    '/std:c++latest',           # meson's cpp_std has no MSVC c++23 option
    '/wd4251', '/wd4127', '/wd4275',
    '/permissive-', '/Zc:__cplusplus', '/utf-8',
    language: 'cpp',
  )
else
  add_project_arguments(
    '-std=c++23',
    '-Wno-unused-parameter',
    '-fvisibility=hidden',
    '-fstack-protector-strong',
    language: 'cpp',
  )
  # FORTIFY_SOURCE requires optimisation; only enable for release builds.
  # Undef first to avoid -Wmacro-redefined on distros that set it in system headers.
  if get_option('buildtype') != 'debug'
    add_project_arguments('-U_FORTIFY_SOURCE', '-D_FORTIFY_SOURCE=2', language: 'cpp')
  endif
  # Full RELRO + immediate binding — makes GOT/PLT read-only after load.
  # Only ELF platforms; Apple's ld64 does not support -z flags.
  if host_os != 'darwin'
    add_project_link_arguments('-Wl,-z,relro,-z,now', language: 'cpp')
  endif
  if cxx.get_id() == 'clang'
    add_project_arguments('-Wno-gnu-zero-variadic-macro-arguments', language: 'cpp')
  endif
endif

# ── Build number from git ────────────────────────────────────────────────────
git = find_program('git', required: false)
if git.found()
  git_count = run_command(git, 'rev-list', '--count', 'HEAD', check: false)
  yuzu_build_number = git_count.returncode() == 0 ? git_count.stdout().strip() : '0'
  git_hash = run_command(git, 'rev-parse', '--short', 'HEAD', check: false)
  yuzu_git_commit_hash = git_hash.returncode() == 0 ? git_hash.stdout().strip() : 'unknown'
else
  yuzu_build_number = '0'
  yuzu_git_commit_hash = 'unknown'
endif

version_conf = configuration_data()
# The three numeric components feed `int` fields in version.hpp
# (`int kVersionMajor/Minor/Patch = @...@;`), so each MUST be a plain integer.
# A pre-release version (e.g. a stray 0.13.1-dev — the convention is plain
# X.Y.Z, see the version: line above) carries its suffix on the patch element,
# which would emit `int kVersionPatch = 1-dev;` —
# invalid C++ ("use of undeclared identifier 'dev'") that red-lines the whole
# build matrix. Strip the pre-release suffix off the patch, then validate every
# component with `.to_int()`: that turns any malformed version (typo, SemVer
# `+build` metadata, non-numeric) into a loud single `meson setup` failure
# instead of an opaque compile break across every CI leg. PROJECT_VERSION (below)
# keeps the full string for the string-typed fields (kVersionString/kFullVersionString).
version_conf.set('PROJECT_VERSION_MAJOR', meson.project_version().split('.')[0].to_int())
version_conf.set('PROJECT_VERSION_MINOR', meson.project_version().split('.')[1].to_int())
version_conf.set('PROJECT_VERSION_PATCH', meson.project_version().split('.')[2].split('-')[0].to_int())
version_conf.set('YUZU_BUILD_NUMBER', yuzu_build_number)
version_conf.set('YUZU_GIT_COMMIT_HASH', yuzu_git_commit_hash)
version_conf.set('PROJECT_VERSION', meson.project_version())

# ── Git-derived version tag ──────────────────────────────────────────────────
# Produces a header that is rebuilt whenever HEAD changes, so the version
# string always reflects the current commit (e.g. v0.5.0-42-gabcdef).
vcs_tag(
  input:   'sdk/include/yuzu/git_version.hpp.in',
  output:  'git_version.hpp',
  command: git.found() ? [git, 'describe', '--tags', '--always', '--dirty'] : ['echo', 'v' + meson.project_version()],
  fallback: 'v' + meson.project_version(),
)

# ── Feature summary ───────────────────────────────────────────────────────────
build_agent    = get_option('build_agent')
# The server is Linux-only (ADR-0035 Decision 4). `server` is a feature option:
# auto builds it on a Linux TARGET (a Linux-target cross build from any machine
# stays legal) and skips it on any other, enabled on a non-Linux target is an
# error, disabled never builds it. The deprecated boolean `build_server` is
# still honoured as an extra off-switch, because build dirs and branches from
# before ADR-0035 step 3 store or pass -Dbuild_server=false; a stored true
# cannot turn the server on off Linux. Pinned by tests/test_server_feature_option.py.
# These checks must stay before the first vcpkg/dependency lookup below, so a
# non-Linux misconfiguration fails here with the ADR-0035 message.
# Meson keeps a cross file's `system = 'Linux'` verbatim, so compare a lowercased copy.
_server_host = host_machine.system().to_lower()
_server_opt = get_option('server').disable_auto_if(_server_host != 'linux')
if _server_opt.enabled() and _server_host != 'linux'
  error('-Dserver=enabled: the Yuzu server is Linux-only and cannot be built for a ' + _server_host + ' target (ADR-0035). Build the agent here, and the server on Linux.')
endif
if _server_opt.enabled() and not get_option('build_server')
  error('-Dserver=enabled contradicts the deprecated -Dbuild_server=false passed or stored for this build dir (ADR-0035 step 3). Delete the build dir and configure again (`--wipe` replays the stored options, so it does not clear this), or pass -Dbuild_server=true as well.')
endif
build_server   = _server_opt.allowed() and get_option('build_server')
if not build_server and _server_host != 'linux'
  message('Server: off (the Yuzu server is Linux-only, ADR-0035; this ' + _server_host + ' build is agent-only)')
elif _server_opt.allowed() and not build_server
  message('Server: off because the deprecated -Dbuild_server=false is set (use -Dserver=disabled; ADR-0035 step 3)')
endif
build_examples = get_option('build_examples')
build_tests    = get_option('build_tests')
if get_option('build_contract_tests') and not build_tests
  error('build_contract_tests requires build_tests=true')
endif
# The development peer identity makes the agent daemon accept any helper signed with the helper's
# identifier (docs/user-session-bridge.md). A build that ships is never one: allow it for debug builds only.
if host_machine.system() == 'darwin' and get_option('macos_session_peer_identity') == 'adhoc' and \
   not (get_option('buildtype') in ['debug', 'debugoptimized'])
  error('-Dmacos_session_peer_identity=adhoc is a development value and is accepted only with --buildtype=debug or debugoptimized (this build is ' + get_option('buildtype') + '). A release build passes the Team ID.')
endif

# ── Dependencies ──────────────────────────────────────────────────────────────
# All third-party includes are marked `include_type: 'system'` so the compiler
# treats them as `-isystem` paths and suppresses their warnings. This is
# load-bearing for build log readability — without it the gRPC / abseil /
# protobuf deprecation warnings drown out our own code warnings and force a
# grep-for-error filter workflow. Our own code remains under `warning_level=3`.
if host_os == 'windows'
  # ──────────────────────────────────────────────────────────────────────
  # #375 option D: bypass meson's cmake dep for protobuf/grpc on Windows.
  # ──────────────────────────────────────────────────────────────────────
  # Meson's cmake dependency translator reads IMPORTED_LOCATION_RELEASE
  # from vcpkg's imported targets regardless of --buildtype=debug, so a
  # debug build with `dependency('protobuf', method: 'cmake', ...)` would
  # link release-CRT static libs into /MDd debug user code and trip
  # dozens of LNK2038 RuntimeLibrary mismatches. Dropping the triplet's
  # static-linkage override doesn't help either — vcpkg's grpc port
  # forces static regardless, and grpc.lib's embedded abseil template
  # symbols collide with abseil_dll.lib exports on release builds,
  # producing LNK2005 duplicate symbol errors. The only configuration
  # that threads both needles is static linkage in triplets/x64-windows.cmake
  # + this explicit find_library() wiring with build-type-conditional
  # search dirs. Keep BOTH halves in sync; neither can be simplified
  # alone. Full diagnosis:
  #   .claude/agents/build-ci.md "Windows MSVC static-link history and #375"
  # Permanent: gRPC is the long-term transport (ADR-0066 withdrew the QUIC
  # escape, #376), so this wiring is not a stopgap.

  _cxx = meson.get_compiler('cpp')
  _vcpkg_root_win = meson.project_source_root() / 'vcpkg_installed' / 'x64-windows'
  # include_directories() rejects absolute paths inside the source tree,
  # so the include dir has to be a relative-to-source-root string.
  # Headers are the same across debug and release variants, so this
  # points at the shared include/ regardless of buildtype.
  #
  # Two forms exist on purpose:
  #   * _vcpkg_include_win_rel — string path, used in run_command() / find_program()
  #     contexts that take a string (none today, but kept stable for diagnostics).
  #   * _vcpkg_inc_win         — IncludeDirs object captured once at the project
  #     root, safe to reuse across subdirs.
  #
  # include_directories() resolves a relative string path against the CURRENT
  # meson.build's source directory. Calling include_directories('vcpkg_installed/...')
  # from tests/meson.build would look for tests/vcpkg_installed/... and fail.
  # Capturing the IncludeDirs object here once anchors it to the project root;
  # subdirs can then reuse the same object via the project-global variable.
  _vcpkg_include_win_rel = 'vcpkg_installed/x64-windows/include'
  _vcpkg_inc_win = include_directories(_vcpkg_include_win_rel, is_system: true)
  if get_option('buildtype') == 'debug'
    _vcpkg_lib_win = _vcpkg_root_win / 'debug' / 'lib'
    _pbd = 'd'   # vcpkg convention: libprotobufd.lib / libprotobuf-lited.lib / libprotocd.lib / libupbd.lib
  else
    _vcpkg_lib_win = _vcpkg_root_win / 'lib'
    _pbd = ''
  endif

  # Enumerate absl_*.lib at configure time via python glob. The transitive
  # absl dep closure of protobuf+grpc is ~40 libs and shifts between
  # abseil versions; hand-listing would be a maintenance burden. Enumerating
  # here means a vcpkg abseil bump doesn't need a parallel meson.build edit.
  _py = yuzu_python
  _absl_enum = run_command(
    _py, '-c',
    'import glob, os, sys\n' +
    'for p in sorted(glob.glob(os.path.join(sys.argv[1], "absl_*.lib"))):\n' +
    '    print(os.path.splitext(os.path.basename(p))[0])\n',
    _vcpkg_lib_win,
    check: true,
  )
  _absl_names = _absl_enum.stdout().strip().split('\n')
  if _absl_names.length() == 0 or (_absl_names.length() == 1 and _absl_names[0] == '')
    error('#375 option D: no absl_*.lib files found in @0@ — vcpkg install may be incomplete'.format(_vcpkg_lib_win))
  endif
  message('#375 option D: enumerated @0@ abseil libs from @1@'.format(_absl_names.length(), _vcpkg_lib_win))
  _absl_deps = []
  foreach _absl_name : _absl_names
    _absl_deps += _cxx.find_library(_absl_name, dirs: [_vcpkg_lib_win], required: true)
  endforeach

  # Protobuf core + transitive utf8_range.
  _libprotobuf      = _cxx.find_library('libprotobuf'      + _pbd, dirs: [_vcpkg_lib_win], required: true)
  _libprotobuf_lite = _cxx.find_library('libprotobuf-lite' + _pbd, dirs: [_vcpkg_lib_win], required: true)
  _libprotoc        = _cxx.find_library('libprotoc'        + _pbd, dirs: [_vcpkg_lib_win], required: true)
  _libupb           = _cxx.find_library('libupb'           + _pbd, dirs: [_vcpkg_lib_win], required: true)
  _libutf8_range    = _cxx.find_library('utf8_range',              dirs: [_vcpkg_lib_win], required: true)
  _libutf8_validity = _cxx.find_library('utf8_validity',           dirs: [_vcpkg_lib_win], required: true)

  # gRPC core + C++ API + transitive re2 / c-ares / address_sorting.
  _libgrpc             = _cxx.find_library('grpc',             dirs: [_vcpkg_lib_win], required: true)
  _libgrpcpp           = _cxx.find_library('grpc++',           dirs: [_vcpkg_lib_win], required: true)
  _libgpr              = _cxx.find_library('gpr',              dirs: [_vcpkg_lib_win], required: true)
  _libaddress_sorting  = _cxx.find_library('address_sorting',  dirs: [_vcpkg_lib_win], required: true)
  _libre2              = _cxx.find_library('re2',              dirs: [_vcpkg_lib_win], required: true)
  _libcares            = _cxx.find_library('cares',            dirs: [_vcpkg_lib_win], required: true)

  # OpenSSL — grpc.lib has unresolved references to BIO_*, EVP_*, PEM_*,
  # X509_*, OPENSSL_sk_* that only libssl + libcrypto can satisfy. vcpkg's
  # grpc port compiles its TLS / JWT / SPIFFE / PEM code paths against
  # OpenSSL headers regardless of any triplet or manifest hint that it
  # "should" use schannel — the schannel path was never wired up in the
  # upstream grpc port. See CLAUDE.md `## vcpkg` section and .claude/agents/
  # build-ci.md "Windows MSVC static-link history and #375" for history.
  _libssl    = _cxx.find_library('libssl',    dirs: [_vcpkg_lib_win], required: true)
  _libcrypto = _cxx.find_library('libcrypto', dirs: [_vcpkg_lib_win], required: true)

  # CLI11 — same build-type-conditional reasoning as protobuf/grpc above.
  # Meson's cmake dep would pick `lib/CLI11.lib` (release) for both debug
  # and release consumers, producing LNK2038 mismatches between debug
  # user code (/MDd, _ITERATOR_DEBUG_LEVEL=2) and release CLI11.lib's
  # Precompile.cpp.obj (/MD, =0). Hand-wire to the buildtype-specific
  # _vcpkg_lib_win directory so debug picks debug/lib/CLI11.lib.
  # CLI11's vcpkg port keeps the same name in both lib/ and debug/lib/
  # (no `d` suffix), so no _pbd handling needed here.
  _libcli11 = _cxx.find_library('CLI11', dirs: [_vcpkg_lib_win], required: true)

  # zlib — grpc.lib(message_compress.cc.obj) has unresolved references to
  # __imp_deflate / __imp_inflate / __imp_deflateInit2_ / __imp_inflateInit2_
  # etc. gRPC's message compression code path uses zlib for gzip-compressed
  # messages, and the `__imp_` prefix tells us zlib is built as a DLL
  # (vcpkg default) so we're linking zlib's import lib. Failure mode seen:
  # LNK2019 "unresolved external symbol __imp_deflate referenced in function
  # zlib_compress" from the option D first canary on commit 713ae8c.
  #
  # Naming quirk: vcpkg's zlib port uses the `d` suffix for debug variants
  # (lib/zlib.lib + debug/lib/zlibd.lib) — same convention as protobuf's
  # libprotobufd.lib. libcrypto/libssl above do NOT use the d suffix
  # (same name in both variant dirs). Check `debug/lib/` layout via the
  # inspect-vcpkg.sh diagnostic if a new transitive lib surfaces and you
  # aren't sure which convention it follows.
  # zlib 1.3.2 (vcpkg 2026.10.16 baseline) renamed these to z.lib / zd.lib (the same `d` debug
  # suffix); older baselines ship zlib.lib / zlibd.lib. Try the old name first, then the new one.
  _libzlib = _cxx.find_library('zlib' + _pbd, dirs: [_vcpkg_lib_win], required: false)
  if not _libzlib.found()
    _libzlib = _cxx.find_library('z' + _pbd, dirs: [_vcpkg_lib_win], required: true)
  endif

  # Construct the meson dep objects yuzu's build graph consumes. These
  # REPLACE the `dependency('protobuf', method: 'cmake')` / `dependency('gRPC',
  # method: 'cmake')` calls that Linux/macOS use — those paths are
  # unreachable on Windows.
  protobuf_dep = declare_dependency(
    include_directories: _vcpkg_inc_win,
    dependencies: [
      _libprotobuf, _libprotobuf_lite, _libprotoc, _libupb,
      _libutf8_range, _libutf8_validity,
    ] + _absl_deps,
  )
  grpcpp_dep = declare_dependency(
    include_directories: _vcpkg_inc_win,
    dependencies: [
      _libgrpcpp, _libgrpc, _libgpr, _libaddress_sorting,
      _libre2, _libcares,
      _libssl, _libcrypto,
      _libzlib,
      # grpc transitively uses protobuf and upb; include them so consumers
      # that only pull in grpcpp_dep still see protobuf's symbols.
      _libprotobuf, _libprotobuf_lite, _libupb, _libutf8_range, _libutf8_validity,
    ] + _absl_deps,
  )
  cli11_dep = declare_dependency(
    include_directories: _vcpkg_inc_win,
    dependencies: [_libcli11],
  )
else
  # Linux/macOS: meson's cmake dep method works correctly because gcc/clang
  # don't have MSVC's runtime-library variant ABI — debug user code can
  # safely link against release-built .a static libs, and the cmake dep
  # translator's IMPORTED_LOCATION_RELEASE bias is harmless.
  # On a tree installed for a triplet other than the host's (x64-linux-asan/-tsan/-static, the
  # RHEL 8 triplet; host != target by design there) the Protobuf CMake probe fails even though
  # this tree's tools/protobuf/protoc exists: "Could NOT find Protobuf (missing:
  # Protobuf_PROTOC_EXECUTABLE)", raised from share/protobuf/protobuf-module.cmake via
  # protobuf-config.cmake, so gRPC's CMake config is reported "not found". Hand the probe the
  # protoc from this tree's own tools directory, found the same way proto/meson.build finds it.
  # Measured with the protobuf 6.33.4 port at vcpkg 2026.10.16 (port-version 2); the port's
  # vcpkg-cmake-wrapper.cmake is byte-identical to the one at the previous baseline, so which
  # change in the port moved this was not established. Without the argument meson falls back to
  # grpc.pc, which in vcpkg's grpc 1.81.1 names a library that does not exist
  # (-lutf8_range_lib) and fails to link.
  _protoc_hint_dirs = []
  foreach _prefix : get_option('cmake_prefix_path')
    _protoc_hint_dirs += _prefix / 'tools' / 'protobuf'
  endforeach
  _protoc_probe = find_program('protoc', dirs: _protoc_hint_dirs, required: false)
  _protoc_cmake_args = _protoc_probe.found() ? ['-DProtobuf_PROTOC_EXECUTABLE=' + _protoc_probe.full_path()] : []
  grpcpp_dep = dependency('gRPC', method: 'cmake', modules: ['gRPC::grpc++'],
    required: false, include_type: 'system', cmake_args: _protoc_cmake_args)
  if not grpcpp_dep.found()
    grpcpp_dep = dependency('grpc++', method: 'pkg-config', required: true,
      include_type: 'system')
  endif
  protobuf_dep = dependency('protobuf', method: 'cmake', modules: ['protobuf::libprotobuf'],
    required: false, include_type: 'system', cmake_args: _protoc_cmake_args)
  if not protobuf_dep.found()
    protobuf_dep = dependency('protobuf', method: 'pkg-config', required: true,
      include_type: 'system')
  endif
  cli11_dep = dependency('CLI11', method: 'cmake', modules: ['CLI11::CLI11'],
    required: true, include_type: 'system')
endif
add_project_arguments('-DSPDLOG_COMPILED_LIB', language: 'cpp')
spdlog_dep      = dependency('spdlog',        required: true, include_type: 'system')
nlohmann_dep    = dependency('nlohmann_json', required: true, include_type: 'system')
httplib_dep     = dependency('httplib', required: false, include_type: 'system')
if not httplib_dep.found()
  httplib_dep   = dependency('cpp-httplib', required: true, include_type: 'system')
endif
sqlite3_dep     = dependency('SQLite3', method: 'cmake', modules: ['SQLite::SQLite3'],
  required: true, include_type: 'system')

# libxml2 — real XML parsing for the autoruns plugin's Task Scheduler XML
# (agents/plugins/autoruns) and its portable test TU (both include
# autoruns_parsers.hpp, which parses via libxml2 unconditionally on every
# platform, not just Windows), AND for server/core's Windows-deferred SAML
# feature (server/core/meson.build reuses this SAME declaration rather than
# re-declaring it — do not add a second libxml2_dep anywhere; one global
# declaration, reused by every consumer). Declared here at root scope,
# UNCONDITIONALLY (no host_machine.system() guard) because autoruns needs it
# on every platform including Windows, even though SAML's own consumption of
# it is Windows-deferred — that gate says nothing about whether libxml2
# itself links on Windows. It does: libxml2 is not in
# triplets/x64-windows.cmake's static-linkage override list (scoped to
# abseil/grpc/protobuf/upb/re2/c-ares/utf8-range only, the #375 landmine), so
# it resolves as an ordinary dynamic DLL + import lib on Windows, same shape
# as sqlite3/libpq/openssl above.
libxml2_dep = dependency('LibXml2', method: 'cmake', modules: ['LibXml2::LibXml2'],
  required: false, include_type: 'system')
if not libxml2_dep.found()
  libxml2_dep = dependency('libxml-2.0', required: true, include_type: 'system')
endif

# libpq — Postgres client library for the server storage substrate (ADR-0006/
# ADR-0008). Server-only: the agent stays SQLite (ADR-0006), so agent-only
# configures (-Dserver=disabled, or any non-Linux target) and cross builds must
# not require libpq at configure.
#
# Linkage per platform: static .a on Linux/macOS (vcpkg static triplets);
# **dynamic DLL on Windows** — triplets/x64-windows.cmake's base linkage is
# dynamic and its static override is scoped to the grpc stack only, so vcpkg
# produces libpq.dll + import lib, same as sqlite3/openssl. Since ADR-0035 step 3
# the release install is agent-only, so libpq is not installed there and the release
# zip's vcpkg-DLL sweep no longer sees it (release.yml refuses it in the archive).
# Static libpq (unix) needs the companion libpgcommon/libpgport archives
# (scram/auth helpers) that neither cmake's FindPostgreSQL nor any imported
# target carries — only libpq.pc's Libs.private lists them, and pkg-config
# isn't wired to the vcpkg prefix in this build. So: resolve libpq via cmake
# (unix) or hand-wired find_library (windows, same reasoning as the #375
# protobuf/grpc block above), then add pgcommon/pgport explicitly. Pure-C
# libpq carries no MSVC detect_mismatch records, so the buildtype-conditional
# _vcpkg_lib_win selection is load-bearing — a wrong-CRT pick links silently
# rather than failing with LNK2038. Baseline-bump watch: a vcpkg libpq port
# moving to PostgreSQL 17/18's meson build may rename or drop the
# pgcommon/pgport archives — revisit this block on any baseline change.
if not build_server
  libpq_dep = disabler()
elif host_os == 'windows'
  _libpq_libs = []
  # libpq 18 (meson-based vcpkg port) no longer installs libpgcommon.lib / libpgport.lib on
  # Windows (only libpgcommon_shlib.a / libpgport_shlib.a, which MSVC cannot link); libpq 16 did.
  # They are only needed for a static libpq, so require libpq alone.
  foreach _pq_name : ['libpq', 'libpgcommon', 'libpgport']
    _libpq_libs += _cxx.find_library(_pq_name, dirs: [_vcpkg_lib_win],
                                     required: _pq_name == 'libpq')
  endforeach
  # With dynamic libpq (the current triplet posture) the DLL self-contains
  # these; they are listed so a future flip of libpq to the static override
  # (SSPI auth paths + socket layer + OpenSSL) links without edits here.
  # Harmless overlinking today. libssl/libcrypto reused from the grpc block.
  foreach _pq_sys : ['ws2_32', 'secur32', 'advapi32', 'shell32', 'crypt32']
    _libpq_libs += _cxx.find_library(_pq_sys, required: true)
  endforeach
  libpq_dep = declare_dependency(
    include_directories: _vcpkg_inc_win,
    dependencies: _libpq_libs + [_libssl, _libcrypto],
  )
else
  libpq_dep = dependency('PostgreSQL', method: 'cmake', modules: ['PostgreSQL::PostgreSQL'],
    required: true, include_type: 'system')
  _pq_prefixes = get_option('cmake_prefix_path')
  _pq_extras = []
  foreach _pq_name : ['pgcommon', 'pgport']
    _pq_extras += cxx.find_library(_pq_name,
      dirs: _pq_prefixes.length() > 0 ? [_pq_prefixes[0] / 'lib'] : [],
      required: true)
  endforeach
  # vcpkg's libpq is built with the openssl feature, so libpq.a's TLS layer
  # (fe-secure-openssl.o) needs libssl/libcrypto at final link.
  _pq_openssl = dependency('openssl', required: true, include_type: 'system')
  libpq_dep = declare_dependency(dependencies: [libpq_dep] + _pq_extras + [_pq_openssl])
endif

# macOS frameworks needed by gRPC, abseil, and cpp-httplib
if host_os == 'darwin'
  corefoundation_dep = dependency('appleframeworks', modules: ['CoreFoundation', 'Security', 'CFNetwork'])
  grpcpp_dep  = declare_dependency(dependencies: [grpcpp_dep, corefoundation_dep])
  httplib_dep = declare_dependency(dependencies: [httplib_dep, corefoundation_dep])

  # ── Endpoint Security (shared probe) ────────────────────────────────────────
  # EndpointSecurity is NOT an `.framework` bundle: it ships as
  # `usr/lib/libEndpointSecurity.tbd` + `usr/include/EndpointSecurity/` in BOTH
  # the Command Line Tools SDK and the full Xcode SDK, so it is probed as a
  # library plus its header (an `appleframeworks` probe can never find it).
  # This is the SINGLE probe site for every ES consumer in the tree: Echo's
  # process stream (echo_proc_es.cpp), agent-core's pure ES helpers
  # (es_client.hpp) and the test executables all consume
  # endpoint_security_dep/_deps/_args instead of probing independently.
  # Found: the real ES client compiles (-DYUZU_HAVE_ENDPOINT_SECURITY -fblocks;
  # -fblocks because the ES client passes an Objective-C block literal to
  # es_new_client, which Apple Clang does not enable by default for a .cpp TU)
  # and libbsm links (audit_token_to_pid / audit_token_to_ruid).
  # Compiling and linking need no entitlement. RUNNING a client needs the
  # com.apple.developer.endpoint-security.client entitlement, root and Full
  # Disk Access: unentitled (every CI leg), es_new_client fails and each
  # consumer falls back cleanly (Echo to the sysctl poll). See
  # docs/darwin-compat.md's EndpointSecurity pitfalls-table row.
  endpoint_security_dep = cxx.find_library('EndpointSecurity', required: false)
  endpoint_security_deps = []
  endpoint_security_args = []
  if endpoint_security_dep.found() and cxx.has_header('EndpointSecurity/EndpointSecurity.h')
    endpoint_security_deps += endpoint_security_dep
    endpoint_security_deps += cxx.find_library('bsm')
    endpoint_security_args += ['-DYUZU_HAVE_ENDPOINT_SECURITY', '-fblocks']
  else
    message('EndpointSecurity library or header not found in this SDK -- '
          + 'ES-dependent code compiles as a no-op on this host.')
  endif

  # ── Reusable per-target Apple frameworks + Objective-C++/ARC template ──────
  # Meson has no user-defined functions, so "template" here means: the parts
  # of the wifi plugin's pioneering objcpp/ARC pattern (agents/plugins/wifi/
  # meson.build, the first .mm TU in the tree) that are IDENTICAL for every
  # future Objective-C++ plugin are hoisted here, ONCE, next to the framework
  # dependency this project already centralises; only the parts that
  # genuinely vary per target (which frameworks, which .mm sources) stay in
  # the plugin's own meson.build. A plugin consumes the template as:
  #
  #   if host_machine.system() == 'darwin'
  #     foo_sources += files('src/foo_thing.mm')
  #     foo_deps    += dependency('appleframeworks', modules: ['Whatever'],
  #                               include_type: 'system')
  #     foo_objcpp_args += apple_objcpp_args
  #   endif
  #
  # (the per-target `dependency('appleframeworks', modules: [...])` call itself
  # is NOT further factored — each target's module list is genuinely target-
  # specific, and Meson has no dict-kwarg-splat to fold it into one call; see
  # docs/native-objcpp-conventions.md for the "when is required:true correct"
  # rule that call must follow.)
  #
  # add_languages('objcpp') is a process-global registration — calling it once
  # here, rather than once per plugin, means a SECOND .mm-consuming plugin
  # after wifi needs no add_languages call of its own at all (harmless but
  # redundant if repeated). `native: false` matches wifi's original call
  # (host-side compiler; irrelevant to cross-compilation, which this project
  # does not do for macOS). `required: true` is deliberate, not a leftover:
  # every macOS host this project targets ships a working Objective-C++
  # front-end in the same Clang that already builds the C++ half, so a
  # failure here is a real toolchain problem, not a missing-optional-
  # framework case (that distinction belongs to the PER-FRAMEWORK
  # `dependency('appleframeworks', ...)` call in each target, not here).
  add_languages('objcpp', native: false, required: true)

  # objcpp is a separate Meson language from cpp, so this project's
  # `-std=c++23`/`-fvisibility=hidden` (set above for cpp only) do not reach a
  # .mm TU; every objcpp target must re-pass them via its own `objcpp_args:`.
  # Probe for the C++23 spelling rather than hardcoding it: Apple Clang 15
  # rejects raw `-std=c++23` and needs `-std=c++2b` (docs/ci-cpp23-
  # troubleshooting.md); newer Apple Clang accepts the canonical spelling, so
  # prefer it when available instead of pinning the older alias forever.
  # `-fobjc-arc` is included unconditionally: every objcpp TU in this project
  # keeps Objective-C object lifetimes ARC-managed (see
  # docs/native-objcpp-conventions.md) — there is no manual-retain-count
  # variant to opt out into.
  # xplat-A5: the native file's `cpp_args = ['-mmacosx-version-min=13.3']`
  # (meson/native/macos-appleclang.ini) is a cpp-language setting and never
  # reaches an objcpp TU (objcpp is its own Meson language, per the comment
  # above) — without repeating it here every .mm target silently compiles
  # against the build host's SDK default deployment target instead of the
  # project's pinned 13.3 floor. Keep this literal in sync with the native
  # file's cpp_args/cpp_link_args value.
  _apple_objcpp = meson.get_compiler('objcpp')
  _apple_objcpp_std = _apple_objcpp.has_argument('-std=c++23') ? '-std=c++23' : '-std=c++2b'
  apple_objcpp_args = [
    _apple_objcpp_std, '-fvisibility=hidden', '-fobjc-arc',
    '-mmacosx-version-min=13.3',
  ]
  # Meson selects the Objective-C++ linker for a target containing a .mm TU;
  # cpp_link_args from the native file do not reach that link. Keep the emitted
  # LC_BUILD_VERSION aligned with the compilation floor.
  apple_objcpp_link_args = ['-mmacosx-version-min=13.3']
endif

# ── Proto codegen ─────────────────────────────────────────────────────────────
subdir('proto')

# ── SDK ───────────────────────────────────────────────────────────────────────
subdir('sdk')

# ── Agent ─────────────────────────────────────────────────────────────────────
# Every agents/plugins/<dir>/meson.build appends its library here, so the
# Windows deploy_dlls target below runs only after all of them are linked
# (#8926). tests/test_deploy_dlls_plugin_depends_lint.py checks each plugin
# appends.
yuzu_plugin_libs = []
if build_agent
  subdir('agents/core')
  # build_examples gates ONLY the four plugins below: the three demo plugins
  # (example, chargen, procfetch) and netprobe, which is NOT a demo -- it is
  # active network measurement (ICMP/TCP round-trip, DNS timing) and the
  # Windows installer installs it with the Network component. build_examples
  # defaults to true and the release does not turn it off, so all four ship
  # (tests/test_agent_installer_plugin_coverage_lint.py pins that). Every
  # other plugin is a real, shipped capability (several are
  # unconditional link_depends of tests/meson.build's yuzu_agent_tests
  # target) and must build regardless of this flag (#4262). Verified via
  # a grep sweep of every subdir name against the rest of the tree before
  # narrowing this list -- `netstat` (a real `attribution` action + a
  # dedicated real-plugin-by-path test) and `status` (a
  # dashboard-consumed key-value plugin) were the two closest calls and
  # are real, shipped plugins, not demos.
  if build_examples
    subdir('agents/plugins/example')
    subdir('agents/plugins/chargen')
    subdir('agents/plugins/procfetch')
    subdir('agents/plugins/netprobe')
  endif
  subdir('agents/plugins/netstat')
  subdir('agents/plugins/status')
  subdir('agents/plugins/device_identity')
  subdir('agents/plugins/os_info')
  subdir('agents/plugins/hardware')
  subdir('agents/plugins/users')
  subdir('agents/plugins/installed_apps')
  subdir('agents/plugins/msi_packages')
  subdir('agents/plugins/network_config')
  subdir('agents/plugins/diagnostics')
  subdir('agents/plugins/agent_actions')
  subdir('agents/plugins/processes')
  subdir('agents/plugins/services')
  subdir('agents/plugins/filesystem_posture')
  subdir('agents/plugins/windows_updates')
  subdir('agents/plugins/disk_actions')
  subdir('agents/plugins/disk_space')
  subdir('agents/plugins/event_logs')
  subdir('agents/plugins/sccm')
  subdir('agents/plugins/script_exec')
  subdir('agents/plugins/software_actions')
  subdir('agents/plugins/network_diag')
  subdir('agents/plugins/network_actions')
  subdir('agents/plugins/firewall')
  subdir('agents/plugins/antivirus')
  subdir('agents/plugins/bitlocker')
  subdir('agents/plugins/vuln_scan')
  subdir('agents/plugins/tags')
  subdir('agents/plugins/asset_tags')
  subdir('agents/plugins/certificates')
  subdir('agents/plugins/ioc')
  subdir('agents/plugins/storage')
  subdir('agents/plugins/interaction')
  subdir('agents/plugins/agent_logging')
  subdir('agents/plugins/http_client')
  subdir('agents/plugins/content_dist')
  subdir('agents/plugins/registry')
  subdir('agents/plugins/rdp_control')
  subdir('agents/plugins/wmi')
  subdir('agents/plugins/echo')
  subdir('agents/plugins/imprint')  # retained file identity index (ADR-3019)
  subdir('agents/plugins/wifi')
  subdir('agents/plugins/wol')
  subdir('agents/plugins/discovery')
  subdir('agents/plugins/license_scan')
  subdir('agents/plugins/power_health')
  subdir('agents/plugins/autoruns')  # Wave 7 PR7.1
  subdir('agents/plugins/windows_optional_features')  # Wave 9 PR9.2b
  subdir('agents/plugins/peripherals')  # Wave 9 PR9.1a
  subdir('agents/plugins/san_inventory')  # Fibre Channel adapters and iSCSI sessions (planned on every OS)
  subdir('agents/plugins/app_usage')  # Wave 7b PR7b.3
  subdir('agents/plugins/execution_artifacts')  # Wave 7b PR7b.1
  subdir('agents/plugins/app_control')  # Wave 8 PR8.6
  subdir('agents/plugins/firmware_posture')  # Wave 8 PR8.4
  subdir('agents/plugins/platform_security')  # Wave 8 PR8.1-a1
  subdir('agents/plugins/system_hardening')  # Wave 8 PR8.1-b
  subdir('agents/plugins/printing')  # Wave 9 PR9.1b
  subdir('agents/plugins/browser_policy')  # Wave 10 PR10.2-b
  subdir('agents/plugins/update_source_trust')  # Wave 10 PR10.1-d
  subdir('agents/plugins/mgmt_posture')  # management-plane posture (Linux + macOS legs; Windows planned)
  subdir('agents/plugins/shares')  # configured SMB/NFS shares (Linux, macOS and Windows legs)
  subdir('agents/plugins/remote_access_audit')  # SSH inbound-access audit (Linux + macOS legs; Windows planned)
  subdir('agents/plugins/process_introspect')  # per-process introspection of one pid (Linux, macOS and Windows legs)
  subdir('agents/plugins/runtimes')  # Wave 10 PR10.1-b
  subdir('agents/plugins/components')  # SAM-16: Java, Python and Node components found in application trees (Linux, macOS; Windows: Java and native libraries, Python and Node planned)
  subdir('agents/plugins/files')  # on-demand resumable file-name search of the local disks (Linux, macOS and Windows legs)
  subdir('agents/plugins/virtualization')  # PR12.1-a: VM / hypervisor / container facts (Linux, macOS and Windows legs)
  subdir('agents/plugins/middleware')  # SAM.2: table-driven middleware inventory (Linux leg; Windows + macOS planned)
  subdir('agents/plugins/browser_inventory')  # Wave 10 P2a
  subdir('agents/plugins/local_security_policy')  # Wave 8 PR8.3
  subdir('agents/plugins/privacy_permissions')  # Wave 8 PR8.5
  subdir('agents/plugins/pkg_inventory')  # Wave 10 PR10.1-c
endif

# ── Server ────────────────────────────────────────────────────────────────────
if build_server
  subdir('server/core')
endif

# ── Enterprise (commercial license; see enterprise/LICENSE-ENTERPRISE.md) ────
# This subtree is NOT covered by the AGPL license that governs the rest of
# the repository. It only builds when explicitly enabled via
# -Denable_enterprise=true, and doing so requires a commercial license.
if get_option('enable_enterprise')
  message('Building WITH enterprise modules — commercial license required (see enterprise/LICENSE-ENTERPRISE.md).')
  subdir('enterprise')
endif

# ── Tests ─────────────────────────────────────────────────────────────────────
if build_tests
  subdir('tests')
endif

# ── Fuzzers (libFuzzer harnesses; clang-only, see tests/fuzz/meson.build) ────
if get_option('build_fuzzers')
  subdir('tests/fuzz')
endif

# ── Capability-matrix generator (PR1.1 / #2204; IT-2) ────────────────────────
# Placed AFTER the build_fuzzers endif — OUTSIDE that conditional (PLAN-04: an
# insert right after subdir('tests/fuzz') would bury it inside the fuzzer gate
# and normal CI would never build it). Guarded on build_agent alone (the tool
# dlopens the built plugin shared objects to read their ABI4 descriptors) —
# every real plugin now builds unconditionally under build_agent regardless
# of build_examples (#4262), so there is always something for the generator
# to inspect; the former build_examples half of this guard predated that fix
# and no longer applies.
if build_agent
  subdir('tools/capmatrix-gen')
  # plugin-capture (docs/plugin-readme-standard.md rule 5): same guard, same
  # reason — it exists to run the built plugins.
  subdir('tools/plugin-capture')
endif

# docs-regen: rewrite every plugin README fence, the user-manual plugin index,
# the site nav fragment and the content/plugin-docs manifests from the
# committed sources (docs/plugin-readme-standard.md rule 9). Pure Python over
# the checked-in tree — no build products are read, so it is a run_target
# rather than a custom_target and never enters the default build graph.
run_target('docs-regen',
  command: [
    yuzu_python,
    files('tools/plugin-doc-gen/plugin_doc_gen.py'),
    '--all', '--repo-root', meson.project_source_root(),
  ],
)

# ── Erlang Gateway (optional — requires rebar3 + Erlang/OTP) ─────────────
_rebar3 = find_program('rebar3', required: false)
# The gateway builds and tests on ONE pinned OTP release, resolved here at
# configure time so `ninja` alone uses it: no `source scripts/ensure-erlang.sh`
# first, and no dependence on which `erl` the shell happens to put first (a
# Homebrew `erlang` 29 ahead of kerl's 28.4 compiled chatterbox under 29 and
# failed). The pin and the search (PATH, kerl, asdf, mise, Homebrew,
# well-known prefixes, the Windows installers) live in one place,
# scripts/erlang_toolchain.py, shared with the build/test wrappers and
# ensure-erlang.sh. The resolved bin/ reaches them through YUZU_OTP_BIN, which
# base_env() puts first on PATH. A new OTP install after configure needs a
# reconfigure to be picked up.
_gw_otp_bin = ''
_gw_otp_pin = ''
_gw_skip_reason = 'rebar3 not found'
_gw_skip_summary = 'SKIPPED (rebar3 not found)'
if _rebar3.found()
  _gw_otp = run_command(
    yuzu_python, meson.project_source_root() / 'scripts' / 'erlang_toolchain.py', 'find-otp',
    check: false,
  )
  # Exit codes (erlang_toolchain.main): 0 found, 1 no install passes the pin
  # (a legitimate skip), anything else is a usage error or a resolver crash -
  # never let that masquerade as "no matching OTP".
  if _gw_otp.returncode() == 0 and _gw_otp.stdout().strip().split('\n').length() != 4
    error('scripts/erlang_toolchain.py find-otp exited 0 but did not print exactly 4 lines:\n'
          + _gw_otp.stdout())
  endif
  if _gw_otp.returncode() == 0
    _gw_otp_out = _gw_otp.stdout().strip().split('\n')
    _gw_otp_bin = _gw_otp_out[0]
    _gw_otp_pin = _gw_otp_out[3]
    _gw_otp_desc = 'Erlang/OTP ' + _gw_otp_out[1] + ' (' + _gw_otp_out[2] + ') at ' + _gw_otp_bin + ', pin ' + _gw_otp_pin + ' or later ' + _gw_otp_pin.split('.')[0] + '.x'
  elif _gw_otp.returncode() == 1
    _gw_skip_reason = ('rebar3 found, but no Erlang/OTP passes the pin:\n'
                       + _gw_otp.stderr().strip())
    _gw_skip_summary = ('SKIPPED (rebar3 found, but no Erlang/OTP passes the pin; '
                        + 'see the WARNING above)')
  else
    error('scripts/erlang_toolchain.py find-otp failed (exit '
          + _gw_otp.returncode().to_string() + ': 2 = invalid YUZU_OTP_VERSION pin, '
          + '3 = resolver error); this is not a missing Erlang/OTP:\n'
          + _gw_otp.stderr().strip())
  endif
endif
if _gw_otp_bin != ''
  _gw_src = meson.project_source_root() / 'gateway'
  _gw_build_script = meson.project_source_root() / 'scripts' / 'build_gateway.py'
  # rebar3 must run from inside the gateway/ directory.
  # We use a Python wrapper instead of 'cmd /c cd ... && rebar3 compile'
  # because Ninja quotes compound commands as a single argument, which
  # breaks cmd.exe on Windows.
  custom_target('gateway',
    command: [yuzu_python, _gw_build_script, _gw_src],
    env: {'YUZU_OTP_BIN': _gw_otp_bin, 'YUZU_OTP_VERSION': _gw_otp_pin},
    output: '.gateway_built',
    build_always_stale: true,
    build_by_default: true,
    # console: stream rebar3 output live instead of letting Ninja buffer the
    # edge until completion — so a hung gateway build is visible in real time
    # (it previously showed nothing until the 120-min job timeout). Pairs with
    # the bounded timeout in build_gateway.py.
    console: true,
  )
  # ── Gateway tests (EUnit + Common Test) ──────────────────────────────
  _gw_test_script = meson.project_source_root() / 'scripts' / 'test_gateway.py'
  _python3 = yuzu_python
  # Every gateway test runs on the OTP resolved above: YUZU_OTP_BIN (set in
  # each test's env) goes first on PATH via erlang_toolchain.base_env().
  #
  # Every gateway test gets its own REBAR_BASE_DIR so no two of them
  # (the eunit shards and ct) ever share `_build/test/lib/<dep>/` on disk.
  # Meson schedules tests in parallel by default, and two rebar3 processes
  # writing to the same ebin tree racing each other's `.bea#`→`.beam` rename
  # fired consistently on Windows MSVC as
  #     "failed to rename proper_orddict.bea# to proper_orddict.beam:
  #      no such file or directory"
  # (in `proper`, because parallel compile workers in both processes
  # both wrote temp files and one renamed before the other read).
  # Linux/macOS tolerated the race through atomic POSIX rename; the
  # isolation fix applies unconditionally so the race can't come
  # back if Linux kernel semantics ever change. `test_gateway.py`
  # honors REBAR_BASE_DIR when computing the ebin wipe path.
  #
  # EUnit runs as SHARDS (`gateway eunit shard A`, `... B`, `... C`), each a
  # deterministic share of the top-level apps/yuzu_gw/test modules
  # (`test_gateway.py ... eunit --shard K/N`; partition, and why the shards
  # together run the tests `rebar3 eunit --dir apps/yuzu_gw/test` runs, plus
  # one prelude test per shard (#10979),
  # in scripts/gateway_eunit_shards.py, pinned by
  # tests/test_gateway_eunit_shards.py). One whole-suite run took 461s on
  # the Windows MSVC leg at 56f3e0df6 (85% of the wrapper's 540s deadline)
  # and then exceeded it as PR #5695 added modules (runs 39078203756,
  # 39103378230); compile is ~14s of that, the rest is test time (#2093:
  # split the suite). On the Linux CI leg the two shards then took about
  # 250s and 200s (2026-11); turning cover off in the shards (most of the
  # cut), measured weights and this third shard bring the expected cost to
  # about 100s each (measurements in scripts/gateway_eunit_shards.py).
  # Adding a shard: add an entry here (next letter,
  # K/N with the new N on EVERY entry, its own _build_eunit_<K>) and to
  # REQUIRED in scripts/ci/assert-gateway-tests.py; the self-test checks
  # the entries stay consistent. Each shard compiles the whole test dir
  # in its own base dir, so a shard costs one more ~14s compile.
  #
  # Timeout 600s per shard — must stay ABOVE test_gateway.py's per-suite
  # `_SUITE_DEADLINE_SECS['eunit']` (540) so the wrapper's process-tree
  # dump fires before meson's blind kill (#4800). It is also the upper
  # bound for the nightly Coverage and sanitizer jobs on slower runners,
  # where parallel meson test execution can starve a shard of CPU. Change
  # this and the wrapper's value together.
  #
  # priority 120 (342ae2efe): gateway eunit is the longest entry of
  # the Linux cheap-suites invocation (about 111 to 122 s unsharded over eleven
  # runs on the self-hosted Linux runner, 2026-10-24) and, defined last, it used
  # to start last. 120 sits between the pg shards (160-260, a sparse rank
  # scale) and the non-pg shards (10-50) in tests/meson.build, so the eunit
  # shards start first and overlap the other entries instead of trailing them.
  # Priority only orders starts: it moves no case and cannot change the total
  # work (at --num-processes 1 the order changes, the wall time does not).
  # `gateway ct` below carries the same priority for the same reason.
  _gw_eunit_shards = {'A': '1/3', 'B': '2/3', 'C': '3/3'}
  foreach _gw_shard_name, _gw_shard_spec : _gw_eunit_shards
    test('gateway eunit shard ' + _gw_shard_name,
      _python3,
      args: [_gw_test_script, _gw_src, 'eunit', '--shard', _gw_shard_spec],
      suite: 'gateway',
      timeout: 600,
      priority: 120,
      env: {'REBAR_BASE_DIR': _gw_src / ('_build_eunit_' + _gw_shard_spec.split('/')[0]),
            'YUZU_GATEWAY_TEST_LOG_DIR': meson.project_build_root() / 'meson-logs',
            'YUZU_GATEWAY_TEST_ENTRY': 'gateway eunit shard ' + _gw_shard_name,
            'YUZU_OTP_BIN': _gw_otp_bin, 'YUZU_OTP_VERSION': _gw_otp_pin},
    )
  endforeach
  # Timeout 600s — must stay ABOVE test_gateway.py's per-suite
  # `_SUITE_DEADLINE_SECS['ct']` (540) so the wrapper's process-tree dump
  # fires before meson's blind kill; the old 300s sat below the wrapper's
  # then-shared 540s deadline, making the dump unreachable (#4800). Measured
  # 2026-09-23 with the suites actually running (52 cases, cold _build_ct,
  # self-hosted CI concurrently busy on the same host): 65s Windows, 44s
  # Linux. Change this and the wrapper's value together.
  #
  # priority 120, as the eunit shards: at the default 0, and defined after
  # every tests/meson.build entry, `gateway ct` (about 130s on the Linux CI
  # leg) is queued behind the whole cheap-suites invocation, and it was the
  # last entry of that invocation to finish in all 22 Linux CI runs sampled
  # in 2026-11. Started with the eunit shards, it overlaps them instead.
  test('gateway ct',
    _python3,
    args: [_gw_test_script, _gw_src, 'ct'],
    suite: 'gateway',
    timeout: 600,
    priority: 120,
    env: {'REBAR_BASE_DIR': _gw_src / '_build_ct',
          'YUZU_GATEWAY_TEST_LOG_DIR': meson.project_build_root() / 'meson-logs',
          'YUZU_GATEWAY_TEST_ENTRY': 'gateway ct',
          'YUZU_OTP_BIN': _gw_otp_bin, 'YUZU_OTP_VERSION': _gw_otp_pin},
  )
  # Static analysis, default profile. Timeouts stay ABOVE test_gateway.py's own
  # per-suite deadlines, as for the two kinds of entry above.
  foreach _gw_analysis, _gw_analysis_timeout : {'xref': 300, 'dialyzer': 600}
    test('gateway ' + _gw_analysis,
      _python3,
      args: [_gw_test_script, _gw_src, _gw_analysis],
      suite: 'trial', # then 'gateway', see tests/meson.build
      timeout: _gw_analysis_timeout,
      priority: 120,
      env: {'REBAR_BASE_DIR': _gw_src / ('_build_' + _gw_analysis),
            'YUZU_GATEWAY_TEST_LOG_DIR': meson.project_build_root() / 'meson-logs',
            'YUZU_OTP_BIN': _gw_otp_bin, 'YUZU_OTP_VERSION': _gw_otp_pin},
    )
  endforeach

  # The two suites of gateway/apps/yuzu_gw/integration_test need a real server, gateway and
  # agent. scripts/integration-test.sh starts them (as CI does) and runs the suites. Opt in with
  # YUZU_LIVE_TESTS=1 (tests/run_live.py; the live section of tests/meson.build says why). It
  # builds the gateway release in gateway/_build, which no other test entry uses. The deadline
  # leaves it time to stop the stack and drop its database before Meson's own kill. Its work
  # directory holds the stack's private keys, so it stays in the temporary directory, not here.
  _gw_bash = find_program('bash', required: false)
  if _gw_bash.found() and build_server and build_agent and meson.can_run_host_binaries()
    test('gateway real server ct',
      _python3,
      args: [files('tests/run_live.py'), '--need-env', 'YUZU_TEST_POSTGRES_DSN', '--need-tool', 'psql',
             '--need-tool', 'openssl', '--deadline', '780', '--',
             _gw_bash, files('scripts/integration-test.sh'), '--tls', '--free-ports', '--gateway-ct'],
      suite: 'server-live',
      timeout: 900,
      depends: [yuzu_server_exe, yuzu_agent_exe] + yuzu_plugin_libs,
      env: {'YUZU_BUILDDIR': meson.project_build_root(),
            'YUZU_GATEWAY_TEST_LOG_DIR': meson.project_build_root() / 'meson-logs',
            'YUZU_OTP_BIN': _gw_otp_bin, 'YUZU_OTP_VERSION': _gw_otp_pin},
    )
  endif

  message('Erlang gateway: enabled, ' + _gw_otp_desc)
  if get_option('build_contract_tests')
    # Direct Meson runs share the caller's REBAR_BASE_DIR. Serialize these
    # wrappers so their rebar compiles cannot rewrite the same BEAMs concurrently.
    test('contract.GW-HB-RETRY-001', _python3,
      args: [meson.project_source_root() / 'scripts/test/gateway-contract.py',
             _gw_src, 'yuzu_gw_upstream_tests', 'heartbeat_retry_lifecycle_test_', '--id', 'GW-HB-RETRY-001'],
      suite: 'contracts', timeout: 330, is_parallel: false,
      env: {'YUZU_OTP_BIN': _gw_otp_bin, 'YUZU_OTP_VERSION': _gw_otp_pin})
    test('contract.GW-REGISTRY-OWNER-DOWN-001', _python3,
      args: [meson.project_source_root() / 'scripts/test/gateway-contract.py',
             _gw_src, 'yuzu_gw_registry_tests', 'registry_owner_down_lifecycle_test_', '--id', 'GW-REGISTRY-OWNER-DOWN-001'],
      suite: 'contracts', timeout: 330, is_parallel: false,
      env: {'YUZU_OTP_BIN': _gw_otp_bin, 'YUZU_OTP_VERSION': _gw_otp_pin})
  endif
else
  if get_option('require_gateway')
    # A skipped gateway is invisible: the build and every test leg stay green
    # with no gateway compiled and no gateway test registered. macOS CI ran
    # that way from the start (#4841). This option is for local fresh setups;
    # CI legs use scripts/ci/assert-gateway-tests.py after configure instead,
    # because a non-default option stored in a persistent, branch-shared CI build
    # dir makes every older branch's --reconfigure fail ("Unknown options").
    error('Erlang gateway required (-Drequire_gateway=true) but it cannot be built: '
          + _gw_skip_reason + '\nInstall the pinned Erlang/OTP + rebar3 '
          + '(CI: see this leg\'s Erlang install step in ci.yml).')
  endif
  if _rebar3.found()
    # rebar3 is present, so a gateway build was evidently intended: say so
    # loudly rather than skip as quietly as a machine with no Erlang at all.
    warning('Erlang gateway: SKIPPED. ' + _gw_skip_reason)
  else
    message('Erlang gateway: skipped (rebar3 not found)')
  endif
endif

# ── Deploy DLLs (Windows) ────────────────────────────────────────────────
# Copies vcpkg dependency DLLs alongside executables and gathers plugin
# DLLs into builddir/plugins/ so the agent can find them at runtime.
if host_machine.system() == 'windows'
  _python3 = yuzu_python
  _deploy_script = meson.project_source_root() / 'scripts' / 'deploy_build_dlls.py'
  _build_root = meson.project_build_root()

  # Derive the vcpkg DLL directory from cmake_prefix_path so we don't
  # depend on VCPKG_ROOT being set in every environment (e.g. CLion).
  _vcpkg_bin = ''
  _cmake_prefixes = get_option('cmake_prefix_path')
  foreach _prefix : _cmake_prefixes
    if _vcpkg_bin == ''
      if get_option('buildtype') == 'debug' or get_option('buildtype') == 'debugoptimized'
        _vcpkg_bin = _prefix / 'debug' / 'bin'
      else
        _vcpkg_bin = _prefix / 'bin'
      endif
    endif
  endforeach

  _deploy_args = ['--build-root', _build_root, '--triplet', 'x64-windows']
  if _vcpkg_bin != ''
    _deploy_args += ['--vcpkg-bin', _vcpkg_bin]
  endif
  if get_option('buildtype') == 'debug' or get_option('buildtype') == 'debugoptimized'
    _deploy_args += ['--debug']
  endif

  # Run at configure time so a fresh setup has all DLLs immediately. Not
  # fatal here (plugins are not built yet, and the build-time target below
  # runs again), but a copy that failed is reported instead of dropped.
  _deploy_run = run_command(_python3, _deploy_script, _deploy_args, check: false)
  if _deploy_run.returncode() != 0
    warning('deploy_build_dlls.py failed at configure time; the build-time '
            + 'deploy_dlls target will retry and fail the build if it still '
            + 'cannot copy:\n' + _deploy_run.stderr())
  elif _deploy_run.stderr().strip() != ''
    message(_deploy_run.stderr().strip())
  endif

  # Run at build time so rebuilt plugins are always copied to plugins/.
  # depends: makes ninja finish linking every plugin first. Without it the
  # copy could run while the linker still held a plugin DLL open, and the
  # build failed with WinError 32 on whichever DLLs were still linking (#8926).
  custom_target('deploy_dlls',
    command: [_python3, _deploy_script] + _deploy_args,
    output: '.dlls_deployed',
    depends: yuzu_plugin_libs,
    build_always_stale: true,
    build_by_default: true,
  )
endif

# ── Summary ───────────────────────────────────────────────────────────────────
summary({
  'Agent':      build_agent,
  'Server':     build_server,
  'Examples':   build_examples,
  'Tests':      build_tests,
  'Enterprise': get_option('enable_enterprise'),
  # The gateway is optional, so a skip is easy to miss mid-log: restate it here.
  'Gateway':    _gw_otp_bin != '' ? _gw_otp_desc : _gw_skip_summary,
}, section: 'Components')

summary({
  'OS':  host_os,
  'CPU': host_cpu,
}, section: 'Platform')
