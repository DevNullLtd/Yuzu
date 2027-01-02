# Platform-specific crypto for auth module
# Windows: bcrypt.lib + winhttp.lib linked via #pragma comment(lib) in source
if host_machine.system() == 'windows'
  auth_crypto_deps = []
else
  openssl_dep = dependency('openssl', required: true, include_type: 'system')
  auth_crypto_deps = [openssl_dep]
endif

# OpenSSL for HTTPS (cpp-httplib SSLServer support)
# On Linux/macOS, openssl_dep is already declared above.
# On Windows, OpenSSL is available transitively via gRPC/vcpkg.
if host_machine.system() == 'windows'
  openssl_dep = dependency('openssl', method: 'cmake', modules: ['OpenSSL::SSL', 'OpenSSL::Crypto'], required: false, include_type: 'system')
  if not openssl_dep.found()
    # Fallback: try pkg-config or find_library
    _ssl_lib = cxx.find_library('libssl', required: false)
    _crypto_lib = cxx.find_library('libcrypto', required: false)
    if _ssl_lib.found() and _crypto_lib.found()
      openssl_dep = declare_dependency(dependencies: [_ssl_lib, _crypto_lib])
    else
      openssl_dep = disabler()
    endif
  endif
endif

# #3109: file_retrieval_routes.cpp's admit_to_write_lock() switches over the
# 5-value SessionAuthOutcome with no `default:`, relying on the compiler to
# fail the build if the enum ever grows without that switch being updated.
# Promote -Wswitch (MSVC: C4062, the exact analogue) to an error so that
# guarantee is actually enforced rather than merely warned about.
switch_werror_args = cxx.get_id() == 'msvc' ? ['/we4062'] : ['-Werror=switch']

https_cpp_args = []
https_deps = []
if not is_disabler(openssl_dep) and openssl_dep.found()
  https_cpp_args = ['-DCPPHTTPLIB_OPENSSL_SUPPORT']
  https_deps = [openssl_dep]
endif

sqlite3_dep = dependency('sqlite3', required: false, include_type: 'system')
if not sqlite3_dep.found()
  sqlite3_dep = dependency('unofficial-sqlite3', method: 'cmake', modules: ['unofficial::sqlite3::sqlite3'], required: false, include_type: 'system')
endif
if not sqlite3_dep.found()
  sqlite3_dep = cxx.find_library('sqlite3')
endif
nlohmann_json_dep = dependency('nlohmann_json', required: true, include_type: 'system')

# RE2 for linear-time regex (replaces std::regex to prevent ReDoS)
re2_dep = dependency('re2', method: 'cmake', modules: ['re2::re2'], required: false, include_type: 'system')
if not re2_dep.found()
  re2_dep = dependency('re2', required: false, include_type: 'system')
endif
if not re2_dep.found()
  re2_dep = cxx.find_library('re2')
endif

# SAML 2.0 SP — libxml2 (XML parser), xmlsec with the openssl backend
# (XML-DSig enveloped signature verification), and zlib (HTTP-Redirect binding
# DEFLATE decompression). Linux/macOS only; SAML is deferred on Windows and
# the server fails closed (saml_deps is an empty list on Windows so no symbols
# from these libraries are required at link time). A future saml_provider.cpp
# must guard its platform-specific #include blocks with #if !defined(_WIN32).
# Do NOT add Windows wiring here — the grpc/abseil/libpq Windows static-link
# block in the root meson.build is load-bearing and must not be disturbed
# (see CLAUDE.md "Windows grpc/protobuf/abseil is load-bearing").
if host_machine.system() != 'windows'
  # libxml2_dep itself is declared once, unconditionally, at root scope
  # (see meson.build's own comment on that declaration) -- reuse it here
  # rather than re-declaring the same dependency under the same variable
  # name. Meson has no subdir()-local scoping (one flat variable
  # namespace across every subdir() call), so a second declaration here
  # would not "shadow" anything -- it would just deterministically
  # overwrite the root value, order notwithstanding. Two declarations of
  # the same dependency under the same name is simply redundant and a
  # future-drift risk (e.g. if one copy's method/fallback ever changes
  # without the other), not a shadowing hazard.
  xmlsec_dep = dependency('unofficial-xmlsec', method: 'cmake',
    modules: ['unofficial::xmlsec::xmlsec1-openssl'],
    required: false, include_type: 'system')
  if not xmlsec_dep.found()
    xmlsec_dep = dependency('xmlsec1-openssl', required: true, include_type: 'system')
  endif

  zlib_dep = dependency('ZLIB', method: 'cmake', modules: ['ZLIB::ZLIB'],
    required: false, include_type: 'system')
  if not zlib_dep.found()
    zlib_dep = dependency('zlib', required: true, include_type: 'system')
  endif

  saml_deps = [libxml2_dep, xmlsec_dep, zlib_dep]
else
  saml_deps = []
endif

# Build-time embed of vendored ECharts into a generated .cpp containing
# chunked raw string literals (sliced to fit MSVC's 16,380-byte limit on
# raw string literals — error C2026). Symbol: kEChartsJs.
echarts_embed = custom_target(
  'echarts_js_bundle',
  input: 'vendor/echarts.min.js',
  output: 'echarts_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'EChartsJs',
  ],
)

# Build-time embed of vendored Three.js r168 + OrbitControls (PR 4 of
# feat/viz-engine ladder). Same chunked-raw-string pattern as ECharts;
# fragment loader in PR 5 wires `<script type="importmap">` so the
# OrbitControls module's `import ... from 'three'` resolves to the
# vendored file. We ship the ES-module form rather than UMD because
# Three.js dropped UMD in r150+ -- modern releases only publish
# `three.module.min.js`. Symbols: kThreeJs (~685 KB), kThreeOrbitControlsJs (~32 KB).
three_embed = custom_target(
  'three_js_bundle',
  input: 'vendor/three.module.min.js',
  output: 'three_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'ThreeJs',
  ],
)

three_orbit_embed = custom_target(
  'three_orbit_controls_js_bundle',
  input: 'vendor/three-orbit-controls.js',
  output: 'three_orbit_controls_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'ThreeOrbitControlsJs',
  ],
)

# Build-time embed of the Yuzu fleet-viz renderer module (PR 5 + PR 6 of
# feat/viz-engine ladder). Hand-written before PR 6 (~10 KB) when it fit
# under MSVC's 16,380-byte raw-string-literal limit; PR 6 took the bundle
# past that limit, so we now codegen via embed_js.py like ECharts and
# Three.js. Symbol: kYuzuVizJs (std::string).
yuzu_viz_js_embed = custom_target(
  'yuzu_viz_js_bundle',
  input: 'static/yuzu-viz.js',
  output: 'yuzu_viz_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuVizJs',
  ],
)

# Page script for the System > Integrations page (/static/yuzu-integrations.js).
# Symbol: kYuzuIntegrationsJs (std::string). Routed in integrations_routes.cpp.
yuzu_integrations_js_embed = custom_target(
  'yuzu_integrations_js_bundle',
  input: 'static/yuzu-integrations.js',
  output: 'yuzu_integrations_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuIntegrationsJs',
  ],
)

# System pages (SYS-5): controller for the Integrations webhook / offload /
# directory-sync panels. Symbol: kYuzuIntegrationsSyncJs (std::string).
yuzu_integrations_sync_js_embed = custom_target(
  'yuzu_integrations_sync_js_bundle',
  input: 'static/yuzu-integrations-sync.js',
  output: 'yuzu_integrations_sync_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuIntegrationsSyncJs',
  ],
)

# Outbound REST engine (PR 2.7): controller for the Integrations "Outbound connections" panel.
# Symbol: kYuzuIntegrationsOutboundJs (std::string).
yuzu_integrations_outbound_js_embed = custom_target(
  'yuzu_integrations_outbound_js_bundle',
  input: 'static/yuzu-integrations-outbound.js',
  output: 'yuzu_integrations_outbound_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuIntegrationsOutboundJs',
  ],
)

# PR 9-pre: per-host renderer module + vendored Cytoscape.js 3.33.3 (MIT).
# Cytoscape ships as ESM minified (cytoscape.esm.min.mjs from the npm
# tarball) so the importmap entry in viz_host_page_ui.cpp can resolve
# `import cytoscape from "cytoscape"`. The renderer uses cytoscape's
# built-in `cose` force-directed layout — no layout extension is vendored
# (the faster `fcose` is a UMD bundle with an external cose-base
# dependency that doesn't resolve cleanly against an ESM importmap).
yuzu_viz_host_js_embed = custom_target(
  'yuzu_viz_host_js_bundle',
  input: 'static/yuzu-viz-host.js',
  output: 'yuzu_viz_host_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuVizHostJs',
  ],
)

# Shared modal dialog + request helper (window.YuzuDialog). Symbol: kYuzuDialogJs
# (std::string). First consumer: the Operate action dialogs.
yuzu_dialog_js_embed = custom_target(
  'yuzu_dialog_js_bundle',
  input: 'static/yuzu-dialog.js',
  output: 'yuzu_dialog_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuDialogJs',
  ],
)

# Access pages (Phase 2): client glue for /access/*. Symbol: kYuzuAccessJs (std::string).
yuzu_access_js_embed = custom_target(
  'yuzu_access_js_bundle',
  input: 'static/yuzu-access.js',
  output: 'yuzu_access_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuAccessJs',
  ],
)

# Tokens and principals page (Phase 2): client glue. Symbol: kYuzuTokensJs (std::string).
yuzu_tokens_js_embed = custom_target(
  'yuzu_tokens_js_bundle',
  input: 'static/yuzu-tokens.js',
  output: 'yuzu_tokens_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuTokensJs',
  ],
)
yuzu_tokens_actions_js_embed = custom_target(
  'yuzu_tokens_actions_js_bundle',
  input: 'static/yuzu-tokens-actions.js',
  output: 'yuzu_tokens_actions_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuTokensActionsJs',
  ],
)

# Audit and reviews page (Phase 2): client glue. Symbol: kYuzuAuditJs (std::string).
yuzu_audit_js_embed = custom_target(
  'yuzu_audit_js_bundle',
  input: 'static/yuzu-audit.js',
  output: 'yuzu_audit_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuAuditJs',
  ],
)

# Operate O1: the Executions / Approvals page controller (read-only). Symbol:
# kYuzuOperateJs (std::string).
yuzu_operate_js_embed = custom_target(
  'yuzu_operate_js_bundle',
  input: 'static/yuzu-operate.js',
  output: 'yuzu_operate_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuOperateJs',
  ],
)

# Operate extras page controllers (Instructions, Dashboard, Result sets). Served at
# /static/yuzu-operate-extras.js with no-cache, like the other operate scripts.
yuzu_operate_extras_js_embed = custom_target(
  'yuzu_operate_extras_js_bundle',
  input: 'static/yuzu-operate-extras.js',
  output: 'yuzu_operate_extras_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuOperateExtrasJs',
  ],
)

# Device containment / estate controls (window-level delegated listener). Symbol: kYuzuEstateJs.
yuzu_estate_js_embed = custom_target(
  'yuzu_estate_js_bundle',
  input: 'static/yuzu-estate.js',
  output: 'yuzu_estate_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuEstateJs',
  ],
)

# Echo retention tier defaults (checked-in mirror of the agent's schema registry,
# drift-tested in the echo suite). Symbol: kEchoRetentionTiersTsv.
echo_retention_tiers_tsv_embed = custom_target(
  'echo_retention_tiers_tsv',
  input: files('../../docs/capability-registries/echo_retention_tiers.tsv'),
  output: 'echo_retention_tiers_tsv.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'EchoRetentionTiersTsv',
  ],
)

# Echo timeline page (hidden; /static/yuzu-echo-timeline.js). Symbol: kYuzuEchoTimelineJs.
yuzu_echo_timeline_js_embed = custom_target(
  'yuzu_echo_timeline_js_bundle',
  input: 'static/yuzu-echo-timeline.js',
  output: 'yuzu_echo_timeline_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuEchoTimelineJs',
  ],
)

# Hardware record "Tags and properties" lens controls. Symbol: kYuzuDeviceDataJs.
yuzu_device_data_js_embed = custom_target(
  'yuzu_device_data_js_bundle',
  input: 'static/yuzu-device-data.js',
  output: 'yuzu_device_data_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuDeviceDataJs',
  ],
)

# Groups and enrolment page: client glue for /groups. Symbol: kYuzuGroupsJs (std::string).
yuzu_groups_js_embed = custom_target(
  'yuzu_groups_js_bundle',
  input: 'static/yuzu-groups.js',
  output: 'yuzu_groups_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuGroupsJs',
  ],
)

# System pages write controllers: the shared helper (window.YuzuSystem) and one controller per
# page. Each is served no-cache beside the markup it binds.
yuzu_system_js_embed = custom_target(
  'yuzu_system_js_bundle',
  input: 'static/yuzu-system.js',
  output: 'yuzu_system_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuSystemJs',
  ],
)

yuzu_developer_js_embed = custom_target(
  'yuzu_developer_js_bundle',
  input: 'static/yuzu-developer.js',
  output: 'yuzu_developer_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuDeveloperJs',
  ],
)

cytoscape_js_embed = custom_target(
  'cytoscape_js_bundle',
  input: 'static/cytoscape.min.js',
  output: 'cytoscape_js_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'CytoscapeJs',
  ],
)

# Build-time embed of the Yuzu Design System CSS bundle. The source
# kYuzuCss exceeded MSVC's 16,380-byte raw-string-literal limit (C2026)
# after the design-token expansion. Chunking into ~14 KB
# fragments concatenated at static-init time keeps every chunk under
# the limit. Symbol: kYuzuCss (std::string).
yuzu_css_embed = custom_target(
  'yuzu_css_bundle',
  input: 'static/yuzu.css',
  output: 'yuzu_css_bundle.cpp',
  command: [
    yuzu_python,
    files('scripts/embed_js.py'),
    '@INPUT@',
    '@OUTPUT@',
    'YuzuCss',
  ],
)

# Build-time embed of the vendored IBM Plex Latin webfonts (SIL OFL; IBM's
# prebuilt woff2 files, never re-subset) as constexpr byte arrays (woff2
# binary; cannot use raw string literals). One symbol per file, each a
# std::string_view of the bytes: kIbmPlex<Family><Weight>Woff2.
plex_fonts = {
  'IbmPlexMono400Woff2': 'ibm-plex-mono-latin-400-normal.woff2',
  'IbmPlexMono500Woff2': 'ibm-plex-mono-latin-500-normal.woff2',
  'IbmPlexSans400Woff2': 'ibm-plex-sans-latin-400-normal.woff2',
  'IbmPlexSans500Woff2': 'ibm-plex-sans-latin-500-normal.woff2',
  'IbmPlexSans600Woff2': 'ibm-plex-sans-latin-600-normal.woff2',
}
plex_embeds = []
foreach symbol, file : plex_fonts
  plex_embeds += custom_target(
    symbol.to_lower() + '_bundle',
    input: 'vendor/ibm-plex/' + file,
    output: symbol.to_lower() + '_bundle.cpp',
    command: [
      yuzu_python,
      files('scripts/embed_binary.py'),
      '@INPUT@',
      '@OUTPUT@',
      symbol,
    ],
  )
endforeach

# Build-time YAML→JSON conversion for shipped Yuzu content. The
# server iterates kBundledDefinitions / kBundledSets on startup and
# upserts them into the instruction store, so charts are populated
# without operator intervention. Sidesteps yaml-cpp on Windows MSVC
# (#625) by doing the parse at build time with PyYAML.
#
# PyYAML is a hard build dependency: the embedded vector is the only
# path by which shipped InstructionDefinitions reach the server (no
# filesystem fallback at runtime), so a missing PyYAML used to silently
# produce a binary with an empty Instructions tab. Probe at configure
# time so the failure surfaces here rather than mid-compile.
embed_python = yuzu_python
_yaml_probe = run_command(embed_python, '-c', 'import yaml', check: false)
if _yaml_probe.returncode() != 0
  error(
    'PyYAML is required to embed shipped InstructionDefinitions but is '
    + 'not importable from ' + embed_python.full_path() + '. '
    + 'Install with `pip install pyyaml` (Linux/macOS) or '
    + '`pacman -S python-yaml` (MSYS2). If you have just installed PyYAML, '
    + 're-run with `meson setup --wipe <builddir>` -- meson caches '
    + 'run_command results in introspection state, so --reconfigure will '
    + 'not re-probe. See CLAUDE.md "Instruction Engine".'
  )
endif

content_embed = custom_target(
  'bundled_content',
  output: 'bundled_content.cpp',
  command: [
    embed_python,
    files('scripts/embed_content.py'),
    meson.project_source_root() / 'content',
    '@OUTPUT@',
  ],
  build_always_stale: true,  # always re-scan content/ for edits
  # embed_content.py skips the write when bytes are unchanged, so always-stale does not
  # relink; guarded by tests/test_embed_content_idempotent.py.
)

# Build-time embed of the curated CPE map (PR 3, ADR-0018). Lives under
# content/cpe-map/ deliberately — embed_content.py above globs ONLY
# content/{definitions,packs}/**/*.yaml, content/packs/**/*.json and content/plugin-docs/*.json, so
# this CSV is NOT swept into the
# Instruction-Engine bundle; it is embedded on its own as a std::string_view
# (kCuratedCpeMap) that CpeIdentityResolver parses at construction.
#
# Build-time LOWER-BOUND guard on WELL-FORMED rows (NOT the authoritative
# floor). This probe counts only lines that share the shape the runtime parser
# accepts — non-blank, non-`#`, split on `,` into EXACTLY 5 fields with a
# non-empty name (field[2]) AND non-empty cpe_product (field[4]) — so 13
# malformed / empty-product lines can no longer pass configure and then crash
# the server at boot. It deliberately does NOT replicate the runtime's `\x1f`
# key-dedup (impractical in a one-liner), so it is an over-count relative to
# distinct keys: the runtime ctor (map_.size() < kMinCuratedRows in
# cpe_identity_resolver.cpp) remains the AUTHORITATIVE floor. See ADR-0018.
cpe_map_csv = files('../../content/cpe-map/curated-cpe-map.csv')
_cpe_probe = run_command(
  embed_python, '-c',
  '''import sys
lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
n = 0
for l in lines:
    s = l.strip()
    if not s or s.startswith("#"):
        continue
    parts = l.split(",")
    if len(parts) == 5 and parts[2].strip() and parts[4].strip():
        n += 1
print(n)''',
  cpe_map_csv,
  check: true,
)
_cpe_rows = _cpe_probe.stdout().strip().to_int()
if _cpe_rows < 13
  error(
    'Curated CPE map has ' + _cpe_rows.to_string() + ' well-formed data rows but '
    + 'kMinCuratedRows is 13 (server/core/src/cpe_identity_resolver.hpp). Build-time '
    + 'lower-bound guard: a thin map ships a resolver that high-confidence-matches '
    + 'almost nothing. The runtime ctor is the authoritative floor. See ADR-0018.'
  )
endif

cpe_map_embed = custom_target(
  'cpe_map_bundle',
  input: cpe_map_csv,
  output: 'cpe_map_bundle.cpp',
  command: [
    embed_python,
    files('scripts/embed_binary.py'),
    '@INPUT@',
    '@OUTPUT@',
    'CuratedCpeMap',
  ],
)

# SAM.4 provisional software-title alias pack (content/software-normalization/aliases.csv)
# embedded as kSoftwareNormalizationSeed; the runtime parser is the authoritative floor.
software_normalization_seed_embed = custom_target(
  'software_normalization_seed',
  input: files('../../content/software-normalization/aliases.csv'),
  output: 'software_normalization_seed.cpp',
  command: [
    embed_python,
    files('scripts/embed_binary.py'),
    '@INPUT@',
    '@OUTPUT@',
    'SoftwareNormalizationSeed',
  ],
)

# SAM-23 shipped software lifecycle rules (content/software-lifecycle/rules.csv) embedded as
# kSoftwareLifecycleSeed; the runtime parser is the authoritative floor and the server refuses to
# start on a seed it cannot parse or load.
software_lifecycle_seed_embed = custom_target(
  'software_lifecycle_seed',
  input: files('../../content/software-lifecycle/rules.csv'),
  output: 'software_lifecycle_seed.cpp',
  command: [
    embed_python,
    files('scripts/embed_binary.py'),
    '@INPUT@',
    '@OUTPUT@',
    'SoftwareLifecycleSeed',
  ],
)

# Vendored Nayuki QR-Code-generator (MIT, pinned v1.8.0; see
# server/core/vendor/qrcodegen/qrcodegen-NOTICE.txt). Built as its own
# static lib with warnings off so third-party source does not trip our
# warning_level=3 — same isolation the vcpkg deps get via include_type:'system'.
qrcodegen_lib = static_library(
  'qrcodegen',
  files('vendor/qrcodegen/qrcodegen.cpp'),
  include_directories: include_directories('vendor/qrcodegen'),
  override_options: ['warning_level=0', 'werror=false'],
)
qrcodegen_dep = declare_dependency(
  link_with: qrcodegen_lib,
  include_directories: include_directories('vendor/qrcodegen'),
)

# KeyProvider leaf target (ADR-0010, #1320 PR 4, governance arch-S3).
# key_provider.{hpp,cpp} is extracted from yuzu_server_core_lib so the pg/
# substrate (SecretCodec takes a KekProvider&) can grow into its own library
# later without a meson graph cycle: pg → key_provider is a leaf edge, while
# key_provider → server_core would have been a back edge. OpenSSL is required
# here unconditionally (AES-256-GCM KEK wrap/unwrap + SHA-256 check values +
# OPENSSL_cleanse zeroization). A disabler would NOT fail loudly — it would
# silently disable this target and everything that links it (the whole
# server), so guard explicitly (governance build-S1).
if is_disabler(openssl_dep) or not openssl_dep.found()
  error('OpenSSL is required for yuzu_key_provider (ADR-0010 secrets seam); '
        + 'vcpkg.json makes it an unconditional dependency on every platform')
endif
yuzu_key_provider_lib = static_library(
  'yuzu_key_provider',
  files('src/key_provider.cpp'),
  dependencies: [spdlog_dep, openssl_dep],
  # log_token.hpp (F54): header-only, no link edge.
  include_directories: include_directories('../../common/include'),
)
yuzu_key_provider_dep = declare_dependency(
  link_with: yuzu_key_provider_lib,
  dependencies: [openssl_dep],
)

# yuzu_server_core is built as TWO static libraries because a single MSVC
# /GL (LTO) archive of every server TU passed the 4 GiB COFF archive limit:
# the Windows release job failed with "LNK1248: image size (1000F160B) exceeds
# maximum allowable size (FFFFFFFF)". This is a lib.exe size cut, NOT the
# ADR-0031 presentation/core boundary. LTO is unchanged: /LTCG runs at the
# final exe/test link over the IR of both archives.
#
# yuzu_server_routes_lib holds server.cpp, rest_api_v1.cpp, mcp_server.cpp,
# mcp_tools_discovery.cpp and the *_routes / *_ui handlers EXCEPT auth_routes,
# home_ui and login_ui, which core-lib files call. yuzu_server_core_lib holds
# everything else.
#
# Which lib does a new TU belong in? Handlers and page renderers (*_routes,
# *_ui) go in routes, unless a core-lib TU calls them: auth_routes, home_ui and
# login_ui are the three that stayed in core for that reason. Everything else
# (models, stores, API seams, mcp_* helpers) defaults to core; it goes in routes
# only if it includes or calls something defined in server.cpp, rest_api_v1.cpp,
# mcp_server.cpp or a *_routes / *_ui TU (mcp_tools_discovery.cpp is the one such
# case). Keep the edge ONE-WAY: nothing in yuzu_server_core_lib may reference a
# symbol defined in yuzu_server_routes_lib, so the cut stays movable. Nothing
# enforces that at link time (both libs are always linked together, and the MSVC
# linker, GNU ld under start-group and ld64 do not reject a cycle). On
# Linux/macOS, `nm` over the two libs' .a.p object dirs shows a violation (an
# undefined symbol in a core object that only a routes object defines); on a
# -Db_lto build use gcc-nm or `nm --plugin`, because plain nm reads LTO objects
# as empty and the check would pass vacuously. check_core_presentation_link.py
# covers only the enrolled families, not this.
# Routes-lib static initialisers (shell::bake in the *_ui TUs) call into core,
# so keep core free of order-sensitive namespace-scope dynamic initialisation.
#
# Re-split trigger: split again along the REST/MCP handler layer (rest_api_v1,
# mcp_*) when either archive passes about 3.2 GiB (80% of the 4 GiB cap) in the
# Windows release+LTO job.
#
# Both targets MUST use the SAME cpp_args and dependencies: CPPHTTPLIB_*
# defines change httplib class layout, and a mismatch is an ODR violation the
# linker folds silently (see yuzu_server_core_dep below).
yuzu_server_core_cpp_args = https_cpp_args + ['-DCPPHTTPLIB_LISTEN_BACKLOG=128'] + (cxx.get_id() == 'msvc' ? ['/bigobj'] : []) + switch_werror_args
yuzu_server_core_incs = include_directories('include', '../../common/include')
# libxlsxwriter (SAM-36b, `format=xlsx` of the installed-software export), used by ONE translation
# unit (software_export_xlsx.cpp). pkg-config only: the vcpkg port installs `xlsxwriter.pc` and NO
# CMake package, so a cmake lookup could never succeed. minizip is a direct dependency of that same
# translation unit: after workbook_close it reads the finished workbook back through minizip's
# unzip API (`xlsx_verify_workbook`), because the library does not report a failed write of its
# temporary files. The .pc also lists `zlib minizip` as public requirements, so the static link
# would carry minizip through it anyway; it is declared on its own because this code calls it, and
# the server tests read workbooks back through it too. Both are server-feature ports (vcpkg.json),
# absent from the agent-only Windows and macOS installs, and this file is only processed when the
# server is built (Linux, ADR-0035).
xlsxwriter_dep = dependency('xlsxwriter', method: 'pkg-config', required: true, include_type: 'system')
minizip_dep = dependency('minizip', method: 'pkg-config', required: true, include_type: 'system')

yuzu_server_core_deps = [yuzu_sdk_dep, yuzu_proto_dep, spdlog_dep, httplib_dep,
                         sqlite3_dep, nlohmann_json_dep, re2_dep, qrcodegen_dep,
                         libpq_dep, yuzu_key_provider_dep, xlsxwriter_dep, minizip_dep]
yuzu_server_core_deps += auth_crypto_deps
yuzu_server_core_deps += https_deps
yuzu_server_core_deps += saml_deps

yuzu_server_core_lib = static_library(
  'yuzu_server_core',
  [echarts_embed, three_embed, three_orbit_embed, yuzu_viz_js_embed,
   yuzu_viz_host_js_embed, yuzu_access_js_embed, yuzu_tokens_js_embed,
   yuzu_tokens_actions_js_embed, yuzu_audit_js_embed,
   cytoscape_js_embed, yuzu_operate_js_embed,
   yuzu_dialog_js_embed, yuzu_integrations_js_embed,
   yuzu_integrations_sync_js_embed, yuzu_integrations_outbound_js_embed,
   yuzu_operate_extras_js_embed,
   yuzu_estate_js_embed, yuzu_device_data_js_embed,
   yuzu_groups_js_embed,
   yuzu_system_js_embed,
   yuzu_developer_js_embed,
   yuzu_echo_timeline_js_embed,
   echo_retention_tiers_tsv_embed,
   yuzu_css_embed, plex_embeds, content_embed, cpe_map_embed,
   software_normalization_seed_embed,
   software_lifecycle_seed_embed,
  files(
    'src/config_secret_keys.cpp',
    'src/runtime_config_store.cpp',
    'src/runtime_config_view.cpp',
    'src/agent_registry.cpp',
    'src/agent_service_impl.cpp',
    'src/gateway_service_impl.cpp',
    'src/gateway_forward_executor.cpp', # batched, bounded, joined gateway command forwarding (one SendCommand per batch)
    'src/gateway_peer_cert.cpp', # gateway-upstream peer authorization: SPKI pin + EKU + validity facts
    'src/gateway_peer_pinset.cpp', # gateway-upstream peer authorization: boot-fixed pin set + loader
    'src/gateway_peer_guard.cpp', # gateway-upstream peer authorization: the guarded service wrapper
    'src/gateway_peer_resolution.cpp', # gateway-upstream peer authorization: boot mode resolution + boot pin set
    'src/auth.cpp',
    'src/auth_db.cpp',
    'src/enrollment_cfg_import.cpp', # WS-6 6.2: one-time legacy enrollment .cfg -> Postgres import
    'src/auth_routes.cpp',
    'src/rest_a4_envelope.cpp', # A4 error envelope + correlation id (moved out of rest_api_v1.cpp: lib-split back edge)
    'src/authz_gates.cpp',
    'src/mfa_step_up.cpp',
    'src/post_read_stage.cpp', # per-server post-read stage (body cap + step-up) the HttplibRouteSink wraps handlers with
    'src/http_response_policy.cpp', # HEAD refusal on dynamic routes + measured-quality brotli, composed into HttplibRouteSink::wrap
    'src/route_inventory.cpp', # process-wide record of HttplibRouteSink registrations (boot-time step-up sweep)
    'src/step_up_gate.cpp', # MFA step-up decide/render split + request chokepoint (policy table: src/step_up_policy.hpp)
    'src/mfa_qr.cpp',
    'src/totp.cpp',
    'src/auto_approve.cpp',
    'src/cidr_match.cpp',
    'src/outbound_strict_json.cpp', # outbound REST engine (PR 1.1a): strict JSON parser for vendor responses and pack data (pure leaf; callers: response evaluator, pack loader)
    'src/outbound_request_definition.cpp', # outbound REST engine (PR 1.1b): request definition validation (pure leaf; callers: response evaluator, pack loader, request renderer, credential injector)
    'src/outbound_render.cpp', # outbound REST engine (PR 1.1c-1): request renderer and variable digest bytes (pure leaf, no caller yet)
    'src/outbound_retry_after.cpp', # outbound REST engine (PR 1.1c-1): Retry-After delta and HTTP-date reading, horizon (pure leaf, no caller yet)
    'src/outbound_conditions.cpp', # outbound REST engine: response conditions, true, false or doubt (pure leaf)
    'src/outbound_outcome_rules.cpp', # outbound REST engine (PR 1.1c-2): response evaluator and extraction (pure leaf, no caller yet)
    'src/outbound_pack.cpp', # outbound REST engine (PR 1.2): pack format v1 parser and loader (pure; server.cpp calls it at boot)
    'src/outbound_connection.cpp', # outbound REST engine (PR 1.3): connection types and write validation (pure; caller: the connection store)
    'src/outbound_request.cpp', # outbound REST engine (PR 1.5): request state table, refusals, digests (pure; callers: the request store and the enqueue service)
    'src/outbound_connection_admin.cpp', # outbound REST engine (PR 1.4): connection administration shared by REST and MCP (body, views, destination check, audit detail)
    'src/outbound_backoff.cpp', # outbound REST engine (PR 1.7): retry delay, capped exponential with full jitter (pure; caller: the sender)
    'src/outbound_connection_health.cpp', # outbound REST engine (PR 2.7): per-connection health view (pure; callers: the REST read, the MCP read, the panel)
    'src/outbound_circuit_breaker.cpp', # outbound REST engine (PR 2.2): per-connection circuit breaker (in memory, no I/O; caller: the sender)
    'src/outbound_submitter_authority.cpp', # outbound REST engine (PR 1.8): the send-time submitter check (caller: the sender wiring)
    'src/outbound_submitter_authority_reads.cpp', # outbound REST engine (PR 1.8): the production reads behind that check (caller: server.cpp)
    'src/outbound_submit_batch.cpp', # outbound REST engine: many submits in one call, shape, runner and answer (callers: outbound_request_routes.cpp, mcp_tools_outbound.cpp)
    'src/outbound_submit_batch_ticket.cpp', # outbound REST engine: the approval ticket of a batch (caller: mcp_server.cpp)
    'src/outbound_submit_ticket.cpp', # outbound REST engine (PR 1.8): MCP submit arguments, approval ticket subject and gate checks (callers: mcp_server.cpp, mcp_tools_outbound.cpp)
    'src/app_shell.cpp',
    'src/enrolment_render.cpp', # Groups and enrolment page: pure enrolment fragment renderers
    'src/groups_render.cpp', # Groups and enrolment page: pure group tree / detail / members renderers
    'src/integrations_render.cpp', # System Integrations: pure MCP/Gateway panels + MCP form parser
    'src/access_render.cpp', # Access pages (Phase 2): pure HTML renderers for /access/users
    'src/access_tokens_render.cpp', # Tokens and principals page: pure renderers
    'src/access_audit_render.cpp', # Audit and reviews page: pure renderers (log, sample, retention)
    'src/access_reviews_render.cpp', # Audit and reviews page: Access reviews renderers
    'src/login_ui.cpp',
    'src/settings_security_render.cpp', # pure SSO / 2FA / HTTPS / mTLS panel renderers
    'src/settings_model.cpp', # #4028 — shared REST/fragment Settings read-twin builders
    'src/plugin_signing_helpers.cpp',
    'src/nvd_db.cpp',
    'src/nvd_version.cpp',
    'src/cpe_identity_resolver.cpp',
    'src/nvd_client.cpp',
    'src/nvd_sync.cpp',
    'src/ota_signature_sidecar.cpp',
    'src/update_registry.cpp',
    'src/response_store.cpp',
    'src/forensics_visibility.cpp', # #4990: ForensicsVisibilityFn + the production resolver
    'src/response_query_model.cpp', # #2146 A2-R2: shared REST v1 + MCP builder for the
                                     # instruction/command-ID-keyed response query/aggregate/export surface
    'src/bundle_service.cpp',
    'src/bundle_orchestrator.cpp',
    'src/audit_store.cpp',
    'src/credential_change_owner.cpp', # #5342: ADR-0012 §3 query owner — one-transaction
                                       # local credential change (auth + session_store + audit_store)
    'src/mfa_disable_owner.cpp', # #6079 PR 2c: ADR-0012 §3 query owner, one-transaction
                                 # MFA factor clear + session end + outcome audit row
    'src/tag_store.cpp',
    'src/scope_engine.cpp',
    'src/scope_preview.cpp', # #2146 Batch B2: shared REST v1 + MCP scope-preview builder
    'src/yaml_scan.cpp',
    'src/scope_yaml.cpp',
    'src/analytics_event_store.cpp',
    'src/analytics_sinks.cpp',
    'src/data_export.cpp',
    'src/instruction_store.cpp',
    'src/instruction_yaml.cpp',
    'src/instruction_definition_model.cpp', # #4029: shared REST v1 + MCP builder
    'src/instruction_referrers.cpp', # #2146 UP-6: what still references a definition (delete guard)
    'src/execution_tracker.cpp',
    'src/execution_model.cpp',
    'src/healthcheck_probe.cpp', # #5906: yuzu-server --healthcheck transport
    'src/home_panels_render.cpp',
    'src/leader_elector.cpp',
    'src/pg_reachability_probe.cpp', # HA WS-8: runtime Postgres-reachability signal for /readyz
    'src/pg_collation_recheck.cpp', # hourly repeat of the collation version check (ReplicaSafe)
    'src/command_outbox_store.cpp',
    'src/command_delivery_finalization_owner.cpp', # #4982 round 5: ADR-0012 §3 cross-schema owner
    'src/command_outbox_delivery.cpp',
    'src/gateway_route_store.cpp', # HA WS-4 4.1: fenced agent->cluster routing directory
    'src/execution_event_bus.cpp',
    'src/fleet_topology_store.cpp',
    'src/heartbeat_ingestion.cpp',
    'src/approval_manager.cpp',
    'src/four_eyes_critical_audit.cpp', # four-eyes P1: the one critical audit row writer
    'src/four_eyes_state.cpp', # four-eyes P1: durable flag state + the enforcing decision
    'src/approval_model.cpp',
    'src/schedule_engine.cpp',
    'src/schedule_runner.cpp',
    'src/schedule_model.cpp', # ADR-0031 WS-A4: seventh per-family seam, pure JSON row builder
    'src/schedule_api.cpp', # ADR-0031 WS-A4: the seventh per-family in-process API seam
    'src/home_ui.cpp',     # Home (/home): the sign-in landing page, rendered per request
    'src/home_render.cpp', # Dashboard panels: pure value structs + renderers
    'src/result_set_extras_render.cpp',
    'src/approvals_page_render.cpp', # Operate O1: the Approvals page's pure list renderer
    'src/executions_page_render.cpp', # Operate O1: the Executions page's pure list and panel renderers
    'src/workflows_page_render.cpp', # Operate WF-A: the Workflows page's pure definitions and schedules renderers
    'src/rbac_store.cpp',
    'src/rbac_admin_authority_owner.cpp',
    'src/oidc_provider.cpp',
    'src/oidc_scim_link.cpp',
    'src/saml_provider.cpp',
    'src/saml_scim_link.cpp',
    'src/error_codes.cpp',
    'src/result_envelope.cpp',
    'src/legacy_shim.cpp',
    'src/management_group_store.cpp',
    'src/api_token_store.cpp',
    'src/token_issuance_gate.cpp', # pre-lock principal-state gate for API-token issuance
    'src/service_minter_authority.cpp', # what a service-scoped token's minting account can do now
    'src/exec_visible_facts.cpp', # the store reads behind a session's Execution:Execute visible set
    'src/engine_principal_store.cpp',
    'src/access_review_grant_owner.cpp',
    'src/collection_settings_orphan_owner.cpp', # #7274: ADR-0012 s3 owner reaping a deleted group's collection settings + history
    'src/access_review_model.cpp',
    'src/access_review_store.cpp',
    'src/session_store.cpp',
    'src/plugin_config_store.cpp',
    'src/enablement_store.cpp', # ADR-3006: durable enablement store + continuity anchor
    'src/upload_grant_store.cpp',
    'src/secure_random.cpp',
    'src/scim_store.cpp',
    'src/scim_json.cpp',
    'src/sso_boot_guard.cpp',
    'src/deprovision_revoke.cpp',
    'src/quarantine_store.cpp',
    'src/quarantine_reapply.cpp',
    'src/quarantine_containment_reconciler.cpp',
    'src/result_set_store.cpp',
    'src/result_set_matcher.cpp',
    'src/quantified_matcher.cpp',
    'src/result_set_model.cpp', # #2146 Batch B2: shared REST v1 + MCP builder
    'src/policy_store.cpp',
    'src/policy_evaluator.cpp',
    'src/guaranteed_state_store.cpp',
    'src/baseline_store.cpp',
    'src/guardian_push_builder.cpp',
    'src/guardian_ingest.cpp',
    'src/guardian_resilience_schema.cpp',
    'src/guardian_rule_spec.cpp',
    'src/guardian_rule_scope.cpp',
    'src/guardian_schema_registry.cpp',
    'src/guardian_form_render.cpp',
    'src/guardian_model.cpp',
    'src/guardian_baseline_model.cpp', # pure shared Baseline read model (GuardianApi baseline reads)
    'src/guardian_baseline_ops.cpp', # shared Baseline write sequences (create/update/deploy/delete); core only
    'src/guardian_api.cpp', # ADR-0031 WS-A4: the ninth per-family in-process API seam
    'src/dex_alert_router.cpp',
    'src/dex_blast_radius.cpp',
    'src/custom_properties_store.cpp',
    'src/device_data_render.cpp',
    'src/mcp_input_schema.cpp',
    'src/instruction_param_schema.cpp',
    'src/mcp_orientation.cpp',
    'src/mcp_session.cpp',
    'src/mcp_stream.cpp',
    'src/mcp_stream_bridge.cpp',
    'src/stream_revalidate.cpp', # #7815: neutral per-tick credential grace machine (moved from mcp_stream)
    'src/stream_authority_api.cpp', # #7815: StreamAuthorityApi seam, shared stream-closed close helper, production recheck/audit adapters
    'src/mcp_tools_hardware.cpp',
    'src/mcp_tools_containment.cpp',
    'src/mcp_tools_crypto.cpp',
    'src/mcp_tools_dex.cpp',
    'src/mcp_tools_outbound.cpp',
    'src/mcp_tools_outbound_packs.cpp',
    'src/mcp_tools_guardian_baseline.cpp',
    'src/mcp_transport.cpp',
    'src/compliance_model.cpp',
    'src/compliance_api.cpp', # ADR-0031 WS-A4: the third per-family in-process API seam
    'src/dex_read_model.cpp',
    'src/dex_types.cpp', # ADR-0031 WS-A4 PR-1 F1 fix: pure catalogue/health computation, relocated out of dex_routes.cpp
    'src/dex_window.cpp', # ADR-0031 WS-A4 PR-1 F1 fix: pure window/OS-filter resolvers, relocated out of dex_routes.cpp
    'src/execution_statistics_model.cpp', # #2146 Batch B3 -- shared REST+MCP builder (Rule 1)
    'src/management_group_model.cpp', # #2146 Batch B4 -- shared REST+MCP builder (Rule 1)
    'src/api_token_model.cpp', # #2146 Batch B4 -- shared REST+MCP builder (Rule 1)
    'src/offload_target_model.cpp', # #2146 Batch B5 -- shared REST+MCP builder (Rule 1)
    'src/license_model.cpp', # #2146 Batch B5 -- shared REST+MCP builder (Rule 1)
    'src/software_deployment_model.cpp', # #2146 Batch B5 -- shared REST+MCP builder (Rule 1)
    'src/dex_perf_model.cpp',
    'src/live_model.cpp', # #2146 -- live-read kind table + parsers hoisted out of device_routes.cpp (pure, device seam family)
    'src/live_result_json.cpp', # per-device live read: the ONE `data` JSON builder shared by REST and MCP (pure, device seam family)
    'src/live_read_poll.cpp', # per-device live read: the shared response-store poll + the pure row reducer (REST and MCP)
    'src/dex_app_perf_model.cpp',
    'src/network_perf_model.cpp',
    'src/network_api.cpp', # ADR-0031 WS-A4: the first per-family in-process API seam pilot
    'src/discovered_devices_model.cpp',
    'src/discovered_devices_reader.cpp',
    'src/device_api.cpp', # ADR-0031 WS-A4: the fourth per-family in-process API seam
    'src/group_agent_count_preview.cpp',
    'src/inventory_ci_join.cpp',
    'src/hardware_list_model.cpp',
    'src/hardware_section_integrity.cpp', # #7159: section-integrity counter + sampled WARN (the pure model stays metrics-free)
    'src/hardware_ci_page_model.cpp', # bulk device-CI keyset page (GET /api/v1/hardware-ci + MCP twin)
    'src/device_removals_page_model.cpp', # device removals keyset page (GET /api/v1/inventory/removals + MCP twin)
    'src/device_containment_render.cpp',
    'src/device_estate_render.cpp',
    'src/software_catalog_rollup.cpp',
    'src/software_normalization_job.cpp',
    'src/software_title_dimension.cpp',
    'src/software_catalogue_model.cpp',
    'src/software_list_model.cpp',
    'src/software_hosts_model.cpp',
    'src/software_changes_model.cpp',
    'src/software_plugin_health_model.cpp',
    'src/software_read_api.cpp', # SAM-35: transport-neutral body shared by the REST routes and the MCP twins
    'src/software_collection_settings_api.cpp', # SAM-35: transport-neutral body shared by the REST routes and the MCP twins
    'src/software_lifecycle_api.cpp', # SAM-29: transport-neutral body shared by the REST routes and the MCP twins
    'src/crypto_cbom.cpp',    # /crypto CBOM export: pure CycloneDX 1.7 shaper
    'src/crypto_library_model.cpp', # /crypto slice 1: pure curated table + shared REST/MCP model
    'src/crypto_api.cpp',     # /crypto slice 1: store-backed CryptoApi seam impl
    'src/crypto_widget_catalogue.cpp', # /crypto widgets: pure catalogue + D13 windows + JSON shapers
    'src/crypto_dashboard_layout_store.cpp', # /crypto widgets: per-operator layout (born-on-PG)
    'src/revocation_source_store.cpp',   # R1 (slice 2b-1a): registered CRL sources (born-on-PG)
    'src/revocation_source_service.cpp', # R1: shared REST+MCP validation, egress check, JSON views
    'src/server_own_addresses.cpp', # this server's own addresses (CRL source check and outbound connection guard)
    'src/preflight_eval.cpp',
    'src/preflight_run_store.cpp',
    'src/preflight_runner.cpp',
    'src/file_search_job_store.cpp',
    'src/file_search_job_runner.cpp',
    'src/file_search_job_routes.cpp', # file search job REST routes (create with approval mint and spend, status, cancel)
    'src/verify_api.cpp', # ADR-0031 WS-A4: the second per-family in-process API seam
    'src/dex_api.cpp', # ADR-0031 WS-A4: the fifth per-family in-process API seam (DEX signals)
    'src/dex_perf_api.cpp', # ADR-0031 WS-A4: the sixth per-family in-process API seam (DEX app-perf-over-time)
    'src/deployments_render.cpp',
    'src/deployment_run_store.cpp',
    'src/deployment_engine.cpp',
    'src/echo_process_tree.cpp',
    'src/echo_timeline_render.cpp',
    'src/instruction_execute.cpp', # the transport-free core shared by the v1 REST and MCP instruction-definition execute twins (#2146)
    'src/instruction_execute_ports.cpp', # production store bindings for the shared core
    'src/config_write.cpp', # the transport-free core shared by the config routes (legacy + v1) and the MCP get/set_runtime_config tools
    'src/instruction_extras_render.cpp', # Instructions extras: YAML-save merge + library fragment helpers
    'src/integrations_sync_render.cpp', # SYS-5: pure webhook / offload / directory-sync panel renderers
    'src/outbound_panel_render.cpp', # outbound REST engine (PR 2.7): pure renderer of the Integrations outbound panel
    'src/developer_render.cpp', # System > Developer and API: pure renderers (SYS-4)
    'src/enrollment_directory_model.cpp', # #4031: shared row builders — directory/enrollment/OIDC-config read twins
    'src/cel_eval.cpp',
    'src/compliance_eval.cpp',
    'src/list_keyset.cpp', # pure keyset cursor/int primitives (workflow-execution list)
    'src/workflow_engine.cpp',
    'src/workflow_model.cpp',
    'src/workflow_execution_list_model.cpp', # shared REST+MCP parser/row builder for the run list
    'src/workflow_api.cpp', # ADR-0031 WS-A4: the eighth per-family in-process API seam
    'src/workflow_execute.cpp', # #2146 batch B: the shared workflow-execute sequence (REST v1 + MCP)
    'src/workflow_execute_routes.cpp', # #2146 batch B: POST /api/v1/workflows/{id}/execute
    'src/product_pack_store.cpp',
    'src/product_pack_model.cpp', # #4029: shared REST v1 + MCP builder
    'src/app_perf_daily_store.cpp',
    'src/app_perf_fleet_store.cpp',
    'src/app_perf_group_reader.cpp',
    'src/app_perf_compare.cpp',
    'src/app_perf_cohort_reader.cpp',
    'src/app_perf_ingestion.cpp',
    'src/app_perf_rollup.cpp',
    'src/dex_app_usage_owner.cpp',
    'src/dex_usage_json.cpp',
    'src/dex_app_version_failures_owner.cpp',
    'src/inventory_ingestion.cpp',
    'src/inventory_store.cpp',
    'src/inventory_model.cpp', # pure shared generic-inventory read model (REST v1, legacy and MCP reads)
    'src/software_inventory_store.cpp',
    'src/vuln_finding_store.cpp',
    'src/product_normalize.cpp',
    'src/product_registry_store.cpp',
    'src/software_collection_settings_store.cpp',
    'src/collection_settings_push.cpp', # heartbeat-driven settings push: borrows the settings, group and kill-switch stores
    'src/software_lifecycle_store.cpp',
    'src/software_normalization_pack.cpp',
    'src/software_licensing_store.cpp',
    'src/software_licensing_ingestion.cpp',
    'src/app_usage_store.cpp',           # Wave 7b PR7b.2
    'src/protection_store.cpp',          # protection daily-sync source: Postgres store
    'src/certificate_inventory_store.cpp',      # slice-2 PR 2a-2a
    'src/certificate_inventory_ingestion.cpp',  # slice-2 PR 2a-2a
    'src/app_usage_ingestion.cpp',       # Wave 7b PR7b.2
    'src/protection_ingestion.cpp',      # protection daily-sync source: trust-boundary parser
    'src/os_support_ingestion.cpp',      # os_support daily-sync source: the OS's declared date
    'src/app_usage_read_model.cpp',      # Wave 7b PR7b.2 (Rule 1 shared builder)
    'src/device_ci_ingestion.cpp',
    'src/device_inventory_store.cpp',
    'src/agent_decommission.cpp',
    'src/offline_endpoint_store.cpp',
    'src/notification_store.cpp',
    'src/webhook_store.cpp',
    'src/outbound_transport.cpp',   # #9380: outbound HTTP transport (no caller yet; the sender lands later)
    'src/outbound_tunnel.cpp', # outbound REST engine: the CONNECT exchange with a forward proxy (OpenSSL)
    'src/outbound_proxy.cpp', # outbound REST engine: the forward proxy setting (address, credential header, sign-in address rule; no caller)
    'src/outbound_tls.cpp', # outbound REST engine: TLS trust settings of a connection (OpenSSL; callers: the connection rules, the connection administration, the store, the transport)
    'src/outbound_client_identity.cpp', # outbound REST engine: our client certificate and its key file, built for one send (OpenSSL; callers: the transport, the sender, the token source, the credential test, the administration)
    'src/offload_target_store.cpp',
    'src/outbound_request_store.cpp', # outbound REST engine (PR 1.5): request store (Postgres)
    'src/outbound_request_retention.cpp', # outbound REST engine (PR 1.10): clock-guarded prune of ended requests and dedup tombstones
    'src/outbound_sender.cpp', # outbound REST engine (PR 1.6): claim, send intent, settle, recovery, send-time checks; PR 1.7: result table, worker pool
    'src/outbound_send_pacer.cpp', # outbound REST engine (PR 1.7): in-memory spacing of sends per connection
    'src/outbound_quota_groups.cpp', # outbound REST engine (PR 2.1): quota group holds and budgets learned from declared response headers (in memory; caller: the sender)
    'src/outbound_audit_reconciler.cpp', # outbound REST engine (PR 1.7): writes the outcome audit rows that are still owed
    'src/outbound_replay_preview.cpp', # outbound REST engine (PR 2.4): the next send of a request, rendered without a credential or a send (pure; callers: the resolution service)
    'src/outbound_resolution_service.cpp', # outbound REST engine (PR 1.9): operator cancel and resolve (service over the request store)
    'src/outbound_enqueue_service.cpp', # outbound REST engine (PR 1.5): enqueue service (no production caller until PR 1.8)
    'src/outbound_pack_store.cpp', # outbound REST engine: record of every shipped pack version (Postgres; callers: server.cpp at boot and in the closures behind the pack routes and MCP tools, the health routes)
    'src/outbound_pack_admin.cpp', # outbound REST engine: what the pack store shows, the list and the one version as JSON for REST and MCP (logs a damaged version; callers: outbound_pack_routes.cpp, mcp_tools_outbound_packs.cpp)
    'src/outbound_connection_store.cpp', # outbound REST engine (PR 1.3): connection store (Postgres, SecretCodec)
    'src/outbound_credential_trial.cpp', # outbound REST engine: the test of a staged OAuth credential (one token call, limits; caller: the connection routes)
    'src/outbound_token.cpp', # outbound REST engine (PR 3.1): OAuth2 client credentials token source (fetch, cache, single flight; caller: the sender)
    'src/directory_sync.cpp',
    'src/patch_manager.cpp',
    'src/deployment_store.cpp',
    'src/discovery_store.cpp',
    'src/inventory_eval.cpp',
    'src/device_token_store.cpp',
    'src/software_deployment_store.cpp',
    'src/license_store.cpp',
    # css_bundle.cpp removed in favour of build-time chunked embed (Gate 4
    # cpp-B1: kYuzuCss exceeds MSVC's 16,380-byte raw-string-literal limit).
    # Source CSS lives at server/core/static/yuzu.css; embed_js.py emits
    # yuzu_css_bundle.cpp with the chunked literal pattern.
    'src/static_js_bundle.cpp',
    'src/charts_js_bundle.cpp',
    'src/visualization_engine.cpp',
    'src/response_templates_engine.cpp',
    'src/icons_svg.cpp',
    'src/migration_runner.cpp',
    # Postgres substrate (ADR-0006/0008, #1320 PR 1): RAII owners + shared
    # pool + migration runner under src/pg/. Header pg_raii.hpp is
    # header-only; canary_main.cpp is the separate yuzu_pg_canary exe below.
    'src/pg/pg_pool.cpp',
    'src/pg/pg_migration_runner.cpp',
    'src/pg/pg_retention_guard.cpp',
    'src/pg/pg_collation_check.cpp', # collation version check, at start and then repeated; logs and exports a gauge, never stops the server
    'src/pg/multi_host_dsn.cpp', # HA WS-8: multi-host DSN must use target_session_attrs=read-write
    # SecretCodec (ADR-0010, #1320 PR 4): app-side envelope encryption for
    # secret columns. Depends on the yuzu_key_provider leaf target above.
    'src/pg/secret_codec.cpp',
    'src/rate_limiter.cpp',
    'src/ota_transfer_watchdog.cpp',
    'src/principal_quota.cpp',
    'src/cert_reloader.cpp',
    'src/grpc_tls_credentials.cpp',
    'src/x509_ca.cpp',
    # key_provider.cpp lives in the yuzu_key_provider leaf target above
    # (ADR-0010 arch-S3); the dep below carries it.
    'src/ca_store.cpp',
    'src/crl_publisher.cpp',
    'src/default_certs.cpp',
    'src/ca_panel_render.cpp',
    'src/plugin_page_model.cpp',
    'src/kek_panel_render.cpp',
    'src/security_headers.cpp',
  )],
  include_directories: yuzu_server_core_incs,
  cpp_args: yuzu_server_core_cpp_args,
  dependencies: yuzu_server_core_deps,
)

# Upper half of the server core (see the split comment above). Depends on
# yuzu_server_core_lib; the reverse is forbidden.
yuzu_server_routes_lib = static_library(
  'yuzu_server_routes',
  files(
    'src/server.cpp',
    'src/dashboard_ui.cpp',
    'src/groups_ui.cpp', # Groups and enrolment page: the page template
    'src/groups_routes.cpp', # Groups and enrolment page: /groups + static glue
    'src/integrations_routes.cpp',
    'src/integrations_ui.cpp',
    'src/access_ui.cpp', # Access pages: the Users page template
    'src/access_routes.cpp', # Access pages: /access/users + its two fragments + static glue
    'src/access_tokens_ui.cpp', # Tokens and principals page: template
    'src/access_tokens_routes.cpp', # Tokens and principals page: /access/tokens + fragments + glue
    'src/access_audit_ui.cpp', # Audit and reviews page: template
    'src/access_audit_routes.cpp', # Audit and reviews page: /access/audit + fragments + glue
    'src/access_reviews_routes.cpp', # Audit and reviews page: Access reviews fragments
    'src/settings_ui.cpp',
    'src/settings_security_ui.cpp',  # Security and sign-in page (System group)
    'src/settings_routes.cpp',
    'src/settings_general_routes.cpp', # System "General and appearance": page + 2 UI fragments
    'src/settings_general_ui.cpp',
    'src/response_routes.cpp',
    'src/tag_routes.cpp',
    'src/instruction_routes.cpp',
    'src/execution_routes.cpp',
    'src/health_routes.cpp',
    'src/home_panels_routes.cpp',
    'src/schedule_routes.cpp',
    'src/help_ui.cpp',
    'src/swagger_page_ui.cpp',
    'src/home_routes.cpp', # Dashboard: GET /fragments/dashboard/summary over injected seams
    'src/instruction_ui.cpp',
    'src/echo_page_ui.cpp',
    'src/echo_timeline_page_ui.cpp', # hidden Echo timeline page shell (flag-gated route)
    'src/result_sets_ui.cpp',
    'src/approvals_ui.cpp',
    'src/executions_ui.cpp',
    'src/workflows_ui.cpp',
    'src/plugin_config_routes.cpp',
    'src/file_retrieval_routes.cpp',
    'src/scim_routes.cpp',
    'src/result_set_routes.cpp',
    'src/custom_properties_routes.cpp',
    'src/device_data_routes.cpp',
    'src/mcp_server.cpp',
    'src/mcp_tools_discovery.cpp',
    'src/rest_api_v1.cpp',
    'src/compliance_routes.cpp',
    'src/policy_admin_routes.cpp', # ADR-0031 WS-A4 Task B: policy/fragment mutator routes (no public twin — outside the seam)
    'src/guardian_routes.cpp',
    'src/dex_routes.cpp',
    'src/dex_app_perf_ui.cpp',
    'src/dex_apps_ui.cpp',
    'src/dex_perf_ui.cpp',
    'src/network_routes.cpp',
    'src/network_ui.cpp',
    'src/device_routes.cpp',
    'src/device_lens_routes.cpp', # ADR-0031 WS-A4 wave 2: DEX/Guardian device lenses (no public twin — outside the seam)
    'src/device_ui.cpp',
    'src/inventory_routes.cpp',
    'src/software_curation_routes.cpp',
    'src/software_curation_api.cpp', # SAM-29: shared body of the curation routes and the MCP twins; routes lib because it calls the curation_keys codecs defined in software_curation_routes.cpp
    'src/software_collection_settings_routes.cpp',
    'src/software_lifecycle_routes.cpp',
    'src/software_read_routes.cpp',
    'src/software_export_routes.cpp',
    'src/software_export_xlsx.cpp', # SAM-36b: the only TU that includes libxlsxwriter
    'src/inventory_ui.cpp',
    'src/device_containment_routes.cpp',
    'src/device_estate_routes.cpp',
    'src/hardware_routes.cpp',
    'src/hardware_ui.cpp',
    'src/hardware_actions_model.cpp',
    'src/hardware_actions_ui.cpp',
    'src/sle_routes.cpp',
    'src/crypto_routes.cpp',  # /crypto slice 1: page + fragments + REST v1 route owner
    'src/crypto_ui.cpp',      # /crypto slice 1: pure HTML renderers
    'src/revocation_source_routes.cpp',  # R1: /api/v1/crypto/revocation-sources REST twins
    'src/outbound_connection_routes.cpp', # outbound REST engine (PR 1.4): /api/v1/outbound/connections
    'src/outbound_pack_routes.cpp', # outbound REST engine: /api/v1/outbound/packs, the stored pack versions
    'src/outbound_request_routes.cpp', # outbound REST engine (PR 1.8): /api/v1/outbound/requests
    'src/outbound_request_visibility.cpp', # outbound request reads: the one read-scope resolver
    'src/outbound_resolution_routes.cpp', # outbound REST engine (PR 1.9): /api/v1/outbound/requests/{id}/cancel and /resolve
    'src/preflight_routes.cpp',
    'src/preflight_ui.cpp',
    'src/verify_routes.cpp',
    'src/verify_ui.cpp',
    'src/deployment_routes.cpp',
    'src/deployment_ui.cpp',
    'src/echo_tree_routes.cpp',
    'src/dashboard_routes.cpp',
    'src/workflow_routes.cpp',
    'src/notification_routes.cpp',
    'src/command_routes.cpp',
    'src/page_routes.cpp',
    'src/dashboard_api_routes.cpp',
    'src/nvd_routes.cpp',
    'src/approval_routes.cpp',
    'src/config_routes.cpp', # #2542 PR-12: the 2-route Runtime Configuration API (7.3), extracted onto the HttpRouteSink seam
    'src/diagnostics_routes.cpp', # #2542 PR-12: the 5-route Chargen + Procfetch diagnostic API, extracted onto the HttpRouteSink seam
    'src/legacy_events_routes.cpp', # #2542 PR-12: the legacy GET /events SSE stream, extracted onto the HttpRouteSink seam
    'src/instruction_fragment_routes.cpp', # #2542 PR-12: the 2-route Instructions HTMX fragment pair, extracted onto the HttpRouteSink seam
    'src/approvals_fragment_routes.cpp', # #2542 PR-12: the Approvals HTMX fragment, extracted onto the HttpRouteSink seam
    'src/mcp_disabled_routes.cpp', # #2542 PR-12: the 3-route MCP-disabled stub triple, extracted onto the HttpRouteSink seam
    'src/webhook_routes.cpp',
    'src/offload_routes.cpp',
    'src/integrations_sync_routes.cpp', # SYS-5: the six Integrations read fragments + controller JS route
    'src/outbound_panel_routes.cpp', # outbound REST engine (PR 2.7): the Integrations outbound panel fragment + controller JS route
    'src/discovery_routes.cpp',
    'src/discover_routes.cpp', # A2 discovery surface: /api/v1/discover/* (Issue 17.1)
    'src/settings_data_ui.cpp', # System > Data and retention page template (SYS-4)
    'src/developer_routes.cpp', # System > Developer and API: page + fragments (SYS-4)
    'src/developer_ui.cpp', # System > Developer and API page template (SYS-4)
    'src/enrollment_directory_routes.cpp', # #4031: REST v1 read twins — /api/v1/{directory,enrollment,settings/oidc}
    'src/viz_routes.cpp',
    'src/viz_page_ui.cpp',
    'src/viz_host_page_ui.cpp',
    'src/compliance_ui.cpp',
    'src/guardian_ui.cpp',
    'src/guardian_page_ui.cpp',
    'src/data_inventory_routes.cpp',
    'src/app_usage_routes.cpp',          # Wave 7b PR7b.2
    'src/ca_routes.cpp',
    'src/kek_routes.cpp',
    'src/settings_plugins_routes.cpp',
    'src/settings_plugins_ui.cpp',
    'src/pki_routes.cpp',
    'src/settings_pki_ui.cpp',
    'src/execution_mutation.cpp', # cancel/rerun REST v1 + MCP twins: one admit-audit-effect sequence
    'src/mcp_instruction_execute.cpp', # MCP twin of POST /api/instructions/{id}/execute: bounds + JSON-RPC rendering over instruction_execute
    'src/mcp_file_search_job.cpp', # MCP twins of the four file search job routes: gate order + audit rows over the routes' ports
    'src/mcp_instruction_authoring.cpp', # MCP twins of the instruction-definition / instruction-set authoring routes (#2146 batch C): store sequences + JSON-RPC rendering
    'src/command_v1_routes.cpp', # POST /api/v1/commands: the REST v1 twin of /api/command + MCP execute_instruction (#2146)
    'src/instruction_execute_routes.cpp', # POST /api/v1/instructions/{id}/execute
    'src/instruction_authoring_routes.cpp', # v1 definition + instruction-set authoring twins (#2146 batch C)
  ),
  include_directories: yuzu_server_core_incs,
  cpp_args: yuzu_server_core_cpp_args,
  dependencies: yuzu_server_core_deps,
)

yuzu_server_core_dep = declare_dependency(
  link_with: [yuzu_server_routes_lib, yuzu_server_core_lib],
  include_directories: [include_directories('include'), include_directories('../../common/include')],
  # CPPHTTPLIB_OPENSSL_SUPPORT gates real data members on httplib::ClientImpl/
  # SSLClient (header-only, inline definitions) — every consumer TU must define
  # it identically to yuzu_server_core_cpp_args (shared by both server-core
  # libs), or the linker folds mismatched-layout definitions of the same class
  # into one symbol (ODR violation). main.cpp transitively includes
  # <httplib.h> via scim_routes.hpp without this propagated, which corrupted
  # httplib::Client objects on first use (SIGSEGV in
  # NvdClient::fetch_paginated's first request).
  # CPPHTTPLIB_LISTEN_BACKLOG doesn't affect class layout (no ODR hazard), but
  # is propagated for the same reason: without it, a consumer TU falls back to
  # httplib's default listen() backlog of 5 instead of the intended 128.
  compile_args: https_cpp_args + ['-DCPPHTTPLIB_LISTEN_BACKLOG=128'],
  dependencies: yuzu_server_core_deps,
)

yuzu_server_exe = executable(
  'yuzu-server',
  files('src/main.cpp'),
  dependencies: [yuzu_server_core_dep, cli11_dep] + auth_crypto_deps,
  install: true,
)

# Postgres link canary (#1317 F0, ADR-0008): proves libpq builds at the pinned
# vcpkg baseline and links on MSVC with no LNK-class errors (the #375 lesson).
# Linkage is static on Linux/macOS, dynamic DLL on Windows (see the libpq_dep
# comment in the root meson.build and the ADR-0008 Correction). The F1
# substrate (#1320 PR 1) folded its body onto the pg_raii owners, but the
# TARGET stays: the CI link-provenance assertions on all four Tier-1 legs
# (ldd/otool/dumpbin in ci.yml) inspect this binary path. Do not remove or
# rename without updating those workflow steps.
pg_canary_exe = executable(
  'yuzu_pg_canary',
  files('src/pg/canary_main.cpp'),
  dependencies: [libpq_dep],
  include_directories: include_directories('../../common/include'), # pg_raii.hpp -> log_token.hpp
  install: false,
)

# Drogon build canary (WS-B1 / ADR-0031 Gate G10). Proves Drogon links into the
# existing Meson/vcpkg matrix — Windows MSVC static leg included — WITHOUT
# disturbing the #375 grpc/protobuf/abseil static-linkage config. Sibling of
# yuzu_pg_canary above; server-only (this whole subdir is build_server-gated).
#
# Wiring rationale — mirror the sqlite3/libxml2 DYNAMIC-DLL pattern, NOT the
# grpc/protobuf hand-wired static find_library() branch. Drogon and its
# transitive deps (trantor, jsoncpp, brotli) are NOT in
# triplets/x64-windows.cmake's static-linkage override list (scoped to
# abseil/grpc/protobuf/upb/re2/c-ares/utf8-range only), so on Windows they
# resolve as ordinary dynamic DLLs + import libs — the same shape as
# sqlite3/libxml2 (which use method:'cmake' on Windows) and libpq
# (hand-wired find_library on Windows — same dynamic-DLL shape, see the libpq
# block in the root meson.build), none of which hits LNK2038. So one uniform cmake dependency() call across every
# platform, with a pkg-config fallback, is correct here. Do NOT hand-wire this
# into the Windows find_library() branch: that machinery exists solely for the
# forced-static #375 stack.
#
# Trantor (Drogon's I/O layer) pulls c-ares and OpenSSL. c-ares IS in the #375
# static-override list (already forced static for grpc), and OpenSSL is our own
# — Drogon's TLS therefore rides our existing OpenSSL with no feature flag.
# Default features only (no orm/postgres/sqlite3/...): ADR-0031 Decision 5.
drogon_dep = dependency('Drogon', method: 'cmake', modules: ['Drogon::Drogon'],
  required: false, include_type: 'system')
if not drogon_dep.found()
  drogon_dep = dependency('drogon', required: true, include_type: 'system')
endif

# meson's cmake dep translator does NOT evaluate CMake generator expressions,
# so trantor's transitive link deps — declared as
# `$<LINK_ONLY:OpenSSL::SSL>;$<LINK_ONLY:OpenSSL::Crypto>;$<LINK_ONLY:c-ares::cares>`
# in TrantorTargets.cmake — are silently dropped from Drogon::Drogon's closure.
# On static-link platforms (Linux .a / macOS .a) the final link then fails with
# undefined OpenSSL EVP_* and c-ares ares_* symbols. Append them explicitly,
# exactly as libpq_dep appends OpenSSL for the same reason (see the libpq
# comment in the root meson.build). openssl_dep is already in scope (declared at
# the top of this file on every platform). c-ares is best-effort via pkg-config
# (`libcares`): needed at final link on static Linux/macOS; on Windows drogon/
# trantor are dynamic DLLs that resolve their own deps at load, so a missing
# libcares.pc there is harmless. Brotli/zlib/uuid are LINK_ONLY-dropped in the
# same way, and — proven by `nm` on the minimal canary — ARE load-bearing even
# for this link: the bare drogon::app() path drags in trantor's EventLoop/DNS/
# TLS plus drogon's Utilities.cc (getUuid / gzip / brotli), so a static-link
# platform genuinely needs the lot. The presentation binary (WS-B2) will append
# whatever else its used surface pulls.
# The dropped transitive set is trantor's (OpenSSL, c-ares) PLUS drogon's own
# (`$<LINK_ONLY:ZLIB::ZLIB>`, `$<LINK_ONLY:Brotli_lib>`, `$<LINK_ONLY:UUID_lib>`
# in DrogonTargets.cmake) — libdrogon.a's Utilities.cc (getUuid / gzip / brotli)
# references all of them, so even the minimal drogon::app() link needs the lot
# on a static-link platform. All resolve via pkg-config in the vcpkg tree on
# Linux; each is best-effort (required:false) so the dynamic-DLL Windows leg and
# macOS (where libuuid is a system framework, not a vcpkg port) don't fail
# configure on a missing .pc.
#
# openssl_dep guard (cross-platform FINDING 2): on Windows the required:false
# cmake + find_library both-fail path (top of this file) leaves openssl_dep a
# disabler(). A disabler propagated into a declare_dependency() dependency list
# SILENTLY disables the executable() that consumes it — the canary would then
# never build and CI would go green having proven nothing. Guard the append with
# the same is_disabler()/found() check https_deps uses above; on Windows a
# dynamic drogon DLL resolves its own OpenSSL at load, so omitting it is correct.
_drogon_transitive = []
if not is_disabler(openssl_dep) and openssl_dep.found()
  _drogon_transitive += openssl_dep
endif
foreach _pc : ['libcares', 'zlib', 'uuid', 'libbrotlienc', 'libbrotlidec']
  _d = dependency(_pc, method: 'pkg-config', required: false, include_type: 'system')
  if _d.found()
    _drogon_transitive += _d
  endif
endforeach
drogon_dep = declare_dependency(dependencies: [drogon_dep] + _drogon_transitive)

yuzu_drogon_canary_exe = executable(
  'yuzu_drogon_canary',
  files('src/drogon_canary_main.cpp'),
  dependencies: [drogon_dep],
  install: false,
)

# Actually RUN the canary in CI (cross-platform FINDING 1a / unhappy-path): a
# link alone does not prove the process loads. The main() returns 0 after
# forcing an out-of-line libdrogon symbol, so running it surfaces a load-time
# failure (a missing/unresolvable Drogon or transitive DLL on the Windows
# dynamic leg — precisely the #375-class regression this canary exists to
# catch) that a pure link step would miss. Suite 'server-checks' because this is
# a build/link/load structural assertion, not a functional server test — the
# same suite as the sibling structural checks in tests/meson.build (the pg
# shard-partition invariant, the mcp-bridge alloc-budget probe). The Windows leg
# no longer builds the server (ADR-0035). CI executes it in ci.yml's Linux
# non-pg half (selected by suite exclusion, and named in that step's
# `meson test --list` preflight) and on the unfiltered nightly legs.
# Gated on build_tests for consistency with every other registered test
# (tests/meson.build is only walked under build_tests); the executable itself
# still builds whenever build_server is set (its Linux link-check value, like
# the sibling yuzu_pg_canary).
if build_tests
  test(
    'drogon build canary',
    yuzu_drogon_canary_exe,
    suite: ['server', 'server-checks'],
    timeout: 30,
  )
endif
