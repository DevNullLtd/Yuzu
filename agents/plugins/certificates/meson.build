# Certificates plugin: the `discover`, `login_keychain`, `scan`, `walk`, `protocols` and `delete` actions (ADR-3010). Multi-TU shape
# follows agents/plugins/files/meson.build: one plugin TU and one shell per OS, each #if-gated inside (empty
# elsewhere), so every one is listed unconditionally. The extractor (cert_*.hpp, sealed_token.hpp) and the
# shared walker are headers in agents/shared.
cert_deps = [yuzu_sdk_dep, yuzu_agent_core_dep, spdlog_dep]
# nlohmann json: the JWK reader (agents/shared/cert_jwk.hpp) and the container store metadata reader (certificates_container_layers.hpp)
cert_deps += nlohmann_dep
# libcrypto on every OS: the extractor's decode (agents/shared/cert_x509.hpp) and the cursor key's random draw.
# On Windows it was already linked transitively through agent core; this brings the include path and the link.
# 3.0 at least: the keystore reader runs a private library context and the 3.x decoder calls.
cert_deps += dependency('openssl', version: '>=3.0', required: true, include_type: 'system')
# the cert9 reader opens a SQLite image in memory (sqlite3_deserialize): no path, no journal beside a profile
cert_deps += sqlite3_dep
if host_machine.system() == 'windows'
  # shell32: SHGetKnownFolderPath (the scan roots and the program data folder, certificates_file_leg_win.cpp); ole32: CoTaskMemFree for its result.
  # meson links no default Windows library list, so each is named, as components and autoruns do.
  cert_deps += [cxx.find_library('crypt32'), cxx.find_library('shell32'), cxx.find_library('ole32')]
endif

# protocols: the OS shells of the protocol report, each #if-gated inside for its own target (empty
# elsewhere) so every one is listed unconditionally; protocols_reader.cpp (every OS) holds the bounded
# content read every shell binds. libxml2 (the one global declaration) parses IIS and WLAN profile XML.
cert_deps += libxml2_dep

if host_machine.system() == 'darwin'
  # CoreFoundation: the walker's refused-mount judgement folds names by the macOS NFC-plus-case-fold rule
  # (agents/shared/macos_name_fold.hpp, through fs_walk_posix.hpp).
  cert_deps += dependency('appleframeworks', modules: ['CoreFoundation'], include_type: 'system')
endif
protocols_sources = files('src/protocols_linux.cpp', 'src/protocols_macos.cpp', 'src/protocols_reader.cpp', 'src/protocols_win.cpp')

certificates_plugin_lib = shared_library(
  'certificates',
  files(
    'src/certificates_plugin.cpp',
    'src/certificates_discover_win.cpp',
    'src/certificates_discover_linux.cpp',
    'src/certificates_discover_macos.cpp',
    'src/certificates_scan_win.cpp',
    'src/certificates_file_leg_win.cpp',
    'src/certificates_scan_linux.cpp',
    'src/certificates_scan_macos.cpp',
    'src/certificates_walk_linux.cpp',
    'src/certificates_walk_macos.cpp',
    'src/certificates_walk_win.cpp',
  ),
  protocols_sources,
  # certificates_plugin.cpp exceeds the COFF section limit of a debug MSVC build.
  cpp_args: cxx.get_id() == 'msvc' ? ['/bigobj'] : [],
  name_prefix: '',
  include_directories: [
    include_directories('../../shared'),  # macos_console_user.hpp, cert_*.hpp, fs_walk*.hpp
    include_directories('src'),           # certificates_discover.hpp and its headers, by quotes and angle brackets
    include_directories('../../core/src'),  # device_load_read.hpp: agent core's device load reading
  ],
  dependencies: cert_deps,
  install: true,
  install_dir: get_option('libdir') / 'yuzu' / 'plugins',
)
# deploy_dlls (root meson.build) waits for every library in this list (#8926).
yuzu_plugin_libs += certificates_plugin_lib
