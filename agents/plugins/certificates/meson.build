# Platform-specific crypto dependencies for certificate store access
cert_deps = [yuzu_sdk_dep, yuzu_agent_core_dep, spdlog_dep]
if host_machine.system() == 'windows'
  cert_deps += cxx.find_library('crypt32')
else
  # Linux/macOS: in-process libcrypto X509 parse (certificates_x509.hpp,
  # WP-B) replaces the `openssl x509` subprocess entirely on Linux and backs
  # the macOS SecItem DER decode below -- same shape as
  # agents/plugins/procfetch/meson.build's non-Windows openssl dependency.
  cert_deps += dependency('openssl', required: true, include_type: 'system')
endif

# protocols: the OS shells of the protocol report, each #if-gated inside for its own target (empty
# elsewhere) so every one is listed unconditionally; protocols_linux.cpp also holds the file and directory
# binding every OS shares. libxml2 (the one global declaration) parses IIS, WLAN profile and plist XML.
cert_deps += libxml2_dep
protocols_sources = files('src/protocols_linux.cpp', 'src/protocols_macos.cpp', 'src/protocols_win.cpp')

certificates_plugin_lib = shared_library(
  'certificates',
  files('src/certificates_plugin.cpp'),
  protocols_sources,
  name_prefix: '',
  include_directories: include_directories('../../shared'),  # macos_console_user.hpp
  dependencies: cert_deps,
  install: true,
  install_dir: get_option('libdir') / 'yuzu' / 'plugins',
)
# deploy_dlls (root meson.build) waits for every library in this list (#8926).
yuzu_plugin_libs += certificates_plugin_lib
