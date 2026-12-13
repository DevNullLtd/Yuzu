vuln_scan_deps = [yuzu_sdk_dep, yuzu_agent_core_dep]
if host_machine.system() == 'windows'
  # The per-user read uses win_profiles.hpp / win_reg_handle.hpp (Reg*W, as installed_apps does)
  # and logs through spdlog.
  vuln_scan_deps += [cxx.find_library('advapi32'), spdlog_dep]
endif

vuln_scan_plugin_lib = shared_library(
  'vuln_scan',
  files('src/vuln_scan_plugin.cpp'),
  name_prefix: '',
  include_directories: include_directories('../../shared'),  # win_str.hpp (#1681), win_profiles.hpp
  dependencies: vuln_scan_deps,
  install: true,
  install_dir: get_option('libdir') / 'yuzu' / 'plugins',
)
# deploy_dlls (root meson.build) waits for every library in this list (#8926).
yuzu_plugin_libs += vuln_scan_plugin_lib
