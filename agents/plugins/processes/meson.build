processes_deps = [yuzu_sdk_dep, yuzu_agent_core_dep, spdlog_dep, nlohmann_dep, sqlite3_dep]
connection_sources = files('src/connection_evidence.cpp', 'src/connection_evidence.hpp',
                           '../echo/src/echo_network_collector.cpp')
if host_machine.system() == 'windows'
  processes_deps += [cxx.find_library('iphlpapi'), cxx.find_library('ws2_32'), cxx.find_library('advapi32')]
elif host_machine.system() == 'darwin'
  connection_sources += files('../echo/src/echo_netqual_nstat.cpp')
  # CoreFoundation: the image open's refused-mount judgement folds names by the macOS NFC-plus-case-fold rule
  # (agents/shared/macos_name_fold.hpp, through fs_walk_posix.hpp).
  processes_deps += dependency('appleframeworks', modules: ['CoreFoundation'], include_type: 'system')
endif

# Captured (not just built) so tests/meson.build can order it ahead of
# agent_test_exe via link_depends -- test_wave3_pr31_macos_actions.cpp loads
# this plugin by path (same shape as users_plugin_lib).
processes_plugin_lib = shared_library(
  'processes',
  files('src/processes_plugin.cpp') + connection_sources,
  name_prefix: '',
  include_directories: include_directories('../../shared', '../../core/src', '../../../common/include'),  # win_str.hpp (#1681, _WIN32-gated)
  dependencies: processes_deps,
  install: true,
  install_dir: get_option('libdir') / 'yuzu' / 'plugins',
)
# deploy_dlls (root meson.build) waits for every library in this list (#8926).
yuzu_plugin_libs += processes_plugin_lib
