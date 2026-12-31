processes_deps = [yuzu_sdk_dep, yuzu_agent_core_dep]

if host_machine.system() == 'darwin'
  # CoreFoundation: the image open's refused-mount judgement folds names by the macOS NFC-plus-case-fold rule
  # (agents/shared/macos_name_fold.hpp, through fs_walk_posix.hpp).
  processes_deps += dependency('appleframeworks', modules: ['CoreFoundation'], include_type: 'system')
endif

# Captured (not just built) so tests/meson.build can order it ahead of
# agent_test_exe via link_depends -- test_wave3_pr31_macos_actions.cpp loads
# this plugin by path (same shape as users_plugin_lib).
processes_plugin_lib = shared_library(
  'processes',
  # The three inspect shells are each empty off their own OS, so they are listed unconditionally.
  files(
    'src/processes_plugin.cpp',
    'src/processes_inspect_linux.cpp',
    'src/processes_inspect_macos.cpp',
    'src/processes_inspect_windows.cpp',
  ),
  name_prefix: '',
  include_directories: include_directories('../../shared'),  # win_str.hpp (#1681, _WIN32-gated)
  dependencies: processes_deps,
  install: true,
  install_dir: get_option('libdir') / 'yuzu' / 'plugins',
)
# deploy_dlls (root meson.build) waits for every library in this list (#8926).
yuzu_plugin_libs += processes_plugin_lib
