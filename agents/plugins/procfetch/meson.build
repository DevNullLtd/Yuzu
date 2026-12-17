procfetch_deps = [yuzu_sdk_dep, yuzu_agent_core_dep]

# Windows: bcrypt.lib linked via #pragma comment(lib) in source
if host_machine.system() != 'windows'
  openssl_dep = dependency('openssl', required: true, include_type: 'system')
  procfetch_deps += openssl_dep
endif

if host_machine.system() == 'darwin'
  # CoreFoundation: the walker's refused-mount judgement folds names by the macOS NFC-plus-case-fold rule
  # (agents/shared/macos_name_fold.hpp, through fs_walk_posix.hpp).
  procfetch_deps += dependency('appleframeworks', modules: ['CoreFoundation'], include_type: 'system')
endif

# Captured so tests/meson.build can order it ahead of agent_test_exe via link_depends.
procfetch_plugin_lib = shared_library(
  'procfetch',
  files('src/procfetch_plugin.cpp'),
  name_prefix: '',
  include_directories: include_directories('../../shared'),  # win_str.hpp (#1681)
  dependencies: procfetch_deps,
  install: true,
  install_dir: get_option('libdir') / 'yuzu' / 'plugins',
)
# deploy_dlls (root meson.build) waits for every library in this list (#8926).
yuzu_plugin_libs += procfetch_plugin_lib
