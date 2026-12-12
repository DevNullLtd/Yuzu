# san_inventory — Fibre Channel adapter and iSCSI session inventory. Both actions
# answer planned on every OS: one portable TU, no OS call.

# Assigned (not anonymous) so tests/meson.build's link_depends can name this
# build output, matching disk_actions_plugin_lib.
san_inventory_plugin_lib = shared_library(
  'san_inventory',
  files('src/san_inventory_plugin.cpp'),
  name_prefix: '',
  include_directories: include_directories('../../shared'),
  dependencies: [yuzu_sdk_dep, yuzu_agent_core_dep],
  install: true,
  install_dir: get_option('libdir') / 'yuzu' / 'plugins',
)
# deploy_dlls (root meson.build) waits for every library in this list (#8926).
yuzu_plugin_libs += san_inventory_plugin_lib
