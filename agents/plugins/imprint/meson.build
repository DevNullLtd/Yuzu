# imprint -- a retained file identity index on every device (ADR-3019). This build ships the
# plugin, its owner-only store, the byte budget with eviction and trim, the maintenance worker
# and the local switch (imprint.configure); it reads no file outside its own data directory.

imprint_deps = [yuzu_sdk_dep, yuzu_agent_core_dep, nlohmann_dep, spdlog_dep, sqlite3_dep]

# Assigned (not anonymous) so tests/meson.build's link_depends can name this build output.
imprint_plugin_lib = shared_library(
  'imprint',
  files('src/imprint_plugin.cpp'),
  name_prefix: '',
  # ../../shared: sqlite_quarantine.hpp, win_owner_only_db_dacl.hpp
  include_directories: include_directories('../../shared'),
  dependencies: imprint_deps,
  install: true,
  install_dir: get_option('libdir') / 'yuzu' / 'plugins',
)
# deploy_dlls (root meson.build) waits for every library in this list (#8926).
yuzu_plugin_libs += imprint_plugin_lib
