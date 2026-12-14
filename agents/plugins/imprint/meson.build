# imprint -- a retained file identity index on every device (ADR-3019). The plugin ships its owner-only
# store, the byte budget with eviction and trim, the maintenance worker, the local switch (imprint.configure)
# and the baseline: the first complete index of the device's local volumes, walked and hashed under the
# governor. The operating system's side of the baseline is src/imprint_fs_posix.cpp and
# src/imprint_fs_win.cpp, each empty on the other family.

imprint_deps = [yuzu_sdk_dep, yuzu_agent_core_dep, nlohmann_dep, spdlog_dep, sqlite3_dep]

imprint_sources = files(
  'src/imprint_plugin.cpp',
  'src/imprint_db.cpp',
  'src/imprint_baseline.cpp',
  'src/imprint_fs_posix.cpp',
  'src/imprint_fs_win.cpp',
  'src/imprint_maintenance.cpp',
)

if host_machine.system() == 'windows'
  imprint_deps += cxx.find_library('advapi32')  # imprint_db.cpp: the owner-only DACL pass
endif
if host_machine.system() == 'darwin'
  # CoreFoundation: the exclusion list folds names by the macOS NFC-plus-case-fold rule
  imprint_deps += dependency('appleframeworks', modules: ['CoreFoundation'], include_type: 'system')
endif

# Assigned (not anonymous) so tests/meson.build's link_depends can name this build output.
imprint_plugin_lib = shared_library(
  'imprint',
  imprint_sources,
  name_prefix: '',
  # ../../shared: sqlite_quarantine.hpp, win_owner_only_db_dacl.hpp, the walker legs; ../../core/src:
  # device_load_read.hpp, agent core's device load reading
  include_directories: [include_directories('../../shared'), include_directories('../../core/src')],
  dependencies: imprint_deps,
  install: true,
  install_dir: get_option('libdir') / 'yuzu' / 'plugins',
)
# deploy_dlls (root meson.build) waits for every library in this list (#8926).
yuzu_plugin_libs += imprint_plugin_lib
