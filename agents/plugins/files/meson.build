# TWO libraries are built here: files (below) and filesystem (at the end of this file).
# files -- on-demand, resumable search of the local disks by leaf name (Linux, macOS and Windows legs).
# Multi-TU shape follows agents/plugins/pkg_inventory/meson.build: one portable plugin TU, one OS-neutral
# shell, the POSIX shell and the Windows shell and one extents shell per POSIX OS, each #if-gated internally
# for its own target (empty elsewhere), so every one is listed unconditionally.
#
# THE WALKER IS SHARED. The search drives the same no-follow filesystem leg the component inventory plugin
# walks: walk_ordered, PosixFs and make_search_leg are header-only code in agents/shared (fs_walk*.hpp), so
# there is no second walker and no source or include is borrowed from another plugin.
files_deps = [yuzu_sdk_dep, yuzu_agent_core_dep, spdlog_dep]

if host_machine.system() == 'darwin'
  # CoreFoundation: CFStringNormalize and CFStringFold for the macOS name rule (NFC plus case folding).
  files_deps += dependency('appleframeworks', modules: ['CoreFoundation'], include_type: 'system')
elif host_machine.system() == 'windows'
  # advapi32: the ProfileList registry read of the profile roots. bcrypt (the cursor key's random draw) is
  # linked by #pragma comment(lib) in file_search_win.cpp, the content_dist precedent.
  files_deps += cxx.find_library('advapi32')
elif host_machine.system() == 'linux'
  # dladdr and dlopen pin the module at init: in libc on modern glibc, but explicitly linking libdl (when
  # present) keeps this working on older glibc without one (the same shape as tools/capmatrix-gen).
  files_deps += cxx.find_library('dl', required: false)
endif

# Assigned (not anonymous) so tests/meson.build's link_depends can name this build output.
files_plugin_lib = shared_library(
  'files',
  files(
    'src/file_search_plugin.cpp',
    'src/file_search_shell.cpp',
    'src/file_search_win.cpp',
    'src/file_search_posix.cpp',
    'src/file_search_extents_linux.cpp',
    'src/file_search_extents_macos.cpp',
  ),
  name_prefix: '',
  include_directories: [
    include_directories('../../shared'),
    include_directories('src'),  # file_search_*.hpp, which include one another by angle brackets
    include_directories('../../core/src'),  # device_load_read.hpp: agent core's device load reading
  ],
  dependencies: files_deps,
  install: true,
  install_dir: get_option('libdir') / 'yuzu' / 'plugins',
)
# deploy_dlls (root meson.build) waits for every library in this list (#8926).
yuzu_plugin_libs += files_plugin_lib

fs_extra_deps = []
if host_machine.system() == 'windows'
  version_lib = cxx.find_library('version')
  fs_extra_deps = [version_lib]
endif

# Named so tests/meson.build can list it in link_depends (the LocalDispatcher tests load the
# built library by path); same shape as network_config_plugin_lib.
filesystem_plugin_lib = shared_library(
  'filesystem',
  files('src/filesystem_plugin.cpp'),
  name_prefix: '',
  include_directories: include_directories('../../shared'),  # win_str.hpp (#1681, _WIN32-gated)
  dependencies: [yuzu_sdk_dep, yuzu_agent_core_dep, spdlog_dep] + fs_extra_deps,
  install: true,
  install_dir: get_option('libdir') / 'yuzu' / 'plugins',
)
# deploy_dlls (root meson.build) waits for every library in this list (#8926).
yuzu_plugin_libs += filesystem_plugin_lib
