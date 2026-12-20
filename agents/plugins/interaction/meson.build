interaction_deps = [yuzu_sdk_dep, yuzu_agent_core_dep]

# Windows: shell32 for Shell_NotifyIconW, user32 and gdi32 for the native form (windows, fonts,
# text measure), comctl32 for InitCommonControlsEx (the themed controls come from the helper's
# common-controls version 6 manifest).
if host_machine.system() == 'windows'
  interaction_deps += [
    meson.get_compiler('cpp').find_library('shell32'),
    meson.get_compiler('cpp').find_library('user32'),
    meson.get_compiler('cpp').find_library('gdi32'),
    meson.get_compiler('cpp').find_library('comctl32'),
  ]
endif

# macOS: the native form and the notice panel are Objective-C++ on AppKit (interaction_form_mac.mm),
# drawn on the main queue of the user-session helper. An objcpp TU gets none of the cpp flags, and its
# link needs apple_objcpp_link_args or the plugin stops loading on the project's macOS floor
# (docs/native-objcpp-conventions.md; build-app.py --check-deployment-target guards it).
interaction_sources = files('src/interaction_form_win.cpp', 'src/interaction_plugin.cpp')
# Linux: the dialogs are zenity and notify-send run in the user's session (interaction_form_linux.cpp);
# their argv and every decision are in interaction_form_tools.hpp, and the bounded runner is agent core's.
if host_machine.system() == 'linux'
  interaction_sources += files('src/interaction_form_linux.cpp')
endif
interaction_objcpp_args = []
interaction_link_args = []
if host_machine.system() == 'darwin'
  interaction_sources += files('src/interaction_form_mac.mm')
  interaction_deps += dependency('appleframeworks', modules: ['AppKit', 'Foundation'],
                                 required: true, include_type: 'system')
  interaction_objcpp_args += apple_objcpp_args
  interaction_link_args += apple_objcpp_link_args
endif

interaction_plugin_lib = shared_library(
  'interaction',
  interaction_sources,
  name_prefix: '',
  include_directories: include_directories('../../shared'),  # win_str.hpp (#1681)
  dependencies: interaction_deps,
  objcpp_args: interaction_objcpp_args,
  link_args: interaction_link_args,
  install: true,
  install_dir: get_option('libdir') / 'yuzu' / 'plugins',
)
# deploy_dlls (root meson.build) waits for every library in this list (#8926).
yuzu_plugin_libs += interaction_plugin_lib
