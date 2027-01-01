#!/usr/bin/env bash
# check-windows-tu-syntax.sh — syntax-check the Windows-only plugin TUs on a
# non-Windows dev box, using the mingw-w64 cross compiler.
#
# WHY THIS EXISTS. A `#if defined(_WIN32)` translation unit compiles to NOTHING
# on macOS and Linux, so a full local `meson test` can be 100% green while the
# Windows leg does not compile at all. That is not hypothetical: PR #3967 passed
# 40/40 local targets and every review gate, then failed Windows MSVC CI on a
# deleted-copy-constructor error in a function no local build had ever seen.
#
# This is a SYNTAX check, not a build. It cannot validate MSVC-specific
# behaviour, link correctness, or device IOCTL semantics — CI remains the
# enforcement point. What it does catch is the large class of ordinary C++
# errors in code the local toolchain never reads.
#
# -fno-elide-constructors is deliberate: it forces the compiler to require a
# viable move/copy constructor for a by-value return of a named local, which is
# what MSVC debug does and what release-mode NRVO would otherwise hide.
#
# Usage:  bash scripts/dev/check-windows-tu-syntax.sh [extra TU paths...]
# Install: brew install mingw-w64   (or apt-get install g++-mingw-w64-x86-64)

set -uo pipefail

CXX=${MINGW_CXX:-x86_64-w64-mingw32-g++}
if ! command -v "$CXX" >/dev/null 2>&1; then
    echo "check-windows-tu-syntax: $CXX not found — install mingw-w64 to use this check." >&2
    echo "  macOS: brew install mingw-w64" >&2
    exit 127
fi

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$repo_root" || exit 1

# Minimal stubs for third-party headers the plugin TUs include. We are checking
# OUR code, not vendored headers, and vcpkg's x64-windows tree is not present on
# a non-Windows box.
shim=$(mktemp -d)
trap 'rm -rf "$shim"' EXIT
mkdir -p "$shim/spdlog"
cat > "$shim/spdlog/spdlog.h" <<'SHIM'
#pragma once
#include <string_view>
namespace spdlog {
template <class... A> void warn(std::string_view, A&&...) {}
template <class... A> void info(std::string_view, A&&...) {}
template <class... A> void error(std::string_view, A&&...) {}
template <class... A> void debug(std::string_view, A&&...) {}
template <class... A> void critical(std::string_view, A&&...) {}
}
SHIM

# Windows-only TUs worth checking. Extend as new ones land.
tus=(
    agents/plugins/disk_actions/src/disk_actions_win.cpp
    agents/plugins/power_health/src/power_health_plugin.cpp
    agents/plugins/autoruns/src/autoruns_win.cpp
    agents/plugins/peripherals/src/peripherals_win.cpp
    agents/plugins/browser_policy/src/browser_policy_win.cpp
    agents/plugins/pkg_inventory/src/pkg_inventory_win.cpp
    agents/plugins/echo/src/echo_removable_collector.cpp
    agents/plugins/execution_artifacts/src/execution_artifacts_win.cpp
    agents/plugins/update_source_trust/src/update_source_trust_win.cpp
    agents/plugins/mgmt_posture/src/mgmt_posture_win.cpp
    agents/plugins/shares/src/shares_win.cpp
    agents/plugins/virtualization/src/virtualization_win.cpp
    agents/plugins/firewall/src/firewall_plugin.cpp # the containment legs' Windows COM block (WinLeg)
    agents/plugins/remote_access_audit/src/remote_access_audit_win.cpp
    agents/plugins/runtimes/src/runtimes_win.cpp
    agents/plugins/runtimes/src/runtimes_linux.cpp # empty on Windows: checks the portable half of the Linux walk header
    agents/plugins/middleware/src/middleware_win.cpp
    agents/plugins/middleware/src/middleware_linux.cpp # empty on Windows: checks the portable half
    agents/plugins/components/src/components_plugin.cpp # the Windows branch of execute and the portable scan headers
    agents/plugins/components/src/component_fs_win.cpp
    agents/plugins/process_introspect/src/process_introspect_plugin.cpp # the Windows descriptor and dispatch; checks the portable parsers and seam headers
    agents/plugins/process_introspect/src/process_introspect_windows.cpp
    agents/core/src/proc_snapshot_read.cpp # the Windows reader behind the process_introspect leg
    agents/core/src/process_detail_read.cpp # the Windows process listing: snapshot walk and the limited-handle facts
    agents/core/src/open_descriptor_read.cpp # the bounded read that forwards to the Windows listing, and the portable descriptor model
    agents/core/src/open_descriptor_read_win.cpp # the Windows handle listing: the snapshot, the process open and the probe job
    agents/core/src/mapped_file_hash.cpp # the digest of a mapped row: its Windows refusals, the NT-name open and the handle tail
    agents/core/src/mapped_file_read.cpp # the bounded mapped-file listing that forwards to the Windows walk
    agents/core/src/mapped_file_read_win.cpp # the Windows image-mapping walk: the process open, the regions, names and identities
    agents/plugins/files/src/file_search_plugin.cpp # the Windows descriptor and pin; checks the portable driver, plan and row headers
    agents/plugins/files/src/file_search_shell.cpp # the OS-neutral shell (slot, worker runner, live slice), compiled on every OS
    agents/plugins/certificates/src/protocols_win.cpp # the Windows shell of the protocols report
    agents/plugins/certificates/src/protocols_reader.cpp # the bounded content read every protocols shell binds
    agents/core/src/win_cert_store_read.cpp # the Windows system-store reads: the page walk and the find by SHA-1 thumbprint
    agents/plugins/files/src/file_search_win.cpp # the Windows leg: volume, handle-relative leg, the two ioctls, name rule, key, profile roots
    agents/core/src/confined_fs_win.cpp # the handle-relative primitive the Windows leg stands on (ReparseDirs, open_file_attributes_at, the id class)
    agents/core/src/file_content_read.cpp # the bounded file content read: the shared Windows leg's attribute-only probe, data open and ranged ReadFile
    agents/core/src/dism_bounded_call.cpp
    agents/core/src/battery_read.cpp # the Windows battery read power_health and the load check share
    agents/core/src/device_load_read.cpp # the Windows branch of the device load reading
    agents/core/src/win_etw_sessions.cpp # the bounded ETW session read (QueryAllTracesW, the token check, the logger-limit query)
    agents/plugins/windows_optional_features/src/windows_optional_features_plugin.cpp
    agents/core/src/msi_database_read.cpp
    agents/plugins/msi_packages/src/msi_packages_plugin.cpp
    agents/plugins/firmware_posture/src/firmware_posture_win.cpp
    agents/plugins/hardware/src/hardware_plugin.cpp
    agents/plugins/hardware/src/hardware_estate_win.cpp
    agents/plugins/app_control/src/app_control_plugin.cpp
    agents/plugins/app_control/src/app_control_win.cpp
    agents/plugins/platform_security/src/platform_security_win.cpp
    agents/plugins/system_hardening/src/system_hardening_plugin.cpp
    agents/plugins/system_hardening/src/system_hardening_win.cpp
    agents/plugins/privacy_permissions/src/privacy_permissions_win.cpp
    agents/plugins/privacy_permissions/src/privacy_permissions_plugin.cpp
     agents/plugins/license_scan/src/licensing_win.cpp agents/plugins/registry/src/registry_plugin.cpp agents/plugins/registry/src/registry_win.cpp agents/plugins/installed_apps/src/installed_apps_plugin.cpp agents/plugins/echo/src/echo_mapdrive_collector.cpp agents/plugins/users/src/users_plugin.cpp
    agents/plugins/ioc/src/ioc_plugin.cpp # DnsCacheTableOwner / once-per-command resolver-cache read (WP12)
    agents/plugins/network_config/src/network_config_plugin.cpp # do_dns_cache's Windows block (WP12)
    agents/plugins/echo/src/echo_proc_perf.cpp # the Windows process snapshot read and the version resolver
)
[ "$#" -gt 0 ] && tus+=("$@")

# echo_removable_collector.cpp pulls in echo_removable_parsers.hpp, which uses
# nlohmann::json for real (encode/decode of the whole cursor structure, not a
# handful of calls a small stub could faithfully cover the way the spdlog
# stub above does) — so unlike every TU above, this one needs the real
# header. It is genuinely header-only and triplet-independent, so ANY
# populated vcpkg_installed tree's copy is a valid stand-in; this script
# still does not require one to exist (its own header comment's promise), it
# just skips that ONE TU gracefully when none is bootstrapped, rather than
# failing the whole check or attempting a hand-rolled JSON-library shim.
nlohmann_include=""
for candidate in vcpkg_installed/*/include; do
    if [ -d "$candidate/nlohmann" ]; then
        nlohmann_include="$candidate"
        break
    fi
done

# autoruns_win.cpp transitively includes autoruns_parsers.hpp, which parses
# Task Scheduler XML via real libxml2 (<libxml/parser.h>, <libxml/tree.h>) --
# same rationale as the nlohmann case just above: libxml2's real headers are
# triplet-independent and genuinely needed (not a handful of calls a shim
# could faithfully cover), so discover any populated vcpkg_installed copy
# and skip gracefully when none is bootstrapped, rather than failing the
# whole check or hand-rolling an XML-parser shim.
libxml2_include=""
for candidate in vcpkg_installed/*/include; do
    if [ -d "$candidate/libxml2/libxml" ]; then
        libxml2_include="$candidate/libxml2"
        break
    fi
done

rc=0
for tu in "${tus[@]}"; do
    [ -f "$tu" ] || { echo "  SKIP  $tu (not present)"; continue; }
    src_dir=$(dirname "$tu")
    extra_inc=()
    # Scoped to the TU's OWN directory (its sibling headers), not a repo-wide
    # glob — disk_actions_win.cpp must stay shim-only even though some
    # unrelated plugin elsewhere in the tree uses nlohmann.
    if grep -lq "nlohmann/json.hpp" "$src_dir"/*.hpp "$src_dir"/*.cpp 2>/dev/null; then
        if [ -z "$nlohmann_include" ]; then
            echo "  SKIP  $tu (needs nlohmann/json.hpp — bootstrap vcpkg_installed to check it)"
            continue
        fi
        extra_inc+=(-I "$nlohmann_include")
    fi
    # file_search's shell includes agent core's device_load_read.hpp (its walker is agents/shared/fs_walk*.hpp).
    case "$tu" in
        agents/plugins/files/*) extra_inc+=(-I agents/core/src) ;;
    esac
    if grep -lq "libxml/parser.h" "$src_dir"/*.hpp "$src_dir"/*.cpp 2>/dev/null; then
        if [ -z "$libxml2_include" ]; then
            echo "  SKIP  $tu (needs libxml/parser.h — bootstrap vcpkg_installed to check it)"
            continue
        fi
        extra_inc+=(-I "$libxml2_include")
    fi
    if "$CXX" -std=c++23 -fsyntax-only -fno-elide-constructors \
        -DWIN32_LEAN_AND_MEAN -DNOMINMAX \
        -I "$shim" -I "$src_dir" -I agents/shared -I common/include -I agents/core/include -I sdk/include \
        "${extra_inc[@]}" "$tu" 2>"$shim/err.log"; then
        echo "  ok    $tu"
    else
        echo "  FAIL  $tu"
        sed 's/^/        /' "$shim/err.log"
        rc=1
    fi
done

if [ "$rc" -eq 0 ]; then
    echo "check-windows-tu-syntax: all Windows TUs syntax-check clean."
else
    echo "check-windows-tu-syntax: at least one Windows TU does not compile." >&2
fi
exit "$rc"
