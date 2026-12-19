#!/usr/bin/env bash
# scripts/ensure-erlang.sh
#
# Sourceable helper that puts the pinned `erl` (Erlang/OTP runtime) first on
# PATH in an interactive shell, for running rebar3 / erl / dialyzer by hand.
# A Meson build does NOT need it: meson setup resolves the pinned OTP itself
# (scripts/erlang_toolchain.py find-otp) and hands it to the gateway targets.
#
# Usage:
#   source scripts/ensure-erlang.sh           # default: erlang_toolchain.py's floor (28.4 => 28.4 or any later 28.x)
#   source scripts/ensure-erlang.sh 28        # any 28.x
#   source scripts/ensure-erlang.sh 28.4.2    # 28.4.2 or any later 28.x (never 29)
#   python3 scripts/erlang_toolchain.py find-otp >/dev/null || { echo "no Erlang/OTP passing the pin" >&2; exit 1; }
#
# This script:
#   - Is a no-op if `erl` is already on PATH, runs, AND passes the pin.
#   - Otherwise asks the shared resolver (scripts/erlang_toolchain.py find-otp,
#     the same search, tie-break and shim handling Meson uses) and activates
#     what it picks. When no suitable Python exists, or the resolver errors
#     (exit 2/3) or its pick fails to activate, it falls back to its own
#     narrower search: kerl -> asdf -> Homebrew (macOS) -> the Windows
#     installer (MSYS2).
#   - ALWAYS returns 0, including under a caller's `set -euo pipefail`, and
#     leaves PATH unchanged when nothing passes the pin. So `command -v erl`
#     is NOT a sufficient check afterwards - an erl of the wrong version may
#     still be on PATH. Check with the resolver (pass --version V if you
#     sourced this with an explicit version):
#       python3 scripts/erlang_toolchain.py find-otp >/dev/null
#
# The default pin is DEFAULT_OTP_VERSION in scripts/erlang_toolchain.py; see
# "Changing the Erlang/OTP pin" in docs/erlang-gateway-build.md.
#
# Supported environments: Linux, macOS, WSL2, MSYS2 bash on Windows; also
# sourced from zsh 5.3+ (the macOS login shell) on Linux and macOS.
# Native cmd.exe / PowerShell are NOT supported — use MSYS2 (CLAUDE.md).

# zsh: the body below is bash/POSIX-sh code (BASH_SOURCE, word-split command
# substitutions, globs that may match nothing). So when sourced from zsh, this
# file re-sources itself under `emulate -R sh -c`, which runs it with sh
# options and restores the caller's zsh options afterwards; PATH changes
# persist. zsh's $0 is the script path when sourced, so the bash guard below
# would mistake a zsh `source` for a subprocess run and `exit` the caller's
# shell: zsh asks $zsh_eval_context instead ("file" = being sourced). The
# zsh-only syntax is inside eval strings so bash never parses it.
# The re-entry is recognised only when $_yz_zsh_self names the file zsh is
# sourcing right now AND sh emulation is active, so a value inherited from the
# environment can never pick the directory whose erlang_toolchain.py runs;
# under any other shell the variable is discarded before it is read.
if [ -n "${ZSH_VERSION:-}" ] && [ -z "${BASH_VERSION:-}" ]; then
    # :P is the real path (symlinks resolved, never `..` stripped as text, which
    # `:a`/`:A` do first): the inner `.` searches only $path, so a bare name
    # would not be found again, and `link/../scripts` would name another file.
    # zsh < 5.3 has no :P; the path is then empty and refused below.
    eval '_yz_zsh_here=${${(%):-%x}:P}' 2>/dev/null || _yz_zsh_here=
    if [ -z "$_yz_zsh_here" ] || [ "${_yz_zsh_self:-}" != "$_yz_zsh_here" ] ||
       [ "$(builtin emulate)" != sh ]; then
        case " ${zsh_eval_context[*]:-} " in
            *" file "*) ;;
            *)
                echo "ensure-erlang.sh must be sourced: source scripts/ensure-erlang.sh" >&2
                exit 1
                ;;
        esac
        # The re-entry re-reads the file, so it must be a readable regular file
        # (not `source <(...)`) whose real path zsh can resolve (zsh 5.3+, every
        # parent directory searchable): otherwise say so and leave PATH alone.
        if [ -z "$_yz_zsh_here" ] || [ ! -f "$_yz_zsh_here" ] || [ ! -r "$_yz_zsh_here" ]; then
            printf '[ensure-erlang] cannot re-read %s from zsh (it needs zsh 5.3+ and a readable regular file whose real path resolves); PATH is unchanged.\n' "${_yz_zsh_here:-the sourced file}" >&2
            unset _yz_zsh_here
            return 0
        fi
        unset _yz_zsh_self
        _yz_zsh_self=$_yz_zsh_here
        unset _yz_zsh_here
        # `command .` so a failed re-read (the file vanished mid-source) is not
        # fatal under sh's special-builtin rules, and `|| true` so it cannot
        # trip a caller's err_exit/err_return either; +o posix_traps so the
        # caller's top-level EXIT trap survives; `builtin` skips aliases and
        # functions named emulate.
        # Known residual: the file is opened twice, so if a checkout swaps in an
        # older copy of this script between the two opens, that copy's own
        # guards run (a pre-zsh-support copy exits the caller).
        eval 'builtin emulate -R sh +o posix_traps -c "command . \"\$_yz_zsh_self\""' || true
        unset _yz_zsh_self
        return 0
    fi
    unset _yz_zsh_here
else
    unset _yz_zsh_self
fi

# Refuse to run as a subprocess: PATH mutations would be discarded.
# (Skipped on the zsh re-entry above, where $0 is not the script.)
if [ -z "${_yz_zsh_self:-}" ] && [ "${BASH_SOURCE[0]:-$0}" = "${0}" ]; then
    echo "ensure-erlang.sh must be sourced: source scripts/ensure-erlang.sh" >&2
    exit 1
fi

# dash and other shells are unsupported: the body needs bash (BASH_SOURCE,
# shopt) or the zsh re-entry above.
if [ -z "${BASH_VERSION:-}" ] && [ -z "${_yz_zsh_self:-}" ]; then
    echo "ensure-erlang.sh requires bash or zsh (got: ${SHELL:-unknown})" >&2
    return 0 2>/dev/null || true
fi

# Default: the pinned release from scripts/erlang_toolchain.py (DEFAULT_OTP_VERSION),
# the same pin Meson resolves at configure time, so a shell and a Meson build
# can never disagree about which OTP the gateway is built with.
# Every command substitution below ends in `|| true` or `|| var=...`: this
# file is sourced into callers running `set -euo pipefail`, and a failing
# substitution in an assignment would kill the caller silently.
_yz_script_dir=$(dirname "${_yz_zsh_self:-${BASH_SOURCE[0]}}")
_yz_pin_default=$( { sed -n 's/^DEFAULT_OTP_VERSION = "\([^"]*\)".*/\1/p' \
    "$_yz_script_dir/erlang_toolchain.py" 2>/dev/null || true; } | head -n1)
if [ -z "$_yz_pin_default" ]; then
    echo "[ensure-erlang] WARNING: could not read DEFAULT_OTP_VERSION from $_yz_script_dir/erlang_toolchain.py; using 28.4" >&2
    _yz_pin_default=28.4
fi
_yz_desired_erlang="${1:-${YUZU_OTP_VERSION:-$_yz_pin_default}}"

# Digits and dots only (the same rule as erlang_toolchain.py); anything else
# falls back to the pinned default, never to something looser.
case "$_yz_desired_erlang" in
    ''|*[!0-9.]*|.*|*.|*..*)
        echo "[ensure-erlang] invalid version '$_yz_desired_erlang' - using the pinned default $_yz_pin_default" >&2
        _yz_desired_erlang="$_yz_pin_default"
        ;;
esac

_yz_log() { printf '[ensure-erlang] %s\n' "$*" >&2; }

# Cache `uname -s` once so the failure path doesn't run uname after probes
# may have left PATH in an unusual state (also useful in test harnesses).
_yz_uname=$(uname -s 2>/dev/null || echo unknown)

# Liveness probe: `erl` exists AND can be invoked. Catches broken symlinks,
# missing libs, wrong-arch binaries.
# Bounded where `timeout` exists (GNU coreutils: Linux, MSYS2; not stock
# macOS), so a wedged erl cannot hang the caller's shell indefinitely there.
# On MSYS2 the runners put C:\Windows\System32 before /usr/bin, so a bare
# `timeout`/`sort` can be timeout.exe/sort.exe: call the GNU ones by path.
# Stock macOS has no `timeout`; perl's alarm bounds the probe there.
if [ -x /usr/bin/timeout ]; then _yz_timeout=/usr/bin/timeout
elif command -v timeout >/dev/null 2>&1; then _yz_timeout=timeout
else _yz_timeout=""
fi
if [ -x /usr/bin/sort ]; then _yz_sort=/usr/bin/sort; else _yz_sort=sort; fi
_yz_bounded() {
    if [ -n "$_yz_timeout" ]; then
        "$_yz_timeout" 30 "$@"
    elif command -v perl >/dev/null 2>&1; then
        perl -e 'alarm 30; exec { $ARGV[0] } @ARGV or exit 127' "$@"
    else
        "$@"
    fi
}

_yz_have_erl() {
    command -v erl >/dev/null 2>&1 || return 1
    _yz_bounded erl -version >/dev/null 2>&1
}

# Full OTP version ("28.4.2") of the erl now on PATH, or empty. Never fails:
# an erl whose probe exits non-zero (e.g. a missing OTP_VERSION file) yields "".
_yz_erl_version() {
    { _yz_bounded erl -noshell -eval 'F=filename:join([code:root_dir(),"releases",erlang:system_info(otp_release),"OTP_VERSION"]),{ok,B}=file:read_file(F),io:put_chars(B),halt().' 2>/dev/null || true; } | tr -d '[:space:]' || true
}

# True when $1 is the desired version or later WITHIN its major ("28.4"
# accepts 28.4, 28.4.2, 28.5.0.7; never 28.3 or 29.1) - the same rule as
# erlang_toolchain.version_matches.
_yz_version_ok() {
    [ -n "$1" ] || return 1
    [ "${1%%.*}" = "${_yz_desired_erlang%%.*}" ] || return 1
    [ "$(printf '%s\n%s\n' "$_yz_desired_erlang" "$1" | "$_yz_sort" -V | head -n1)" = "$_yz_desired_erlang" ]
}

# A working erl of the desired version is first on PATH. Every probe below is
# gated on this, never on _yz_have_erl alone: "an erl that runs" is how a
# Homebrew OTP 29 ahead of kerl's 28.4 used to pass as success.
_yz_erl_ok() {
    _yz_have_erl || return 1
    _yz_version_ok "$(_yz_erl_version)"
}

# OTP_VERSION of an install directory without starting a VM (kerl/asdf layout:
# <dir>/releases/<major>/OTP_VERSION).
# When several releases/*/ exist (a newer major installed over an older one),
# the live one is named by releases/start_erl.data ("<erts_vsn> <otp_rel>") -
# the same rule as erlang_toolchain._release_otp_version.
_yz_dir_otp_version() {
    for _yz_root in "$1" "$1"/lib/erlang; do
        if [ -f "$_yz_root/releases/start_erl.data" ]; then
            _yz_ver=$(awk 'NR==1{print $2}' "$_yz_root/releases/start_erl.data" 2>/dev/null) || _yz_ver=""
            if [ -n "$_yz_ver" ] && [ -f "$_yz_root/releases/$_yz_ver/OTP_VERSION" ]; then
                tr -d '[:space:]' < "$_yz_root/releases/$_yz_ver/OTP_VERSION"; return 0
            fi
        fi
        for _yz_vf in "$_yz_root"/releases/*/OTP_VERSION; do
            [ -f "$_yz_vf" ] && { tr -d '[:space:]' < "$_yz_vf"; return 0; }
        done
    done
    return 1
}

_yz_cleanup() {
    unset _yz_desired_erlang _yz_activated _yz_kerl_match _yz_asdf_erl \
          _yz_brew_prefix _yz_win_match _yz_win_bindir _yz_root _yz_cand \
          _yz_ver _yz_prev_nullglob _yz_uname _yz_orig_path _yz_vf \
          _yz_path_ver _yz_kerl_dir _yz_kerl_best _yz_kerl_best_ver _yz_brew_f \
          _yz_script_dir _yz_pin_default _yz_pykind _yz_out _yz_rc _yz_bin \
          _yz_timeout _yz_sort
    unset -f _yz_log _yz_have_erl _yz_erl_version _yz_version_ok _yz_erl_ok \
             _yz_dir_otp_version _yz_bounded _yz_run_py _yz_cleanup
}

# Snapshot PATH so the failure path can roll back any partial probe mutations
# (asdf/brew/MSYS2 each prepend before liveness-checking, and a failed kerl
# activate can leave fragments behind too).
_yz_orig_path="$PATH"

# Already on PATH, runs, AND is the desired version — silent success. A
# working erl of the wrong version is not success: report it and keep looking.
if _yz_erl_ok; then
    _yz_cleanup
    return 0
fi
if _yz_have_erl; then
    _yz_path_ver=$(_yz_erl_version) || _yz_path_ver=""
    _yz_log "erl on PATH ($(command -v erl)) is OTP ${_yz_path_ver:-unknown}; need $_yz_desired_erlang or a later ${_yz_desired_erlang%%.*}.x - searching"
fi

_yz_activated=""

# 0. The shared resolver - one search for shells and Meson. Needs a Python that
#    sees the platform as Meson does: on MSYS2 that is a NATIVE Windows CPython
#    (`py -3` or `python` reporting sys.platform win32), never MSYS2's python3,
#    which reports msys/cygwin and would search POSIX paths. (A function, not an
#    array: bash 3.2 treats an empty array as unbound under `set -u`.)
_yz_pykind=""
case "$_yz_uname" in
    MINGW*|MSYS*|CYGWIN*)
        if command -v py >/dev/null 2>&1 && \
           py -3 -c 'import sys; sys.exit(sys.platform != "win32")' >/dev/null 2>&1; then
            _yz_pykind=py
        elif command -v python >/dev/null 2>&1 && \
           python -c 'import sys; sys.exit(sys.platform != "win32")' >/dev/null 2>&1; then
            _yz_pykind=python
        fi
        ;;
    *)
        command -v python3 >/dev/null 2>&1 && _yz_pykind=python3
        ;;
esac
_yz_run_py() {
    case "$_yz_pykind" in
        py) py -3 "$@" ;;
        *)  "$_yz_pykind" "$@" ;;
    esac
}
if [ -n "$_yz_pykind" ] && [ -f "$_yz_script_dir/erlang_toolchain.py" ]; then
    _yz_rc=0
    _yz_out=$(_yz_run_py "$_yz_script_dir/erlang_toolchain.py" find-otp --version "$_yz_desired_erlang") || _yz_rc=$?
    if [ "$_yz_rc" -eq 0 ] && [ "$(printf '%s\n' "$_yz_out" | tr -d '\r' | grep -c '' || true)" != 4 ]; then
        _yz_log "scripts/erlang_toolchain.py find-otp exited 0 without exactly 4 output lines; ignoring it"
        _yz_rc=3
    fi
    if [ "$_yz_rc" -eq 0 ]; then
        _yz_bin=$(printf '%s\n' "$_yz_out" | head -n1 | tr -d '\r') || _yz_bin=""
        case "$_yz_uname" in
            MINGW*|MSYS*|CYGWIN*) _yz_bin=$(cygpath -u "$_yz_bin" 2>/dev/null) || true ;;
        esac
        if [ -n "$_yz_bin" ]; then
            export PATH="$_yz_bin:$PATH"
            # rc 0 means the resolver already checked the version with its own
            # rule; re-checking here with sort -V could disagree on edge cases
            # (28.4 vs a 28.4.0 pin) and silently undo a valid pick.
            if _yz_have_erl && [ "$(command -v erl)" = "$_yz_bin/erl" -o "$(command -v erl)" = "$_yz_bin/erl.exe" ]; then
                _yz_log "activated Erlang/OTP from $_yz_bin (scripts/erlang_toolchain.py find-otp)"
                _yz_activated="resolver"
            else
                PATH="$_yz_orig_path"
            fi
        fi
    elif [ "$_yz_rc" -eq 1 ]; then
        # The resolver searched every source and found nothing passing the pin;
        # its inventory is on stderr above. The narrower fallback below could
        # only disagree with it, so skip it.
        _yz_activated="none"
    fi
    # Any other exit (usage error, resolver crash) falls through to the
    # fallback search below; the resolver printed why.
fi

# 1. kerl — its installs are usable whether or not the `kerl` command itself is
#    on PATH, so `kerl list installations` is merged with a scan of kerl's own
#    install dirs. Each candidate is judged by its OTP_VERSION file, not its
#    (user-chosen) name; the highest matching release wins.
_yz_kerl_best=""
_yz_kerl_best_ver=""
[ -n "$_yz_activated" ] || \
for _yz_kerl_dir in \
    $( { command -v kerl >/dev/null 2>&1 && _yz_bounded kerl list installations 2>/dev/null || true; } | awk '{print $2}') \
    ${KERL_DEFAULT_INSTALL_DIR:+"$KERL_DEFAULT_INSTALL_DIR"/*} \
    ${KERL_BASE_DIR:+"$KERL_BASE_DIR"/*} \
    ${HOME:+"$HOME"/.kerl/*} ${HOME:+"$HOME"/.kerl/installs/*}; do
    [ -f "$_yz_kerl_dir/activate" ] || continue
    _yz_ver=$(_yz_dir_otp_version "$_yz_kerl_dir") || continue
    _yz_version_ok "$_yz_ver" || continue
    if [ -z "$_yz_kerl_best_ver" ] || \
       [ "$(printf '%s\n%s\n' "$_yz_kerl_best_ver" "$_yz_ver" | "$_yz_sort" -V | tail -n1)" = "$_yz_ver" ]; then
        _yz_kerl_best="$_yz_kerl_dir"
        _yz_kerl_best_ver="$_yz_ver"
    fi
done
_yz_kerl_match="$_yz_kerl_best"
if [ -z "$_yz_activated" ]; then
    if [ -n "$_yz_kerl_match" ] && [ -f "$_yz_kerl_match/activate" ]; then
        # kerl's activate script (4.4.0) is not strict-mode safe: add_cleanup
        # references $_KERL_CLEANUP unbound on first call, which kills any
        # caller running under `set -u`; it also enables `set -o allexport`
        # and never restores it. Snapshot the caller's option state, relax
        # the strict modes for the duration of the source, then restore so
        # callers like scripts/release-preflight.sh that run under
        # `set -euo pipefail` aren't aborted mid-source. `$(set +o)` emits
        # every shell option's current state as `set -o foo` / `set +o foo`
        # lines, which eval restores verbatim — covers errexit, nounset,
        # allexport, pipefail, and anything else the caller set.
        _yz_saved_opts=$(set +o)
        set +eu
        # shellcheck disable=SC1090
        source "$_yz_kerl_match/activate" 2>/dev/null
        _yz_kerl_src_rc=$?
        eval "$_yz_saved_opts"
        unset _yz_saved_opts
        if [ "$_yz_kerl_src_rc" -eq 0 ] && _yz_erl_ok; then
            _yz_log "kerl activated: $_yz_kerl_match"
            _yz_activated="kerl"
        fi
        unset _yz_kerl_src_rc
    fi
fi

# 2. asdf — `asdf which erl` works on both classic and 0.16+ rewrites.
if [ -z "$_yz_activated" ] && command -v asdf >/dev/null 2>&1; then
    _yz_asdf_erl=$(asdf which erl 2>/dev/null || true)
    if [ -z "$_yz_asdf_erl" ]; then
        _yz_asdf_erl="$(asdf where erlang 2>/dev/null || true)/bin/erl"
    fi
    if [ -n "$_yz_asdf_erl" ] && [ -x "$_yz_asdf_erl" ]; then
        export PATH="$(dirname "$_yz_asdf_erl"):$PATH"
        if _yz_erl_ok; then
            _yz_log "asdf erlang: $(dirname "$_yz_asdf_erl")"
            _yz_activated="asdf"
        fi
    fi
fi

# 3. macOS Homebrew (Intel `/usr/local`, Apple Silicon `/opt/homebrew` — both
#    handled by `brew --prefix erlang`).
if [ -z "$_yz_activated" ] && [ "$_yz_uname" = "Darwin" ] && command -v brew >/dev/null 2>&1; then
    # The versioned formula first (erlang@28 for a 28.x pin): plain `erlang`
    # tracks the newest OTP and is only accepted if it happens to match.
    for _yz_brew_f in "erlang@${_yz_desired_erlang%%.*}" erlang; do
        [ -z "$_yz_activated" ] || break
        _yz_brew_prefix=$(brew --prefix "$_yz_brew_f" 2>/dev/null || true)
        if [ -n "$_yz_brew_prefix" ] && [ -d "$_yz_brew_prefix/bin" ]; then
            export PATH="$_yz_brew_prefix/bin:$PATH"
            if _yz_erl_ok; then
                _yz_log "Homebrew $_yz_brew_f: $_yz_brew_prefix"
                _yz_activated="brew"
            fi
        fi
    done
fi

# 4. MSYS2 on Windows: probe standard installer paths.
#    Modern installers (≥ OTP 26) use "Erlang OTP\bin\erl.exe" with no version
#    in the directory name; older ones use "erl-<ver>\bin\erl.exe". Sort by
#    extracted version so a versioned install always wins over the unversioned
#    fallback.
if [ -z "$_yz_activated" ]; then
    case "$_yz_uname" in
        MINGW*|MSYS*|CYGWIN*)
            _yz_prev_nullglob=$(shopt -p nullglob 2>/dev/null || echo "shopt -u nullglob")
            shopt -s nullglob

            _yz_win_match=$(
                {
                    for _yz_root in "/c/Program Files" "/c/Program Files (x86)"; do
                        for _yz_cand in "$_yz_root"/erl-*/bin/erl.exe; do
                            _yz_ver=${_yz_cand#"$_yz_root"/erl-}
                            _yz_ver=${_yz_ver%%/*}
                            printf '%s\t%s\n' "$_yz_ver" "$_yz_cand"
                        done
                        _yz_cand="$_yz_root/Erlang OTP/bin/erl.exe"
                        [ -f "$_yz_cand" ] && printf '0.0.0\t%s\n' "$_yz_cand"
                    done
                } | "$_yz_sort" -V | tail -n1 | cut -f2- || true
            )

            eval "$_yz_prev_nullglob"

            if [ -n "$_yz_win_match" ] && [ -f "$_yz_win_match" ]; then
                _yz_win_bindir=$(dirname "$_yz_win_match")
                export PATH="$_yz_win_bindir:$PATH"
                if _yz_erl_ok; then
                    _yz_log "Windows erlang: $_yz_win_bindir"
                    _yz_activated="msys2-windows"
                fi
            fi
            ;;
    esac
fi

if [ -z "$_yz_activated" ] || [ "$_yz_activated" = "none" ]; then
    # Roll back any half-applied PATH mutations from failed probes.
    PATH="$_yz_orig_path"
    _yz_log "no Erlang/OTP $_yz_desired_erlang or later ${_yz_desired_erlang%%.*}.x found."
    _yz_log "PATH is unchanged, so the erl on it (if any) is not the pinned release; a Meson build skips the gateway with a warning until one is installed."
    case "$_yz_pykind" in
        py) _yz_log "Every install found, with its version: py -3 $_yz_script_dir/erlang_toolchain.py find-otp" ;;
        "") _yz_log "Every install found, with its version: run $_yz_script_dir/erlang_toolchain.py find-otp with Python 3" ;;
        *)  _yz_log "Every install found, with its version: $_yz_pykind $_yz_script_dir/erlang_toolchain.py find-otp" ;;
    esac
    _yz_log "Install options:"
    _yz_log "  - kerl:    https://github.com/kerl/kerl"
    _yz_log "  - asdf:    asdf plugin add erlang && asdf install erlang $_yz_desired_erlang"
    _yz_log "  - macOS:   brew install erlang@${_yz_desired_erlang%%.*}"
    _yz_log "  - Windows: https://www.erlang.org/downloads (installs to C:\\Program Files\\Erlang OTP\\)"
fi

_yz_cleanup
return 0
