# shellcheck shell=bash
# _ghcr_auth.sh — opt-in ghcr.io login for /test Phase 2, from an environment
# variable, into a throwaway Docker config directory.
#
# Why: on macOS the user's ~/.docker/config.json usually says
# "credsStore": "osxkeychain". A process without a GUI login session (a Claude
# Code session, ssh, launchd) cannot read the keychain — docker fails with
# "current session does not allow user interaction" — so the previous-release
# pull only worked from the owner's own Terminal.
#
# Usage (sourced):
#   . scripts/test/_ghcr_auth.sh
#   ghcr_auth_begin || exit 1   # no-op unless GHCR_TOKEN is set
#   trap 'ghcr_auth_end' EXIT   # or call it from the caller's own EXIT trap
#   ... docker compose pull ...
#   ghcr_auth_keychain_hint "$LOG_FILE"   # after a failed pull
#
# Contract (security-relevant; tests/shell/test_ghcr_auth.sh pins it):
#   - GHCR_TOKEN unset/empty: nothing changes; DOCKER_CONFIG is untouched.
#   - GHCR_TOKEN set: a `mktemp -d` directory, mode 0700, becomes DOCKER_CONFIG
#     for the rest of the calling process; the token reaches `docker login`
#     ONLY on stdin (`--password-stdin`), never argv; xtrace is suspended
#     while the token is in scope; GHCR_TOKEN is unset from the environment
#     once the login has been attempted, so no later child process inherits it.
#     The user's own config.json is never written (the only reads of the real
#     config dir are `docker context show` / `docker info`, a copy of its
#     `contexts/` tree and a symlink to its `cli-plugins/`), and the
#     throwaway config never names a credential store, so the login cannot
#     land in the keychain either.
#   - The engine endpoint is preserved: the current context (e.g. OrbStack) is
#     copied in, and the engine ID seen through the new config must equal the
#     one seen through the user's config, else the login is refused.
#   - ghcr_auth_end removes the directory (it holds a plaintext auth entry).
#     It is idempotent and safe to call when ghcr_auth_begin did nothing.
#
# GHCR_USER is optional: ghcr.io authenticates by the token and accepts any
# username with it. The token needs only the read:packages scope.

GHCR_AUTH_DIR=""

# _ghcr_auth_cleanup_dir — remove GHCR_AUTH_DIR if it is ours.
_ghcr_auth_cleanup_dir() {
    if [[ -n "$GHCR_AUTH_DIR" && -d "$GHCR_AUTH_DIR" ]]; then
        rm -rf -- "$GHCR_AUTH_DIR"
    fi
    GHCR_AUTH_DIR=""
}

# _ghcr_auth_restore HAD_CONFIG PREV — put DOCKER_CONFIG back and remove the dir.
_ghcr_auth_restore() {
    if [[ "$1" -eq 1 ]]; then
        export DOCKER_CONFIG="$2"
    else
        unset DOCKER_CONFIG
    fi
    _ghcr_auth_cleanup_dir
}

# ghcr_auth_begin [registry] — see the header. Returns 0 on success or when
# GHCR_TOKEN is unset, 1 on any failure (the temp dir is already removed and
# DOCKER_CONFIG restored when it returns 1). The registry argument exists for
# tests against a local registry; production callers pass nothing.
ghcr_auth_begin() {
    # Suspend xtrace BEFORE the token is expanded anywhere — even a
    # `[[ -n "$GHCR_TOKEN" ]]` would print the token under `set -x`.
    local _ghcr_xtrace=0
    case $- in *x*) _ghcr_xtrace=1 ;; esac
    { set +x; } 2>/dev/null

    local rc=0
    _ghcr_auth_begin_inner "${1:-ghcr.io}" || rc=1
    unset GHCR_TOKEN
    [[ $_ghcr_xtrace -eq 1 ]] && set -x
    return $rc
}

_ghcr_auth_begin_inner() {
    local registry="$1"
    if [[ -z "${GHCR_TOKEN:-}" ]]; then
        return 0
    fi
    if [[ ! "$registry" =~ ^[A-Za-z0-9.-]+(:[0-9]+)?$ ]]; then
        echo "ghcr-auth: unexpected registry name; refusing" >&2
        return 1
    fi
    local user="${GHCR_USER:-ghcr-token}"
    local prev_config="${DOCKER_CONFIG-}"
    local had_config=0
    [[ -n "${DOCKER_CONFIG+set}" ]] && had_config=1
    local real_cfg="${DOCKER_CONFIG:-$HOME/.docker}"

    # Resolve the engine through the user's own config first.
    local ctx engine_before
    ctx=$(docker context show 2>/dev/null) || ctx=""
    engine_before=$(docker info --format '{{.ID}}' 2>/dev/null) || engine_before=""
    if [[ -z "$engine_before" ]]; then
        echo "ghcr-auth: cannot read the docker engine ID through the current config" >&2
        return 1
    fi
    if [[ -n "$ctx" && ! "$ctx" =~ ^[A-Za-z0-9][A-Za-z0-9_.+-]*$ ]]; then
        echo "ghcr-auth: unexpected docker context name; refusing" >&2
        return 1
    fi

    GHCR_AUTH_DIR=$(mktemp -d "${TMPDIR:-/tmp}/yuzu-ghcr-auth.XXXXXX") || {
        GHCR_AUTH_DIR=""
        echo "ghcr-auth: mktemp -d failed" >&2
        return 1
    }
    # Owner-only BEFORE anything is written into it.
    if ! chmod 700 "$GHCR_AUTH_DIR"; then
        echo "ghcr-auth: chmod 700 failed on the temp config dir" >&2
        _ghcr_auth_cleanup_dir
        return 1
    fi

    # cli-plugins (compose, buildx) live under the config dir on OrbStack and
    # Docker Desktop: without them `docker compose` is "not a docker command".
    if [[ -d "$real_cfg/cli-plugins" ]]; then
        ln -s "$real_cfg/cli-plugins" "$GHCR_AUTH_DIR/cli-plugins"
    fi
    # Contexts are copied, not linked, so nothing under the user's dir can be
    # modified through the throwaway config.
    if [[ -d "$real_cfg/contexts" ]]; then
        cp -R "$real_cfg/contexts" "$GHCR_AUTH_DIR/contexts" || {
            echo "ghcr-auth: could not copy docker contexts" >&2
            _ghcr_auth_cleanup_dir
            return 1
        }
    fi
    # No credsStore, and an (empty) auths entry for the registry: with NO auth
    # entry at all the docker CLI falls back to the platform default store
    # (osxkeychain on macOS) and `docker login` fails to SAVE with the very
    # keychain error this helper exists to avoid. With the entry present the
    # login is written to this dir's config.json (plaintext, owner-only,
    # deleted by ghcr_auth_end).
    local current=""
    if [[ -n "$ctx" && "$ctx" != "default" ]]; then
        current=",\"currentContext\":\"$ctx\""
    fi
    printf '{"auths":{"%s":{}}%s}\n' "$registry" "$current" > "$GHCR_AUTH_DIR/config.json"
    chmod 600 "$GHCR_AUTH_DIR/config.json"

    export DOCKER_CONFIG="$GHCR_AUTH_DIR"

    local engine_after
    engine_after=$(docker info --format '{{.ID}}' 2>/dev/null) || engine_after=""
    if [[ "$engine_after" != "$engine_before" ]]; then
        echo "ghcr-auth: the throwaway docker config reaches a different engine" \
             "(context '${ctx:-default}'); refusing to continue" >&2
        _ghcr_auth_restore "$had_config" "$prev_config"
        return 1
    fi

    # The token goes over a pipe from the printf BUILTIN: no exec, so it is
    # never in any process's argv. docker's own output names no secret.
    local login_err
    if ! login_err=$(printf '%s\n' "$GHCR_TOKEN" \
            | docker login "$registry" --username "$user" --password-stdin 2>&1 >/dev/null); then
        echo "ghcr-auth: docker login to $registry failed (GHCR_TOKEN rejected or unreachable):" >&2
        printf '%s\n' "$login_err" | head -n 5 >&2
        _ghcr_auth_restore "$had_config" "$prev_config"
        return 1
    fi
    echo "ghcr-auth: logged in to $registry from GHCR_TOKEN (throwaway DOCKER_CONFIG, context '${ctx:-default}')"
    return 0
}

# ghcr_auth_end — remove the throwaway config. Leaves DOCKER_CONFIG pointing at
# a removed dir only in a process that is about to exit (EXIT trap use).
ghcr_auth_end() {
    _ghcr_auth_cleanup_dir
}

# ghcr_auth_keychain_hint LOGFILE — after a failed pull without GHCR_TOKEN,
# print one hint when the log shows docker could not reach its credential
# helper (the macOS keychain case).
ghcr_auth_keychain_hint() {
    local log="$1"
    [[ -n "$GHCR_AUTH_DIR" ]] && return 0
    [[ -f "$log" ]] || return 0
    if grep -Eqi 'user interaction|keychain|error getting credentials|credentials store|docker-credential-' "$log"; then
        echo "hint: docker could not read its credential store (the macOS keychain is not reachable" \
             "from a non-GUI session). Set GHCR_TOKEN to a GitHub token with read:packages to log in" \
             "to ghcr.io from the environment instead — see .claude/skills/test/SKILL.md, Phase 2." >&2
    fi
}
