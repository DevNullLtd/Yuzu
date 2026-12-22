# shellcheck shell=bash
# _ghcr_auth.sh — run /test Phase 2's docker calls through a throwaway,
# owner-only Docker config, optionally carrying ghcr.io credentials from
# GHCR_TOKEN.
#
# Why: on macOS the user's ~/.docker/config.json usually says
# "credsStore": "osxkeychain", often beside an empty "auths": {"ghcr.io": {}}
# entry. Docker then asks the keychain even for a PUBLIC image, and a process
# with no GUI login session (a Claude Code session, ssh, launchd) cannot read
# it: "current session does not allow user interaction". The previous-release
# image is public, so the common case needs no secret at all, only a config
# that names no credential store.
#
# Usage (sourced):
#   . scripts/test/_ghcr_auth.sh
#   ghcr_auth_begin || exit 1        # returns 1 only when GHCR_TOKEN is set
#   trap 'trap ":" INT TERM HUP PIPE; ghcr_auth_scrub; ...; ghcr_auth_end' EXIT
#   off=$(ghcr_auth_log_offset "$LOG_FILE"); docker compose pull ... \
#       || ghcr_auth_pull_hint "$LOG_FILE" "$off"
#
# Contract (tests/shell/test_ghcr_auth.sh pins it):
#   - Always: a `mktemp -d` directory (mode 0700) becomes DOCKER_CONFIG for the
#     rest of the calling process. Its config.json (mode 0600 from umask 077;
#     its content is read back and compared after the write) names no credential store and holds an "auths" entry for
#     ghcr.io: with NO auth entry at all the docker CLI falls back to the
#     platform default store (osxkeychain on macOS) and the problem returns.
#     The engine endpoint of the user's current context is carried over as
#     DOCKER_HOST (unless the caller already set DOCKER_HOST); the user's
#     cli-plugins directory is linked in (compose lives there on OrbStack and
#     Docker Desktop; the link is read-write, it is the user's own directory);
#     the engine ID seen through the new config must equal the one seen through
#     the user's own config, and `docker compose` must answer through it.
#   - Without GHCR_TOKEN (unset or empty), any setup failure (a context with
#     TLS material, no engine ID, mktemp failing, compose not reachable, ...)
#     prints a warning and falls back to the user's own config: the behaviour
#     before this helper existed. Pulls are anonymous.
#   - With GHCR_TOKEN (optional GHCR_USERNAME, default ghcr-token; ghcr.io
#     accepts any username with a token): the ghcr.io entry carries
#     base64("user:token"), written straight into the throwaway config.json.
#     There is NO `docker login`: on macOS it auto-detects the keychain helper
#     to SAVE the credential and fails the same way. The token is copied into
#     a local and unset from the environment before any command here runs
#     (the caller should drop its export earlier still, see
#     test-upgrade-stack.sh, so nothing it starts first inherits it); it is expanded only in the printf builtin,
#     whose output goes over a pipe to `base64` and over a redirect into the
#     file, so it is never in any argv; xtrace is suspended while it is in
#     scope. Any setup failure returns 1 (fail closed). The user's own
#     config.json and credential store are never written.
#   - ghcr_auth_scrub replaces the credential with an anonymous entry (the
#     directory stays usable for teardown); ghcr_auth_end removes the
#     directory. Both are idempotent and safe when begin did nothing. The
#     caller's EXIT trap must first replace the INT/TERM/HUP/PIPE handlers
#     with no-ops (`:`, never '' — an ignored signal is inherited by the
#     teardown's `docker compose`, which then cannot be interrupted) and scrub
#     before it does anything else (see test-upgrade-stack.sh cleanup), or a
#     signal to the process group can kill it first. Residual: SIGKILL, or
#     a crash of the shell, skips every trap and leaves the 0700 directory in
#     ${TMPDIR:-/tmp} as yuzu-ghcr-auth.*; with GHCR_TOKEN it holds the base64
#     credential. Delete it by hand.
#
# Supported on macOS and Linux. The token needs only the read:packages scope.

GHCR_AUTH_DIR=""
GHCR_AUTH_MODE=""   # "" (user's config) | anonymous | token

# _ghcr_auth_cleanup_dir — remove GHCR_AUTH_DIR if it is ours; warn if it
# survives (it may hold a credential).
_ghcr_auth_cleanup_dir() {
    if [[ -n "$GHCR_AUTH_DIR" && -d "$GHCR_AUTH_DIR" ]]; then
        rm -rf -- "$GHCR_AUTH_DIR" 2>/dev/null
        if [[ -e "$GHCR_AUTH_DIR" ]]; then
            echo "ghcr-auth: warning: could not remove $GHCR_AUTH_DIR; it may hold a ghcr.io credential, delete it by hand" >&2
        fi
    fi
    GHCR_AUTH_DIR=""
    GHCR_AUTH_MODE=""
}

# _ghcr_auth_restore HAD_CONFIG PREV HAD_HOST PREV_HOST: put DOCKER_CONFIG and
# DOCKER_HOST back as the caller had them and remove the dir.
_ghcr_auth_restore() {
    if [[ "$1" -eq 1 ]]; then export DOCKER_CONFIG="$2"; else unset DOCKER_CONFIG; fi
    if [[ "$3" -eq 1 ]]; then export DOCKER_HOST="$4"; else unset DOCKER_HOST; fi
    _ghcr_auth_cleanup_dir
}

# _ghcr_auth_fail WANT_AUTH MSG: fail closed with a token, fall back without.
_ghcr_auth_fail() {
    if [[ "$1" -eq 1 ]]; then
        echo "ghcr-auth: $2; GHCR_TOKEN is set, so refusing to continue" >&2
        return 1
    fi
    echo "ghcr-auth: warning: $2; pulling through your own docker config" \
         "(a macOS keychain credential store can fail in this session)" >&2
    return 0
}

# ghcr_auth_begin [registry]: see the header. Returns 1 only when GHCR_TOKEN
# was set and the credentialed config could not be built (the temp dir is then
# removed and DOCKER_CONFIG/DOCKER_HOST restored). The registry argument
# exists for tests against a local registry; production callers pass nothing.
ghcr_auth_begin() {
    # Suspend xtrace BEFORE the token is expanded anywhere: even a
    # `[[ -n "$GHCR_TOKEN" ]]` would print the token under `set -x`.
    local _ghcr_xtrace=0
    case $- in *x*) _ghcr_xtrace=1 ;; esac
    { set +x; } 2>/dev/null

    # Take the token out of the environment before any command runs.
    local _ghcr_tok="${GHCR_TOKEN-}" _ghcr_was_set=0
    [[ -n "${GHCR_TOKEN+set}" ]] && _ghcr_was_set=1
    unset GHCR_TOKEN
    if [[ $_ghcr_was_set -eq 1 && -z "$_ghcr_tok" ]]; then
        echo "ghcr-auth: warning: GHCR_TOKEN is set but empty (did \`gh auth token\` fail?);" \
             "pulling anonymously" >&2
    fi

    local rc=0
    _ghcr_auth_begin_inner "${1:-ghcr.io}" "$_ghcr_tok" || rc=1
    _ghcr_tok=""
    [[ $_ghcr_xtrace -eq 1 ]] && set -x
    return $rc
}

_ghcr_auth_begin_inner() {
    local registry="$1" tok="$2"
    local want=0
    [[ -n "$tok" ]] && want=1

    if [[ ! "$registry" =~ ^[A-Za-z0-9.-]+(:[0-9]+)?$ ]]; then
        _ghcr_auth_fail $want "unexpected registry name"; return
    fi

    local had_config=0 prev_config="${DOCKER_CONFIG-}"
    [[ -n "${DOCKER_CONFIG+set}" ]] && had_config=1
    local had_host=0 prev_host="${DOCKER_HOST-}"
    [[ -n "${DOCKER_HOST+set}" ]] && had_host=1
    # Absolute, so the cli-plugins link resolves from inside the temp dir.
    local real_cfg="${DOCKER_CONFIG:-$HOME/.docker}"
    if [[ -d "$real_cfg" ]]; then
        real_cfg=$(cd "$real_cfg" && pwd -P) || real_cfg=""
    fi

    # Resolve the engine through the user's own config first.
    local engine_before host=""
    engine_before=$(docker info --format '{{.ID}}' 2>/dev/null) || engine_before=""
    if [[ -z "$engine_before" ]]; then
        _ghcr_auth_fail $want "cannot read the docker engine ID through your config"; return
    fi
    if [[ $had_host -eq 0 ]]; then
        # A context with TLS material cannot be carried by DOCKER_HOST alone.
        local tls_n
        tls_n=$(docker context inspect --format '{{len .TLSMaterial}}' 2>/dev/null) || tls_n=""
        if [[ "$tls_n" != "0" ]]; then
            _ghcr_auth_fail $want "the current docker context has TLS material or cannot be inspected"; return
        fi
        host=$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null) || host=""
        if [[ -z "$host" ]]; then
            _ghcr_auth_fail $want "cannot resolve the current docker context's endpoint"; return
        fi
    fi

    GHCR_AUTH_DIR=$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/yuzu-ghcr-auth.XXXXXX") || GHCR_AUTH_DIR=""
    if [[ -z "$GHCR_AUTH_DIR" ]] || ! chmod 700 "$GHCR_AUTH_DIR"; then
        _ghcr_auth_cleanup_dir
        _ghcr_auth_fail $want "could not create an owner-only temp config dir"; return
    fi
    if [[ -n "$real_cfg" && -d "$real_cfg/cli-plugins" ]]; then
        ln -s "$real_cfg/cli-plugins" "$GHCR_AUTH_DIR/cli-plugins"
    fi

    # config.json. The token is expanded only by printf (a builtin): its
    # output goes over a pipe to base64, and the JSON over a redirect.
    local entry="{}" b64=""
    if [[ $want -eq 1 ]]; then
        # docker splits user:pass at the first ':'.
        if [[ "${GHCR_USERNAME:-ghcr-token}" == *:* ]]; then
            _ghcr_auth_cleanup_dir
            _ghcr_auth_fail $want "GHCR_USERNAME must not contain ':'"; return
        fi
        # A pasted token can carry a trailing CR/LF; it is never part of one.
        while [[ "$tok" == *$'\r' || "$tok" == *$'\n' ]]; do tok="${tok%?}"; done
        b64=$(printf '%s:%s' "${GHCR_USERNAME:-ghcr-token}" "$tok" | base64 | tr -d '\n') || b64=""
        if [[ -z "$b64" ]]; then
            _ghcr_auth_cleanup_dir
            _ghcr_auth_fail $want "could not encode the credential"; return
        fi
        entry="{\"auth\":\"$b64\"}"
    fi
    local cfg="$GHCR_AUTH_DIR/config.json" want_json wrote=0 got=""
    want_json="{\"auths\":{\"$registry\":$entry}}"
    # Set the mode BEFORE the credential can be on disk, so a signal from
    # here on gets it scrubbed by the caller's EXIT trap.
    if [[ $want -eq 1 ]]; then GHCR_AUTH_MODE=token; else GHCR_AUTH_MODE=anonymous; fi
    (umask 077 && printf '%s\n' "$want_json" > "$cfg") && wrote=1
    # Read it back (`$(<f)` runs no command, so the credential reaches no
    # argv) and never hand docker a config without the auths entry (ENOSPC,
    # a short write): it would fall back to the platform credential store.
    [[ $wrote -eq 1 ]] && got=$(<"$cfg")
    if [[ "$got" != "$want_json" ]]; then
        entry="" b64="" want_json="" got=""
        _ghcr_auth_cleanup_dir
        _ghcr_auth_fail $want "could not write the throwaway config.json"; return
    fi
    entry="" b64="" want_json="" got=""

    export DOCKER_CONFIG="$GHCR_AUTH_DIR"
    [[ -n "$host" ]] && export DOCKER_HOST="$host"

    local engine_after
    engine_after=$(docker info --format '{{.ID}}' 2>/dev/null) || engine_after=""
    if [[ "$engine_after" != "$engine_before" ]]; then
        _ghcr_auth_restore "$had_config" "$prev_config" "$had_host" "$prev_host"
        _ghcr_auth_fail $want "the throwaway docker config reaches a different engine"; return
    fi
    if ! docker compose version >/dev/null 2>&1; then
        _ghcr_auth_restore "$had_config" "$prev_config" "$had_host" "$prev_host"
        _ghcr_auth_fail $want "docker compose is not reachable through the throwaway config (only $real_cfg/cli-plugins and the system plugin dirs are visible; a cliPluginsExtraDirs entry in your config.json is not carried over)"; return
    fi

    if [[ $want -eq 1 ]]; then
        echo "ghcr-auth: pulling through a throwaway DOCKER_CONFIG with $registry credentials from GHCR_TOKEN"
    else
        echo "ghcr-auth: pulling through a throwaway DOCKER_CONFIG (anonymous, no credential store)"
    fi
    return 0
}

# ghcr_auth_scrub: drop the credential but keep the throwaway config usable
# (cli-plugins, no credential store), so teardown can still run `docker
# compose` while no secret sits on disk. Call it first in the EXIT trap.
ghcr_auth_scrub() {
    if [[ "$GHCR_AUTH_MODE" == token && -f "$GHCR_AUTH_DIR/config.json" ]]; then
        printf '{"auths":{"ghcr.io":{}}}\n' > "$GHCR_AUTH_DIR/config.json" 2>/dev/null \
            || rm -f -- "$GHCR_AUTH_DIR/config.json"
        GHCR_AUTH_MODE=anonymous
    fi
}

# ghcr_auth_end: remove the throwaway config.
ghcr_auth_end() {
    _ghcr_auth_cleanup_dir
}

# ghcr_auth_log_offset LOGFILE: the log's current size, so a later hint reads
# only what one step wrote (the log is appended to across runs and steps).
ghcr_auth_log_offset() {
    if [[ -f "$1" ]]; then wc -c < "$1" | tr -d ' '; else echo 0; fi
}

# ghcr_auth_pull_hint LOGFILE OFFSET: after a failed pull, print one hint
# chosen by how Phase 2 is pulling and by what the step logged since OFFSET.
ghcr_auth_pull_hint() {
    local log="$1" off="${2:-0}" text=""
    [[ -f "$log" ]] && text=$(tail -c +"$((off + 1))" "$log" 2>/dev/null)
    case "$GHCR_AUTH_MODE" in
        token)
            if grep -Eqi 'denied|unauthorized|forbidden' <<<"$text"; then
                echo "hint: ghcr.io refused the GHCR_TOKEN credentials: check that the token has the" \
                     "read:packages scope and access to the package, and has not expired." >&2
            fi ;;
        anonymous)
            if grep -Eqi 'toomanyrequests|too many requests|rate limit' <<<"$text"; then
                echo "hint: ghcr.io rate-limited the anonymous pull; GHCR_TOKEN (read:packages) lifts the" \
                     "anonymous limit (.claude/skills/test/SKILL.md, Phase 2, \"Registry credentials\")." >&2
            elif grep -Eqi 'denied|unauthorized|forbidden' <<<"$text"; then
                echo "hint: the anonymous pull was refused; if the image is private, set GHCR_TOKEN to a" \
                     "token with read:packages (.claude/skills/test/SKILL.md, Phase 2," \
                     "\"Registry credentials\")." >&2
            fi ;;
        *)
            if grep -Eqi 'user interaction|keychain|error getting credentials|credentials store|docker-credential-' <<<"$text"; then
                echo "hint: docker could not read its credential store (the macOS keychain is not" \
                     "reachable from a non-GUI session) and the throwaway config could not be used:" \
                     "see the ghcr-auth warning above, and .claude/skills/test/SKILL.md, Phase 2," \
                     "\"Registry credentials\"." >&2
            fi ;;
    esac
}
