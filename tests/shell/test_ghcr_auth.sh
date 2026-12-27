#!/usr/bin/env bash
# test_ghcr_auth.sh — hermetic tests for scripts/test/_ghcr_auth.sh, the
# throwaway Docker config (plus optional GHCR_TOKEN credentials) that /test
# Phase 2 (scripts/test/test-upgrade-stack.sh) pulls through.
#
# A stub `docker` on PATH records every invocation's argv and environment.
# Pins the contract stated in the helper's header:
#   - the token, and its base64 form, are never in any docker argv, never in
#     a docker child's environment, never in stdout/stderr (even under
#     `set -x`); there is no `docker login`;
#   - the throwaway DOCKER_CONFIG is mode 0700, its config.json 0600 with no
#     credsStore and an auths entry (anonymous, or base64 user:token); the
#     current context's endpoint is carried as DOCKER_HOST; cli-plugins are
#     linked by absolute path;
#   - with GHCR_TOKEN a setup failure fails closed and restores DOCKER_CONFIG
#     and DOCKER_HOST exactly; without it the helper warns and falls back;
#   - the user's own config.json is never modified;
#   - the REAL cleanup() and trap lines from test-upgrade-stack.sh (extracted
#     and run behind a `tee` like Phase 2) remove the dir on a process-group
#     HUP, a process-group TERM, and a second Ctrl-C during teardown;
#   - the pull hint reads only what the step logged, and fits the mode.
# The Phase 2 wiring checks at the end are best-effort source-text checks.
#
# Run:  bash tests/shell/test_ghcr_auth.sh
# The check() bodies are eval-ed strings, so single-quoted $-expressions are
# intended (SC2016), and some variables are read only inside them (SC2034).
# shellcheck disable=SC2016,SC2034
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HELPER="$ROOT/scripts/test/_ghcr_auth.sh"
PHASE2="$ROOT/scripts/test/test-upgrade-stack.sh"
[ -f "$HELPER" ] || { echo "missing $HELPER" >&2; exit 2; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/yuzu_test_ghcr_auth.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

TOKEN="ghp_yuzuTestSecret$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
b64() { printf '%s' "$1" | base64 | tr -d '\n'; }
TOKEN_B64="$(b64 "ghcr-token:$TOKEN")"

pass=0 fail=0
ok()  { printf '  [pass] %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf '  [FAIL] %s\n' "$1"; fail=$((fail + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# --- fake user docker dir + stub docker ------------------------------------
FAKEHOME="$TMP/home"
mkdir -p "$FAKEHOME/.docker/cli-plugins" "$FAKEHOME/custom/cli-plugins"
printf '{"auths":{"ghcr.io":{}},"credsStore":"osxkeychain","currentContext":"orbstack"}\n' \
    > "$FAKEHOME/.docker/config.json"
USER_CFG_SUM="$(cksum < "$FAKEHOME/.docker/config.json")"

STUBBIN="$TMP/bin"
mkdir -p "$STUBBIN"
cat > "$STUBBIN/docker" <<'STUB'
#!/usr/bin/env bash
# Stub docker. Logs argv; answers the calls the helper and cleanup() make.
printf '%s\n' "$*" >> "$STUB_LOG/argv.log"
env | grep -q '^GHCR_TOKEN=' && echo leaked >> "$STUB_LOG/env_token"
cfg="${DOCKER_CONFIG:-$HOME/.docker}"
case "$1 ${2:-}" in
  "context inspect")
    if [[ "$*" == *TLSMaterial* ]]; then echo "${STUB_TLS_N:-0}"
    else echo "unix:///stub/docker.sock"; fi ;;
  "info --format")
    if [[ "${STUB_ENGINE_SWITCH:-0}" == 1 && "$cfg" != "$HOME/.docker" && "$cfg" != custom ]]; then
      echo "engine-OTHER"
    else
      echo "engine-1234"
    fi ;;
  "compose version")
    [[ "${STUB_NO_COMPOSE:-0}" == 1 ]] && exit 1
    if [[ "${STUB_COMPOSE_SLEEP:-0}" != 0 ]]; then
      echo "$cfg" > "$STUB_LOG/dir"     # lets sig_case signal mid-probe
      sleep "$STUB_COMPOSE_SLEEP"
    fi
    echo "Docker Compose version stub" ;;
  login*) echo "login called" >> "$STUB_LOG/login_called"; exit 1 ;;
  *)
    if [[ "$1" == compose && "$*" == *" down "* ]]; then
      echo down > "$STUB_LOG/down_started"
      cp "$cfg/config.json" "$STUB_LOG/cfg_at_down" 2>/dev/null || true
      sleep "${STUB_DOWN_SLEEP:-0}"
      echo down > "$STUB_LOG/down_done"
    fi ;;
esac
STUB
chmod +x "$STUBBIN/docker"

# run_case NAME [ENV...]: runs begin in a fresh bash with xtrace on, snapshots
# the throwaway config, scrubs, then ghcr_auth_end. Writes into $TMP/NAME.
run_case() {
    local name="$1"; shift
    local d="$TMP/$name"; mkdir -p "$d"
    : > "$d/argv.log"
    env -i PATH="$STUBBIN:/usr/bin:/bin" HOME="$FAKEHOME" TMPDIR="$TMP" \
        STUB_LOG="$d" "$@" \
        bash -c '
            set -x
            . "$1"
            rc=0
            ghcr_auth_begin || rc=$?
            xf=$-
            { set +x; } 2>/dev/null
            echo "$xf" > "$STUB_LOG/xflags"
            echo "$rc" > "$STUB_LOG/rc"
            echo "$GHCR_AUTH_DIR" > "$STUB_LOG/dir"
            echo "$GHCR_AUTH_MODE" > "$STUB_LOG/mode"
            echo "${DOCKER_CONFIG-<unset>}" > "$STUB_LOG/cfg_after"
            echo "${DOCKER_HOST-<unset>}" > "$STUB_LOG/host_after"
            echo "${GHCR_TOKEN-<unset>}" > "$STUB_LOG/token_after"
            if [[ -n "$GHCR_AUTH_DIR" ]]; then
                cp "$GHCR_AUTH_DIR/config.json" "$STUB_LOG/config.json"
                { stat -c "%a" "$GHCR_AUTH_DIR" 2>/dev/null || stat -f "%Lp" "$GHCR_AUTH_DIR"; } > "$STUB_LOG/dir_mode"
                { stat -c "%a" "$GHCR_AUTH_DIR/config.json" 2>/dev/null || stat -f "%Lp" "$GHCR_AUTH_DIR/config.json"; } > "$STUB_LOG/cfg_mode"
                readlink "$GHCR_AUTH_DIR/cli-plugins" > "$STUB_LOG/plugins_link" 2>/dev/null || true
                ghcr_auth_scrub
                cp "$GHCR_AUTH_DIR/config.json" "$STUB_LOG/config_scrubbed.json"
                echo "$GHCR_AUTH_MODE" > "$STUB_LOG/mode_scrubbed"
            fi
            ghcr_auth_end
        ' _ "$HELPER" > "$d/out" 2>&1 || true
}
leftovers() { compgen -G "$TMP/yuzu-ghcr-auth.*" >/dev/null; }

echo "case: GHCR_TOKEN set"
run_case tok GHCR_TOKEN="$TOKEN"
D="$TMP/tok"
check "begin returns 0, mode token" '[[ "$(cat "$D/rc")/$(cat "$D/mode")" == 0/token ]]'
check "token never in any docker argv" '! grep -qF "$TOKEN" "$D/argv.log"'
check "base64 credential never in any docker argv" '! grep -qF "$TOKEN_B64" "$D/argv.log"'
check "no docker login is ever run" '[[ ! -e "$D/login_called" ]] && ! grep -q "^login" "$D/argv.log"'
check "no docker child saw GHCR_TOKEN in its environment" '[[ ! -e "$D/env_token" ]]'
check "xtrace is back on after ghcr_auth_begin" '[[ "$(cat "$D/xflags")" == *x* ]]'
check "token and credential absent from stdout/stderr under set -x" '! grep -qF "$TOKEN" "$D/out" && ! grep -qF "$TOKEN_B64" "$D/out"'
check "config.json is base64(ghcr-token:token), no credsStore" '[[ "$(cat "$D/config.json")" == "{\"auths\":{\"ghcr.io\":{\"auth\":\"$TOKEN_B64\"}}}" ]]'
check "throwaway dir mode 700, config.json 600" '[[ "$(cat "$D/dir_mode")/$(cat "$D/cfg_mode")" == 700/600 ]]'
check "throwaway dir is TMPDIR/yuzu-ghcr-auth.*" '[[ "$(cat "$D/dir")" == "$TMP"/yuzu-ghcr-auth.* ]]'
check "context endpoint carried as DOCKER_HOST" '[[ "$(cat "$D/host_after")" == unix:///stub/docker.sock ]]'
check "cli-plugins linked by absolute path" '[[ "$(cat "$D/plugins_link")" == "$(cd "$FAKEHOME/.docker" && pwd -P)/cli-plugins" ]]'
check "GHCR_TOKEN unset after begin" '[[ "$(cat "$D/token_after")" == "<unset>" ]]'
check "scrub drops the credential" '[[ "$(cat "$D/config_scrubbed.json")" == "{\"auths\":{\"ghcr.io\":{}}}" && "$(cat "$D/mode_scrubbed")" == anonymous ]]'
check "dir removed by ghcr_auth_end" '[[ ! -e "$(cat "$D/dir")" ]]'
check "user config.json unchanged" '[[ "$(cksum < "$FAKEHOME/.docker/config.json")" == "$USER_CFG_SUM" ]]'

echo "case: GHCR_USERNAME honoured"
run_case user GHCR_TOKEN="$TOKEN" GHCR_USERNAME=alice
check "credential is base64(alice:token)" 'grep -qF "\"auth\":\"$(b64 "alice:$TOKEN")\"" "$TMP/user/config.json"'

echo "case: no GHCR_TOKEN (the common, public-image case)"
run_case anon
D="$TMP/anon"
check "begin returns 0, mode anonymous" '[[ "$(cat "$D/rc")/$(cat "$D/mode")" == 0/anonymous ]]'
check "anonymous auths entry, no credsStore" '[[ "$(cat "$D/config.json")" == "{\"auths\":{\"ghcr.io\":{}}}" ]]'
check "DOCKER_CONFIG and DOCKER_HOST point at the throwaway config" '[[ "$(cat "$D/cfg_after")" == "$(cat "$D/dir")" && "$(cat "$D/host_after")" == unix:///stub/docker.sock ]]'
check "dir removed by ghcr_auth_end" '[[ ! -e "$(cat "$D/dir")" ]]'

echo "case: GHCR_TOKEN set but empty"
run_case empty GHCR_TOKEN=
check "warns, pulls anonymously" '[[ "$(cat "$TMP/empty/mode")" == anonymous ]] && grep -q "set but empty" "$TMP/empty/out"'

# Failure cases: with a token they fail closed, without one they fall back.
for f in "engine STUB_ENGINE_SWITCH=1 different.engine" \
         "tls STUB_TLS_N=1 TLS.material" \
         "compose STUB_NO_COMPOSE=1 compose.is.not.reachable"; do
    read -r name knob msg <<<"$f"
    echo "case: $name failure"
    run_case "${name}_tok" GHCR_TOKEN="$TOKEN" "$knob"
    D="$TMP/${name}_tok"
    check "with token: begin returns 1 and names the cause" '[[ "$(cat "$D/rc")" == 1 ]] && grep -Eq "$msg" "$D/out"'
    check "with token: DOCKER_CONFIG/DOCKER_HOST restored (unset), no dir" '[[ "$(cat "$D/cfg_after")/$(cat "$D/host_after")" == "<unset>/<unset>" && -z "$(cat "$D/dir")" ]] && ! leftovers'
    check "with token: token absent from output" '! grep -qF "$TOKEN" "$D/out"'
    run_case "${name}_anon" "$knob"
    D="$TMP/${name}_anon"
    check "without token: returns 0, warns, falls back to the user config" '[[ "$(cat "$D/rc")/$(cat "$D/cfg_after")" == "0/<unset>" ]] && grep -q "warning" "$D/out"'
    check "without token: no leftover dir" '! leftovers'
done

echo "case: config.json write fails or is short (ENOSPC stand-in)"
# A printf FUNCTION shadows the builtin inside the helper: the config write
# (the only printf with a '%s\n' format and a redirect) writes a truncated
# body, the way a full disk would.
for m in tok anon; do
    d="$TMP/short_$m"; mkdir -p "$d"; : > "$d/argv.log"
    extra=(); [[ $m == tok ]] && extra=(GHCR_TOKEN="$TOKEN")
    env -i PATH="$STUBBIN:/usr/bin:/bin" HOME="$FAKEHOME" TMPDIR="$TMP" STUB_LOG="$d" ${extra[@]+"${extra[@]}"} \
        bash -c '
            . "$1"
            printf() { if [[ "$1" == "%s\n" && "$2" == "{\"auths\""* ]]; then builtin printf "{\"au"; else builtin printf "$@"; fi; }
            rc=0; ghcr_auth_begin || rc=$?
            echo "$rc|${DOCKER_CONFIG-<unset>}|$GHCR_AUTH_DIR" > "$STUB_LOG/res"
        ' _ "$HELPER" > "$d/out" 2>&1 || true
done
check "short write, token: fails closed, nothing exported, no dir" '[[ "$(cat "$TMP/short_tok/res")" == "1|<unset>|" ]] && ! leftovers'
check "short write, no token: falls back, nothing exported, no dir" '[[ "$(cat "$TMP/short_anon/res")" == "0|<unset>|" ]] && grep -q "could not write" "$TMP/short_anon/out" && ! leftovers'
check "short write: docker never saw the throwaway config" '! grep -q "compose version" "$TMP/short_tok/argv.log"'

echo "case: the throwaway dir cannot be removed"
if [[ "$(id -u)" -eq 0 ]]; then
    printf '  [skip] survivor warning: root ignores directory permissions\n'
else
    d="$TMP/survive"; mkdir -p "$d"; : > "$d/argv.log"
    env -i PATH="$STUBBIN:/usr/bin:/bin" HOME="$FAKEHOME" TMPDIR="$TMP" STUB_LOG="$d" \
        bash -c '
            . "$1"
            ghcr_auth_begin >/dev/null 2>&1
            dir=$GHCR_AUTH_DIR; chmod 500 "$dir"
            ghcr_auth_end
            chmod 700 "$dir"; rm -rf "$dir"
        ' _ "$HELPER" > "$d/out" 2>&1 || true
    check "a surviving dir is reported, not silently forgotten" 'grep -q "could not remove" "$d/out"'
fi

echo "case: GHCR_USERNAME with ':' and a token with a trailing CR"
run_case colon GHCR_TOKEN="$TOKEN" GHCR_USERNAME=a:b
check "username with ':' refused with a token" '[[ "$(cat "$TMP/colon/rc")" == 1 ]] && grep -q "must not contain" "$TMP/colon/out"'
run_case cr GHCR_TOKEN="$TOKEN"$'\r'
check "trailing CR stripped from the token" '[[ "$(cat "$TMP/cr/config.json")" == "{\"auths\":{\"ghcr.io\":{\"auth\":\"$TOKEN_B64\"}}}" ]]'

echo "case: caller already set DOCKER_CONFIG (relative) and DOCKER_HOST"
( cd "$FAKEHOME" && run_case preset GHCR_TOKEN="$TOKEN" DOCKER_CONFIG=custom DOCKER_HOST=tcp://preset:2375 )
D="$TMP/preset"
check "cli-plugins linked from the caller's DOCKER_CONFIG, absolute" '[[ "$(cat "$D/plugins_link")" == "$(cd "$FAKEHOME/custom" && pwd -P)/cli-plugins" ]]'
check "caller's DOCKER_HOST kept" '[[ "$(cat "$D/host_after")" == tcp://preset:2375 ]]'
( cd "$FAKEHOME" && run_case presetfail GHCR_TOKEN="$TOKEN" DOCKER_CONFIG=custom DOCKER_HOST=tcp://preset:2375 STUB_ENGINE_SWITCH=1 )
D="$TMP/presetfail"
check "on failure DOCKER_CONFIG and DOCKER_HOST restored exactly" '[[ "$(cat "$D/rc")|$(cat "$D/cfg_after")|$(cat "$D/host_after")" == "1|custom|tcp://preset:2375" ]]'

echo "case: pull hint"
hint() { # hint MODE LOG OFFSET
    env -i PATH="/usr/bin:/bin" bash -c '. "$1"; GHCR_AUTH_MODE="$2"; ghcr_auth_pull_hint "$3" "$4"' \
        _ "$HELPER" "$1" "$2" "$3" 2>&1
}
printf 'old run: error getting credentials - User interaction is not allowed.\n' > "$TMP/h.log"
off=$(wc -c < "$TMP/h.log" | tr -d ' ')
printf 'manifest unknown\n' >> "$TMP/h.log"
check "no hint from lines logged before the step" '[[ -z "$(hint "" "$TMP/h.log" "$off")" ]]'
printf 'error getting credentials - err: exit status 1, out: `User interaction is not allowed.`\n' >> "$TMP/h.log"
check "keychain hint on the fallback path" '[[ "$(hint "" "$TMP/h.log" "$off")" == *keychain* ]]'
printf 'Error response from daemon: denied: denied\n' > "$TMP/d.log"
check "token mode: a denial names read:packages" '[[ "$(hint token "$TMP/d.log" 0)" == *read:packages* ]]'
printf 'toomanyrequests: retry later\n' > "$TMP/r.log"
check "anonymous mode: a rate limit suggests GHCR_TOKEN" '[[ "$(hint anonymous "$TMP/r.log" 0)" == *"rate-limited"* ]]'
check "anonymous mode: a denial suggests GHCR_TOKEN" '[[ "$(hint anonymous "$TMP/d.log" 0)" == *GHCR_TOKEN* ]]'

# --- the REAL cleanup() and trap lines from test-upgrade-stack.sh ----------
sed -n '/^cleanup() {/,/^}/p' "$PHASE2" > "$TMP/cleanup.sh"
grep -E "^trap (cleanup EXIT|'trap \":\" INT TERM HUP; exit 1[0-9]+' (INT|TERM|HUP)|':' PIPE)$" "$PHASE2" > "$TMP/traps.sh" || true
check "extracted cleanup() and its five trap lines" '[[ -s "$TMP/cleanup.sh" && $(wc -l < "$TMP/traps.sh") -eq 5 ]]'

# sig_case NAME HOW: start a Phase 2-shaped harness (output through a tee
# process substitution, the real cleanup() and traps) in its own process
# group, then signal it the way an ssh drop, a harness cancel or an
# impatient operator would.
sig_case() {
    local name="$1" how="$2" d="$TMP/sig_$1" down_sleep="${3:-1}" compose_sleep="${4:-0}"
    mkdir -p "$d"; : > "$d/argv.log"
    set -m
    # A shell cannot trap a signal that was ignored when it started (nohup, or a background
    # launch, ignores HUP or INT), so the harness starts with both at their defaults.
    python3 -c 'import os, signal, sys
for s in (signal.SIGHUP, signal.SIGINT):
    signal.signal(s, signal.SIG_DFL)
os.execvp(sys.argv[1], sys.argv[1:])' \
        env -i PATH="$STUBBIN:/usr/bin:/bin" HOME="$FAKEHOME" TMPDIR="$TMP" STUB_LOG="$d" \
        GHCR_TOKEN="$TOKEN" STUB_DOWN_SLEEP="$down_sleep" STUB_COMPOSE_SLEEP="$compose_sleep" \
        bash -c '
            . "$1"
            exec > >(tee -a "$STUB_LOG/console.log") 2>&1
            info() { printf "  -> %s\n" "$*"; }
            warn() { printf "  !! %s\n" "$*"; }
            KEEP_STACK=0 PROJECT_NAME=p NEW_VERSION=v CONFIG_FILE=/dev/null HERE=/nonexistent
            . "$2"; . "$3"
            ghcr_auth_begin >/dev/null 2>&1 || exit 9
            echo "$GHCR_AUTH_DIR" > "$STUB_LOG/dir"
            while :; do sleep 0.1; done
        ' _ "$HELPER" "$TMP/cleanup.sh" "$TMP/traps.sh" >/dev/null 2>&1 &
    local pid=$!
    set +m
    for _ in $(seq 50); do [[ -s "$d/dir" ]] && break; sleep 0.1; done
    case "$how" in
        group-HUP)  kill -HUP -- "-$pid" 2>/dev/null || true ;;
        group-TERM) kill -TERM -- "-$pid" 2>/dev/null || true ;;
        double-INT)
            kill -INT "$pid" 2>/dev/null || true
            for _ in $(seq 50); do [[ -e "$d/down_started" ]] && break; sleep 0.1; done
            kill -INT "$pid" 2>/dev/null || true ;;
        group-double-INT)
            # A real Ctrl-C reaches the whole group, the compose child too.
            kill -INT -- "-$pid" 2>/dev/null || true
            for _ in $(seq 50); do [[ -e "$d/down_started" ]] && break; sleep 0.1; done
            kill -INT -- "-$pid" 2>/dev/null || true ;;
    esac
    for _ in $(seq 80); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$pid" 2>/dev/null; then
        bad "$how: harness still running 8 s after the signal"
        kill -KILL -- "-$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
    SIGDIR="$(cat "$d/dir" 2>/dev/null || true)"
    check "$how: dir existed before the signal" '[[ -n "$SIGDIR" ]]'
    check "$how: dir removed by the real cleanup()" '[[ -n "$SIGDIR" && ! -e "$SIGDIR" ]]'
}
echo "case: signals against the real cleanup()"
sig_case hup group-HUP
sig_case term group-TERM
# HUP while begin is still in its `docker compose version` probe (stub sleeps
# 30 s): the credential is already on disk, so the scrub must still run.
sig_case probe group-HUP 0 30
check "HUP mid-probe: teardown saw the scrubbed throwaway config" '[[ "$(cat "$TMP/sig_probe/cfg_at_down" 2>/dev/null)" == "{\"auths\":{\"ghcr.io\":{}}}" ]]'
sig_case dint double-INT
check "double-INT: the second Ctrl-C did not cut teardown short" '[[ -e "$TMP/sig_dint/down_done" ]]'
# A hung `compose down` (stub sleeps 60 s): the second group Ctrl-C must
# stop it, and the dir must still be removed (checked inside sig_case).
sig_case gdint group-double-INT 60
check "group-double-INT: a hung teardown was interruptible" '[[ -e "$TMP/sig_gdint/down_started" && ! -e "$TMP/sig_gdint/down_done" ]]'

echo "case: Phase 2 wiring (best-effort source-text checks)"
first_begin=$(grep -n '^if ! ghcr_auth_begin' "$PHASE2" | head -1 | cut -d: -f1)
first_pull=$(grep -n 'pull >> "\$LOG_FILE"' "$PHASE2" | head -1 | cut -d: -f1)
unexport=$(grep -n '^\[\[ -n "\${GHCR_TOKEN+set}" \]\] && export -n GHCR_TOKEN$' "$PHASE2" | head -1 | cut -d: -f1 || true)
first_tee=$(grep -n 'exec > >(tee' "$PHASE2" | head -1 | cut -d: -f1 || true)
first_probe=$(grep -n '^if ! docker_available' "$PHASE2" | head -1 | cut -d: -f1 || true)
# The first line that is not blank, a comment or `set -uo pipefail`.
first_cmd=$(grep -nvE '^[[:space:]]*(#|$)|^set -uo pipefail$' "$PHASE2" | head -1 | cut -d: -f1 || true)
check "GHCR_TOKEN's export is dropped before any other command" '[[ -n "$unexport" && $unexport -eq $first_cmd && $unexport -lt $first_probe && $unexport -lt $first_tee ]]'
check "ghcr_auth_begin runs before the first pull" '[[ -n "$first_begin" && -n "$first_pull" && $first_begin -lt $first_pull ]]'
check "cleanup() first sets no-op INT/TERM/HUP/PIPE handlers, then scrubs" '[[ "$(sed -n 2p "$TMP/cleanup.sh" | tr -d " ")" == "trap'"':'"'INTTERMHUPPIPE" && "$(sed -n 3p "$TMP/cleanup.sh" | tr -d " ")" == ghcr_auth_scrub ]]'
check "cleanup() ends with ghcr_auth_end" '[[ "$(tail -2 "$TMP/cleanup.sh" | head -1 | tr -d " ")" == ghcr_auth_end ]]'
check "pull hint wired after both pulls, each with its own offset" '[[ $(grep -c "ghcr_auth_pull_hint \"\$LOG_FILE\" \"\$PULL_LOG_OFF\"" "$PHASE2") -eq 2 && $(grep -c "PULL_LOG_OFF=\$(ghcr_auth_log_offset" "$PHASE2") -eq 2 ]]'

echo
echo "ghcr_auth: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
