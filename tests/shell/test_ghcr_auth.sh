#!/usr/bin/env bash
# test_ghcr_auth.sh — hermetic tests for scripts/test/_ghcr_auth.sh, the opt-in
# ghcr.io login that /test Phase 2 (scripts/test/test-upgrade-stack.sh) runs
# when GHCR_TOKEN is set.
#
# A stub `docker` on PATH records every invocation's argv, the stdin of
# `docker login`, and the DOCKER_CONFIG it saw. Pins the secret-handling
# contract stated in the helper's header:
#   - the token is never in any docker argv, never in stdout/stderr (even
#     under `set -x`), and reaches `docker login` only on stdin;
#   - the throwaway DOCKER_CONFIG is mode 0700, carries the user's context
#     and cli-plugins, and is removed by ghcr_auth_end, on a login failure,
#     on an engine mismatch, and on SIGTERM through the script's trap;
#   - the user's own config.json is never modified;
#   - GHCR_TOKEN unset = no docker login and no DOCKER_CONFIG change.
#
# Run:  bash tests/shell/test_ghcr_auth.sh
# The check() bodies are eval-ed strings, so single-quoted $-expressions are
# intended (SC2016), and USER_CFG_SUM is read inside one (SC2034).
# shellcheck disable=SC2016,SC2034
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || { cd "$(dirname "$0")/../.." && pwd; })"
HELPER="$ROOT/scripts/test/_ghcr_auth.sh"
PHASE2="$ROOT/scripts/test/test-upgrade-stack.sh"
[ -f "$HELPER" ] || { echo "missing $HELPER" >&2; exit 2; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/yuzu_test_ghcr_auth.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

TOKEN="ghp_yuzuTestSecret$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"

pass=0 fail=0
ok()  { printf '  [pass] %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf '  [FAIL] %s\n' "$1"; fail=$((fail + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# --- fake user docker dir + stub docker ------------------------------------
FAKEHOME="$TMP/home"
mkdir -p "$FAKEHOME/.docker/cli-plugins" "$FAKEHOME/.docker/contexts/meta/abc"
printf '{"auths":{"ghcr.io":{}},"credsStore":"osxkeychain","currentContext":"orbstack"}\n' \
    > "$FAKEHOME/.docker/config.json"
printf '{"Name":"orbstack"}\n' > "$FAKEHOME/.docker/contexts/meta/abc/meta.json"
USER_CFG_SUM="$(cksum < "$FAKEHOME/.docker/config.json")"

STUBBIN="$TMP/bin"
mkdir -p "$STUBBIN"
cat > "$STUBBIN/docker" <<'STUB'
#!/usr/bin/env bash
# Stub docker. Logs argv; for `login` logs stdin, DOCKER_CONFIG and its mode.
printf '%s\n' "$*" >> "$STUB_LOG/argv.log"
cfg="${DOCKER_CONFIG:-$HOME/.docker}"
case "$1" in
  context) echo "orbstack" ;;
  info)
    if [[ "${STUB_ENGINE_SWITCH:-0}" == 1 && "$cfg" != "$HOME/.docker" ]]; then
      echo "engine-OTHER"
    else
      echo "engine-1234"
    fi ;;
  login)
    cat >> "$STUB_LOG/stdin.log"
    printf '%s\n' "$cfg" > "$STUB_LOG/login_cfg"
    { stat -c '%a' "$cfg" 2>/dev/null || stat -f '%Lp' "$cfg"; } \
      > "$STUB_LOG/login_mode"
    [[ -L "$cfg/cli-plugins" ]] && echo yes > "$STUB_LOG/login_plugins"
    [[ -f "$cfg/contexts/meta/abc/meta.json" ]] && echo yes > "$STUB_LOG/login_contexts"
    cp "$cfg/config.json" "$STUB_LOG/login_config.json"
    if [[ "${STUB_LOGIN_FAIL:-0}" == 1 ]]; then
      echo "Error response from daemon: denied: denied" >&2; exit 1
    fi
    echo "Login Succeeded" ;;
  *) : ;;
esac
STUB
chmod +x "$STUBBIN/docker"

# run_case NAME [ENV...] -- runs begin (+ end) in a fresh bash, with xtrace on.
# Writes $TMP/NAME/{out,rc,dir,cfg_after,token_after}.
run_case() {
    local name="$1"; shift
    local d="$TMP/$name"; mkdir -p "$d"
    : > "$d/argv.log"
    env -i PATH="$STUBBIN:/usr/bin:/bin" HOME="$FAKEHOME" TMPDIR="$TMP" \
        STUB_LOG="$d" GHCR_TOKEN="$TOKEN" "$@" \
        bash -c '
            set -x
            . "$1"
            rc=0
            ghcr_auth_begin || rc=$?
            { set +x; } 2>/dev/null
            echo "$rc" > "$STUB_LOG/rc"
            echo "$GHCR_AUTH_DIR" > "$STUB_LOG/dir"
            echo "${DOCKER_CONFIG-<unset>}" > "$STUB_LOG/cfg_after"
            echo "${GHCR_TOKEN-<unset>}" > "$STUB_LOG/token_after"
            ghcr_auth_end
        ' _ "$HELPER" > "$d/out" 2>&1 || true
}

echo "case: token set, login succeeds"
run_case ok
D="$TMP/ok"
check "begin returns 0" '[[ "$(cat "$D/rc")" == 0 ]]'
check "token never in any docker argv" '! grep -qF "$TOKEN" "$D/argv.log"'
check "docker login used --password-stdin" 'grep -q -- "^login ghcr.io --username ghcr-token --password-stdin$" "$D/argv.log"'
check "no -p/--password flag in argv" '! grep -Eq -- "(^| )(-p|--password)( |=|$)" "$D/argv.log"'
check "token delivered on stdin" '[[ "$(cat "$D/stdin.log")" == "$TOKEN" ]]'
check "token absent from stdout/stderr under set -x" '! grep -qF "$TOKEN" "$D/out"'
check "login ran against a throwaway DOCKER_CONFIG" '[[ "$(cat "$D/login_cfg")" == "$TMP"/yuzu-ghcr-auth.* ]]'
check "throwaway dir is mode 700" '[[ "$(cat "$D/login_mode")" == 700 ]]'
check "cli-plugins linked in" '[[ -f "$D/login_plugins" ]]'
check "contexts copied in" '[[ -f "$D/login_contexts" ]]'
check "current context preserved" 'grep -q "\"currentContext\":\"orbstack\"" "$D/login_config.json"'
check "no credsStore in the throwaway config" '! grep -q credsStore "$D/login_config.json"'
check "auths entry seeded (else docker falls back to the keychain)" 'grep -q "\"auths\":{\"ghcr.io\":{}}" "$D/login_config.json"'
check "DOCKER_CONFIG exported to the throwaway dir" '[[ "$(cat "$D/cfg_after")" == "$(cat "$D/login_cfg")" ]]'
check "GHCR_TOKEN unset after begin" '[[ "$(cat "$D/token_after")" == "<unset>" ]]'
check "throwaway dir removed by ghcr_auth_end" '[[ ! -e "$(cat "$D/login_cfg")" ]]'
check "user config.json unchanged" '[[ "$(cksum < "$FAKEHOME/.docker/config.json")" == "$USER_CFG_SUM" ]]'

echo "case: GHCR_USER honoured"
run_case user GHCR_USER=alice
check "username from GHCR_USER" 'grep -q -- "^login ghcr.io --username alice --password-stdin$" "$TMP/user/argv.log"'

echo "case: login fails"
run_case loginfail STUB_LOGIN_FAIL=1
D="$TMP/loginfail"
check "begin returns 1" '[[ "$(cat "$D/rc")" == 1 ]]'
check "dir removed on failure" '[[ ! -e "$(cat "$D/login_cfg")" && -z "$(cat "$D/dir")" ]]'
check "DOCKER_CONFIG restored (unset)" '[[ "$(cat "$D/cfg_after")" == "<unset>" ]]'
check "token absent from output on failure" '! grep -qF "$TOKEN" "$D/out"'
check "GHCR_TOKEN unset after failed begin" '[[ "$(cat "$D/token_after")" == "<unset>" ]]'

echo "case: throwaway config reaches a different engine"
run_case engine STUB_ENGINE_SWITCH=1
D="$TMP/engine"
check "begin returns 1" '[[ "$(cat "$D/rc")" == 1 ]]'
check "no docker login attempted" '! grep -q "^login" "$D/argv.log"'
check "no leftover yuzu-ghcr-auth dir" '! compgen -G "$TMP/yuzu-ghcr-auth.*" >/dev/null'
check "names the refusal" 'grep -q "different engine" "$D/out"'

echo "case: GHCR_TOKEN unset"
d="$TMP/notoken"; mkdir -p "$d"; : > "$d/argv.log"
env -i PATH="$STUBBIN:/usr/bin:/bin" HOME="$FAKEHOME" TMPDIR="$TMP" STUB_LOG="$d" \
    bash -c '. "$1"; ghcr_auth_begin; echo "rc=$? cfg=${DOCKER_CONFIG-<unset>} dir=[$GHCR_AUTH_DIR]"' _ "$HELPER" \
    > "$d/out" 2>&1 || true
check "no-op: rc 0, DOCKER_CONFIG untouched, no dir" 'grep -qx "rc=0 cfg=<unset> dir=\[\]" "$d/out"'
check "no-op: docker never called" '[[ ! -s "$d/argv.log" ]]'

echo "case: keychain hint"
printf 'error getting credentials - err: exit status 1, out: `User interaction is not allowed.`\n' > "$TMP/kc.log"
hint="$(env -i PATH="/usr/bin:/bin" bash -c '. "$1"; ghcr_auth_keychain_hint "$2"' _ "$HELPER" "$TMP/kc.log" 2>&1)"
check "hint names GHCR_TOKEN on a keychain failure" '[[ "$hint" == *GHCR_TOKEN* ]]'
printf 'manifest unknown\n' > "$TMP/other.log"
hint="$(env -i PATH="/usr/bin:/bin" bash -c '. "$1"; ghcr_auth_keychain_hint "$2"' _ "$HELPER" "$TMP/other.log" 2>&1)"
check "no hint on an unrelated failure" '[[ -z "$hint" ]]'

echo "case: SIGTERM removes the dir through the Phase 2 trap shape"
d="$TMP/sig"; mkdir -p "$d"; : > "$d/argv.log"
env -i PATH="$STUBBIN:/usr/bin:/bin" HOME="$FAKEHOME" TMPDIR="$TMP" STUB_LOG="$d" GHCR_TOKEN="$TOKEN" \
    bash -c '
        . "$1"
        trap ghcr_auth_end EXIT
        trap "exit 143" TERM
        ghcr_auth_begin >/dev/null 2>&1 || exit 9
        echo "$GHCR_AUTH_DIR" > "$STUB_LOG/dir"
        while :; do sleep 0.1; done
    ' _ "$HELPER" &
pid=$!
for _ in $(seq 50); do [[ -s "$d/dir" ]] && break; sleep 0.1; done
sigdir="$(cat "$d/dir" 2>/dev/null || true)"
kill -TERM "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true
check "dir existed before the signal" '[[ -n "$sigdir" ]]'
check "dir removed after SIGTERM" '[[ -n "$sigdir" && ! -e "$sigdir" ]]'

echo "case: Phase 2 wiring (lexical)"
first_begin=$(grep -n '^if ! ghcr_auth_begin' "$PHASE2" | head -1 | cut -d: -f1)
first_pull=$(grep -n 'pull >> "\$LOG_FILE"' "$PHASE2" | head -1 | cut -d: -f1)
check "ghcr_auth_begin runs before the first pull" '[[ -n "$first_begin" && -n "$first_pull" && $first_begin -lt $first_pull ]]'
check "EXIT trap is unconditional" 'grep -qx "trap cleanup EXIT" "$PHASE2"'
check "cleanup calls ghcr_auth_end" 'sed -n "/^cleanup() {/,/^}/p" "$PHASE2" | grep -q ghcr_auth_end'
check "TERM is turned into an exit" 'grep -q "^trap .exit 143. TERM" "$PHASE2"'

echo
echo "ghcr_auth: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
