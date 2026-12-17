#!/usr/bin/env bash
# test_metrics_preauth_live.sh -- live contract test for the /metrics branches of the pre-routing
# handler in server/core/src/server.cpp, driven through the real yuzu-server binary (#8776).
#
# The pure decisions (`metrics_loopback_peer_exempt`, `unauthenticated_answer`) have unit
# coverage and the handler's source text is pinned lexically, but nothing else makes a request
# through the real lambda. Three server boots, one per configuration; every row names the exact
# status it expects, never "not 200".
#
#   DEFAULT          (no metrics flag)
#     d1  no credential, direct loopback peer      401, A4 JSON error body, X-Correlation-Id, WWW-Authenticate: Bearer
#     d2  wrong bearer token                       401, the same JSON body
#     d3  no credential, peer 127.0.0.2            401 (a peer other than 127.0.0.1 is refused)
#     d4  a signed-in cookie session               200 (the gate does not refuse a real session)
#     d5  a valid API bearer token, minted with that session   200 (the documented scrape credential)
#   TRUST-LOOPBACK   (--metrics-trust-loopback)
#     t1  direct loopback peer, no forwarding      200
#     t2  the same with each of the six forwarding-evidence headers   401 each
#     t3  peer 127.0.0.2                           401 (only 127.0.0.1 and ::1 are exempt)
#   NO-AUTH          (--metrics-no-auth)
#     n1  direct loopback peer                     200
#     n2  peer 127.0.0.2                           200 (a loopback-ranged peer other than 127.0.0.1)
#     n3  with a forwarding header                 200
#
# Peer 127.0.0.2: the server listens on 127.0.0.1 only and curl connects with `--interface
# 127.0.0.2`, so the server sees a source address that is loopback-ranged but not the exempt
# 127.0.0.1. Linux routes all of 127/8 locally; where it does not (macOS without an alias) the rows
# that need it are SKIPPED on a developer box and FAIL under CI.
#
# Mutation check (done by hand when this file changes, recorded in the PR): break each branch of
# the pre-routing handler in turn and the matching rows go red --
#   treat every request as having no forwarding evidence      -> t2 (200, not 401)
#   admit when the trust flag is set whatever the peer, and when
#   the peer is exempt without the flag                       -> d1 d2 t2 t3 (200, not 401)
#   ignore `metrics_require_auth`                             -> n1 n2 n3 (401, not 200)
#   admit /metrics before any check                           -> d1 d2 d3 t2 t3
#   answer /metrics with the sign-in redirect, not the 401    -> d1 d2 d3 t2 t3 (302, not 401)
#
# Postgres: the server fails closed without it, so this needs YUZU_TEST_POSTGRES_DSN (each boot
# gets its own uniquely named database, dropped on exit). Skip-vs-fail: on a developer box a missing
# prerequisite (binary, DSN, psql, python3, curl) is a SKIP; when GITHUB_ACTIONS=true or
# YUZU_SERVER_BIN is set (an explicit request to run it) the same condition is a FAIL, so a CI step
# can never go green without having run.
#
# Run:  bash tests/shell/test_metrics_preauth_live.sh
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || { cd "$(dirname "$0")/../.." && pwd; })"
REQUIRED=0
if [ "${GITHUB_ACTIONS:-}" = "true" ] || [ -n "${YUZU_SERVER_BIN:-}" ]; then REQUIRED=1; fi
skip_or_fail() {
  if [ "$REQUIRED" = 1 ]; then
    echo "FAIL: $1 (required: GITHUB_ACTIONS=true or YUZU_SERVER_BIN is set)" >&2
    exit 1
  fi
  echo "SKIP: $1" >&2
  exit 0
}

BIN=""
if [ -n "${YUZU_SERVER_BIN:-}" ]; then
  # An explicit binary is the one under test: never substitute a discovered one.
  [ -x "${YUZU_SERVER_BIN}" ] || skip_or_fail "YUZU_SERVER_BIN is not an executable file: ${YUZU_SERVER_BIN}"
  BIN="${YUZU_SERVER_BIN}"
else
  for d in build-linux build-macos build-windows; do
    for p in "$ROOT/$d/server/core/yuzu-server" "$ROOT/$d/server/core/yuzu-server.exe"; do
      [ -x "$p" ] && BIN="$p" && break
    done
    [ -n "$BIN" ] && break
  done
fi
[ -n "$BIN" ] || skip_or_fail "no built yuzu-server binary found"
PG_DSN="${YUZU_TEST_POSTGRES_DSN:-}"
[ -n "$PG_DSN" ] || skip_or_fail "YUZU_TEST_POSTGRES_DSN unset (the server needs Postgres)"
if ! command -v psql >/dev/null 2>&1; then
  if [ "${GITHUB_ACTIONS:-}" = "true" ] || [ "${YUZU_REQUIRE_PSQL:-}" = "1" ]; then
    echo "FAIL: psql not on PATH (required: GITHUB_ACTIONS=true or YUZU_REQUIRE_PSQL=1); this test creates one database per boot" >&2
    exit 1
  fi
  skip_or_fail "psql not on PATH"
fi
command -v python3 >/dev/null 2>&1 || skip_or_fail "python3 not on PATH"
command -v curl >/dev/null 2>&1 || skip_or_fail "curl not on PATH"

# Can this host source a request from 127.0.0.2 to a 127.0.0.1 listener? Probed once with a
# throwaway listener; the answer gates only the rows that name that peer.
PEER2_OK=0
if python3 - <<'PY' >/dev/null 2>&1
import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
c = socket.socket(); c.bind(("127.0.0.2", 0)); c.settimeout(2)
c.connect(s.getsockname())
conn, peer = s.accept()
assert peer[0] == "127.0.0.2", peer
PY
then PEER2_OK=1; fi
if [ "$PEER2_OK" = 0 ]; then
  if [ "$REQUIRED" = 1 ]; then
    echo "FAIL: this host cannot source a connection from 127.0.0.2 (the remote-peer rows need it)" >&2
    exit 1
  fi
  echo "SKIP: this host cannot source a connection from 127.0.0.2: the remote-peer rows are skipped" >&2
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/yuzu_test_metrics_live.XXXXXX")"
SALT="$(head -c8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
EPOCH="$(date +%s)"
# `yuzu_test_<epoch>_...`: lowercase [a-z0-9_] with the epoch right after the prefix, so the test
# database sweepers can reclaim one this script leaked (SIGKILL, runner loss).
row_db() { printf 'yuzu_test_%s_metricslive_%s_%s' "$EPOCH" "$SALT" "$1"; }
dsn_base="${PG_DSN%%\?*}"
dsn_query=""
[ "$dsn_base" != "$PG_DSN" ] && dsn_query="?${PG_DSN#*\?}"
dsn_prefix="${dsn_base%/*}"
DBS=()
SERVER_PID=""
stop_server() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
    local i
    for i in $(seq 1 100); do
      kill -0 "$SERVER_PID" >/dev/null 2>&1 || break
      sleep 0.1
    done
    if kill -0 "$SERVER_PID" >/dev/null 2>&1; then kill -9 "$SERVER_PID" >/dev/null 2>&1 || true; fi
    wait "$SERVER_PID" >/dev/null 2>&1 || true
    SERVER_PID=""
  fi
}
cleanup() {
  local d
  stop_server
  for d in ${DBS[@]+"${DBS[@]}"}; do
    psql "$PG_DSN" -qtAc "DROP DATABASE IF EXISTS \"$d\" WITH (FORCE);" >/dev/null 2>&1 || true
  done
  rm -rf "$TMP"
}
trap cleanup EXIT

ADMIN_PASS="Metrics-Live-Test-1"
python3 -c "
import hashlib, os, sys
salt = os.urandom(16)
dk = hashlib.pbkdf2_hmac('sha256', sys.argv[1].encode(), salt, 100000, dklen=32)
print(f'admin:admin:{salt.hex()}:{dk.hex()}')
" "$ADMIN_PASS" > "$TMP/boot.cfg"
chmod 600 "$TMP/boot.cfg"

FAILS=0
PASSES=0
SKIPS=0
pass() { PASSES=$((PASSES+1)); echo "  ok    $1"; }
fail() { FAILS=$((FAILS+1)); echo "  FAIL  $1" >&2; }
skip() { SKIPS=$((SKIPS+1)); echo "  skip  $1 (no 127.0.0.2 peer)"; }

free_ports() { # prints three free TCP ports, one per line (one allocation, distinct)
  python3 - <<'PY'
import socket
socks = [socket.socket() for _ in range(3)]
for s in socks:
    s.bind(("127.0.0.1", 0))
print("\n".join(str(s.getsockname()[1]) for s in socks))
PY
}

WEB=""
# owns_web_port: false when the listener on $WEB is not yet there or belongs to another process.
# Where `ss` is absent, or lists the listener without any owner (a restricted /proc), the
# liveness of $SERVER_PID, checked by the caller, is the whole test.
owns_web_port() {
  local rows
  command -v ss >/dev/null 2>&1 || return 0
  rows="$(ss -ltnpH "sport = :$WEB" 2>/dev/null || true)"
  [ -n "$rows" ] || return 1
  case "$rows" in *"users:("*) ;; *) return 0 ;; esac
  printf '%s\n' "$rows" | grep -q "pid=$SERVER_PID,"
}

# boot NAME ARGS... : starts one server with the given extra flags and waits for its web listener.
boot() {
  local name="$1"; shift
  local db ports p1 p2 p3 i
  db="$(row_db "$name")"
  psql "$PG_DSN" -v ON_ERROR_STOP=1 -qtAc "CREATE DATABASE \"$db\";" >/dev/null 2>&1 || {
    echo "FAIL: could not CREATE DATABASE $db on YUZU_TEST_POSTGRES_DSN" >&2; exit 1; }
  DBS+=("$db")
  ports="$(free_ports)"
  p1="$(echo "$ports" | sed -n 1p)"; p2="$(echo "$ports" | sed -n 2p)"
  p3="$(echo "$ports" | sed -n 3p)"
  WEB="$p3"
  mkdir -p "$TMP/$name"
  "$BIN" --config "$TMP/boot.cfg" --data-dir "$TMP/$name/data" --ca-dir "$TMP/$name/ca" \
    --postgres-dsn "${dsn_prefix}/${db}${dsn_query}" --listen "127.0.0.1:$p1" \
    --management "127.0.0.1:$p2" --web-address 127.0.0.1 --web-port "$p3" --no-https \
    --no-nvd-sync "$@" </dev/null >"$TMP/$name.log" 2>&1 &
  SERVER_PID=$!
  i=0
  while [ $i -lt 1800 ]; do # 180 s
    # /livez is the unauthenticated liveness probe, served on every configuration.
    # A 200 only counts when it is OUR server answering: the ports were chosen and released before
    # the bind, so another process could have taken the web port while ours lost it and exited.
    if [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$WEB/livez" 2>/dev/null || true)" = "200" ] \
       && kill -0 "$SERVER_PID" 2>/dev/null && owns_web_port; then
      return 0
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      echo "FAIL: the $name server exited before serving; log follows" >&2
      tail -n 200 "$TMP/$name.log" | sed 's/^/    | /' >&2
      exit 1
    fi
    i=$((i+1)); sleep 0.1
  done
  echo "FAIL: the $name server did not serve /livez within 180 s; log follows" >&2
  tail -n 200 "$TMP/$name.log" | sed 's/^/    | /' >&2
  exit 1
}

# status [CURL-ARGS...] : the HTTP status of GET /metrics on the current server.
# A curl that cannot connect reports 000, which matches no expected status, so the row fails.
status() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@" "http://127.0.0.1:$WEB/metrics" || true; }
# expect LABEL WANT [CURL-ARGS...]
expect() {
  local label="$1" want="$2" got; shift 2
  got="$(status "$@")"
  if [ "$got" = "$want" ]; then pass "$label -> $want"; else fail "$label -> wanted $want, got $got"; fi
}
expect_peer2() { # LABEL WANT [CURL-ARGS...]
  if [ "$PEER2_OK" = 1 ]; then expect "$1" "$2" --interface 127.0.0.2 "${@:3}"; else skip "$1"; fi
}

# The 401 answer: an A4 envelope whose correlation id equals the X-Correlation-Id header, plus the
# bearer challenge. $1 label, remaining args: extra curl arguments.
check_401_answer() {
  local label="$1"; shift
  local hdrs body cid hdr_cid
  hdrs="$(curl -s -D - -o "$TMP/401.body" --max-time 5 "$@" "http://127.0.0.1:$WEB/metrics" | tr -d '\r' || true)"
  body="$(cat "$TMP/401.body" 2>/dev/null || true)"
  cid="$(printf '%s' "$body" | sed -n 's/^{"error":{"code":401,"message":"unauthorized","correlation_id":"\(req-[0-9a-f]*-[0-9a-f]*\)","retry_after_ms":null},"meta":{"api_version":"v1"}}$/\1/p')"
  hdr_cid="$(printf '%s\n' "$hdrs" | sed -n 's/^[Xx]-[Cc]orrelation-[Ii]d: //p')"
  if [ -n "$cid" ]; then pass "$label body is the A4 401 envelope"; else fail "$label body was: ${body:0:200}"; fi
  if [ -n "$cid" ] && [ "$cid" = "$hdr_cid" ]; then pass "$label X-Correlation-Id header matches the body"; else fail "$label X-Correlation-Id header was '$hdr_cid', body id '$cid'"; fi
  if printf '%s\n' "$hdrs" | grep -qi '^www-authenticate: Bearer$'; then pass "$label WWW-Authenticate is Bearer"; else fail "$label WWW-Authenticate missing or not Bearer"; fi
  if printf '%s\n' "$hdrs" | grep -qi '^content-type: application/json'; then pass "$label content type is application/json"; else fail "$label content type was not application/json"; fi
}

echo "== default configuration =="
boot default
expect "d1 no credential, direct loopback peer" 401
check_401_answer "d1"
expect "d2 wrong bearer token" 401 -H "Authorization: Bearer not-a-real-token"
check_401_answer "d2" -H "Authorization: Bearer not-a-real-token"
expect_peer2 "d3 no credential, peer 127.0.0.2" 401
login="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -c "$TMP/jar" -X POST \
  "http://127.0.0.1:$WEB/login" -d "username=admin&password=$ADMIN_PASS" || true)"
if [ "$login" = "200" ]; then
  expect "d4 signed-in cookie session" 200 -b "$TMP/jar"
  # d5: a valid API token, the documented scrape credential. The token is minted with the session
  # above (a cookie-session write needs a same-site Origin) and expires by itself.
  tok_resp="$(curl -s --max-time 10 -b "$TMP/jar" -H "Origin: http://127.0.0.1:$WEB" \
    -H "Content-Type: application/json" -X POST \
    -d "{\"name\":\"metrics-live-test\",\"expires_at\":$(( $(date +%s) + 600 ))}" \
    "http://127.0.0.1:$WEB/api/v1/tokens" || true)"
  tok="$(printf '%s' "$tok_resp" | grep -o '"token":"[^"]*"' | head -1 | cut -d'"' -f4 || true)"
  if [ -n "$tok" ]; then
    expect "d5 valid API bearer token" 200 -H "Authorization: Bearer $tok"
  else
    fail "d5 could not mint an API token for the bearer row: ${tok_resp:0:200}"
  fi
else
  fail "d4 could not sign in for the session row (POST /login -> $login)"
fi
stop_server

echo "== --metrics-trust-loopback =="
boot trust --metrics-trust-loopback
expect "t1 direct loopback peer, no forwarding header" 200
for h in "X-Forwarded-For: 203.0.113.9" "Forwarded: for=203.0.113.9" "X-Real-IP: 203.0.113.9" \
         "Via: 1.1 proxy" "X-Forwarded-Host: example.test" "X-Forwarded-Proto: https"; do
  expect "t2 direct loopback peer with '${h%%:*}'" 401 -H "$h"
done
expect_peer2 "t3 peer 127.0.0.2" 401
stop_server

echo "== --metrics-no-auth =="
boot noauth --metrics-no-auth
expect "n1 direct loopback peer" 200
expect_peer2 "n2 peer 127.0.0.2" 200
expect "n3 with a forwarding header" 200 -H "X-Forwarded-For: 203.0.113.9"
stop_server

echo
echo "metrics pre-routing live test: $PASSES passed, $FAILS failed, $SKIPS skipped"
[ "$FAILS" = 0 ]
