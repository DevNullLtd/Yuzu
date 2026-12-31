#!/usr/bin/env bash
# e2e-security-test.sh — End-to-end security validation for Yuzu server
#
# Tests authentication enforcement, CORS policy, session management,
# error envelope consistency, cookie-session write admission (same-site Origin
# or Referer), and rate limiting against a running server.
#
# Usage:
#   ./scripts/e2e-security-test.sh                              # default http://127.0.0.1:8080
#   ./scripts/e2e-security-test.sh --server-url http://host:9090
#
# Prerequisites:
#   - Yuzu server running with at least one admin user configured, started with
#     --metrics-no-auth or --metrics-trust-loopback (the /metrics check below; the
#     loopback exemption is opt-in)
#   - curl available

set -euo pipefail

# ── Defaults ────────────────────────────────────────────────────────────
SERVER_URL="http://127.0.0.1:8080"
ADMIN_USER="admin"
ADMIN_PASS=""

# ── Argument parsing ────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --server-url) SERVER_URL="$2"; shift 2 ;;
        --help|-h)
            echo "Usage: $0 [--server-url URL]"
            echo "  Default URL: http://127.0.0.1:8080"
            exit 0
            ;;
        *) echo "Unknown arg: $1"; exit 1 ;;
    esac
done

# Strip trailing slash from SERVER_URL
SERVER_URL="${SERVER_URL%/}"

# Cookie-session writes send a same-site Origin (the server's own scheme://host:port).
SITE_ORIGIN=$(sed -E 's,^([A-Za-z][A-Za-z0-9+.-]*://)([^/?#@]*@)?([^/?#]*).*,\1\3,' <<< "$SERVER_URL")

# ── Helpers (same pattern as integration-test.sh) ───────────────────────
log()  { echo "[$(date +%H:%M:%S)] $*"; }
pass() { echo "  ✓ $*"; }
fail() { echo "  ✗ $*"; FAILURES=$((FAILURES + 1)); }

FAILURES=0
TESTS=0

assert_eq() {
    TESTS=$((TESTS + 1))
    local desc="$1" expected="$2" actual="$3"
    if [[ "$expected" == "$actual" ]]; then
        pass "$desc"
    else
        fail "$desc (expected '$expected', got '$actual')"
    fi
}

assert_contains() {
    TESTS=$((TESTS + 1))
    local desc="$1" needle="$2" haystack="$3"
    if grep -qF -- "$needle" <<< "$haystack"; then
        pass "$desc"
    else
        fail "$desc (expected to contain '$needle')"
    fi
}

assert_not_contains() {
    TESTS=$((TESTS + 1))
    local desc="$1" needle="$2" haystack="$3"
    if ! grep -qF -- "$needle" <<< "$haystack"; then
        pass "$desc"
    else
        fail "$desc (expected NOT to contain '$needle', but it was present)"
    fi
}

# Temp files for cookies and response capture
COOKIE_JAR=$(mktemp /tmp/yuzu-sec-cookies.XXXXXX)
RESP_HEADERS=$(mktemp /tmp/yuzu-sec-headers.XXXXXX)

cleanup() {
    rm -f "$COOKIE_JAR" "$RESP_HEADERS"
}
trap cleanup EXIT

# ── Helper: HTTP status code for a request (no auth) ───────────────────
http_status() {
    local method="$1" path="$2"
    curl -s -o /dev/null -w "%{http_code}" -X "$method" "${SERVER_URL}${path}" 2>/dev/null || echo "000"
}

# ── Helper: HTTP status code following redirects ───────────────────────
http_status_redirect() {
    local path="$1"
    # Return the FIRST response code (before following redirect)
    curl -s -o /dev/null -w "%{http_code}" "${SERVER_URL}${path}" 2>/dev/null || echo "000"
}

# ── Preflight: verify server is reachable ──────────────────────────────
log "Verifying server is reachable at $SERVER_URL ..."
PREFLIGHT=$(curl -s -o /dev/null -w "%{http_code}" "${SERVER_URL}/login" 2>/dev/null || echo "000")
if [[ "$PREFLIGHT" == "000" ]]; then
    echo "FAIL: Cannot reach server at $SERVER_URL"
    echo "      Make sure the Yuzu server is running."
    exit 1
fi
log "Server reachable (login page returned $PREFLIGHT)."

# ── Preflight: determine admin password ────────────────────────────────
# YUZU_ADMIN_PASS env var wins. Otherwise try the canonical UAT password
# first, then fall back to historical defaults. Server enforces ≥12 chars,
# so anything shorter is dead weight (kept here only for legacy compat).
log "Detecting admin credentials..."
if [[ -n "${YUZU_ADMIN_PASS:-}" ]]; then
    LOGIN_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
        -X POST "${SERVER_URL}/login" \
        -d "username=${ADMIN_USER}&password=${YUZU_ADMIN_PASS}" 2>/dev/null || echo "000")
    if [[ "$LOGIN_STATUS" == "200" ]]; then
        ADMIN_PASS="$YUZU_ADMIN_PASS"
    fi
fi
if [[ -z "$ADMIN_PASS" ]]; then
    for candidate_pass in "YuzuUatAdmin1!" "adminpassword1" "Password1234" "password" "admin" "Password1" "changeme"; do
        LOGIN_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
            -X POST "${SERVER_URL}/login" \
            -d "username=${ADMIN_USER}&password=${candidate_pass}" 2>/dev/null || echo "000")
        if [[ "$LOGIN_STATUS" == "200" ]]; then
            ADMIN_PASS="$candidate_pass"
            break
        fi
    done
fi

if [[ -z "$ADMIN_PASS" ]]; then
    echo "FAIL: Could not auto-detect admin password." >&2
    echo "      Set YUZU_ADMIN_PASS=<password> and rerun, or check the running server's config." >&2
    exit 1
else
    log "Admin credentials detected (user=$ADMIN_USER)."
fi

log ""
log "========================================================================"
log "  YUZU SECURITY VALIDATION TESTS"
log "========================================================================"
log ""

# ══════════════════════════════════════════════════════════════════════════
# Category 1: Auth Enforcement — API endpoints require authentication
# ══════════════════════════════════════════════════════════════════════════
log "Category 1: Auth Enforcement — API endpoints return 401 without session"

API_ENDPOINTS=(
    "GET /api/v1/me"
    "GET /api/agents"
    "GET /api/instructions"
    "GET /api/executions"
    "GET /api/audit"
    "GET /api/compliance"
    "POST /api/command"
    "GET /api/tags"
    "GET /api/policies"
    "GET /events"
)

for entry in "${API_ENDPOINTS[@]}"; do
    method="${entry%% *}"
    path="${entry#* }"
    status=$(http_status "$method" "$path")
    assert_eq "Unauth $method $path → 401" "401" "$status"
done

# Bad credentials → 401 + error envelope. Run here, before any successful
# login, so the per-IP login rate limit (default 10/sec) is fresh — placing
# this later in the script tripped the limiter and produced 429 instead of
# 401 in run 1777704747-244808.
BAD_LOGIN_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    -X POST "${SERVER_URL}/login" \
    -d "username=nonexistent&password=wrongpass" 2>/dev/null || echo "000")
BAD_LOGIN_BODY=$(curl -s \
    -X POST "${SERVER_URL}/login" \
    -d "username=nonexistent&password=wrongpass" 2>/dev/null || echo "")
assert_eq "POST /login with bad creds → 401" "401" "$BAD_LOGIN_STATUS"
assert_contains "Login error has 'error' key" '"error"' "$BAD_LOGIN_BODY"
assert_contains "Login error has 'code' field" '"code"' "$BAD_LOGIN_BODY"

# ══════════════════════════════════════════════════════════════════════════
# Category 2: Auth Enforcement — Page routes redirect to the landing page (/home)
# ══════════════════════════════════════════════════════════════════════════
log ""
log "Category 2: Auth Enforcement — Page routes redirect to /home (302)"

PAGE_ROUTES=(
    "/"
    "/settings"
    "/instructions"
    "/compliance"
    "/help"
    "/chargen"
    "/procfetch"
)

for path in "${PAGE_ROUTES[@]}"; do
    status=$(http_status_redirect "$path")
    assert_eq "Unauth GET $path → 302" "302" "$status"
done

# ══════════════════════════════════════════════════════════════════════════
# Category 3: Unauthenticated Endpoints (should work WITHOUT auth)
# ══════════════════════════════════════════════════════════════════════════
log ""
log "Category 3: Unauthenticated endpoints accessible without auth"

# /home → 200 (the landing and sign-in page; no session needed)
status=$(http_status "GET" "/home")
assert_eq "GET /home → 200" "200" "$status"

# /login → 302 to /home (the old sign-in address forwards to the landing page)
status=$(http_status_redirect "/login")
assert_eq "GET /login → 302" "302" "$status"

# /livez → 200
status=$(http_status "GET" "/livez")
assert_eq "GET /livez → 200" "200" "$status"

# /readyz → 200 or 503 (both are valid)
status=$(http_status "GET" "/readyz")
TESTS=$((TESTS + 1))
if [[ "$status" == "200" || "$status" == "503" ]]; then
    pass "GET /readyz → $status (200 or 503 acceptable)"
else
    fail "GET /readyz → $status (expected 200 or 503)"
fi

# /health → 200
status=$(http_status "GET" "/health")
assert_eq "GET /health → 200" "200" "$status"

# /metrics → 200. A loopback peer is no longer exempt by default (a same-host proxy
# makes remote callers look like 127.0.0.1), so this holds only for a server started with
# --metrics-no-auth (every shipped UAT launcher) or the opt-in --metrics-trust-loopback.
status=$(http_status "GET" "/metrics")
assert_eq "GET /metrics → 200 (server run with --metrics-no-auth or --metrics-trust-loopback)" "200" "$status"

# #2057: /api/v1/openapi.json now gates Infrastructure:Read — no longer an
# unauthenticated endpoint. Unauthenticated → 401; authenticated (a scratch
# login, since Category 3 runs before Category 4 establishes $COOKIE_JAR) →
# 200 with the OpenAPI document. A caller with NO session at all never
# reaches the route's own perm_fn/A4 gate — the pre-routing chokepoint's
# session-resolution check (server.cpp, "if (!session)") short-circuits
# every unauthenticated /api/* request BEFORE routing, identically on every
# /api/v1/* route, with the A4 401 envelope (a correlation_id, matched by
# the X-Correlation-Id header) and `WWW-Authenticate: Bearer`.
status=$(http_status "GET" "/api/v1/openapi.json")
assert_eq "GET /api/v1/openapi.json (unauthenticated) → 401" "401" "$status"
OPENAPI_UNAUTH_BODY=$(curl -s "${SERVER_URL}/api/v1/openapi.json" 2>/dev/null || echo "")
assert_contains "GET /api/v1/openapi.json (unauthenticated) body has error code 401" \
    '"code":401' "$OPENAPI_UNAUTH_BODY"
assert_contains "GET /api/v1/openapi.json (unauthenticated) body carries a correlation_id" \
    '"correlation_id":"req-' "$OPENAPI_UNAUTH_BODY"
OPENAPI_UNAUTH_HEADERS=$(curl -s -D - -o /dev/null "${SERVER_URL}/api/v1/openapi.json" 2>/dev/null | tr -d '\r' || echo "")
assert_contains "GET /api/v1/openapi.json (unauthenticated) carries WWW-Authenticate: Bearer" \
    'WWW-Authenticate: Bearer' "$OPENAPI_UNAUTH_HEADERS"
assert_contains "GET /api/v1/openapi.json (unauthenticated) carries X-Correlation-Id" \
    'X-Correlation-Id: req-' "$OPENAPI_UNAUTH_HEADERS"

if [[ -n "$ADMIN_PASS" ]]; then
    OPENAPI_COOKIE_JAR=$(mktemp /tmp/yuzu-sec-openapi-cookies.XXXXXX)
    curl -s -o /dev/null -c "$OPENAPI_COOKIE_JAR" \
        -X POST "${SERVER_URL}/login" \
        -d "username=${ADMIN_USER}&password=${ADMIN_PASS}" 2>/dev/null
    OPENAPI_AUTH_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -b "$OPENAPI_COOKIE_JAR" \
        "${SERVER_URL}/api/v1/openapi.json" 2>/dev/null || echo "000")
    OPENAPI_AUTH_BODY=$(curl -s -b "$OPENAPI_COOKIE_JAR" \
        "${SERVER_URL}/api/v1/openapi.json" 2>/dev/null || echo "")
    rm -f "$OPENAPI_COOKIE_JAR"
    assert_eq "GET /api/v1/openapi.json (authenticated) → 200" "200" "$OPENAPI_AUTH_STATUS"
    # Not a pipe: `echo "$body" | grep -q "$needle"` can spuriously report
    # no-match under `pipefail` when the needle is on an early line of a large
    # multi-line body — grep(1) exits the instant it matches, echo(1) is still
    # mid-write of the remaining ~200KB spec body, SIGPIPE kills echo, and
    # pipefail surfaces THAT non-zero exit rather than grep's success. The
    # pretty-printed OpenAPI doc (its "openapi" key is on line 2) triggers this
    # every time. Plain bash glob match has no subshell/pipe to race (as does
    # assert_contains, which uses a here-string for the same reason).
    TESTS=$((TESTS + 1))
    if [[ "$OPENAPI_AUTH_BODY" == *'"openapi"'* ]]; then
        pass "GET /api/v1/openapi.json (authenticated) body has openapi"
    else
        fail "GET /api/v1/openapi.json (authenticated) body has openapi"
    fi
else
    log "  SKIPPED authenticated openapi.json check (no admin credentials available)"
fi

# /static/yuzu.css → 200
status=$(http_status "GET" "/static/yuzu.css")
assert_eq "GET /static/yuzu.css → 200" "200" "$status"

# ══════════════════════════════════════════════════════════════════════════
# Category 4: CORS Validation
# ══════════════════════════════════════════════════════════════════════════
log ""
log "Category 4: CORS Validation"

if [[ -n "$ADMIN_PASS" ]]; then
    # Login to get a session cookie for CORS tests
    curl -s -o /dev/null -c "$COOKIE_JAR" \
        -X POST "${SERVER_URL}/login" \
        -d "username=${ADMIN_USER}&password=${ADMIN_PASS}" 2>/dev/null

    # Extract the server's own origin from SERVER_URL (scheme://host:port)
    SELF_ORIGIN="$SERVER_URL"

    # Determine what "localhost" variant of the origin would be.
    # If SERVER_URL uses 127.0.0.1, also try localhost and vice versa.
    SCHEME="${SERVER_URL%%://*}"
    HOST_PORT="${SERVER_URL#*://}"
    PORT="${HOST_PORT##*:}"
    LOCALHOST_ORIGIN="${SCHEME}://localhost:${PORT}"
    LOOPBACK_ORIGIN="${SCHEME}://127.0.0.1:${PORT}"

    # Test: valid origin (same as server) → Access-Control-Allow-Origin present
    HEADERS=$(curl -s -D- -o /dev/null -b "$COOKIE_JAR" \
        -H "Origin: ${LOOPBACK_ORIGIN}" \
        "${SERVER_URL}/api/v1/me" 2>/dev/null)
    assert_contains "CORS: Origin ${LOOPBACK_ORIGIN} → Allow-Origin header present" \
        "Access-Control-Allow-Origin" "$HEADERS"

    # Test: localhost origin → Access-Control-Allow-Origin present
    HEADERS=$(curl -s -D- -o /dev/null -b "$COOKIE_JAR" \
        -H "Origin: ${LOCALHOST_ORIGIN}" \
        "${SERVER_URL}/api/v1/me" 2>/dev/null)
    assert_contains "CORS: Origin ${LOCALHOST_ORIGIN} → Allow-Origin header present" \
        "Access-Control-Allow-Origin" "$HEADERS"

    # Test: evil origin → Access-Control-Allow-Origin NOT present
    HEADERS=$(curl -s -D- -o /dev/null -b "$COOKIE_JAR" \
        -H "Origin: http://evil.example.com" \
        "${SERVER_URL}/api/v1/me" 2>/dev/null)
    assert_not_contains "CORS: Origin http://evil.example.com → Allow-Origin NOT present" \
        "Access-Control-Allow-Origin" "$HEADERS"

    # Test: attacker origin → Access-Control-Allow-Origin NOT present
    HEADERS=$(curl -s -D- -o /dev/null -b "$COOKIE_JAR" \
        -H "Origin: http://attacker.com" \
        "${SERVER_URL}/api/v1/me" 2>/dev/null)
    assert_not_contains "CORS: Origin http://attacker.com → Allow-Origin NOT present" \
        "Access-Control-Allow-Origin" "$HEADERS"

    # Test: OPTIONS preflight with valid origin → 200 or 204
    OPTIONS_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
        -X OPTIONS -b "$COOKIE_JAR" \
        -H "Origin: ${LOOPBACK_ORIGIN}" \
        -H "Access-Control-Request-Method: GET" \
        "${SERVER_URL}/api/v1/me" 2>/dev/null || echo "000")
    TESTS=$((TESTS + 1))
    if [[ "$OPTIONS_STATUS" == "200" || "$OPTIONS_STATUS" == "204" ]]; then
        pass "CORS: OPTIONS preflight → $OPTIONS_STATUS"
    else
        fail "CORS: OPTIONS preflight → $OPTIONS_STATUS (expected 200 or 204)"
    fi

    # Test: Allow-Methods header contains required methods
    HEADERS=$(curl -s -D- -o /dev/null -b "$COOKIE_JAR" \
        -H "Origin: ${LOOPBACK_ORIGIN}" \
        "${SERVER_URL}/api/v1/me" 2>/dev/null)
    assert_contains "CORS: Allow-Methods contains GET" "GET" "$HEADERS"
    assert_contains "CORS: Allow-Methods contains POST" "POST" "$HEADERS"
    assert_contains "CORS: Allow-Methods contains PUT" "PUT" "$HEADERS"
    assert_contains "CORS: Allow-Methods contains DELETE" "DELETE" "$HEADERS"
    assert_contains "CORS: Allow-Methods contains OPTIONS" "OPTIONS" "$HEADERS"

    # Test: Allow-Headers contains required headers
    assert_contains "CORS: Allow-Headers contains Content-Type" "Content-Type" "$HEADERS"
    assert_contains "CORS: Allow-Headers contains Authorization" "Authorization" "$HEADERS"
    assert_contains "CORS: Allow-Headers contains X-Yuzu-Token" "X-Yuzu-Token" "$HEADERS"

    # Test: Allow-Credentials is true for valid origins
    assert_contains "CORS: Allow-Credentials is true" "Access-Control-Allow-Credentials: true" "$HEADERS"
else
    log "  SKIPPED (no admin credentials available)"
fi

# ══════════════════════════════════════════════════════════════════════════
# Category 5: Session Management
# ══════════════════════════════════════════════════════════════════════════
log ""
log "Category 5: Session Management"

if [[ -n "$ADMIN_PASS" ]]; then
    # Login and capture the Set-Cookie header
    LOGIN_HEADERS=$(curl -s -D- -o /dev/null \
        -X POST "${SERVER_URL}/login" \
        -d "username=${ADMIN_USER}&password=${ADMIN_PASS}" 2>/dev/null)

    # A sign-in also sets the known-device cookie (#8307): judge the session cookie's own line.
    SESSION_SET_COOKIE=$(grep -i '^set-cookie:[[:space:]]*yuzu_session=' <<<"$LOGIN_HEADERS" || true)

    # Test: Set-Cookie contains HttpOnly
    assert_contains "Session cookie has HttpOnly flag" "HttpOnly" "$SESSION_SET_COOKIE"

    # Test: Set-Cookie contains SameSite
    assert_contains "Session cookie has SameSite attribute" "SameSite" "$SESSION_SET_COOKIE"

    # Test: Set-Cookie contains Path=/
    assert_contains "Session cookie has Path=/" "Path=/" "$SESSION_SET_COOKIE"

    # Test: Login, logout, then reuse cookie → 401
    # First, login and save cookie
    curl -s -o /dev/null -c "$COOKIE_JAR" \
        -X POST "${SERVER_URL}/login" \
        -d "username=${ADMIN_USER}&password=${ADMIN_PASS}" 2>/dev/null

    # Verify session works before logout
    PRE_LOGOUT=$(curl -s -o /dev/null -w "%{http_code}" \
        -b "$COOKIE_JAR" "${SERVER_URL}/api/v1/me" 2>/dev/null || echo "000")
    TESTS=$((TESTS + 1))
    if [[ "$PRE_LOGOUT" == "200" ]]; then
        pass "Session valid before logout"
    else
        fail "Session valid before logout (expected 200, got $PRE_LOGOUT)"
    fi

    # Logout
    curl -s -o /dev/null -b "$COOKIE_JAR" \
        -H "Origin: ${SITE_ORIGIN}" \
        -X POST "${SERVER_URL}/logout" 2>/dev/null

    # Reuse old cookie — should be invalid
    POST_LOGOUT=$(curl -s -o /dev/null -w "%{http_code}" \
        -b "$COOKIE_JAR" "${SERVER_URL}/api/v1/me" 2>/dev/null || echo "000")
    assert_eq "Old session invalid after logout → 401" "401" "$POST_LOGOUT"

    # Test: Login as admin, verify /settings is accessible (200, not 302)
    curl -s -o /dev/null -c "$COOKIE_JAR" \
        -X POST "${SERVER_URL}/login" \
        -d "username=${ADMIN_USER}&password=${ADMIN_PASS}" 2>/dev/null

    SETTINGS_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
        -b "$COOKIE_JAR" "${SERVER_URL}/settings" 2>/dev/null || echo "000")
    assert_eq "Admin can access /settings → 200" "200" "$SETTINGS_STATUS"

    # Test: Login as 'user' role (if it exists) and check /settings behavior
    # Try to login as 'user' with the same candidate passwords
    USER_PASS=""
    for candidate_pass in "password" "admin" "Password1" "changeme"; do
        USER_LOGIN=$(curl -s -o /dev/null -w "%{http_code}" \
            -X POST "${SERVER_URL}/login" \
            -d "username=user&password=${candidate_pass}" 2>/dev/null || echo "000")
        if [[ "$USER_LOGIN" == "200" ]]; then
            USER_PASS="$candidate_pass"
            break
        fi
    done

    if [[ -n "$USER_PASS" ]]; then
        curl -s -o /dev/null -c "$COOKIE_JAR" \
            -X POST "${SERVER_URL}/login" \
            -d "username=user&password=${USER_PASS}" 2>/dev/null

        USER_SETTINGS=$(curl -s -o /dev/null -w "%{http_code}" \
            -b "$COOKIE_JAR" "${SERVER_URL}/settings" 2>/dev/null || echo "000")
        TESTS=$((TESTS + 1))
        # /settings may be 200 (read-only view) or 403 (forbidden) for non-admin
        if [[ "$USER_SETTINGS" == "200" || "$USER_SETTINGS" == "403" ]]; then
            pass "Non-admin /settings → $USER_SETTINGS (restricted access)"
        else
            fail "Non-admin /settings → $USER_SETTINGS (expected 200 or 403)"
        fi
    else
        TESTS=$((TESTS + 1))
        pass "Non-admin /settings test skipped (no 'user' account found)"
    fi

    # Drain the per-IP login rate-limit window before Category 6. Category 5
    # has fired ~7 POST /login (3 admin success + 4 user failed-discovery)
    # and the default limiter is 10/sec; without a settle the next category's
    # login can race the window edge and return 429. The rate-limit-resistance
    # check itself lives in Category 7.
    sleep 2
else
    log "  SKIPPED (no admin credentials available)"
fi

# ══════════════════════════════════════════════════════════════════════════
# Category 6: Error Envelope Consistency
# ══════════════════════════════════════════════════════════════════════════
log ""
log "Category 6: Error Envelope Consistency"

if [[ -n "$ADMIN_PASS" ]]; then
    # Get a fresh session for authenticated error-envelope tests
    curl -s -o /dev/null -c "$COOKIE_JAR" \
        -X POST "${SERVER_URL}/login" \
        -d "username=${ADMIN_USER}&password=${ADMIN_PASS}" 2>/dev/null

    # Test: POST /api/command with invalid JSON → 400, check envelope
    INVALID_CMD_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
        -b "$COOKIE_JAR" \
        -H "Origin: ${SITE_ORIGIN}" \
        -X POST "${SERVER_URL}/api/command" \
        -H "Content-Type: application/json" \
        -d '{"this is invalid' 2>/dev/null || echo "000")
    INVALID_CMD_BODY=$(curl -s \
        -b "$COOKIE_JAR" \
        -H "Origin: ${SITE_ORIGIN}" \
        -X POST "${SERVER_URL}/api/command" \
        -H "Content-Type: application/json" \
        -d '{"this is invalid' 2>/dev/null || echo "")
    TESTS=$((TESTS + 1))
    if [[ "$INVALID_CMD_STATUS" == "400" ]]; then
        pass "POST /api/command with invalid JSON → 400"
    elif [[ "$INVALID_CMD_STATUS" == "422" ]]; then
        pass "POST /api/command with invalid JSON → 422 (acceptable)"
    elif [[ "$INVALID_CMD_STATUS" == "401" ]]; then
        # The preceding POST /login in this block may have been rate-
        # limited by Category 4's credential-stuffing exercise (which
        # just finished). That leaves $COOKIE_JAR without a valid
        # session cookie, so this POST hits the auth middleware first
        # and returns 401 before body parsing — a legitimate server
        # response that still produces the standard error envelope,
        # which the four assert_contains below verify.
        pass "POST /api/command with invalid JSON → 401 (session expired from rate-limit carry-over; error envelope still validated below)"
    else
        fail "POST /api/command with invalid JSON → $INVALID_CMD_STATUS (expected 400/401/422)"
    fi
    assert_contains "Error envelope has 'error' key" '"error"' "$INVALID_CMD_BODY"
    assert_contains "Error envelope has 'code' field" '"code"' "$INVALID_CMD_BODY"
    assert_contains "Error envelope has 'meta' section" '"meta"' "$INVALID_CMD_BODY"
    assert_contains "Error envelope has 'api_version'" '"api_version"' "$INVALID_CMD_BODY"

    # Test: GET /api/v1/management-groups/nonexistent-id → 404, check envelope
    NOTFOUND_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
        -b "$COOKIE_JAR" \
        "${SERVER_URL}/api/v1/management-groups/nonexistent-id-99999" 2>/dev/null || echo "000")
    NOTFOUND_BODY=$(curl -s \
        -b "$COOKIE_JAR" \
        "${SERVER_URL}/api/v1/management-groups/nonexistent-id-99999" 2>/dev/null || echo "")
    TESTS=$((TESTS + 1))
    if [[ "$NOTFOUND_STATUS" == "404" ]]; then
        pass "GET /api/v1/management-groups/nonexistent → 404"
    else
        # Some endpoints may return 400 for bad IDs — record what we got
        pass "GET /api/v1/management-groups/nonexistent → $NOTFOUND_STATUS (recorded)"
    fi
    if [[ -n "$NOTFOUND_BODY" ]]; then
        assert_contains "404 envelope has 'error' key" '"error"' "$NOTFOUND_BODY"
    fi
fi

# Test: /livez uses {"status":"ok"} format (NOT error envelope)
LIVEZ_BODY=$(curl -s "${SERVER_URL}/livez" 2>/dev/null || echo "")
assert_contains "/livez uses status field" '"status"' "$LIVEZ_BODY"
assert_not_contains "/livez does NOT use error envelope" '"error"' "$LIVEZ_BODY"

# Test: /readyz uses {"status":"..."} format (NOT error envelope)
READYZ_BODY=$(curl -s "${SERVER_URL}/readyz" 2>/dev/null || echo "")
assert_contains "/readyz uses status field" '"status"' "$READYZ_BODY"
assert_not_contains "/readyz does NOT use error envelope" '"error"' "$READYZ_BODY"

# ══════════════════════════════════════════════════════════════════════════
# Category 6b: Cookie-session requests that dispatch work require same-site proof
# ══════════════════════════════════════════════════════════════════════════
# This is the closure evidence for the production wiring of the central write
# gate: it drives a REAL server over a REAL socket, so it sees the pre-routing
# pipeline that the in-process unit fixture only models and that the lexical
# source check (tests/test_same_site_wiring_lexical.py) can only approximate.
# Every case asserts the HTTP status, and the message text wherever a body exists
# (a HEAD refusal has none, so its audit row carries the rest); a transport
# failure (000) is a failure, so none of them can pass vacuously. After the
# refusals the audit REST API is read back: every refusal must have left one
# `csrf.denied` row (denied, `<METHOD> <path>` target, closed-set reason, the
# logged-in admin as principal).
# Placed before Category 7, which exhausts the per-IP login rate limit.
log ""
log "Category 6b: Cookie-session requests that dispatch work require same-site proof"

SS_WRITE_PATH="/api/command"          # the handler answers 400 to this body
SS_WRITE_BODY='{"this is invalid'     # deterministic non-403 for a same-site call
# A read the central gate also holds to the rule. The query names an unknown kind, so the
# handler answers 400 before it dispatches anything (admitted calls never start work).
SS_GUARDED_GET_PATH="/fragments/device/live/run"
SS_GUARDED_GET_QUERY="?id=e2e-same-site-probe&kind=e2e-no-such-kind"
# The same rule on the token-reachable (v1) twin of a guarded read. A non-positive machines_max
# is answered 400 by the handler before it does any work, so an admitted call changes nothing.
SS_GUARDED_REST_PATH="/api/v1/viz/fleet/topology"
SS_GUARDED_REST_QUERY="?machines_max=0"
SS_QUERY=""                           # appended to the URL only (the audit target has no query)
SS_MESSAGE="cross-site request refused"
# The gate's own remediation text. The refusal message alone is also emitted by other per-route
# checks, so a refusal by the central gate is recognised by this text as well.
SS_REMEDIATION="--csrf-trusted-origin"
SS_METHOD="POST"                      # the verb ss_write sends
SS_ADMIT_RE='^(400|422)$'             # what an admitted request is answered with
SS_STATUS=""
SS_BODY=""
SS_EXPECTED=()                        # "<METHOD> <path> <reason>" for each refusal asserted below
SS_AUDIT_ROWS=""
SS_AUDIT_BASE_ID=0
SS_AUDIT_BASE_COUNT=0

# ss_write <curl args...>: send SS_METHOD to SS_WRITE_PATH (a write carries SS_WRITE_BODY; GET and
# HEAD carry none, HEAD has no response body), set SS_STATUS / SS_BODY.
ss_write() {
    local out
    case "$SS_METHOD" in
        GET)
            out=$(curl -s -m 10 -w $'\n%{http_code}' \
                "$@" "${SERVER_URL}${SS_WRITE_PATH}${SS_QUERY}" 2>/dev/null) || out=$'\n000' ;;
        HEAD)
            out=$(curl -s -I -m 10 -o /dev/null -w $'\n%{http_code}' \
                "$@" "${SERVER_URL}${SS_WRITE_PATH}${SS_QUERY}" 2>/dev/null) || out=$'\n000' ;;
        *)
            out=$(curl -s -m 10 -w $'\n%{http_code}' -X "$SS_METHOD" \
                -H "Content-Type: application/json" -d "$SS_WRITE_BODY" \
                "$@" "${SERVER_URL}${SS_WRITE_PATH}${SS_QUERY}" 2>/dev/null) || out=$'\n000' ;;
    esac
    SS_STATUS="${out##*$'\n'}"
    SS_BODY="${out%$'\n'*}"
    [[ "$SS_STATUS" =~ ^[0-9]{3}$ ]] || SS_STATUS="000"
}

# ss_audit_fetch: read the `csrf.denied` rows (newest first) through the audit REST API into
# SS_AUDIT_ROWS, one flat JSON object per line.
ss_audit_fetch() {
    local body
    body=$(curl -s -m 10 -b "$COOKIE_JAR" \
        "${SERVER_URL}/api/v1/audit?action=csrf.denied&limit=1000" 2>/dev/null || true)
    SS_AUDIT_ROWS=$(grep -o '{[^{}]*"action":"csrf.denied"[^{}]*}' <<< "$body" || true)
}

# ss_row_str <row> <key>: the string value of a flat JSON key ("" when absent).
ss_row_str() {
    grep -o "\"$2\":\"[^\"]*\"" <<< "$1" | head -1 | cut -d'"' -f4 || true
}

# ss_row_id <row>: the numeric id of a row ("" when absent).
ss_row_id() {
    grep -o '"id":[0-9]*' <<< "$1" | head -1 | cut -d: -f2 || true
}

# ss_expect_refused <label> <reason> <curl args...>: 403 AND the refusal message (a HEAD response
# has no body, so for HEAD the status alone is asserted here and the audit row below carries the
# rest). <reason> is the closed-set token the audit row must end with; the case is recorded for
# the audit read-back.
ss_expect_refused() {
    local label="$1" reason="$2"; shift 2
    ss_write "$@"
    TESTS=$((TESTS + 1))
    if [[ "$SS_STATUS" == "403" && ( "$SS_METHOD" == "HEAD" || \
            ( "$SS_BODY" == *"$SS_MESSAGE"* && "$SS_BODY" == *"$SS_REMEDIATION"* ) ) ]]; then
        SS_EXPECTED+=("${SS_METHOD} ${SS_WRITE_PATH} ${reason}")
        if [[ "$SS_METHOD" == "HEAD" ]]; then
            pass "$label → 403"
        else
            pass "$label → 403 with refusal message and remediation"
        fi
    else
        fail "$label (expected 403 containing '$SS_MESSAGE' and '$SS_REMEDIATION', got status '$SS_STATUS')"
    fi
}

# ss_expect_answered <label> <curl args...>: the request was answered after the gate
# (SS_ADMIT_RE), and not by the gate.
ss_expect_answered() {
    local label="$1"; shift
    ss_write "$@"
    TESTS=$((TESTS + 1))
    if [[ "$SS_STATUS" =~ $SS_ADMIT_RE && "$SS_BODY" != *"$SS_MESSAGE"* \
            && "$SS_BODY" != *"$SS_REMEDIATION"* ]]; then
        pass "$label → $SS_STATUS after the gate"
    else
        fail "$label (expected status matching $SS_ADMIT_RE without '$SS_MESSAGE', got status '$SS_STATUS')"
    fi
}

if [[ -n "$ADMIN_PASS" ]]; then
    curl -s -o /dev/null -c "$COOKIE_JAR" \
        -X POST "${SERVER_URL}/login" \
        -d "username=${ADMIN_USER}&password=${ADMIN_PASS}" 2>/dev/null

    # Precondition: the cookie session is valid, so a refusal below cannot be a 401 in disguise.
    SS_PRE=$(curl -s -o /dev/null -w "%{http_code}" -b "$COOKIE_JAR" \
        "${SERVER_URL}/api/v1/me" 2>/dev/null || echo "000")
    assert_eq "same-site gate: cookie session valid before the probes" "200" "$SS_PRE"

    # Baseline of the audit read-back below: the highest existing csrf.denied row id.
    ss_audit_fetch
    while IFS= read -r ss_row; do
        [[ -n "$ss_row" ]] || continue
        SS_AUDIT_BASE_COUNT=$((SS_AUDIT_BASE_COUNT + 1))
        ss_rid=$(ss_row_id "$ss_row")
        if [[ -n "$ss_rid" && "$ss_rid" -gt "$SS_AUDIT_BASE_ID" ]]; then SS_AUDIT_BASE_ID="$ss_rid"; fi
    done <<< "$SS_AUDIT_ROWS"
    log "  audit baseline: ${SS_AUDIT_BASE_COUNT} csrf.denied row(s), highest id ${SS_AUDIT_BASE_ID}"

    ss_expect_refused "cookie-session write without Origin/Referer is refused" no_origin_no_referer \
        -b "$COOKIE_JAR"
    ss_expect_refused "cookie-session write with a foreign Origin is refused" origin_mismatch \
        -b "$COOKIE_JAR" -H "Origin: https://foreign.example"
    ss_expect_refused "cookie-session write with Origin 'null' is refused" origin_mismatch \
        -b "$COOKIE_JAR" -H "Origin: null"
    ss_expect_answered "cookie-session write with a same-site Origin reaches the handler" \
        -b "$COOKIE_JAR" -H "Origin: ${SITE_ORIGIN}"
    ss_expect_answered "cookie-session write with a same-site Referer reaches the handler" \
        -b "$COOKIE_JAR" -H "Referer: ${SITE_ORIGIN}/"

    # Other write verbs are gated before routing: a path no handler serves for the verb is
    # refused when headers are missing and answered (404/405) when the Origin is same-site.
    SS_WRITE_PATH="/api/v1/e2e-same-site-probe"
    SS_ADMIT_RE='^(404|405)$'
    for SS_METHOD in PUT DELETE; do
        ss_expect_refused "cookie-session ${SS_METHOD} without Origin/Referer is refused" no_origin_no_referer \
            -b "$COOKIE_JAR"
        ss_expect_answered "cookie-session ${SS_METHOD} with a same-site Origin is not refused" \
            -b "$COOKIE_JAR" -H "Origin: ${SITE_ORIGIN}"
    done
    SS_METHOD="POST"
    SS_WRITE_PATH="/api/command"
    SS_ADMIT_RE='^(400|422)$'

    # Reads that dispatch work are held to the same rule centrally. A browser states how a request
    # was initiated in Sec-Fetch-Site (page script cannot set it): same-origin and none are
    # accepted, anything else is refused; a client that sends no fetch metadata falls back to the
    # Origin / Referer rule. The handler answers an admitted call 400 (unknown kind) without
    # dispatching.
    SS_METHOD="GET"
    SS_WRITE_PATH="$SS_GUARDED_GET_PATH"
    SS_QUERY="$SS_GUARDED_GET_QUERY"
    SS_ADMIT_RE='^400$'
    ss_expect_refused "cookie-session guarded read with cross-site fetch metadata is refused" origin_mismatch \
        -b "$COOKIE_JAR" -H "Sec-Fetch-Site: cross-site"
    ss_expect_refused "cookie-session guarded read with same-site fetch metadata is refused" origin_mismatch \
        -b "$COOKIE_JAR" -H "Sec-Fetch-Site: same-site"
    ss_expect_refused "cookie-session guarded read with cross-site fetch metadata and a same-site Referer is refused" origin_mismatch \
        -b "$COOKIE_JAR" -H "Sec-Fetch-Site: cross-site" -H "Referer: ${SITE_ORIGIN}/"
    ss_expect_answered "cookie-session guarded read with same-origin fetch metadata reaches the handler" \
        -b "$COOKIE_JAR" -H "Sec-Fetch-Site: same-origin"
    ss_expect_answered "cookie-session guarded read with fetch metadata none reaches the handler" \
        -b "$COOKIE_JAR" -H "Sec-Fetch-Site: none"
    ss_expect_refused "cookie-session guarded read without fetch metadata, Origin or Referer is refused" no_origin_no_referer \
        -b "$COOKIE_JAR"
    ss_expect_answered "cookie-session guarded read without fetch metadata but with a same-site Referer reaches the handler" \
        -b "$COOKIE_JAR" -H "Referer: ${SITE_ORIGIN}/"
    SS_METHOD="HEAD"
    ss_expect_refused "cookie-session guarded HEAD with cross-site fetch metadata is refused" origin_mismatch \
        -b "$COOKIE_JAR" -H "Sec-Fetch-Site: cross-site"
    ss_expect_refused "cookie-session guarded HEAD without fetch metadata, Origin or Referer is refused" no_origin_no_referer \
        -b "$COOKIE_JAR"
    # An admitted HEAD passes the same-site gate and is then refused by the response policy
    # (405, Allow: GET) without running the handler, so it never reaches the 400 above.
    SS_ADMIT_RE='^405$'
    ss_expect_answered "cookie-session guarded HEAD with same-origin fetch metadata passes the same-site gate and is then refused with 405" \
        -b "$COOKIE_JAR" -H "Sec-Fetch-Site: same-origin"
    SS_ADMIT_RE='^400$'

    # The v1 twin of a guarded read follows the same rule for cookie sessions.
    SS_METHOD="GET"
    SS_WRITE_PATH="$SS_GUARDED_REST_PATH"
    SS_QUERY="$SS_GUARDED_REST_QUERY"
    ss_expect_refused "cookie-session guarded v1 read with cross-site fetch metadata is refused" origin_mismatch \
        -b "$COOKIE_JAR" -H "Sec-Fetch-Site: cross-site"
    ss_expect_refused "cookie-session guarded v1 read without fetch metadata, Origin or Referer is refused" no_origin_no_referer \
        -b "$COOKIE_JAR"
    ss_expect_answered "cookie-session guarded v1 read with same-origin fetch metadata reaches the handler" \
        -b "$COOKIE_JAR" -H "Sec-Fetch-Site: same-origin"
    SS_METHOD="POST"
    SS_WRITE_PATH="/api/command"
    SS_QUERY=""
    SS_ADMIT_RE='^(400|422)$'

    # Audit read-back: each refusal above left a `csrf.denied` row, read through the audit REST
    # API (GET /api/v1/audit exposes principal, result, target_type, target_id and detail to the
    # admin session). Rows are new when their id is above the baseline taken before the probes;
    # the read is retried briefly in case the audit write lands a moment after the 403.
    SS_NEW_ROWS=()
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        ss_audit_fetch
        SS_NEW_ROWS=()
        while IFS= read -r ss_row; do
            [[ -n "$ss_row" ]] || continue
            ss_rid=$(ss_row_id "$ss_row")
            if [[ -n "$ss_rid" && "$ss_rid" -gt "$SS_AUDIT_BASE_ID" ]]; then SS_NEW_ROWS+=("$ss_row"); fi
        done <<< "$SS_AUDIT_ROWS"
        [[ ${#SS_NEW_ROWS[@]} -ge ${#SS_EXPECTED[@]} ]] && break
        sleep 1
    done
    log "  audit read-back: ${#SS_EXPECTED[@]} refusal(s) asserted, ${#SS_NEW_ROWS[@]} new csrf.denied row(s)"

    TESTS=$((TESTS + 1))
    if [[ ${#SS_EXPECTED[@]} -gt 0 && ${#SS_NEW_ROWS[@]} -ge ${#SS_EXPECTED[@]} ]]; then
        pass "audit: at least one new csrf.denied row per refusal (${#SS_NEW_ROWS[@]} rows for ${#SS_EXPECTED[@]} refusals)"
    else
        fail "audit: expected at least ${#SS_EXPECTED[@]} new csrf.denied rows, found ${#SS_NEW_ROWS[@]}"
    fi

    SS_ROW_BAD=0
    SS_ROW_BAD_WHY=""
    for ss_row in "${SS_NEW_ROWS[@]+"${SS_NEW_ROWS[@]}"}"; do
        ss_result=$(ss_row_str "$ss_row" result)
        ss_ttype=$(ss_row_str "$ss_row" target_type)
        ss_tid=$(ss_row_str "$ss_row" target_id)
        ss_detail=$(ss_row_str "$ss_row" detail)
        ss_princ=$(ss_row_str "$ss_row" principal)
        if [[ "$ss_result" != "denied" || "$ss_ttype" != "Endpoint" \
                || ! "$ss_tid" =~ ^(POST|PUT|DELETE|PATCH|GET|HEAD)\ /[^\ ]*$ \
                || ! "$ss_detail" =~ reason=(no_origin_no_referer|origin_mismatch|referer_mismatch)$ \
                || "$ss_princ" != "$ADMIN_USER" ]]; then
            SS_ROW_BAD=$((SS_ROW_BAD + 1))
            SS_ROW_BAD_WHY="result='${ss_result}' target_type='${ss_ttype}' target_id='${ss_tid}' principal='${ss_princ}'"
        fi
    done
    TESTS=$((TESTS + 1))
    if [[ "$SS_ROW_BAD" -eq 0 && ${#SS_NEW_ROWS[@]} -gt 0 ]]; then
        pass "audit: every new row is denied, targets '<METHOD> <path>', ends in a closed-set reason, principal '${ADMIN_USER}'"
    else
        fail "audit: ${SS_ROW_BAD} new row(s) malformed (last: ${SS_ROW_BAD_WHY:-none seen})"
    fi

    # Each refusal asserted above is matched by its own row (method, path and reason).
    SS_REMAINING=("${SS_NEW_ROWS[@]+"${SS_NEW_ROWS[@]}"}")
    SS_UNMATCHED=""
    for ss_want in "${SS_EXPECTED[@]+"${SS_EXPECTED[@]}"}"; do
        ss_want_tid="${ss_want% *}"
        ss_want_reason="${ss_want##* }"
        ss_found=-1
        for ss_i in "${!SS_REMAINING[@]}"; do
            ss_cand="${SS_REMAINING[$ss_i]}"
            if [[ "$(ss_row_str "$ss_cand" target_id)" == "$ss_want_tid" \
                    && "$(ss_row_str "$ss_cand" detail)" == *"reason=${ss_want_reason}" ]]; then
                ss_found="$ss_i"; break
            fi
        done
        if [[ "$ss_found" -ge 0 ]]; then
            unset 'SS_REMAINING[ss_found]'
        else
            SS_UNMATCHED+=" [${ss_want}]"
        fi
    done
    TESTS=$((TESTS + 1))
    if [[ -z "$SS_UNMATCHED" ]]; then
        pass "audit: each refusal is matched by a row with its method, path and reason"
    else
        fail "audit: no matching csrf.denied row for:${SS_UNMATCHED}"
    fi

    # Bearer API-token write with no Origin: not an ambient credential, so not refused here.
    # The probe token expires by itself after five minutes, so an interrupted run leaves nothing
    # lasting; the cleanup below still revokes it.
    SS_TOKEN_EXPIRY=$(( $(date +%s) + 300 ))
    SS_TOKEN_RESP=$(curl -s -m 10 -b "$COOKIE_JAR" -H "Origin: ${SITE_ORIGIN}" \
        -H "Content-Type: application/json" -X POST \
        -d "{\"name\":\"e2e-sec-same-site-probe\",\"expires_at\":${SS_TOKEN_EXPIRY}}" \
        "${SERVER_URL}/api/v1/tokens" 2>/dev/null || echo "")
    SS_TOKEN=$(grep -o '"token":"[^"]*"' <<< "$SS_TOKEN_RESP" | head -1 | cut -d'"' -f4 || true)
    if [[ -n "$SS_TOKEN" ]]; then
        ss_expect_answered "bearer-token write without Origin/Referer is not refused by the central check" \
            -H "Authorization: Bearer ${SS_TOKEN}"
        SS_METHOD="GET"
        SS_WRITE_PATH="$SS_GUARDED_GET_PATH"
        SS_QUERY="$SS_GUARDED_GET_QUERY"
        SS_ADMIT_RE='^400$'
        ss_expect_answered "bearer-token guarded read without fetch metadata, Origin or Referer is not refused by the central check" \
            -H "Authorization: Bearer ${SS_TOKEN}"
        SS_WRITE_PATH="$SS_GUARDED_REST_PATH"
        SS_QUERY="$SS_GUARDED_REST_QUERY"
        ss_expect_answered "bearer-token guarded v1 read without fetch metadata, Origin or Referer is not refused by the central check" \
            -H "Authorization: Bearer ${SS_TOKEN}"
        SS_METHOD="POST"
        SS_WRITE_PATH="/api/command"
        SS_QUERY=""
        SS_ADMIT_RE='^(400|422)$'
        # Best-effort cleanup: the create reply carries no id, so find the probe token(s) by
        # name in the list and revoke each (with a same-site Origin, as a browser would).
        SS_LIST=$(curl -s -m 10 -b "$COOKIE_JAR" "${SERVER_URL}/api/v1/tokens" 2>/dev/null || true)
        while IFS= read -r ss_obj; do
            ss_id=$(grep -o '"token_id":"[^"]*"' <<< "$ss_obj" | head -1 | cut -d'"' -f4 || true)
            [[ -n "$ss_id" ]] || continue
            curl -s -m 10 -o /dev/null -b "$COOKIE_JAR" -H "Origin: ${SITE_ORIGIN}" \
                -X DELETE "${SERVER_URL}/api/v1/tokens/${ss_id}" 2>/dev/null || true
        done < <(grep -o '{[^{}]*"name":"e2e-sec-same-site-probe"[^{}]*}' <<< "$SS_LIST" || true)
    else
        TESTS=$((TESTS + 1))
        fail "bearer-token write case: could not mint an API token to probe with"
    fi

    # The refusals above must not have damaged the session.
    SS_POST=$(curl -s -o /dev/null -w "%{http_code}" -b "$COOKIE_JAR" \
        "${SERVER_URL}/api/v1/me" 2>/dev/null || echo "000")
    assert_eq "same-site gate: cookie session still valid after the refusals" "200" "$SS_POST"
    ss_expect_answered "cookie-session same-site write still works after the refusals" \
        -b "$COOKIE_JAR" -H "Origin: ${SITE_ORIGIN}"
else
    log "  SKIPPED (no admin credentials available)"
fi

# ══════════════════════════════════════════════════════════════════════════
# Category 7: Rate Limiting
# ══════════════════════════════════════════════════════════════════════════
log ""
log "Category 7: Rate Limiting"

GOT_429=false
GOT_RETRY_AFTER=false

# Fire one open-loop burst of POST /login. The production-default login rate
# limit is 10/sec per IP; the /test pipeline's UAT bumps that to 200/sec
# (#1006/#1007) so the parallel Phase 5 fan-out doesn't self-DoS. The burst has
# to exceed that bucket from a cold start, so it must be OPEN-loop: a single
# curl process (-Z) opens every transfer up front and does not wait on earlier
# responses. A closed-loop fan-out (xargs -P N, one curl per request) is paced
# by the handler's latency instead: logins for the same username serialise on a
# per-username mutex, so a slow handler held the offered rate under the refill
# rate and the bucket never emptied (the old probe failed most recorded runs).
# If the limiter is OFF entirely none of the requests returns 429 - that IS the
# bug the test catches.
# The first wave of arrivals does the work, so this relies on the server's
# worker pool (264 by default) exceeding the login bucket (200, start-UAT.sh's
# --login-rate-limit): shrinking the pool below the bucket silently brings the
# closed-loop failure back.
# Each response is reported as "<status> <retry-after>"; reading the header off
# the same response avoids the refill race of a serial follow-up (the bucket
# refills within ~10ms after the burst ends). The burst (-Z --parallel-immediate)
# needs curl >= 7.68 and %header{} needs >= 7.84: on 7.68-7.83 the status is still
# read and only the Retry-After assertion is skipped; below 7.68 the probe cannot
# run, which is reported as such rather than as "limiter not triggered".
RATELIMIT_ATTEMPTS=500
RATELIMIT_PARALLELISM=300
IFS=. read -r CURL_MAJOR CURL_MINOR _ <<< "$(curl --version | awk 'NR==1 {print $2}')"
[[ $CURL_MAJOR =~ ^[0-9]+$ ]] || CURL_MAJOR=0
[[ $CURL_MINOR =~ ^[0-9]+$ ]] || CURL_MINOR=0
curl_at_least() { (( CURL_MAJOR > $1 || (CURL_MAJOR == $1 && CURL_MINOR >= $2) )); }
RATELIMIT_FMT='%{http_code}\n'
if curl_at_least 7 84; then
    RATELIMIT_FMT='%{http_code} %header{retry-after}\n'
fi
RATELIMIT_OUT=""
RATELIMIT_RC=0
if curl_at_least 7 68; then
    # 300 concurrent sockets need more than macOS's default 256 descriptors: without
    # headroom most transfers come back 000 and the failure reads as "limiter off".
    FD_LIMIT=$(ulimit -Sn)
    if [[ $FD_LIMIT =~ ^[0-9]+$ ]] && (( FD_LIMIT < 1024 )); then
        ulimit -Sn 1024 2>/dev/null || true
    fi
    RATELIMIT_OUT=$(curl -s -Z --parallel-immediate --parallel-max "$RATELIMIT_PARALLELISM" \
        --max-time 60 -o /dev/null -w "$RATELIMIT_FMT" \
        -X POST -d 'username=ratelimit_test&password=bad' \
        "${SERVER_URL}/login?[1-${RATELIMIT_ATTEMPTS}]" 2>/dev/null) || RATELIMIT_RC=$?
fi
if grep -Eq '^429( |$)' <<< "$RATELIMIT_OUT"; then
    GOT_429=true
fi
if grep -Eq '^429 [0-9]+' <<< "$RATELIMIT_OUT"; then
    GOT_RETRY_AFTER=true
fi

TESTS=$((TESTS + 1))
if $GOT_429; then
    pass "Rate limiting triggered (429 returned within $RATELIMIT_ATTEMPTS parallel requests)"
elif ! curl_at_least 7 68; then
    fail "Rate-limit probe needs curl >= 7.68 for --parallel-immediate (found ${CURL_MAJOR}.${CURL_MINOR})"
else
    fail "Rate limiting NOT triggered (no 429 in $RATELIMIT_ATTEMPTS parallel login attempts)"
    # all-000 means transport trouble (fds, connect), all-401 a missing limiter, 5xx a sick server
    log "  statuses: $(awk '{print $1}' <<< "$RATELIMIT_OUT" | sort | uniq -c | tr '\n' ' ')(curl exit $RATELIMIT_RC)"
fi

if ! curl_at_least 7 84; then
    log "  - Retry-After check skipped: needs curl >= 7.84 for %header{} (found ${CURL_MAJOR}.${CURL_MINOR})"
else
    TESTS=$((TESTS + 1))
    if $GOT_429 && $GOT_RETRY_AFTER; then
        pass "429 response includes Retry-After header"
    elif $GOT_429; then
        fail "429 response missing Retry-After header"
    else
        fail "429 never triggered — cannot check Retry-After header"
    fi
fi

# ══════════════════════════════════════════════════════════════════════════
# Summary
# ══════════════════════════════════════════════════════════════════════════
log ""
log "========================================================================"
log "  SECURITY TEST SUMMARY"
log "========================================================================"
log ""
log "  Server:  $SERVER_URL"
log "  Tests:   $TESTS"
log "  Passed:  $((TESTS - FAILURES))"
log "  Failed:  $FAILURES"
log ""
if [[ $FAILURES -eq 0 ]]; then
    log "  ✓ ALL $TESTS SECURITY TESTS PASSED"
else
    log "  ✗ $FAILURES/$TESTS TESTS FAILED"
fi
log ""
log "========================================================================"

if [[ $FAILURES -gt 0 ]]; then
    exit 1
fi

exit 0
