#!/usr/bin/env bash
# start-UAT.sh — Start a full Yuzu UAT environment on Linux or macOS.
#
# Cross-platform replacement for the historical linux-start-UAT.sh.
# linux-start-UAT.sh remains as a backward-compat shim that execs this
# script. Internals branch on host:
#   - port checks via lsof (works on both BSD and Linux) — see
#     scripts/test/_portable.sh
#   - grep -oE rather than -oP (BSD grep has no Perl regex)
#   - awk replacements for grep -oP '\K' lookbehind tricks
# Linux behaviour and ports are unchanged; `stop` exits 1 when it refuses (#5333).
#
# Topology (all traffic flows through the gateway):
#   Agent ──→ Gateway(:50051) ──→ Server(:50055 upstream)
#   (single-host UAT: server's direct agent listener moved to :50054 to
#    free :50051 for the gateway; in production these run on separate hosts)
#                                   │
#   Server ──→ Gateway(:50063) ──→ Agent   (command fanout)
#
# Ports:
#   Server:   :50054 agent gRPC    :50055 gateway upstream
#             :50052 mgmt gRPC     :8080  web dashboard
#   Gateway:  :50051 agent-facing  :50063 mgmt (command forwarding)
#             :9568  metrics       :8081  health
#   Postgres: :15433 (host) → 5432 (container sidecar; see below)
#
# Postgres sidecar (ADR-0006, #1320): the server tier is a (server +
# postgres) pair. A `yuzu-postgres:local` container (built from
# deploy/docker/Dockerfile.postgres on first use) runs alongside the
# native processes with per-run random credentials; the DSN is exported
# to the server as YUZU_POSTGRES_DSN (inert until #1320 PR 3 wires the
# consumer). Host port 15433 — deliberately NOT 5432 (local clusters),
# 5433 (dev pg-canary convention), 15432 (yuzu-ci-postgres), or
# 15440-15449 (per-agent yuzu-ci-postgres-<n> CI containers, #2094).
# NON-FATAL while the server boots without Postgres: no docker → warn and
# continue. Flip PG_SOFT_FAIL to 0 when #1320 PR 3 lands fail-closed boot.
#
# Usage:
#   bash scripts/start-UAT.sh          # start + verify
#   bash scripts/start-UAT.sh stop     # stop the processes this script started
#   bash scripts/start-UAT.sh status   # show running processes

set -euo pipefail

YUZU_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Per-OS canonical build dir (see CLAUDE.md "Per-OS build directory convention").
# This script is named linux-start-UAT.sh but defaults sensibly on macOS too;
# WSL2 falls under Linux. Override with YUZU_BUILDDIR=path.
if [[ -n "${YUZU_BUILDDIR:-}" ]]; then
    BUILDDIR="$YUZU_BUILDDIR"
elif [[ "$(uname -s)" == "Darwin" ]]; then
    BUILDDIR="$YUZU_ROOT/build-macos"
else
    BUILDDIR="$YUZU_ROOT/build-linux"
fi
GATEWAY_DIR="$YUZU_ROOT/gateway"
UAT_DIR="/tmp/yuzu-uat"
# No env override on purpose: the start-time wipe of $UAT_DIR must never be
# redirectable. PID records (pid + launched path) live under PID_DIR (#5333).
PID_DIR="$UAT_DIR/pids"
UAT_PORTS="8080 50051 50052 50054 50055 50063 8081 9568"

# Postgres sidecar (see header). PG_SOFT_FAIL=1 → a missing/failed sidecar
# warns and continues; becomes a hard failure once #1320 PR 3 makes the
# server require the DSN at boot.
# Distinct from the full-uat compose's container_name yuzu-uat-postgres —
# the native teardown force-removes this container, and a shared name would
# let one rig destroy the other's database (PR #1381 review, LOW).
PG_CONTAINER="yuzu-native-uat-postgres"
PG_IMAGE="yuzu-postgres:local"
PG_HOST_PORT=15433
PG_SOFT_FAIL=1
PG_DSN=""

# Cross-platform helpers: port_listening, host_os.
# shellcheck source=scripts/test/_portable.sh
. "$YUZU_ROOT/scripts/test/_portable.sh"

ADMIN_USER="admin"
ADMIN_PASS='YuzuUatAdmin1!'

# ── Optional: launch the agent under a dedicated unprivileged account.
#
# When `--as-user USER` is passed, the yuzu-agent process is launched
# via `sudo -u USER -H env ...` instead of as the current user. This
# exercises the privilege model defined in docs/agent-privilege-model.md
# end-to-end (on Linux through `setpriv --ambient-caps`, so the process holds only
# cap_dac_read_search and the binary carries NO file capability, WP13/F21): the agent itself is
# unprivileged, but the firewall containment /
# services plugins shell out via `sudo -n` to the narrow
# NOPASSWD entries in /etc/sudoers.d/yuzu-agent.
#
# Prerequisites the script verifies before launching:
#   1. USER exists (`id USER`)
#   2. /etc/sudoers.d/yuzu-agent is present (proxy for "install-agent-user.sh
#      has been run")
#   3. USER can read the agent binary at $BUILDDIR/agents/core/yuzu-agent
#   4. USER can read the plugin dir at $BUILDDIR/agents/plugins
#   5. USER can write to /tmp/yuzu-uat/agent-data (the data dir)
#
# The first failure prints a friendly fix command and exits non-zero
# rather than starting an agent that will crash on first plugin call.
AGENT_AS_USER=""

# Colours (disabled if not a terminal)
if [ -t 1 ]; then
    GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
else
    GREEN=''; RED=''; YELLOW=''; CYAN=''; NC=''
fi

ok()   { echo -e "  ${GREEN}✓${NC} $*"; }
fail() { echo -e "  ${RED}✗${NC} $*"; }
warn() { echo -e "  ${YELLOW}⚠${NC} $*"; }
info() { echo -e "  ${CYAN}→${NC} $*"; }

# poll_metric_at_least <metrics-url> <metric-name> <min-value> [timeout-s]
#
# Poll a Prometheus /metrics endpoint until <metric-name> reaches <min-value>.
# Handles both bare metrics (`name VALUE`) and labelled metrics
# (`name{labels} VALUE`) by matching the line on `^name` followed by space,
# `{`, or end-of-line, and reading the last whitespace-separated field as the
# value. Uses the awk-no-exit pattern from #988 so the parser plays nicely
# with `set -o pipefail`. Returns 0 if the threshold is met within timeout, 1
# otherwise. Mirrored in scripts/integration-test.sh — keep the two copies in
# sync. (See plan/audit comment in CHANGELOG for the no-shared-lib rationale.)
poll_metric_at_least() {
    local url="$1" name="$2" min="$3" timeout="${4:-30}"
    local i resp value
    for i in $(seq 1 "$timeout"); do
        resp=$(curl -sf --max-time 2 "$url" 2>/dev/null || echo "")
        value=$(echo "$resp" | awk -v n="$name" \
            '$0 ~ "^"n"([ {]|$)" { val=$NF } END { print val }')
        if [[ -n "$value" ]] && [[ "${value%.*}" -ge "$min" ]]; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# ── Kill helpers ────────────────────────────────────────────────────────
#
# Signal only processes this script recorded at spawn (#5333). Selecting a
# victim by command-line substring once killed an unrelated
# `meson compile ... yuzu-agent`; ports are used only to REFUSE, never to
# pick a kill target.

# birth_token PID — the process start time, locale-pinned (macOS lstart is
# strftime %c), whitespace-trimmed. Empty when the process is gone.
birth_token() {
    local t=""
    read -r t < <(LC_ALL=C ps -o lstart= -p "$1" 2>/dev/null) || true
    printf '%s' "$t"
}

# record_pid NAME PID IDENT — line 1 the PID, line 2 the launch identity (the
# launched binary / release path that must appear in the process command line),
# line 3 the birth token (a recycled PID never has the same start time). A
# failed write, or an unreadable start time, stops the just-spawned process: an
# unrecorded one is never found again (the agent listens on no port).
record_pid() {
    local tok; tok=$(birth_token "$2")
    if [ -z "$tok" ] || ! { mkdir -p "$PID_DIR" && chmod 700 "$PID_DIR" && printf '%s\n%s\n%s\n' "$2" "$3" "$tok" > "$PID_DIR/$1.pid"; }; then
        kill_tree "$2"
        fail "could not record $1 PID $2 under $PID_DIR — stopped it; refusing to continue"
        return 1
    fi
}

# pid_alive PID — visibility, not signal permission: `kill -0` returns EPERM
# for a live root-owned process (the --as-user sudo parent), which would read
# as dead; ps sees it.
pid_alive() { ps -p "$1" >/dev/null 2>&1; }

# valid_pid PID — a plain decimal PID above 1. A forged record naming 0 (the
# caller's own process group under kill) or 1 (init) must never become a kill.
# Leading zeros are folded by 10#, so "01" is 1; > 9 digits can wrap the
# arithmetic and is refused.
valid_pid() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    [ "${#1}" -le 9 ] && [ "$((10#$1))" -gt 1 ]
}

# dir_trusted D — a real (non-symlink) directory owned by us and not group- or
# other-writable. PID records are only believed from such a directory: /tmp is
# shared, and a record is a kill instruction. -O alone is not enough on a
# umask-002 host, where our own directory is group-writable.
dir_trusted() {
    [ ! -L "$1" ] && [ -d "$1" ] && [ -O "$1" ] \
        && [ -z "$(find "$1" -maxdepth 0 \( -perm -020 -o -perm -002 \) 2>/dev/null)" ]
}

# recorded_pid_state NAME — read-only validator shared by kill and status.
# Prints absent | untrusted | malformed | "dead PID" | "reused PID" | "owned PID".
# The identity is the RECORDED path, not the current $BUILDDIR, so a stack this
# script started from another worktree is still recognised as its own, while
# a recycled PID (same number, different program) is never signalled.
recorded_pid_state() {
    local f="$PID_DIR/$1.pid" pid="" ident="" birth="" cmd=""
    [ -f "$f" ] || [ -L "$f" ] || { echo absent; return 0; }
    # Provenance: our own record, in our own unshared directories (#5333).
    { dir_trusted "$UAT_DIR" && dir_trusted "$PID_DIR" \
        && [ ! -L "$f" ] && [ -f "$f" ] && [ -O "$f" ]; } || { echo untrusted; return 0; }
    { read -r pid || true; read -r ident || true; read -r birth || true; } < "$f"
    valid_pid "$pid" || { echo malformed; return 0; }
    pid=$((10#$pid))
    [ -n "$ident" ] && [ -n "$birth" ] || { echo malformed; return 0; }
    # -ww: procps truncates the command at COLUMNS when output is not a tty.
    cmd=$(ps -ww -o command= -p "$pid" 2>/dev/null || true)
    [ -n "$cmd" ] || { echo "dead $pid"; return 0; }
    # Owned = recorded path in the command line AND the same start time. A
    # mismatch fails toward refusal (record dropped, the port gate then names
    # the holder), never toward a kill.
    case "$cmd" in
        *"$ident"*) [ "$(birth_token "$pid")" = "$birth" ] && echo "owned $pid" || echo "reused $pid" ;;
        *)          echo "reused $pid" ;;
    esac
}

# kill_tree PID — SIGKILL descendants then PID. The sudo -n arm covers the
# root-owned sudo parent of an --as-user agent (needs a warm sudo cache).
# Known limit: the PID is not re-validated between the EPERM and the sudo kill
# (sub-second TOCTOU, needs reuse by a root process in that window).
kill_tree() {
    local child
    valid_pid "$1" || return 0
    for child in $(pgrep -P "$1" 2>/dev/null || true); do
        kill_tree "$child"
    done
    # sudo only if the PID is still there: a plain-kill failure can be ESRCH,
    # and root must never SIGKILL a recycled PID.
    kill -9 "$1" 2>/dev/null || { pid_alive "$1" && sudo -n kill -9 "$1" 2>/dev/null; } || true
}

# kill_recorded NAME — 0 stopped, 1 nothing to stop, 2 could not stop: owned but
# survived (its record is kept so the operator still has the PID), or an
# untrusted record that may name a live process (never signalled, never removed).
kill_recorded() {
    local name="$1" state pid _
    state=$(recorded_pid_state "$name")
    pid="${state#* }"
    case "$state" in
        absent) return 1 ;;
        untrusted)
            # Never signalled and never deleted: not ours to remove.
            warn "ignoring PID records not owned by you in $PID_DIR ($name)"
            return 2 ;;
        malformed|dead*) rm -f "$PID_DIR/$name.pid"; return 1 ;;
        reused*)
            warn "recorded $name PID $pid now belongs to another process, not signalling it"
            rm -f "$PID_DIR/$name.pid"; return 1 ;;
    esac
    kill_tree "$pid"
    for _ in 1 2 3 4 5; do
        pid_alive "$pid" || break
        sleep 0.2
    done
    if pid_alive "$pid"; then
        fail "could not stop $name (PID $pid) — kept its record; stop it by hand (sudo kill -9 $pid) before the next start or stop"
        return 2
    fi
    rm -f "$PID_DIR/$name.pid"
    ok "Stopped $name (PID $pid)"
}

# An unavailable inspector must not read as "ports free".
have_port_inspector() { command -v lsof >/dev/null 2>&1 || command -v ss >/dev/null 2>&1; }

report_busy_ports() {
    local p
    command -v lsof >/dev/null 2>&1 || return 0
    for p in "$@"; do
        lsof -iTCP:"$p" -sTCP:LISTEN -P -n 2>/dev/null | tail -n +2
    done
}

# Poll up to 5 x 1 s for the ports to clear; prints whatever is still held.
wait_ports_free() {
    local h="" _
    for _ in 1 2 3 4 5; do
        h=$(listening_ports_among "$@")
        [ -z "$h" ] && break
        sleep 1
    done
    printf '%s' "$h"
}

kill_stale() {
    echo "Stopping Yuzu processes recorded by this script..."
    local killed=0 failed=0 rc name held=""

    for name in server gateway agent; do
        rc=0; kill_recorded "$name" || rc=$?
        case "$rc" in
            0) killed=$((killed + 1)) ;;
            2) failed=$((failed + 1)) ;;
        esac
    done
    if [ "$failed" -gt 0 ]; then
        fail "$failed recorded process(es) could not be stopped (survived SIGKILL, or the record is not trusted) — refusing to continue (see above)"
        return 1
    fi

    if ! have_port_inspector; then
        fail "neither lsof nor ss found — cannot verify the UAT ports are free; refusing to continue (#5333)"
        return 1
    fi
    # shellcheck disable=SC2086  # UAT_PORTS is a deliberate word list
    held=$(wait_ports_free $UAT_PORTS)
    if [ -n "$held" ]; then
        fail "ports still held by processes this script did not start: $held"
        # shellcheck disable=SC2086
        report_busy_ports ${held//,/ }
        fail "refusing to signal them — stop that stack from the session that owns it, or by hand if it predates PID records or the records were lost: docs/uat-environment.md (#5333)"
        return 1
    fi

    # Postgres sidecar container (no volume — state is per-run). Removed only
    # after the refusal gate above, so a stack we decline to stop keeps its DB.
    if command -v docker >/dev/null 2>&1; then
        if docker rm -f "$PG_CONTAINER" >/dev/null 2>&1; then
            ok "Removed postgres sidecar container ($PG_CONTAINER)"
            killed=$((killed + 1))
        fi
    fi
    held=$(wait_ports_free "$PG_HOST_PORT")
    if [ -n "$held" ]; then
        fail "port $PG_HOST_PORT still held after removing $PG_CONTAINER — not this rig's sidecar"
        report_busy_ports "$PG_HOST_PORT"
        return 1
    fi

    if [ "$killed" -eq 0 ]; then
        ok "No recorded processes to stop"
    fi
}

# kill_stale, then the #947 wipe. Refusal happens before any wipe or spawn.
prepare_fresh_run() {
    kill_stale || return 1

    # If a prior run used --as-user, the agent left files owned by that
    # user (typically _yuzu) under $UAT_DIR. The current user can't `rm`
    # them. Try plain rm first; on failure, fall back to `sudo -n rm -rf`
    # which works if the operator's sudo cache is still warm. If both
    # fail, fall through to mkdir -p which will succeed for the new
    # subdirectories — the leftover files are mostly harmless (they get
    # overwritten by this run), and the operator gets a hint to rerun
    # `sudo -v` if they care about a fully fresh state.
    if ! rm -rf "$UAT_DIR" 2>/dev/null; then
        if sudo -n rm -rf "$UAT_DIR" 2>/dev/null; then
            ok "Cleared $UAT_DIR (had files owned by another user; sudo cleanup)"
        else
            warn "Could not fully clear $UAT_DIR (some files owned by another user)"
            warn "  manual fix: sudo rm -rf $UAT_DIR"
        fi
    fi
    # -m: the wipe leaves nothing, so this creates UAT_DIR; a umask of 002 must
    # not make it group-writable. A directory that survived the wipe (not ours,
    # failed sudo cleanup) keeps its owner and mode and is refused here, so the
    # next run's PID records never land in a directory another user controls.
    # shellcheck disable=SC2174  # only the leaf matters; its parent (/tmp) exists
    mkdir -p -m 755 "$UAT_DIR"
    if ! dir_trusted "$UAT_DIR"; then
        fail "$UAT_DIR is not owned by you or is writable by others — refusing to continue (#5333)"
        fail "  manual fix: sudo rm -rf $UAT_DIR"
        return 1
    fi
    mkdir -p "$UAT_DIR/agent-data"
}

# ── Status ──────────────────────────────────────────────────────────────

show_status() {
    echo "=== Yuzu UAT Stack Status ==="
    local name state pid
    for name in server gateway agent; do
        state=$(recorded_pid_state "$name")
        pid="${state#* }"
        case "$state" in
            owned*)  ok "$name running (PID $pid, recorded by start-UAT.sh)" ;;
            reused*) fail "$name not running (recorded PID $pid now belongs to another process)" ;;
            absent)  fail "$name not running (no record)" ;;
            untrusted) fail "$name record ignored (not owned by you, or $PID_DIR is writable by others)" ;;
            *)       fail "$name not running (stale record)" ;;
        esac
    done
    if command -v docker >/dev/null 2>&1 && \
       docker ps --filter "name=^${PG_CONTAINER}$" --format '{{.Names}}' 2>/dev/null | grep -q .; then
        ok "$PG_CONTAINER running (postgres sidecar, host :$PG_HOST_PORT)"
    else
        fail "$PG_CONTAINER not running (postgres sidecar)"
    fi
    echo ""
    echo "=== Listening Ports ==="
    # lsof is portable across BSD/Linux; ss is iproute2-only. Iterate the
    # ports we care about and print one row per listener so the output is
    # the same shape on both OSes.
    local _any=0 _p _line
    for _p in $UAT_PORTS "$PG_HOST_PORT"; do
        _line=$(lsof -iTCP:"$_p" -sTCP:LISTEN -P -n 2>/dev/null | tail -n +2)
        if [ -n "$_line" ]; then
            echo "$_line"
            _any=1
        fi
    done
    [ "$_any" -eq 0 ] && echo "  (none)"
}

# ── Wait for port ───────────────────────────────────────────────────────

wait_for_port() {
    local port=$1 name=$2 timeout=${3:-15}
    local elapsed=0
    while ! port_listening "$port"; do
        sleep 1
        elapsed=$((elapsed + 1))
        if [ "$elapsed" -ge "$timeout" ]; then
            fail "$name did not bind to :$port within ${timeout}s"
            return 1
        fi
    done
    # Surface cold-start duration so a future bump (Guardian PRs add
    # MigrationRunners) shows up as a leading indicator before the
    # next timeout breach. SRE-2.
    echo "  ✓ $name bound to :$port in ${elapsed}s"
    return 0
}

# ── --as-user pre-flight checks ────────────────────────────────────────
#
# Run a few cheap probes before we attempt to spawn the agent under a
# different account. These catch the common mistakes (forgot to run
# install-agent-user.sh, build dir not traversable by the target user,
# data dir not writable) and turn them into one-line fix instructions.
#
# Returns 0 if everything looks good, non-zero with a printed reason
# otherwise. Caller is expected to exit 1 on failure.

verify_as_user_prereqs() {
    local target_user="$1"
    local errs=0

    # 0. The caller's sudo cache must be primed for the rest of these
    # probes to be meaningful. `sudo -u $target_user -n test ...` fails
    # for TWO unrelated reasons that we'd otherwise conflate:
    #   - target user can't read the file       (the actual permission probe)
    #   - caller's sudo timestamp is stale     (no password cached yet)
    # Probe with a no-op `sudo -n true` first. If that fails, we know
    # we're in case 2 and bail with a single actionable instruction
    # rather than a misleading "binary not readable" cascade.
    if ! sudo -n true 2>/dev/null; then
        fail "sudo cache is empty — pre-flight needs to probe as '$target_user'"
        info "  fix: sudo -v   (then re-run this command)"
        return 1
    fi

    # 1. User exists
    if ! id "$target_user" >/dev/null 2>&1; then
        fail "user '$target_user' does not exist on this host"
        info "  fix: sudo bash scripts/install-agent-user.sh"
        return 1
    fi
    ok "user '$target_user' exists ($(id "$target_user" | tr ',' ' ' | head -c 80))"

    # 2. Sudoers grant present (proxy for "install script ran successfully")
    if [ ! -f /etc/sudoers.d/yuzu-agent ]; then
        fail "/etc/sudoers.d/yuzu-agent is missing — firewall containment and other"
        fail "  privileged plugins will not work"
        info "  fix: sudo bash scripts/install-agent-user.sh"
        ((errs++))
    else
        ok "/etc/sudoers.d/yuzu-agent installed"
    fi

    # 3. Agent binary readable by target user. The probe runs as root
    # (sudo -n) then drops to target_user; we test BOTH the binary's
    # readability AND every parent directory's traverse permission,
    # because `_yuzu` reading the binary fails if any ancestor has the
    # other-execute bit clear. macOS Sequoia ships /Users/<name> at
    # mode 0750 owner <name>:staff — `_yuzu` is not in staff, can't
    # traverse, can't reach $BUILDDIR. Same trap exists on Linux for
    # any path under /home/<other-user>/.
    local agent_bin="$BUILDDIR/agents/core/yuzu-agent"
    if ! sudo -u "$target_user" -n test -r "$agent_bin" 2>/dev/null; then
        fail "agent binary at $agent_bin is not readable by '$target_user'"
        # Walk up the path and identify the first ancestor that's not
        # traversable, so the operator's fix is precise.
        local p="$agent_bin"
        local first_blocker=""
        while [ "$p" != "/" ] && [ -n "$p" ]; do
            p="$(dirname "$p")"
            if ! sudo -u "$target_user" -n test -x "$p" 2>/dev/null; then
                first_blocker="$p"
                break
            fi
        done
        if [ -n "$first_blocker" ]; then
            fail "  blocking traversal at: $first_blocker"
            info "  fix (dev box):  sudo chmod o+x \"$first_blocker\""
        fi
        info "  fix (build dir): chmod -R go+rX \"$BUILDDIR\""
        info "  fix (production): install the agent under /usr/local/bin via meson install"
        ((errs++))
    else
        ok "agent binary readable by '$target_user'"
    fi

    # 4. Plugin dir readable
    local plugin_dir="$BUILDDIR/agents/plugins"
    if ! sudo -u "$target_user" -n test -r "$plugin_dir" 2>/dev/null; then
        fail "plugin dir at $plugin_dir is not readable by '$target_user'"
        info "  fix: chmod -R go+rX \"$BUILDDIR\"  (one-time, dev box only)"
        ((errs++))
    else
        ok "plugin dir readable by '$target_user'"
    fi

    # 4b. WP13 governance R3: the binary ACTUALLY LAUNCHED must carry no file capability. The
    # installer strips only the --binary-path it is given (default /usr/local/bin), not a
    # build-tree binary that carries a file capability. A file
    # capability on a world-executable binary is a local privilege escalation (the invoker chooses
    # the plugin dir), so refuse rather than launch it.
    if [ "$(uname -s)" = "Linux" ]; then
        if command -v getcap >/dev/null 2>&1; then
            local launched_caps getcap_err getcap_rc
            # A real getcap can exit 0 with its error only on stderr: that is UNVERIFIABLE, never
            # "no file capabilities".
            getcap_err="$(mktemp "${TMPDIR:-/tmp}/yuzu-getcap.XXXXXX")" || getcap_err=""
            if [ -z "$getcap_err" ]; then
                fail "cannot create a temp file to read getcap's stderr for $agent_bin"
                return 1
            fi
            launched_caps="$(getcap "$agent_bin" 2>"$getcap_err")"
            getcap_rc=$?
            if [ "$getcap_rc" -ne 0 ] || [ -s "$getcap_err" ]; then
                fail "getcap could not read $agent_bin (exit $getcap_rc: $(cat "$getcap_err")): cannot verify it carries no file capability"
                rm -f "$getcap_err"
                return 1
            fi
            rm -f "$getcap_err"
            if [ -n "$launched_caps" ]; then
                fail "$agent_bin carries file capabilities: $launched_caps"
                info "  fix: sudo setcap -r \"$agent_bin\"   (the capability is granted to the process by setpriv)"
                return 1
            fi
            ok "no file capabilities on $agent_bin"
        else
            fail "getcap not installed - cannot verify $agent_bin carries no file capabilities"
            info "  fix: install libcap2-bin (apt) / libcap (dnf)"
            return 1
        fi
    fi

    # 5. Test that sudo -n actually works FROM the target user (NOPASSWD
    # in /etc/sudoers.d/yuzu-agent). Run a harmless probe: sudo -u USER -n
    # /sbin/pfctl -s rules (macOS) — that's a read-only command we already
    # have a sudoers entry for. The double-sudo (we as nathan run sudo to
    # become _yuzu, who then runs sudo to become root) needs both halves
    # to be NOPASSWD; the inner half is the install-script's grant.
    local probe_cmd
    if [ "$(uname -s)" = "Darwin" ]; then
        probe_cmd="/sbin/pfctl -s rules"
    else
        probe_cmd="/usr/sbin/iptables -L -n"
    fi
    if ! sudo -u "$target_user" -n sudo -n $probe_cmd >/dev/null 2>&1; then
        warn "'$target_user' cannot exercise its sudoers grant non-interactively"
        warn "  firewall containment + services.set_start_mode + flush_dns will fail"
        info "  fix: sudo bash scripts/install-agent-user.sh --check"
        # Not a hard failure — agent will still start, just degraded
    else
        ok "'$target_user' can sudo -n $probe_cmd (privileged plugins will work)"
    fi

    [ "$errs" -eq 0 ]
}

# ── Generate server config ──────────────────────────────────────────────

generate_config() {
    mkdir -p "$UAT_DIR"
    python3 -c "
import hashlib, os
salt = os.urandom(16)
dk = hashlib.pbkdf2_hmac('sha256', '${ADMIN_PASS}'.encode(), salt, 100000, dklen=32)
print(f'${ADMIN_USER}:admin:{salt.hex()}:{dk.hex()}')
" > "$UAT_DIR/yuzu-server.cfg"
    chmod 600 "$UAT_DIR/yuzu-server.cfg"
}

# ── Postgres sidecar (ADR-0006, #1320) ──────────────────────────────────
#
# The server tier is a (server + postgres) pair. Stand up a yuzu-postgres
# container with per-run random credentials — superuser and app-role
# passwords are DISTINCT by construction (the image's first-boot init
# refuses equal/unset, PR #1334 S1) — published on loopback :15433. No
# volume: state is per-run, matching the rig's wipe-state semantics (#947).
#
# Sets PG_DSN and returns 0 on success; returns 1 on any failure and lets
# the caller decide fatality via PG_SOFT_FAIL.

start_postgres_sidecar() {
    if ! command -v docker >/dev/null 2>&1; then
        warn "docker not found — cannot start the postgres sidecar"
        return 1
    fi

    # Build the image on first use (cached afterwards). Same image the
    # container rigs use (docker-compose.{uat,viz-uat,full-uat}.yml all
    # declare image: yuzu-postgres:local).
    if ! docker image inspect "$PG_IMAGE" >/dev/null 2>&1; then
        info "Building $PG_IMAGE from deploy/docker/Dockerfile.postgres (first use; a few minutes)..."
        if ! docker build -t "$PG_IMAGE" \
                -f "$YUZU_ROOT/deploy/docker/Dockerfile.postgres" \
                "$YUZU_ROOT" > "$UAT_DIR/postgres-build.log" 2>&1; then
            warn "image build failed — see $UAT_DIR/postgres-build.log"
            return 1
        fi
    fi

    local pg_super pg_app
    pg_super=$(openssl rand -hex 24)
    pg_app=$(openssl rand -hex 24)

    docker rm -f "$PG_CONTAINER" >/dev/null 2>&1 || true
    if ! docker run -d --name "$PG_CONTAINER" \
            -e POSTGRES_PASSWORD="$pg_super" \
            -e YUZU_DB_PASSWORD="$pg_app" \
            -p "127.0.0.1:${PG_HOST_PORT}:5432" \
            "$PG_IMAGE" > /dev/null 2> "$UAT_DIR/postgres-run.err"; then
        warn "docker run failed: $(cat "$UAT_DIR/postgres-run.err" 2>/dev/null)"
        return 1
    fi

    # Readiness mirrors the compose healthcheck: pg_isready liveness AND
    # SELECT 1 over the app credential. The psql leg dials $(hostname), NOT
    # loopback — initdb leaves 127.0.0.1 on trust auth, so a loopback dial
    # would greenlight a broken password; the container-hostname dial forces
    # scram, actually proving the credential (PR #1381 review, item 2 — same
    # reason the compose healthchecks dial $(hostname)). pg_isready stays on
    # loopback: pure liveness, and the initdb-phase temp server is
    # unix-socket-only so TCP can't false-positive mid-init. The password
    # rides docker-exec env, never the host-visible argv.
    local _i
    for _i in $(seq 1 60); do
        if docker exec -e PGPASSWORD="$pg_app" "$PG_CONTAINER" sh -c \
            'pg_isready -h 127.0.0.1 -U yuzu -d yuzu >/dev/null 2>&1 && \
             psql -h "$(hostname)" -U yuzu -d yuzu -tA -c "SELECT 1" >/dev/null 2>&1' \
            2>/dev/null; then
            PG_DSN="postgresql://yuzu:${pg_app}@127.0.0.1:${PG_HOST_PORT}/yuzu"
            # 0600 — carries the app credential; lets the operator psql in
            # while the rig is up: psql "$(cat /tmp/yuzu-uat/postgres-dsn)".
            # mktemp+mv: the file is created O_EXCL at 0600, closing the
            # symlink-swap window between create and write (PR #1381 LOW).
            local _dsn_tmp
            if _dsn_tmp=$(mktemp "$UAT_DIR/.postgres-dsn.XXXXXX"); then
                printf '%s\n' "$PG_DSN" > "$_dsn_tmp"
                mv -f "$_dsn_tmp" "$UAT_DIR/postgres-dsn"
            fi
            ok "Postgres sidecar up ($PG_CONTAINER → host 127.0.0.1:${PG_HOST_PORT})"
            info "DSN saved to $UAT_DIR/postgres-dsn (0600)"
            return 0
        fi
        sleep 1
    done
    warn "postgres sidecar did not become ready in 60s — check: docker logs $PG_CONTAINER"
    return 1
}

# ── Start stack ─────────────────────────────────────────────────────────

start_all() {
    echo ""
    echo "╔══════════════════════════════════════════════════╗"
    printf '║         Yuzu UAT Environment (%-19s ║\n' "$(host_os))"
    echo "╚══════════════════════════════════════════════════╝"
    echo ""

    # ── Preflight checks ────────────────────────────────────────────────
    if [ ! -f "$BUILDDIR/server/core/yuzu-server" ]; then
        fail "yuzu-server not found at $BUILDDIR/server/core/yuzu-server"
        echo "    Run: meson compile -C $(basename "$BUILDDIR")"
        exit 1
    fi
    if [ ! -f "$BUILDDIR/agents/core/yuzu-agent" ]; then
        fail "yuzu-agent not found at $BUILDDIR/agents/core/yuzu-agent"
        echo "    Run: meson compile -C $(basename "$BUILDDIR")"
        exit 1
    fi
    if [ ! -d "$GATEWAY_DIR/_build/prod/rel/yuzu_gw" ]; then
        fail "Gateway release not built at $GATEWAY_DIR/_build/prod/rel/yuzu_gw"
        echo "    Run: cd gateway && rebar3 as prod release"
        exit 1
    fi

    ok "Preflight checks passed"

    # ── Stop our own stale stack, refuse on foreign holders, wipe state ──
    prepare_fresh_run || exit 1

    # ── Generate credentials ────────────────────────────────────────────
    generate_config
    ok "Generated server config ($ADMIN_USER / $ADMIN_PASS)"

    # ── 1. Postgres sidecar ─────────────────────────────────────────────
    echo ""
    echo "[1/4] Starting postgres sidecar..."
    if ! start_postgres_sidecar; then
        if [ "$PG_SOFT_FAIL" -eq 1 ]; then
            warn "Continuing without Postgres — the server does not require a DSN until #1320 PR 3"
        else
            fail "Postgres sidecar is required (fail-closed server boot). See messages above."
            exit 1
        fi
    fi

    # ── 2. Server ───────────────────────────────────────────────────────
    # NOTE: --listen is moved off the default :50051 to :50054 because the
    # gateway will bind :50051 for agent-facing gRPC on this same host. In
    # multi-host production deployments the server can keep :50051 because
    # the gateway lives on a separate box; in single-host UAT we deconflict
    # by moving the server's direct agent listener out of the way. The
    # server's :50054 listener stays open for any direct agent connections
    # but in this UAT topology agents connect through the gateway only.
    echo ""
    echo "[2/4] Starting yuzu-server..."
    # Hand the sidecar DSN to the server. Inert today — the consumer lands
    # with #1320 PR 3 (fail-closed boot); exporting it now means this rig
    # needs zero further changes at the flip.
    if [ -n "$PG_DSN" ]; then
        export YUZU_POSTGRES_DSN="$PG_DSN"
    fi
    # Rate limits are bumped well above production defaults so the /test
    # Phase 5 fan-out (instructions runner with parallelism=4, parallel
    # security E2E logins, etc.) doesn't trip 429s/401s. (#1006, #1007)
    # Plaintext rig: --insecure-gateway-peer explicitly acknowledges that peer
    # authorization on the gateway-upstream service is disabled. Not for
    # production.
    "$BUILDDIR/server/core/yuzu-server" \
        --no-tls \
        --no-https \
        --listen 0.0.0.0:50054 \
        --gateway-upstream 0.0.0.0:50055 \
        --insecure-gateway-peer \
        --gateway-mode \
        --gateway-command-addr localhost:50063 \
        --web-address 0.0.0.0 \
        --log-level info \
        --metrics-no-auth \
        --rate-limit 2000 \
        --login-rate-limit 200 \
        --config "$UAT_DIR/yuzu-server.cfg" \
        > "$UAT_DIR/server.log" 2>&1 &
    local server_pid=$!
    record_pid server "$server_pid" "$BUILDDIR/server/core/yuzu-server"

    if ! wait_for_port 8080 "yuzu-server" 30; then
        fail "Server failed to start. Check $UAT_DIR/server.log"
        exit 1
    fi
    ok "Server up (PID $server_pid)"
    info "Dashboard http://localhost:8080"
    info "Direct agent gRPC :50054  |  Gateway upstream :50055  |  Mgmt :50052"

    # #1454 — seed a management-group role binding the admin to the root "All
    # Devices" group. With #1453 the default RBAC-disabled rig already shows the
    # full fleet to the admin (Echo fleet scan, /api/me), so this is NOT required
    # out of the box; it is here so the rig is ALSO correct if an operator later
    # ENABLES RBAC — without it the role-scoped visibility join would return
    # "no agents in scope" under enforcement. The root group + the
    # management_group_roles table are created during server init, which finishes
    # before :8080 binds, so the DB is ready now. With no --data-dir, the
    # server's db_dir() resolves to the --config parent (= $UAT_DIR).
    local mgmt_db="$UAT_DIR/management-groups.db"
    if command -v sqlite3 >/dev/null 2>&1 && [ -f "$mgmt_db" ]; then
        if sqlite3 "$mgmt_db" \
            "INSERT OR IGNORE INTO management_group_roles
                 (group_id, principal_type, principal_id, role_name)
             VALUES ('000000000000', 'user', '${ADMIN_USER}', 'ITServiceOwner');" 2>/dev/null; then
            ok "Seeded admin → root-group ITServiceOwner role (#1454; for RBAC-enabled mode)"
        else
            warn "Could not seed admin management-group role (#1454) — Echo scan still works with RBAC disabled (#1453)"
        fi
    else
        warn "sqlite3 not found or $mgmt_db missing — skipping admin role seed (#1454)"
    fi

    # ── 3. Gateway ──────────────────────────────────────────────────────
    echo ""
    echo "[3/4] Starting Erlang gateway..."
    local gw_rel="$GATEWAY_DIR/_build/prod/rel/yuzu_gw"
    if [ -x "$gw_rel/bin/yuzu_gw" ]; then
        # #659: the release refuses to boot with the default Erlang cookie.
        # Single-gateway UAT doesn't cluster, so any unique value works.
        # No subshell: $! must be the launcher's PID. relx's `foreground`
        # execs erlexec -> beam, so it becomes beam, whose command line
        # carries the physical (pwd -P) release dir recorded as identity.
        YUZU_GW_COOKIE="${YUZU_GW_COOKIE:-$(openssl rand -hex 32)}" \
            "$gw_rel/bin/yuzu_gw" foreground \
            > "$UAT_DIR/gateway.log" 2>&1 &
        local gw_pid=$!
        record_pid gateway "$gw_pid" "$(cd "$gw_rel" && pwd -P)"
    else
        fail "Gateway release not found at $gw_rel"
        fail "Run: cd gateway && rebar3 as prod release"
        exit 1
    fi

    if ! wait_for_port 50051 "gateway (agent-facing)" 15; then
        fail "Gateway failed to start. Check $UAT_DIR/gateway.log"
        exit 1
    fi
    # Also verify the management port bound (needed for command forwarding)
    if ! wait_for_port 50063 "gateway (mgmt/command)" 5; then
        fail "Gateway mgmt service failed to bind on :50063"
        warn "Command forwarding through gateway will not work"
    fi
    ok "Gateway up (PID $gw_pid)"
    info "Agent-facing :50051  |  Command mgmt :50063  |  Metrics :9568  |  Health :8081"

    # ── Login & create enrollment token ─────────────────────────────────
    info "Creating enrollment token..."
    curl -s -c "$UAT_DIR/cookies.txt" http://localhost:8080/login \
        -d "username=${ADMIN_USER}&password=${ADMIN_PASS}" -o /dev/null

    local token_html
    token_html=$(curl -s -b "$UAT_DIR/cookies.txt" \
        -X POST http://localhost:8080/api/settings/enrollment-tokens \
        -H "Origin: http://localhost:8080" \
        -d "label=uat-auto&max_uses=1000&ttl_hours=24")
    local enroll_token
    # -oE rather than -oP so this works with BSD grep on macOS — fixed-
    # length hex doesn't need any Perl-specific regex features.
    enroll_token=$(echo "$token_html" | grep -oE '[a-f0-9]{64}' | head -1)

    if [ -z "$enroll_token" ]; then
        fail "Failed to create enrollment token"
        exit 1
    fi
    echo "$enroll_token" > "$UAT_DIR/enrollment-token"
    ok "Enrollment token created (saved to $UAT_DIR/enrollment-token)"

    # ── 4. Agent (via gateway) ──────────────────────────────────────────
    echo ""
    if [ -n "$AGENT_AS_USER" ]; then
        echo "[4/4] Starting yuzu-agent (→ gateway :50051) as user '$AGENT_AS_USER'..."
        verify_as_user_prereqs "$AGENT_AS_USER" || exit 1
        # Make agent-data writable by the runtime user; install-agent-user.sh
        # creates the canonical state dirs under /Library/Application Support/Yuzu
        # (or /var/lib/yuzu-agent on Linux), but the UAT script defaults to
        # $UAT_DIR/agent-data so it survives `start-UAT.sh stop` cleanups
        # without touching the production state path. Re-own the UAT dir
        # so the agent can write to it.
        mkdir -p "$UAT_DIR/agent-data"
        chown -R "$AGENT_AS_USER" "$UAT_DIR/agent-data" 2>/dev/null \
            || sudo -n chown -R "$AGENT_AS_USER" "$UAT_DIR/agent-data" 2>/dev/null \
            || warn "could not chown $UAT_DIR/agent-data to $AGENT_AS_USER"

        # `-H` resets HOME to the target user's home (which is /var/empty
        # for _yuzu — that's intentional, the agent doesn't need a HOME).
        # `env -i` would scrub everything; we keep PATH so sudo -n itself
        # works, and propagate YUZU_* envs so debug knobs survive.
        #
        # WP13/F21: capabilities are granted to THIS PROCESS only, via an ambient set, never as a
        # file capability on the binary (a file capability on a world-executable binary is a
        # local privilege escalation: the invoker picks the plugin dir the agent dlopens).
        # setpriv drops root to the target uid/gid and leaves only $UAT_AGENT_CAPS (default
        # dac_read_search) ambient. The packaged unit also grants CAP_SYS_PTRACE together with a
        # ptrace/process_vm_writev/pidfd_getfd block (ADR-3009) that this launch does not apply, so
        # it is opt-in here: UAT_AGENT_CAPS=dac_read_search,sys_ptrace. If
        # setpriv is unavailable the agent runs with NO capabilities (degraded, never unsafe):
        # serial/UUID read "unknown" and a few Forensics plugins report constrained.
        local -a launch_prefix
        local agent_gid
        agent_gid="$(id -g "$AGENT_AS_USER" 2>/dev/null || true)"
        if [ "$(uname -s)" = "Linux" ] && command -v setpriv >/dev/null 2>&1 && [ -n "$agent_gid" ]; then
            local caps="${UAT_AGENT_CAPS:-dac_read_search}"
            launch_prefix=(sudo -n setpriv --reuid "$AGENT_AS_USER" --regid "$agent_gid" --init-groups
                           --inh-caps "+${caps//,/,+}" --ambient-caps "+${caps//,/,+}" --)
            info "  capabilities (ambient, this process only): $caps"
        else
            launch_prefix=(sudo -u "$AGENT_AS_USER" -H)
            warn "  setpriv unavailable (or not Linux): agent runs with no ambient capabilities"
        fi
        "${launch_prefix[@]}" \
            env PATH="/usr/bin:/bin:/usr/sbin:/sbin" HOME=/var/empty \
                YUZU_AGENT_LAUNCHED_AS="$AGENT_AS_USER" \
            "$BUILDDIR/agents/core/yuzu-agent" \
            --server localhost:50051 \
            --no-tls \
            --allow-loopback-destinations \
            --data-dir "$UAT_DIR/agent-data" \
            --plugin-dir "$BUILDDIR/agents/plugins" \
            --log-level info \
            --enrollment-token "$enroll_token" \
            > "$UAT_DIR/agent.log" 2>&1 &
    else
        echo "[4/4] Starting yuzu-agent (→ gateway :50051)..."
        "$BUILDDIR/agents/core/yuzu-agent" \
            --server localhost:50051 \
            --no-tls \
            --allow-loopback-destinations \
            --data-dir "$UAT_DIR/agent-data" \
            --plugin-dir "$BUILDDIR/agents/plugins" \
            --log-level info \
            --enrollment-token "$enroll_token" \
            > "$UAT_DIR/agent.log" 2>&1 &
    fi
    local agent_pid=$!
    record_pid agent "$agent_pid" "$BUILDDIR/agents/core/yuzu-agent"

    # Wait for registration. Authoritative signal is the server's
    # yuzu_fleet_agents_healthy gauge — when it crosses 1 the server has
    # actually counted this agent as healthy. Previously we greped the
    # agent log for "Registered with server"; the metric is more reliable
    # because it depends on the SERVER seeing the agent, not on a string
    # in the AGENT log that downstream tooling may then re-parse and lose.
    #
    # Tradeoff (#1003 + recompute window): the fleet-health gauge updates
    # on the server's 15 s recompute interval. Timeout is 60 s: measured on
    # dev HEAD (2026-06-12, macOS) the gauge flips ~37 s after the agent's
    # "Registered with server" line — registration alone isn't enough, the
    # recompute also wants a first heartbeat (30 s interval), so the old
    # 30 s timeout failed consistently while the stack was genuinely
    # healthy. 60 s covers heartbeat + recompute + launch jitter.
    # The session_id extraction below STILL reads the log; that
    # is a STRUCTURAL regex on a stable line format (not a generic-English
    # grep), and there is no metric/REST surface that exposes session_id.
    if ! poll_metric_at_least "http://localhost:8080/metrics" \
            yuzu_fleet_agents_healthy 1 60; then
        fail "Agent did not register within 60s (yuzu_fleet_agents_healthy stayed < 1). Check $UAT_DIR/agent.log"
        exit 1
    fi
    local session_id
    # The agent log carries only a session_fp (#8159); the id comes from the server's own
    # "ProxyRegister succeeded" line, joined on the fingerprint.
    # shellcheck source=lib/agent-session-fp.sh
    # shellcheck disable=SC1091
    . "$YUZU_ROOT/scripts/lib/agent-session-fp.sh"
    session_id=$(resolve_agent_session "$UAT_DIR/agent.log" "$UAT_DIR/server.log") \
        || { fail "Cannot resolve the agent session (see message above)"; exit 1; }
    ok "Agent up (PID $agent_pid) — $session_id"

    # Verify it routed through gateway (gw-session prefix)
    if echo "$session_id" | grep -q "gw-session"; then
        ok "Agent registered via gateway (confirmed by gw-session prefix)"
    else
        warn "Agent may not be routed through gateway ($session_id)"
    fi

    # ── Connectivity tests ──────────────────────────────────────────────
    echo ""
    echo "=== Connectivity Tests ==="

    local tests_passed=0 tests_total=0

    # Test 1: Dashboard reachable
    tests_total=$((tests_total + 1))
    local dash_code
    dash_code=$(curl -s -o /dev/null -w "%{http_code}" -b "$UAT_DIR/cookies.txt" http://localhost:8080/)
    if [ "$dash_code" = "200" ]; then
        ok "Dashboard reachable (HTTP $dash_code)"
        tests_passed=$((tests_passed + 1))
    else
        fail "Dashboard returned HTTP $dash_code"
    fi

    # Test 2: Gateway health (all subsystem checks)
    # Parse /readyz JSON properly instead of greping for the literal `"ready"`
    # substring — the old grep would have false-positived on a response like
    # `{"status":"degraded","note":"ready_for_disposal"}`. python3 is a hard
    # build dependency project-wide (CLAUDE.md "PyYAML is a hard build
    # dependency"), so we can rely on it being on PATH.
    tests_total=$((tests_total + 1))
    local gw_health
    gw_health=$(curl -s http://localhost:8081/readyz 2>/dev/null || echo '{"status":"error"}')
    if echo "$gw_health" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
sys.exit(0 if d.get("status") == "ready" else 1)
' 2>/dev/null; then
        ok "Gateway healthy (all checks pass)"
        tests_passed=$((tests_passed + 1))
    else
        fail "Gateway health: $gw_health"
    fi

    # Test 2.5 (#620): /api/health alias parity with /health.
    # Both must return 200 AND identical JSON without auth so monitoring
    # integrations using either path keep working. The body-equality check
    # (governance Gate 7, consistency S3) catches a future regression where
    # the dual-mount lambda is split and one route diverges silently.
    tests_total=$((tests_total + 1))
    local h1 h2 c1 c2 b1 b2
    h1=$(curl -s -w "\n%{http_code}" --fail-with-body http://localhost:8080/health 2>/dev/null)
    h2=$(curl -s -w "\n%{http_code}" --fail-with-body http://localhost:8080/api/health 2>/dev/null)
    c1=$(printf '%s\n' "$h1" | tail -n1)
    c2=$(printf '%s\n' "$h2" | tail -n1)
    # Strip the trailing status code line to get the JSON body for comparison.
    b1=$(printf '%s\n' "$h1" | sed '$d')
    b2=$(printf '%s\n' "$h2" | sed '$d')
    if [ "$c1" = "200" ] && [ "$c2" = "200" ] && [ "$b1" = "$b2" ]; then
        ok "/health and /api/health return 200 with identical JSON (alias works)"
        tests_passed=$((tests_passed + 1))
    elif [ "$c1" != "200" ] || [ "$c2" != "200" ]; then
        fail "/health=$c1, /api/health=$c2 (#620 regression)"
    else
        fail "/health and /api/health diverged (handler split — #620 regression)"
    fi

    # Test 3: Server metrics show registered agent
    tests_total=$((tests_total + 1))
    local reg_count
    # awk replaces grep -oP '\K' (lookbehind) which BSD grep lacks.
    # `awk ... ; exit` triggers SIGPIPE on the upstream curl when awk
    # closes stdin after the first match; combined with `set -o pipefail`
    # the script aborts after this line and Phase 4 records FAIL despite
    # the stack being healthy. Let awk read to EOF instead — the metrics
    # body is small (a few KB) so there's no cost. (#988-pattern fix
    # carried over from feat/quic-transport `7f28d21`.)
    reg_count=$(curl -s http://localhost:8080/metrics | awk '/^yuzu_agents_registered_total /{val=$2} END{print val}')
    [ -z "$reg_count" ] && reg_count=0
    if [ "$reg_count" -ge 1 ]; then
        ok "Server sees $reg_count registered agent(s)"
        tests_passed=$((tests_passed + 1))
    else
        fail "Server shows 0 registered agents"
    fi

    # Test 4: Gateway metrics show agent connection
    tests_total=$((tests_total + 1))
    local gw_agents
    # awk-no-exit pattern; see comment above on reg_count. (#988-pattern)
    gw_agents=$(curl -s http://localhost:9568/metrics | awk '/^yuzu_gw_agents_connected_total\{/{val=$2} END{print val}')
    [ -z "$gw_agents" ] && gw_agents=0
    if [ "$gw_agents" -ge 1 ]; then
        ok "Gateway shows $gw_agents connected agent(s)"
        tests_passed=$((tests_passed + 1))
    else
        fail "Gateway shows 0 connected agents"
    fi

    # Test 5: help command (server-side, via dashboard endpoint)
    echo ""
    echo "=== Command Tests ==="
    tests_total=$((tests_total + 1))
    info "Sending 'help' command..."
    local help_html
    help_html=$(curl -s -b "$UAT_DIR/cookies.txt" \
        -X POST http://localhost:8080/api/dashboard/execute \
        -H "Origin: http://localhost:8080" \
        -d "instruction=help&scope=__all__" 2>/dev/null)
    local plugin_count
    plugin_count=$(echo "$help_html" | grep -o 'result-row' | wc -l)
    if [ "$plugin_count" -gt 0 ]; then
        ok "help: $plugin_count plugin actions listed"
        tests_passed=$((tests_passed + 1))
    else
        fail "help: no plugin actions returned"
    fi

    # Test 6: os_info command (full round-trip: server → gateway → agent → gateway → server)
    tests_total=$((tests_total + 1))
    info "Sending 'os_info os_name' via gateway command fanout..."
    local cmd_resp
    cmd_resp=$(curl -s -b "$UAT_DIR/cookies.txt" \
        -X POST http://localhost:8080/api/command \
        -H "Origin: http://localhost:8080" \
        -H "Content-Type: application/json" \
        -d '{"plugin":"os_info","action":"os_name"}')
    local cmd_id
    cmd_id=$(echo "$cmd_resp" | python3 -c "import sys,json; print(json.load(sys.stdin).get('command_id',''))" 2>/dev/null)

    if [ -z "$cmd_id" ]; then
        fail "os_info: failed to dispatch (response: $cmd_resp)"
    else
        info "Command dispatched: $cmd_id"
        # Poll for response (max 15s)
        local os_result="" poll_count=0
        while [ $poll_count -lt 15 ]; do
            sleep 1
            poll_count=$((poll_count + 1))
            os_result=$(curl -s -b "$UAT_DIR/cookies.txt" \
                "http://localhost:8080/api/responses/$cmd_id" | \
                python3 -c "
import sys,json
d=json.load(sys.stdin)
for r in d.get('responses',[]):
    o = r.get('output','')
    if 'os_name|' in o:
        print(o.split('|',1)[1])
        break
" 2>/dev/null)
            [ -n "$os_result" ] && break
        done

        if [ -n "$os_result" ]; then
            ok "os_info: $os_result (round-trip ${poll_count}s)"
            tests_passed=$((tests_passed + 1))
        else
            fail "os_info: no response after ${poll_count}s (command may not have reached agent via gateway)"
            warn "Check server log: grep 'gateway' $UAT_DIR/server.log"
            warn "Check gateway log: tail $UAT_DIR/gateway.log"
        fi
    fi

    # ── Summary ─────────────────────────────────────────────────────────
    echo ""
    if [ "$tests_passed" -eq "$tests_total" ]; then
        echo -e "${GREEN}=== All $tests_total/$tests_total tests passed ===${NC}"
        UAT_TEST_RESULT=0
    else
        echo -e "${RED}=== $tests_passed/$tests_total tests passed ===${NC}"
        UAT_TEST_RESULT=1
    fi

    echo ""
    echo "╔══════════════════════════════════════════════════╗"
    echo "║              UAT Stack Ready                     ║"
    echo "╠══════════════════════════════════════════════════╣"
    echo "║  Dashboard:  http://localhost:8080               ║"
    printf "║  Login:      %-37s ║\n" "$ADMIN_USER / $ADMIN_PASS"
    echo "║  GW Health:  http://localhost:8081/readyz        ║"
    echo "║  GW Metrics: http://localhost:9568/metrics       ║"
    echo "╠══════════════════════════════════════════════════╣"
    echo "║  Agent → GW(:50051) → Server(:50055)  [data]    ║"
    echo "║  Server → GW(:50063) → Agent          [commands]║"
    if [ -n "$PG_DSN" ]; then
        echo "║  Server + Postgres(:15433)            [substrate]║"
    fi
    echo "╠══════════════════════════════════════════════════╣"
    echo "║  Logs:  $UAT_DIR/{server,gateway,agent}.log     ║"
    echo "║  Stop:  bash scripts/start-UAT.sh stop          ║"
    echo "╚══════════════════════════════════════════════════╝"

    # Exit non-zero if any connectivity test failed. Callers (notably the
    # /test skill's Phase 4) rely on the exit code to determine whether the
    # stack is genuinely healthy or just listening on its ports.
    return ${UAT_TEST_RESULT:-0}
}

# Sourced (tests/shell) → definitions only; do not parse args or act.
[[ "${BASH_SOURCE[0]}" == "$0" ]] || return 0

# ── Main ────────────────────────────────────────────────────────────────

# Parse optional flags BEFORE the action verb. Supported flags:
#   --as-user USER   launch yuzu-agent under USER via sudo -u
ACTION=""
while [ $# -gt 0 ]; do
    case "$1" in
        --as-user)  AGENT_AS_USER="$2"; shift 2 ;;
        --as-user=*) AGENT_AS_USER="${1#--as-user=}"; shift ;;
        -h|--help)
            cat <<EOF
Usage: $0 [options] {start|stop|status}

Options:
  --as-user USER       Launch yuzu-agent under the named system user via
                       sudo -u (default: current user). Pre-flight checks
                       verify the user, sudoers entry, and read access to
                       BUILDDIR before launching. Requires install-agent-user.sh
                       to have been run.

Actions:
  start                Bring up server + gateway + agent (default)
  stop                 Stop the processes this script started (PID records)
  status               Show running processes + listening ports

Examples:
  bash scripts/start-UAT.sh
  bash scripts/start-UAT.sh --as-user _yuzu
  bash scripts/start-UAT.sh stop
EOF
            exit 0 ;;
        start|stop|status)
            ACTION="$1"; shift ;;
        *)
            echo "unknown arg: $1" >&2
            echo "use --help for usage." >&2
            exit 1 ;;
    esac
done

case "${ACTION:-start}" in
    start)  start_all ;;
    stop)   kill_stale || exit 1; echo "UAT stack stopped." ;;
    status) show_status ;;
    *)      echo "Usage: $0 [options] {start|stop|status}"; exit 1 ;;
esac
