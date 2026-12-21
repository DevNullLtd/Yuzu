#!/usr/bin/env bash
# ha-gateway-failover-spike.sh - HA WS-13 slice 13.0: a real-TLS gateway failover
# MEASUREMENT rig runner (not a pass/fail gate; it records timings and checks the
# spike's stated predictions).
#
# Rig: deploy/docker/docker-compose.ha-gateway-failover.yml = server + Postgres +
# three clustered gateways + HAProxy (L4 VIP) + CoreDNS (static multi-A zone) +
# N real agents, all over real TLS. The images are built by the caller from the
# commit under test (see `up --tag`); this script builds nothing.
#
#   ha-gateway-failover-spike.sh up --tag <image-tag> [--agents N] [--mgmt vip|node1]
#                                    [--dns-order fixed|shuffled]
#   ha-gateway-failover-spike.sh scenario <ID> --mode dns|vip [--window SECS]
#   ha-gateway-failover-spike.sh status | down
#
# Scenarios (ID):
#   NOFAULT  self-validation: no fault, expect zero re-attachments
#   F1       docker kill the node holding the most agents (FIN/RST depends on the stack)
#   F1g      docker stop (graceful: the gateway ends its sessions first)
#   F2       silent partition: DROP agent-edge traffic (:50051) in and out on the node
#   F2p      full silent partition: DROP everything on the node except loopback
#            (F2 only blackholes the agent port, so a VIP health check on :8081 stays green)
#   F3       node up, its path to the server DROPped (agent edge and management plane intact)
#   F3x      node fully isolated from the server (both directions, all ports)
#   F5       (after a fault) undo it: restart the node / flush the rules; per-node counts
#
# Faults are injected from a sidecar that joins the node's network namespace
# (docker run --net container:<node> --cap-add NET_ADMIN), so no host root is needed.
# Every fault is classified by a packet capture on three agents attached to the
# victim (FIN/RST seen, or silence), because `docker kill` is not guaranteed to
# produce the same wire behaviour as a real node loss.
#
# This is a local measurement rig, NOT a deployment pattern: see "This rig and this record are not a
# deployment pattern" in docs/ha-spikes/ws13-0-gateway-failover.md before copying anything from it.
#
# Platform: Linux with Docker only (GNU date, /proc/loadavg, flock, network namespaces, cgroup cpusets).
# Credentials are per-rig, random and throwaway; they appear in this host's process list (docker exec
# -e PGPASSWORD, the agents' --enrollment-token argument) while the rig runs, which is acceptable for a
# local measurement rig and is not acceptable for anything shared or long-lived.
#
# State (secrets, enrolment token, results) lives under $SPIKE_STATE_ROOT
# (default ~/.local/share/yuzu/ws13-spike/<salt>), never in the repo. Timings are
# single-host numbers and are labelled so in the summaries.

set -uo pipefail
export LC_ALL=C   # a comma-radix locale would change EPOCHREALTIME's format
[ "${BASH_VERSINFO[0]}" -ge 5 ] || { echo "needs bash 5 or newer (EPOCHREALTIME)" >&2; exit 2; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck source=../lib/agent-session-fp.sh
. "$REPO_ROOT/scripts/lib/agent-session-fp.sh"
# SPIKE_COMPOSE_FILE: the compose file the RUNNING rig was created from. The default is this checkout's own
# copy, which is right only when the rig was brought up from this checkout. A rig created from another
# worktree has bind mounts and a config_files label naming that worktree; a `compose up` from here would
# see changed bind sources and may recreate the server, gateways and HAProxy, destroying the rig's state.
# cmd_scenario refuses to run when the label and this path disagree (preflight_rig).
COMPOSE_FILE="${SPIKE_COMPOSE_FILE:-$REPO_ROOT/deploy/docker/docker-compose.ha-gateway-failover.yml}"
STATE_ROOT="${SPIKE_STATE_ROOT:-$HOME/.local/share/yuzu/ws13-spike}"
NETFAULT_IMAGE="yuzu-spike-netfault:1"

FAILS=0
say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  ok\033[0m %s\n' "$*"; }
note() { printf '      %s\n' "$*"; }
fail() { printf '\033[1;31mFAIL\033[0m %s\n' "$*"; FAILS=$((FAILS + 1)); }
die()  { printf '\033[1;31mdie\033[0m %s\n' "$*" >&2; exit 2; }
# Milliseconds since the epoch from bash's own clock. NOT `date +%s%3N`: on a host whose `date` is
# uutils coreutils 0.10 about one call in ten returned a stamp up to ~0.9 s AHEAD of real time (143 of
# 1500 calls measured), which made fault timestamps late and every derived duration short.
ms()   { local t=${EPOCHREALTIME/[.,]/}; echo $(( t / 1000 )); }

# ---- state / compose plumbing ------------------------------------------------
STATE=""
load_state() {
    STATE="${SPIKE_STATE_DIR:-$STATE_ROOT/current}"
    [ -f "$STATE/env" ] || die "no rig state at $STATE (run 'up' first)"
    # shellcheck disable=SC1091
    set -a; . "$STATE/env"; set +a
    # The REST port is published on a random host port that changes when the server
    # container is recreated or restarted, so never trust the stored value.
    local p; p="$(docker compose -p "$SPIKE_PROJECT" --env-file "$STATE/env" -f "$COMPOSE_FILE" port server 8443 2>/dev/null | sed 's/.*://')"
    # An empty lookup means the server is not published right now. Never fall back to the stored port: another
    # local listener may hold it, and the admin login would be sent there. An empty URL makes curl fail.
    if [ -n "$p" ]; then SPIKE_SERVER_URL="https://127.0.0.1:$p"; else SPIKE_SERVER_URL=""; fi
}
need_rest() { [ -n "${SPIKE_SERVER_URL:-}" ] || die "the server's REST port is not published right now (is the rig up?); refusing to send a login anywhere"; }
rest_login() { # rest_login : refresh the admin session cookie (it lapses after about 8 h; a stale one makes every probe a 401)
    need_rest
    curl -ksf -c "$STATE/cookies" "$SPIKE_SERVER_URL/login" -d "username=admin&password=$SPIKE_ADMIN_PASS" -o /dev/null || die "admin login failed"
}
compose() { docker compose -p "$SPIKE_PROJECT" --env-file "$STATE/env" -f "$COMPOSE_FILE" "$@"; }
cname()   { printf '%s-%s-1' "$SPIKE_PROJECT" "$1"; }
setenv()  { # setenv KEY VALUE : upsert into the state env file (atomic; any failure aborts, nothing is truncated)
    local tmp="$STATE/env.tmp.$$" rc=0
    if [ -f "$STATE/env" ]; then
        grep -v "^$1=" "$STATE/env" > "$tmp"; rc=$?   # 0 = kept some lines, 1 = kept none, >=2 = an error
        [ "$rc" -le 1 ] || { rm -f "$tmp"; die "cannot read $STATE/env while updating $1 (grep exit $rc); the file was left unchanged"; }
    else
        : > "$tmp" || die "cannot create $tmp"
    fi
    printf '%s=%s\n' "$1" "$2" >> "$tmp" && chmod 600 "$tmp" && grep -q "^$1=" "$tmp" && mv "$tmp" "$STATE/env" \
        || { rm -f "$tmp"; die "cannot update $STATE/env ($1); the file was left unchanged"; }
}
psql_q() { # psql_q SQL : tuples-only, comma separated
    docker exec -e PGPASSWORD="$YUZU_DB_PASSWORD" "$(cname postgres)" \
        psql -h 127.0.0.1 -U yuzu -d yuzu -tA -F, -c "$1" 2>/dev/null
}
gw_http() { # gw_http NODE URL : body on stdout, empty on failure
    docker exec "$(cname "$1")" wget -qO- -T 2 "$2" 2>/dev/null
}
# flush_faults : remove every injected iptables rule on all three gateways; non-zero if any node could not be flushed
flush_faults() {
    local g rc=0
    for g in gateway-1 gateway-2 gateway-3; do
        netfault "$(cname $g)" 'iptables -F INPUT; iptables -F OUTPUT' >/dev/null 2>&1 || { fail "could not flush the fault rules on $g"; rc=1; }
    done
    return $rc
}
netfault() { # netfault CONTAINER 'shell command'
    docker run --rm --net "container:$1" --cap-add NET_ADMIN "$NETFAULT_IMAGE" -ec "$2"
}
wait_for() { # wait_for DESC TIMEOUT cmd... : echoes elapsed seconds
    local desc="$1" t="$2"; shift 2; local s; s=$(date +%s)
    until "$@" >/dev/null 2>&1; do
        [ $(( $(date +%s) - s )) -ge "$t" ] && { fail "timed out waiting for $desc (${t}s)"; return 1; }
        sleep 1
    done
    note "$desc ready in $(( $(date +%s) - s ))s"
}
connected_count() { psql_q "SELECT count(*) FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL AND lease_until > now()"; }
node_counts()     { psql_q "SELECT coalesce(gateway_node,'-'), count(*) FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL AND lease_until > now() GROUP BY 1 ORDER BY 1"; }

# ---- up ----------------------------------------------------------------------
cmd_up() {
    local tag="" agents=20 mgmt=vip order=fixed
    while [ $# -gt 0 ]; do case "$1" in
        --tag) tag="$2"; shift 2;; --agents) agents="$2"; shift 2;;
        --mgmt) mgmt="$2"; shift 2;; --dns-order) order="$2"; shift 2;;
        *) die "up: unknown arg $1";; esac; done
    [ -n "$tag" ] || die "up: --tag <image tag> required (images yuzu-spike-{server,gateway,agent}:<tag>)"
    for i in server gateway agent; do docker image inspect "yuzu-spike-$i:$tag" >/dev/null 2>&1 || die "missing image yuzu-spike-$i:$tag"; done
    docker image inspect "$NETFAULT_IMAGE" >/dev/null 2>&1 \
        || docker build -q -t "$NETFAULT_IMAGE" -f "$REPO_ROOT/deploy/docker/ha-gateway-failover/Dockerfile.netfault" "$REPO_ROOT/deploy/docker/ha-gateway-failover" >/dev/null \
        || die "cannot build $NETFAULT_IMAGE"
    # Refuse if ANY resource of the fixed compose project exists (the project name is fixed so that
    # the fixed addresses in the compose file and the CoreDNS zone cannot collide with a second rig).
    if [ -n "$(docker network ls -q -f name=yuzu-ha-gw-spike)" ] || [ -n "$(docker ps -aq -f name=yuzu-ha-gw-spike)" ] \
        || [ -n "$(docker volume ls -q -f name=yuzu-ha-gw-spike)" ]; then
        die "resources of the yuzu-ha-gw-spike project already exist (a rig is up or was not removed with 'down')"
    fi

    local salt="$$-$RANDOM"; STATE="$STATE_ROOT/$salt"
    mkdir -p "$STATE"; chmod 700 "$STATE"; ln -sfn "$STATE" "$STATE_ROOT/current"
    local admin_pass; admin_pass="$(openssl rand -hex 12)"
    python3 -I - admin "$admin_pass" > "$STATE/yuzu-server.cfg" <<'PY'
import hashlib, os, sys
user, password = sys.argv[1], sys.argv[2]
salt = os.urandom(16)
dk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000, dklen=32)
print(f"{user}:admin:{salt.hex()}:{dk.hex()}")
PY
    # 0644: the server runs as a different uid in its container; the file holds a
    # throwaway PBKDF2 hash for a rig-only admin account.
    chmod 644 "$STATE/yuzu-server.cfg"
    local ncpu; ncpu="$(nproc)"; [ "$ncpu" -ge 4 ] || die "need at least 4 CPUs (found $ncpu)"
    # Infrastructure on the lower half, agents on the upper half. On an SMT host these are usually
    # sibling threads of the same cores (logical separation only, not physical).
    local infra_cpus="0-$((ncpu / 2 - 1))" agent_cpus="$((ncpu / 2))-$((ncpu - 1))"
    local mgmt_addr="gw-mgmt.ha.test:50063" corefile="Corefile.fixed"
    [ "$mgmt" = node1 ] && mgmt_addr="gateway-1:50063"
    [ "$order" = shuffled ] && corefile="Corefile.shuffled"
    cat > "$STATE/env" <<EOF
SPIKE_PROJECT=yuzu-ha-gw-spike
SPIKE_TAG=$tag
SPIKE_MGMT_ADDR=$mgmt_addr
SPIKE_COREFILE=$corefile
SPIKE_INFRA_CPUS=$infra_cpus
SPIKE_AGENT_CPUS=$agent_cpus
SPIKE_SERVER_CFG=$STATE/yuzu-server.cfg
SPIKE_ADMIN_PASS=$admin_pass
YUZU_POSTGRES_PASSWORD=$(openssl rand -hex 24)
YUZU_DB_PASSWORD=$(openssl rand -hex 24)
YUZU_GW_COOKIE=$(openssl rand -hex 32)
SPIKE_ENROLL_TOKEN=pending
SPIKE_SERVER_ADDR=gw-dns.ha.test:50051
EOF
    chmod 600 "$STATE/env"; load_state
    say "rig up (tag $tag, mgmt=$mgmt_addr, dns=$corefile) state=$STATE"
    compose up -d postgres coredns || die "compose up postgres failed"
    compose up -d server ca-export gateway-1 gateway-2 gateway-3 haproxy || die "compose up infra failed"
    local port; port="$(compose port server 8443 | sed 's/.*://')"
    setenv SPIKE_SERVER_URL "https://127.0.0.1:$port"; load_state
    wait_for "server REST" 120 curl -ksf "$SPIKE_SERVER_URL/login"
    for n in gateway-1 gateway-2 gateway-3; do
        wait_for "$n /readyz" 90 gw_http "$n" http://127.0.0.1:8081/readyz
    done
    # login + one multi-use enrolment token (never committed; lives in $STATE only)
    need_rest
    curl -ksf -c "$STATE/cookies" "$SPIKE_SERVER_URL/login" -d "username=admin&password=$SPIKE_ADMIN_PASS" -o /dev/null || die "admin login failed"
    local html tok
    html="$(curl -ksf -b "$STATE/cookies" -X POST "$SPIKE_SERVER_URL/api/settings/enrollment-tokens" \
        -H "Origin: $SPIKE_SERVER_URL" -d "label=spike&max_uses=100000&ttl_hours=72")" || die "token request failed"
    tok="$(printf '%s' "$html" | grep -oE '[a-f0-9]{64}' | head -1)"; [ -n "$tok" ] || die "no token in response"
    setenv SPIKE_ENROLL_TOKEN "$tok"; load_state
    ramp "$agents"
    say "up complete"; cmd_status
}

# ramp N : bring the agent count up in batches of 50, recording footprint per step
ramp() {
    case "${1:-}" in ''|*[!0-9]*|0) die "ramp: the agent count must be a positive integer (got '${1:-}')";; esac
    local n="$1" k step=20; k="$(compose ps -q agent | wc -l)"; [ "$k" -gt 0 ] && step=50
    while [ "$k" -lt "$n" ]; do
        k=$(( k + step )); [ "$k" -gt "$n" ] && k="$n"; step=50
        say "agents -> $k"
        compose up -d --scale agent="$k" --no-recreate agent >/dev/null 2>&1 || die "scale to $k failed"
        local s; s=$(date +%s)
        until [ "$(connected_count)" = "$k" ]; do
            [ $(( $(date +%s) - s )) -ge 300 ] && { fail "only $(connected_count)/$k agents registered after 300s"; return 1; }
            sleep 2
        done
        note "$k agents registered in $(( $(date +%s) - s ))s; per node: $(node_counts | tr '\n' ' ')"
        footprint "$k"
    done
    setenv SPIKE_AGENTS "$k"   # the INTENDED fleet size (ramp never scales down, so this is max(requested, running))
}
footprint() { # footprint K : RSS/threads/CPU of the agents, appended to $STATE/footprint.tsv
    local first pid; first="$(compose ps -q agent | head -1)"
    pid="$(docker inspect -f '{{.State.Pid}}' "$first" 2>/dev/null)"
    printf '%s\t%s\tthreads_of_first_agent=%s\n' "$(date -u +%FT%TZ)" "$1" "$(ls "/proc/$pid/task" 2>/dev/null | wc -l)" >> "$STATE/footprint.tsv"
    docker stats --no-stream --format '{{.MemUsage}} {{.CPUPerc}}' $(compose ps -q agent | head -5) 2>/dev/null | sed 's/^/      agent sample: /'
}

cmd_status() {
    load_state
    say "containers"; compose ps --format '{{.Name}} {{.State}}' | sed 's/^/      /'
    say "agents per gateway_node"; node_counts | sed 's/^/      /'
    for n in gateway-1 gateway-2 gateway-3; do
        printf '      %s /readyz=%s agents_current=%s\n' "$n" \
            "$(docker exec "$(cname $n)" wget -qO- -T 2 -S http://127.0.0.1:8081/readyz 2>&1 | grep -oE 'HTTP/[0-9.]+ [0-9]{3}' | head -1 | cut -d' ' -f2)" \
            "$(gw_http "$n" http://127.0.0.1:9568/metrics | awk '/^yuzu_gw_agents_current/{print $2; exit}')"
    done
}

# restore : undo every fault (start stopped nodes, flush the iptables rules). F5 is
# `restore` followed by `status`: agents do not rebalance onto the returned node.
cmd_restore() {
    load_state
    for n in gateway-1 gateway-2 gateway-3; do
        docker start "$(cname $n)" >/dev/null 2>&1
        wait_for "$n up" 60 docker exec "$(cname $n)" true
    done
    flush_faults || return 1
    for n in gateway-1 gateway-2 gateway-3; do wait_for "$n /readyz" 90 gw_http "$n" http://127.0.0.1:8081/readyz; done
    ok "faults undone"; cmd_status
}

cmd_down() {
    load_state
    if compose down -v --remove-orphans; then
        rm -f "$STATE_ROOT/current"; ok "rig removed (state kept in $STATE)"
    else
        fail "compose down failed: the rig may still be running (state kept, 'current' link kept)"
    fi
}

# ---- sampling ----------------------------------------------------------------
sampler_start() { # writes routes.csv (state), gw.csv (per node) at 1 Hz
    local run="$1"
    ( exec 9>&-   # never hold the command lock: an orphaned sampler must not block the next command
      while :; do
        t=$(ms)
        psql_q "SELECT $t, agent_id, coalesce(gateway_node,''), connection_epoch, coalesce(session_id,''), coalesce((lease_until > now())::int,0) FROM gateway_route_store.agent_routes ORDER BY agent_id" >> "$run/routes.csv"
        for n in gateway-1 gateway-2 gateway-3; do
            rc="$(timeout 3 docker exec "$(cname $n)" wget -qO- -T 2 -S http://127.0.0.1:8081/readyz 2>&1 | grep -oE 'HTTP/[0-9.]+ [0-9]{3}' | head -1 | cut -d' ' -f2)"
            ac="$(gw_http "$n" http://127.0.0.1:9568/metrics | awk '/^yuzu_gw_agents_current/{print $2; exit}')"
            echo "$t,$n,${rc:-down},${ac:-na}" >> "$run/gw.csv"
        done
        sleep 1
    done ) & echo $! > "$run/sampler.pid"
}
sampler_stop() { # idempotent: the pid file is removed once the sampler has been signalled
    [ -f "$1/sampler.pid" ] || return 0
    kill "$(cat "$1/sampler.pid")" 2>/dev/null; rm -f "$1/sampler.pid"; wait 2>/dev/null; return 0
}

# agent_map RUN : container -> agent_id, session (from agent logs + routes), one line each
agent_map() {
    local run="$1"
    for c in $(compose ps -q agent); do
        local name sess
        name="$(docker inspect -f '{{.Name}}' "$c" | tr -d /)"
        # The agent log carries only session_fp= (#8159): the first 8 hex of SHA-256(session id).
        # Join it to the id in the route table, the same key the rest of this script uses.
        local fp alog
        alog="$(docker logs "$c" 2>&1 | tr -d '\r')"
        fp="$(printf '%s\n' "$alog" | grep -a 'Registered with server' | grep -aoE 'session_fp=[0-9a-f]{8}' | tail -1 | cut -d= -f2)"
        sess=""
        if [ -n "$fp" ]; then
            # Exactly one route row or the whole map fails (shared with the tests, scripts/lib).
            sess="$(route_session_for_fp "$fp")" || { echo "agent_map: cannot resolve the session for $name" >&2; rm -f "$run/agent_map.csv.tmp"; return 1; }
        else
            echo "agent_map: no session_fp on the Registered line of $name; cannot resolve its session" >&2
            rm -f "$run/agent_map.csv.tmp"
            return 1
        fi
        echo "$name,$c,$sess"
    done > "$run/agent_map.csv.tmp" || { rm -f "$run/agent_map.csv.tmp"; return 1; }
    mv "$run/agent_map.csv.tmp" "$run/agent_map.csv"
}

# sample_victim_agents RUN SEED N : draw N agents, by a recorded seed, from the fault-time frame
# ($RUN/victim_agents.txt: every agent routed to the victim BEFORE the fault). The draw does not look at
# lease, session or reconnect state, so a probe is never selected on the thing it is meant to observe.
sample_victim_agents() {
    local run="$1" seed="$2" n="$3"
    python3 -I - "$run/victim_agents.txt" "$seed" "$n" <<'PY'
import random, sys
ids = sorted(x.strip() for x in open(sys.argv[1]) if x.strip())
random.Random(sys.argv[2]).shuffle(ids)
print("\n".join(ids[:int(sys.argv[3])]))
PY
}

# probe_evidence RUN LABEL AGENT_ID VICTIM_IP FAULT_ISO : what the agent and the route table say about this agent
# at the moment of the probe, written before the command is sent. One row per probe in sample_evidence.csv:
# lease flag (route row, DB clock), whether the route row still names the victim, whether the agent container
# holds an ESTABLISHED TCP connection to the victim's address (/proc/net/tcp), and the number of
# stream-ended / connection-lost / reconnect lines in its log since the fault. Classification is done later,
# from these columns; nothing here filters.
probe_evidence() {
    local run="$1" label="$2" aid="$3" vip="$4" fiso="$5" sess cont lease node est ends logs
    IFS='|' read -r sess lease node < <(psql_q "SELECT coalesce(session_id,''), (lease_until > now())::int, coalesce(gateway_node,'') FROM gateway_route_store.agent_routes WHERE agent_id='$aid'" | tr ',' '|')
    # The container is fixed at fault time (sample_containers.csv: agent id -> container), because the session in
    # agent_map.csv is replaced when an agent re-registers, and the lookup would then fail exactly when it matters.
    cont="$(awk -F, -v a="$aid" '$1==a {print $2}' "$run/sample_containers.csv" 2>/dev/null | head -1)"
    est="na"; ends="na"
    if [ -n "$cont" ]; then
        local raw; raw="$(docker exec "$cont" sh -c 'cat /proc/net/tcp /proc/net/tcp6' 2>/dev/null)" || raw=""
        [ -z "$raw" ] || est="$(printf '%s\n' "$raw" | python3 -I -c '
import socket, struct, sys
ip = sys.argv[1]
want = "%08X" % struct.unpack("<I", socket.inet_aton(ip))[0]
n = 0
for l in sys.stdin.read().splitlines()[1:]:
    f = l.split()
    # /proc/net/tcp6 holds an IPv4 peer as an IPv4-mapped address (the agent sockets are dual-stack): the last
    # 8 hex digits are the same little-endian word. Header lines have a non-hex state and are skipped.
    if len(f) > 3 and f[3] == "01" and f[2].split(":")[0][-8:] == want: n += 1
print(n)' "$vip" 2>/dev/null)"
        # grep -c prints 0 and exits 1 on no match: only a failed `docker logs` is na, a zero count is a real 0.
        if logs="$(docker logs --since "$fiso" "$cont" 2>&1)"; then
            ends="$(printf '%s\n' "$logs" | grep -acE 'Subscribe stream ended|Connection lost|Reconnecting in')"; ends="${ends:-0}"
        else
            ends="na"
        fi
    fi
    echo "$(ms),$label,$aid,lease=${lease:-na},route_on_victim=$([ "$node" = "$VICTIM_NODE" ] && echo 1 || echo 0),established_to_victim=${est:-na},log_reconnect_lines_since_fault=${ends:-na}" >> "$run/sample_evidence.csv"
}

# inflight_dispatch / inflight_observe : H9 (a command in flight at fault time). Starts the non-returning, side-effect-free
# chargen action (one numbered line a second until stopped) on one agent and records the command id. The
# observations are rows and statuses of that command id from the server, taken before the fault, at the end of
# the fault window and after the undo; inflight_stop then ends it. A chargen left running MAY be ended by the
# next settle_fleet (agent restart) if this script dies first; the H9 runs showed an agent that stayed unregistered
# and had to be restarted by hand, and --no-settle skips it.
inflight_dispatch() { # inflight_dispatch ACTION AGENT_ID [PARAMS_JSON] : prints the command id
    local action="$1" aid="$2" params="${3:-}" pj=""
    [ -n "$params" ] && pj=",\"params\":$params"
    curl -ks -m 15 -b "$STATE/cookies" -H "Origin: $SPIKE_SERVER_URL" -X POST -H 'Content-Type: application/json' \
        -d "{\"plugin\":\"chargen\",\"action\":\"$action\",\"agent_ids\":[\"$aid\"]$pj}" "$SPIKE_SERVER_URL/api/command" \
        | sed -n 's/.*"command_id" *: *"\([^"]*\)".*/\1/p'
}
inflight_observe() { # inflight_observe RUN WHEN CMD : one row in inflight.csv
    local run="$1" when="$2" cmd="$3" out
    out="$(curl -ks -m 10 -b "$STATE/cookies" "$SPIKE_SERVER_URL/api/responses/$cmd" | python3 -I -c '
import json, sys
try: r = json.load(sys.stdin).get("responses", [])
except Exception: r = None
if r is None: print("rows=unreadable statuses=na")
else:
    st = sorted({str(x.get("status")) for x in r})
    print("rows=%d statuses=%s errors=%d" % (len(r), "+".join(st) or "none", sum(1 for x in r if x.get("error_detail"))))')"
    echo "$(ms),$when,cmd=$cmd,$out" >> "$run/inflight.csv"
}

dispatch_probe() { # dispatch_probe RUN LABEL AGENT_ID : one os_info command to one agent
    local run="$1" label="$2" aid="$3" body cmd status n
    need_rest
    body="$(curl -ks -m 15 -w '\n%{http_code}' -b "$STATE/cookies" -H "Origin: $SPIKE_SERVER_URL" \
        -X POST -H 'Content-Type: application/json' \
        -d "{\"plugin\":\"os_info\",\"action\":\"os_name\",\"agent_ids\":[\"$aid\"]}" "$SPIKE_SERVER_URL/api/command")"
    status="$(printf '%s' "$body" | tail -1)"
    cmd="$(printf '%s' "$body" | head -n -1 | sed -n 's/.*"command_id" *: *"\([^"]*\)".*/\1/p')"
    sleep 6
    # delivered = a response for this agent with no error_detail and non-empty output
    n="$(curl -ks -m 10 -b "$STATE/cookies" "$SPIKE_SERVER_URL/api/responses/$cmd" | python3 -I -c '
import json, sys
try: r = json.load(sys.stdin).get("responses", [])
except Exception: r = []
# agent.proto CommandResponse.Status: RUNNING=0 SUCCESS=1 FAILURE=2 TIMEOUT=3 REJECTED=4
ok = [x for x in r if x.get("status") == 1 and not x.get("error_detail") and x.get("output")]
bad = [x.get("error_detail", "")[:40] for x in r if x.get("error_detail")]
st = ",".join(str(x.get("status")) for x in r) or "none"
print("delivered=%d status=%s error=%s" % (len(ok), st, bad[0] if bad else "none"))')"
    echo "$(ms),$label,$aid,http=$status,cmd=${cmd:-none},$n" >> "$run/dispatch.csv"
    [ "$status" = 200 ] || { fail "dispatch probe '$label' got http $status: the probes of this run are VOID"; echo "dispatch probe http $status" > "$run/INVALID"; }
}

# preflight_rig MODE : refuse, before anything is touched, when this invocation would act on a rig it did not
# create or on one in a state that voids a run. Read-only. Checks: the compose file in use is among the
# project's recorded config files; no DIRTY marker; every agent is routable now (a rig whose agents cannot
# re-register, for example an expired enrollment token, fails here, not 40 minutes into a batch). The DIRTY and
# addressing refusals are what make a scenario never recreate the fleet by surprise; SPIKE_ALLOW_SWITCH=1 lifts
# only those two, so the recreate branch of cmd_scenario stays reachable on purpose. A fleet that is not fully
# routable is refused unless that recreate branch is about to run, which re-establishes it.
preflight_rig() {
    local mode="$1" want labels c first
    want="$(readlink -f "$COMPOSE_FILE")"
    for c in server gateway-1 haproxy; do
        labels="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$(cname $c)" 2>/dev/null)"
        [ -n "$labels" ] || die "preflight: container $(cname $c) not found or has no compose label; is the rig up?"
        case ",$labels," in
            *",$want,"*) ;;
            *) die "preflight: the running rig's config_files for $c is '$labels', not '$want'. Set SPIKE_COMPOSE_FILE to a file the rig was created from; refusing, because compose could recreate the rig.";;
        esac
    done
    case "$mode" in dns) first="gw-dns.ha.test:50051";; vip) first="gw-vip.ha.test:50051";; *) first="";; esac
    if [ "${SPIKE_ALLOW_SWITCH:-0}" != 1 ]; then
        [ ! -e "$STATE/DIRTY" ] || die "preflight: $STATE/DIRTY exists (an earlier address switch did not finish); refusing. Set SPIKE_ALLOW_SWITCH=1 to let this scenario redo the recreate."
        [ "$SPIKE_SERVER_ADDR" = "$first" ] || die "preflight: rig agents use $SPIKE_SERVER_ADDR, not $first for mode $mode; refusing to switch addressing (it recreates the fleet). Set SPIKE_ALLOW_SWITCH=1 to allow it."
    fi
    local n; n="$(compose ps -q agent | wc -l)"
    if [ "${SPIKE_ALLOW_SWITCH:-0}" = 1 ] && { [ -e "$STATE/DIRTY" ] || [ "$SPIKE_SERVER_ADDR" != "$first" ]; }; then
        note "preflight: the recreate branch will run (SPIKE_ALLOW_SWITCH=1); the routable count is checked after it, not before"
    else
        [ "$(connected_count)" = "$n" ] || die "preflight: only $(connected_count)/$n agents are routable now; refusing (repair the fleet first, for example by recreating the agents, or run the harness's settle)"
    fi
    ok "preflight: compose config matches the running rig, no DIRTY, addressing $first, $n/$n routable"
}

# settle_fleet : undo faults and re-spread the agents so every scenario starts from the
# same shape (agents do not rebalance on their own; that is hypothesis H5).
settle_fleet() {
    local n; n="$(compose ps -q agent | wc -l)"
    say "settling: undo faults, restart $n agents"
    for g in gateway-1 gateway-2 gateway-3; do
        docker start "$(cname $g)" >/dev/null 2>&1
        wait_for "$g up" 60 docker exec "$(cname $g)" true
    done
    flush_faults || die "settle: could not remove the injected faults; refusing to measure on a faulted rig"
    for g in gateway-1 gateway-2 gateway-3; do wait_for "$g /readyz" 90 gw_http "$g" http://127.0.0.1:8081/readyz; done
    sleep 12   # let HAProxy see the returned node healthy (rise 2 x 3 s)
    # restart in batches of 50; each agent keeps its tmpfs identity across a restart
    local ids; ids=($(compose ps -q agent)); local i=0
    while [ "$i" -lt "${#ids[@]}" ]; do
        docker restart -t 5 "${ids[@]:$i:50}" >/dev/null 2>&1; i=$((i + 50)); sleep 3
    done
    local s; s=$(date +%s)
    until [ "$(connected_count)" = "$n" ]; do
        [ $(( $(date +%s) - s )) -ge 300 ] && { fail "settle: only $(connected_count)/$n registered after 300s"; break; }
        sleep 2
    done
    sleep 20
    # a restart burst leaves the host loaded; timings taken on a busy host are inflated, so
    # wait (bounded) for the 1-minute load average to fall before the baseline starts
    local w=0
    while [ "$w" -lt 300 ] && awk '{exit !($1 > 12)}' /proc/loadavg; do sleep 5; w=$((w + 5)); done
    note "settled: $(node_counts | tr '\n' ' ') (load $(cut -d' ' -f1-3 /proc/loadavg), waited ${w}s for it)"
}

# mgmt vip|node1 : point the server's --gateway-command-addr at the VIP frontend or at
# gateway-1 only (the production-default single address; hypothesis H7), then restart it
cmd_mgmt() {
    load_state
    case "${1:-}" in vip) a="gw-mgmt.ha.test:50063";; node1) a="gateway-1:50063";; *) die "usage: mgmt vip|node1";; esac
    local old="$SPIKE_MGMT_ADDR"
    setenv SPIKE_MGMT_ADDR "$a"; load_state
    compose up -d --force-recreate server >/dev/null 2>&1 || { setenv SPIKE_MGMT_ADDR "$old"; die "server recreate failed (state restored)"; }
    load_state   # the REST port is published on a fresh random host port after a recreate
    wait_for "server REST" 120 curl -ksf "$SPIKE_SERVER_URL/login"
    need_rest
    curl -ksf -c "$STATE/cookies" "$SPIKE_SERVER_URL/login" -d "username=admin&password=$SPIKE_ADMIN_PASS" -o /dev/null || die "re-login failed"
    sleep 15; ok "management address now $a"
}

# haproxy default|redispatch : swap the VIP's config (redispatch retries a refused connection
# on another node instead of closing the client's connection) and recreate it
cmd_haproxy() {
    load_state
    case "${1:-}" in default) c=haproxy.cfg;; redispatch) c=haproxy-redispatch.cfg;; *) die "usage: haproxy default|redispatch";; esac
    local old="${SPIKE_HAPROXY_CFG:-haproxy.cfg}"
    setenv SPIKE_HAPROXY_CFG "$c"; load_state
    compose up -d --force-recreate haproxy >/dev/null 2>&1 || { setenv SPIKE_HAPROXY_CFG "$old"; die "haproxy recreate failed (state restored)"; }
    sleep 15; ok "haproxy config now $c"
}

# export OUTDIR [redispatch-run,...] [run=note,...] [RECORD.md] : summarised results for the committed
# record. Everything is RECOMPUTED from the raw run data (routes.csv, gw.csv, the agent and gateway logs,
# the packet captures), not copied from the per-run summary, so a fix to a derivation applies to runs
# taken before the fix. Writes OUTDIR/results.csv (one row per run) and OUTDIR/probes.csv (one row per
# dispatch probe), and, if RECORD.md is given, replaces the text between its
# "<!-- BEGIN GENERATED: name -->" / "<!-- END GENERATED: name -->" markers with the generated tables, so
# no figure in those tables is typed by hand. Raw logs and secrets are NOT exported.
cmd_export() {
    load_state
    local out="${1:?export OUTDIR}"; mkdir -p "$out"
    python3 -I - "$STATE" "$out" "${2:-}" "${3:-}" "${4:-}" <<'PY'
import csv, glob, os, re, sys, collections
from datetime import datetime
state, out, redisp, notes, record = sys.argv[1:6]
redisp = set(x for x in redisp.split(",") if x)
notes = dict(x.split("=", 1) for x in notes.split(",") if "=" in x)
cols = ["run", "scenario", "mode", "mgmt", "haproxy", "agents", "on_victim_before", "reregistered_n", "load1_at_fault",
        "t0_shift_ms", "lost_p50_s", "lost_max_s", "rereg_p50_s", "rereg_p99_s", "rereg_max_s", "register_peak_per_s",
        "first_peer_fin_rst_ms", "victim_readyz_non200_s", "readyz_sampled_to_s", "breaker_open_s",
        "nonroutable_n", "nonroutable_first_s", "nonroutable_last_s", "tombstoned_n", "tombstoned_first_s", "tombstoned_last_s",
        "probes", "victim_readyz_200_s_after_undo", "all_routable_s_after_undo", "invalid", "note"]
def sec(ms): return "" if ms is None else f"{ms/1000:.1f}"
def iso_ms(s):  # gateway log timestamp -> epoch ms
    return datetime.fromisoformat(s.replace(",", ".")).timestamp() * 1000
def pclass(line, logs):
    # Y delivered | S server-synthesised failure scored as delivered by an older harness (command id in no agent log)
    # U gateway unavailable | F a failure/timeout/rejected answer | T accepted, no result inside the wait
    # H<code> HTTP error | E other | ? old format
    if "delivered=" not in line: return "?"
    m = re.search(r"http=(\d+)", line)
    if m and m.group(1) != "200": return "H" + m.group(1)
    if "delivered=1" in line:
        if "status=" in line: return "Y"
        c = re.search(r"cmd=([^,\s]+)", line)
        return "Y" if (not logs or (c and c.group(1) in logs)) else "S"
    if "gateway_unavailable" in line: return "U"
    st = re.search(r"status=([0-9,]+)", line)
    if st and re.search(r"[234]", st.group(1)): return "F"   # FAILURE / TIMEOUT / REJECTED answer
    if "error=none" in line: return "T"
    return "E"
rows, probes = [], []
for f in sorted(glob.glob(state + "/run-*/summary.json")):
    import json
    d = json.load(open(f)); rd = os.path.dirname(f); run = os.path.basename(rd)
    m = re.match(r"run-(\w+)-(dns|vip)-", run); sc, mode = m.group(1), m.group(2)
    meta = d.get("meta", ""); t0 = int(open(rd + "/fault_ms").read())
    vic = re.search(r"victim=(yuzu_gw@[0-9.]+)", meta); vic = vic.group(1) if vic else ""
    vcont = re.search(r"container=(gateway-\d)", meta); vcont = vcont.group(1) if vcont else ""
    load = re.search(r"load=([0-9.]+)", meta)
    hp = re.search(r"haproxy=(\S+)", meta); mg = re.search(r"mgmt=(\S+)", meta)
    haproxy = ""
    if mode == "vip":
        haproxy = ("redispatch" if "redispatch" in hp.group(1) else "default") if hp else ("redispatch" if run in redisp else "default")
    mgmt = ("single node" if "gateway-1:50063" in mg.group(1) else "VIP") if mg else ("single node" if notes.get(run, "").startswith("H7") or "management address on gateway-1" in notes.get(run, "") else "VIP")
    samples = {}
    for r in csv.reader(open(rd + "/routes.csv")):
        if len(r) >= 6: samples.setdefault(r[1], []).append((int(r[0]), r[2], int(r[5])))
    on_vic = [a for a, seq in samples.items() if [n for t, n, l in seq if t < t0][-1:] == [vic]]
    # ---- packets: only those whose SOURCE is the gateway side count (an agent's own FIN is not a signal)
    ip = vic.split("@")[-1]; peer_abs = []
    for cf in glob.glob(rd + "/spike-cap-*.fin_rst.txt"):
        for l in open(cf, errors="replace"):
            mm = re.match(r"(\d+\.\d+)\s+.*?\bIP ([0-9.]+)\.\d+ > .*Flags \[([^\]]*)\]", l)
            if mm and mm.group(2) in (ip, "10.77.12.20") and re.search(r"[FR]", mm.group(3)): peer_abs.append(float(mm.group(1)) * 1000)
    # ---- fault timestamp: the older harness stamped it with a `date` that ran up to ~0.9 s ahead of real time in
    # ~10% of calls. A peer reset BEFORE the stamped fault is proof of that; then the fault is placed 41 ms (the
    # median reset delay) before the first reset and every duration measured from the stamp is lengthened to match.
    shift = 0
    if sc in ("F1", "F1g") and peer_abs:
        first_abs = min(peer_abs)
        if first_abs < t0 and t0 - first_abs < 1500: shift = int(t0 - (first_abs - 41))
    t0c = t0 - shift
    first_fin = [x - t0c for x in peer_abs if x >= t0c]
    # ---- routes, readyz, breaker
    def first_after(a, pred):
        for t, n, l in samples[a]:
            if t >= t0c and pred(n, l): return (t - t0c) / 1000
    nr = [x for x in (first_after(a, lambda n, l: l == 0) for a in on_vic) if x is not None]
    tb = [x for x in (first_after(a, lambda n, l: n == "") for a in on_vic) if x is not None]
    gw = sorted((int(r[0]), r[2]) for r in csv.reader(open(rd + "/gw.csv")) if len(r) == 4 and r[1] == vcont)
    flip = ""
    for i in range(len(gw) - 1):
        if gw[i][0] >= t0c and gw[i][1] != "200" and gw[i + 1][1] != "200": flip = f"{(gw[i][0] - t0c) / 1000:.0f}"; break
    sampled_to = f"{(gw[-1][0] - t0c) / 1000:.0f}" if gw else ""
    brk = ""
    gl = f"{rd}/gwlog-{vcont}.txt"
    if not os.path.exists(gl): brk = "n/a"   # no gateway log was kept for this run: "never opened" cannot be claimed
    if os.path.exists(gl):
        for l in open(gl, errors="replace"):
            if "Circuit breaker: OPEN" in l:
                mt = re.match(r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d\.\d+[+-]\d\d:\d\d)", l)
                if mt: brk = f"{(iso_ms(mt.group(1)) - t0c) / 1000:.0f}"; break
    logs = "".join(open(x, errors="replace").read() for x in glob.glob(rd + "/agentlog-*.txt"))
    pcl = []
    if os.path.exists(rd + "/dispatch.csv"):
        for l in open(rd + "/dispatch.csv"):
            parts = l.strip().split(",")
            if len(parts) < 4: continue
            cl = pclass(l, logs); pcl.append(cl)
            lab = parts[1]; aid = parts[2]
            tgt = "on the victim" if "victim" in lab else ("other node, had been on the victim" if aid in on_vic else "unaffected node")
            probes.append({"run": run, "scenario": sc, "mode": mode, "mgmt": mgmt, "when": lab.split(" ")[0], "target": tgt, "class": cl,
                           "invalid": "yes" if os.path.exists(rd + "/INVALID") else ""})
    rec = {}
    if os.path.exists(rd + "/recovery.txt"):
        rec = dict(kv.split("=", 1) for kv in open(rd + "/recovery.txt").read().split() if "=" in kv)
    a = d["lost_connection_ms_after_fault"]; b = d["reregistered_ms_after_fault"]
    def adj(v): return None if v is None else v + shift
    rows.append({
        "run": run, "scenario": sc, "mode": mode, "mgmt": mgmt, "haproxy": haproxy,
        "agents": d["agents"], "on_victim_before": len(on_vic), "reregistered_n": b["n"], "load1_at_fault": load.group(1) if load else "",
        "t0_shift_ms": shift or "",
        "lost_p50_s": sec(adj(a.get("p50"))), "lost_max_s": sec(adj(a.get("max"))),
        "rereg_p50_s": sec(adj(b.get("p50"))), "rereg_p99_s": sec(adj(b.get("p99"))), "rereg_max_s": sec(adj(b.get("max"))),
        "register_peak_per_s": d.get("register_peak_per_s", ""),
        "first_peer_fin_rst_ms": f"{min(first_fin):.0f}" if first_fin else "", "victim_readyz_non200_s": flip, "readyz_sampled_to_s": sampled_to, "breaker_open_s": brk,
        "nonroutable_n": len(nr), "nonroutable_first_s": f"{min(nr):.0f}" if nr else "", "nonroutable_last_s": f"{max(nr):.0f}" if nr else "",
        "tombstoned_n": len(tb), "tombstoned_first_s": f"{min(tb):.0f}" if tb else "", "tombstoned_last_s": f"{max(tb):.0f}" if tb else "",
        "probes": "".join(pcl), "victim_readyz_200_s_after_undo": rec.get("victim_readyz_200_s", ""), "all_routable_s_after_undo": rec.get("all_routable_s", ""),
        "invalid": "yes" if os.path.exists(rd + "/INVALID") else "", "note": notes.get(run, ""),
    })
if record:   # validate first: an abort must leave every output untouched
    doc0 = open(record).read()
    for name in ("failover", "faults-f3-f2p", "probes"):
        nb = len(re.findall(r"^<!-- BEGIN GENERATED: %s -->$" % re.escape(name), doc0, re.M))
        ne = len(re.findall(r"^<!-- END GENERATED: %s -->$" % re.escape(name), doc0, re.M))
        ordered = re.search(r"^<!-- BEGIN GENERATED: %s -->\n(.*?)^<!-- END GENERATED: %s -->$" % (re.escape(name), re.escape(name)), doc0, re.S | re.M)
        if nb != 1 or ne != 1 or not ordered:
            sys.exit(f"ERROR: the record must hold exactly one whole-line BEGIN marker followed by one END marker for '{name}' (found {nb} and {ne}, in order: {bool(ordered)}); nothing was written")
def atomic_write(path, writer):
    tmp = path + ".tmp"
    with open(tmp, "w", newline="") as fh: writer(fh)
    os.replace(tmp, path)
atomic_write(os.path.join(out, "results.csv"), lambda fh: (lambda w: (w.writeheader(), w.writerows(rows)))(csv.DictWriter(fh, fieldnames=cols, lineterminator="\n")))
atomic_write(os.path.join(out, "probes.csv"), lambda fh: (lambda w: (w.writeheader(), w.writerows(probes)))(csv.DictWriter(fh, fieldnames=["run", "scenario", "mode", "mgmt", "when", "target", "class", "invalid"], lineterminator="\n")))
print(f"{len(rows)} runs, {len(probes)} probes -> {out}")

# ------------------------------------------------------------------ generated tables
def rng(xs, fmt="{:.1f}"):
    xs = [float(x) for x in xs if x not in ("", None)]
    if not xs: return "-"
    lo, hi = min(xs), max(xs); return fmt.format(lo) if lo == hi else fmt.format(lo) + "-" + fmt.format(hi)
NAME = {"F1": "F1 kill", "F1g": "F1g graceful stop", "F2": "F2 agent port only", "F2p": "F2p full partition"}
g = collections.OrderedDict()
for r in rows:
    if r["scenario"] not in NAME or r["invalid"]: continue
    g.setdefault((r["scenario"], r["mode"], r["haproxy"], r["mgmt"], r["agents"]), []).append(r)
order = {"F1": 0, "F1g": 1, "F2p": 2, "F2": 3}
t1 = ["| Fault | Addressing | Mgmt addr | Agents | Runs | On victim | Re-registered | Noticed p50 (s) | Re-registered p50 (s) | p99 (s) | Worst (s) | Peak regs/s | Peer FIN/RST (ms) |",
      "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
for k, v in sorted(g.items(), key=lambda kv: (order[kv[0][0]], kv[0][1], kv[0][4] if False else int(kv[0][4]), kv[0][3], kv[0][2])):
    sc, mode, hp, mg, ag = k
    allr = all(int(x["reregistered_n"]) == int(x["on_victim_before"]) for x in v)
    rer = "all" if allr else "**" + " / ".join(sorted({f"{x['reregistered_n']} of {x['on_victim_before']}" for x in v})) + "**"
    addr = "DNS" if mode == "dns" else "VIP" + (", redispatch" if hp == "redispatch" else ", default")
    fault = NAME[sc] + (" (VIP health check stays green)" if sc == "F2" and mode == "vip" else "")
    t1.append("| %s | %s | %s | %s | %d | %s | %s | %s | %s | %s | %s | %s | %s |" % (
        fault, addr, "single node" if mg == "single node" else "VIP", ag, len(v),
        rng([x["on_victim_before"] for x in v], "{:.0f}"), rer, rng([x["lost_p50_s"] for x in v]), rng([x["rereg_p50_s"] for x in v]),
        rng([x["rereg_p99_s"] for x in v]), rng([x["rereg_max_s"] for x in v]), rng([x["register_peak_per_s"] for x in v], "{:.0f}"),
        rng([x["first_peer_fin_rst_ms"] for x in v], "{:.0f}")))
t2 = ["| Run | Fault | Addressing | Agents | On victim | Moved | Victim /readyz non-200 | Breaker opened (s) | Non-routable (k / N, when s) | Tombstoned (k / N, when s) | Undo: ready / all routable (s) |",
      "|---|---|---|---|---|---|---|---|---|---|---|"]
for r in rows:
    if r["scenario"] not in ("F3", "F3x", "F2p") or r["invalid"]: continue
    def span(a, b): return a if a == b else a + "-" + b
    nrw = "%s / %s, %s" % (r["nonroutable_n"], r["on_victim_before"], span(r["nonroutable_first_s"], r["nonroutable_last_s"])) if int(r["nonroutable_n"]) else "0 / %s" % r["on_victim_before"]
    tbw = "%s / %s, %s" % (r["tombstoned_n"], r["on_victim_before"], span(r["tombstoned_first_s"], r["tombstoned_last_s"])) if int(r["tombstoned_n"]) else "0 / %s" % r["on_victim_before"]
    t2.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
        r["run"][4:], r["scenario"], "DNS" if r["mode"] == "dns" else "VIP", r["agents"], r["on_victim_before"],
        r["reregistered_n"] if r["scenario"] in ("F2", "F2p") else "0",
        r["victim_readyz_non200_s"] or ("none to +%ss" % r["readyz_sampled_to_s"]), r["breaker_open_s"] or "never",
        nrw if r["scenario"] in ("F3", "F3x") else "-", tbw if r["scenario"] in ("F3", "F3x") else "-",
        (r["victim_readyz_200_s_after_undo"] or "-") + " / " + (r["all_routable_s_after_undo"] or "-")))
pc = collections.OrderedDict()
for q in probes:
    if q["scenario"] == "NOFAULT" or q["invalid"] or "dispatch probes VOID" in notes.get(q["run"], ""): continue
    pc.setdefault((q["scenario"], q["mgmt"], q["target"]), collections.Counter())[q["class"]] += 1
t3 = ["| Fault | Mgmt addr | Probe target | Probes | Delivered (Y) | Server-synthesised failure scored as delivered by the old harness (S) | Gateway unavailable (U) | Failure status (F) | Accepted, no result (T) | Other |",
      "|---|---|---|---|---|---|---|---|---|---|"]
for (sc, mg, tg), c in sorted(pc.items(), key=lambda kv: (order.get(kv[0][0], 9) if kv[0][0] in order else 5, kv[0][0], kv[0][1], kv[0][2])):
    n = sum(c.values()); oth = n - sum(c[k] for k in "YSUFT")
    t3.append("| %s | %s | %s | %d | %d | %d | %d | %d | %d | %d |" % (sc, mg, tg, n, c["Y"], c["S"], c["U"], c["F"], c["T"], oth))
tables = {"failover": "\n".join(t1), "faults-f3-f2p": "\n".join(t2), "probes": "\n".join(t3)}
for name, txt in tables.items(): open(os.path.join(out, f"table-{name}.md"), "w").write(txt + "\n")
if record:
    doc = open(record).read()
    for name, txt in tables.items():
        pat = re.compile(r"^(<!-- BEGIN GENERATED: %s -->\n)(.*?)^(<!-- END GENERATED: %s -->)$" % (re.escape(name), re.escape(name)), re.S | re.M)
        nb = len(re.findall(r"^<!-- BEGIN GENERATED: %s -->$" % re.escape(name), doc, re.M))
        ne = len(re.findall(r"^<!-- END GENERATED: %s -->$" % re.escape(name), doc, re.M))
        if nb != 1 or ne != 1 or not pat.search(doc):
            sys.exit(f"ERROR: the record must hold exactly one whole-line BEGIN and one END marker for '{name}' (found {nb} and {ne}); nothing was written")
        doc = pat.sub(lambda m: m.group(1) + txt + "\n" + m.group(3), doc)
    atomic_write(record, lambda fh: fh.write(doc))
    print("tables spliced into", record)
PY
    local rc=$?
    [ "$rc" -eq 0 ] || { fail "export failed (python exit $rc); a marker error writes nothing, but any other failure may leave some outputs updated"; return 1; }
}

# report : one markdown table over every summary.json under the state dir
cmd_report() {
    load_state
    python3 -I - "$STATE" <<'PY'
import glob, json, os, sys
rows = []
for f in sorted(glob.glob(sys.argv[1] + "/run-*/summary.json")):
    d = json.load(open(f)); rows.append((os.path.basename(os.path.dirname(f)), d))
def g(d, k, q): v = d[k].get(q); return "-" if v is None else f"{v/1000:.1f}"
print("| run | agents | moved | lost p50/max (s) | re-reg p50/p99/max (s) | reg peak/s | readyz flip (s) | dispatch (delivered) |")
print("|---|---|---|---|---|---|---|---|")
for name, d in rows:
    disp = d.get("dispatch", [])
    dd = "".join("Y" if "delivered=1" in x else "n" for x in disp)
    flip = ",".join(f"{k[-1]}:{v}" for k, v in d["readyz_first_non200_s_after_fault"].items() if v is not None) or "-"
    print(f"| {name} | {d['agents']} | {d['agents_that_changed_gateway_node']} | {g(d,'lost_connection_ms_after_fault','p50')}/{g(d,'lost_connection_ms_after_fault','max')} | {g(d,'reregistered_ms_after_fault','p50')}/{g(d,'reregistered_ms_after_fault','p99')}/{g(d,'reregistered_ms_after_fault','max')} | {d.get('register_peak_per_s','-')} | {flip} | {dd} |")
PY
}

# scenario_cleanup : on any exit (including `die` and Ctrl-C) stop this run's sampler and remove its
# capture containers. It deliberately does NOT undo an injected fault: the next `settle`/`restore`
# flushes the rules, and silently healing the node would hide that a run was cut short.
RUN_ACTIVE=""; STOP_PID=""
scenario_cleanup() {
    [ -n "$RUN_ACTIVE" ] && sampler_stop "$RUN_ACTIVE" 2>/dev/null
    local c; for c in $(docker ps -aq -f "name=spike-cap-$$" 2>/dev/null); do docker rm -f "$c" >/dev/null 2>&1; done
}

# ---- scenarios ---------------------------------------------------------------
cmd_scenario() {
    local id="${1:-}" mode="" window="" force_victim="" settle=1 inflight=0; shift || true
    while [ $# -gt 0 ]; do case "$1" in
        --mode) mode="$2"; shift 2;; --window) window="$2"; shift 2;;
        --victim) force_victim="$2"; shift 2;; --no-settle) settle=0; shift;; --inflight) inflight=1; shift;;
        *) die "scenario: unknown arg $1";; esac; done
    [ -n "$id" ] && [ -n "$mode" ] || die "usage: scenario <ID> --mode dns|vip [--window SECS]"
    trap 'scenario_cleanup' EXIT
    trap 'scenario_cleanup; exit 130' INT TERM
    load_state
    case "$mode" in dns) addr="gw-dns.ha.test:50051";; vip) addr="gw-vip.ha.test:50051";; *) die "bad mode";; esac
    [ "${SPIKE_SKIP_PREFLIGHT:-0}" = 1 ] || preflight_rig "$mode"
    # A leftover DIRTY marker means an earlier addressing-mode switch did not finish (a failed or
    # interrupted recreate): the fleet may be mixed. Re-create it, even if the variable already
    # names the requested address; the marker is cleared only once the recreate and the registration
    # wait have succeeded.
    if [ "$SPIKE_SERVER_ADDR" != "$addr" ] || [ -e "$STATE/DIRTY" ]; then
        say "switching agents to $addr (recreate)"
        local old_addr="$SPIKE_SERVER_ADDR"
        : > "$STATE/DIRTY" || die "cannot write $STATE/DIRTY"   # FIRST: any interruption from here on leaves the rig flagged
        setenv SPIKE_SERVER_ADDR "$addr"; load_state
        local n="${SPIKE_AGENTS:-$(compose ps -q agent | wc -l)}"
        if ! compose up -d --scale agent="$n" --force-recreate agent >/dev/null 2>&1; then
            # The containers may be half-recreated: restoring the variable does not restore them.
            setenv SPIKE_SERVER_ADDR "$old_addr"
            die "agent recreate failed: the fleet is in an unknown state ($STATE/DIRTY stays); re-run this scenario with SPIKE_ALLOW_SWITCH=1 to retry the recreate, or 'down' the rig"
        fi
        local s; s=$(date +%s)
        until [ "$(connected_count)" = "$n" ]; do
            [ $(( $(date +%s) - s )) -ge 300 ] && { fail "only $(connected_count)/$n agents re-registered after 300s"; break; }
            sleep 2
        done
        rm -f "$STATE/DIRTY"
    fi
    [ -n "$window" ] || case "$id" in F3|F3x) window=400;; *) window=150;; esac
    [ "$settle" = 1 ] && settle_fleet

    local run="$STATE/run-$id-$mode-$(date +%H%M%S)"; mkdir -p "$run"
    local total; total="$(compose ps -q agent | wc -l)"
    say "scenario $id mode=$mode agents=$total window=${window}s -> $run"
    rest_login   # a cookie from an earlier command can have lapsed; a stale one voids every dispatch probe
    agent_map "$run" || die "agent_map failed; refusing to measure on a partial agent map"
    local victim; victim="$(node_counts | sort -t, -k2 -nr | head -1 | cut -d, -f1)"
    if [ -n "$force_victim" ]; then
        local fip; fip="$(docker inspect -f '{{(index .NetworkSettings.Networks "'"$SPIKE_PROJECT"'_spike").IPAddress}}' "$(cname "$force_victim")")"
        victim="yuzu_gw@$fip"
    fi
    [ -n "$victim" ] && [ "$victim" != "-" ] || { fail "no victim node found"; return 1; }
    local vnode="${victim%%.*}"; vnode="${vnode#*@}"
    VICTIM_NODE="$victim"
    SEED="${SPIKE_SEED:-$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')}"
    note "per node before: $(node_counts | tr '\n' ' ') ; victim node name=$victim"
    # the agents on the victim at fault time: the re-attached probe below targets only these
    psql_q "SELECT agent_id FROM gateway_route_store.agent_routes WHERE gateway_node='$victim' AND session_id IS NOT NULL ORDER BY agent_id" > "$run/victim_agents.txt"
    # the compose container for the victim: match by the node's address (gateway_node is address-only)
    local vc=""
    for n in gateway-1 gateway-2 gateway-3; do
        docker exec "$(cname $n)" sh -c 'ip -4 -o addr show scope global' 2>/dev/null | grep -q "${victim#*@}\b" && vc="$n"
    done
    [ -n "$vc" ] || { fail "cannot match victim node $victim to a gateway container (no fallback is taken)"; return 1; }
    note "victim container: $vc"
    # Everything that defines how this run was configured, so a result can be traced to it.
    echo "victim=$victim container=$vc total=$total mode=$mode window=$window settled=$settle corefile=$SPIKE_COREFILE mgmt=$SPIKE_MGMT_ADDR haproxy=${SPIKE_HAPROXY_CFG:-haproxy.cfg} tag=$SPIKE_TAG script_sha=$(git -C "$REPO_ROOT" hash-object "${BASH_SOURCE[0]}" 2>/dev/null | cut -c1-12) load=$(cut -d' ' -f1-3 /proc/loadavg)" > "$run/meta.txt"
    RUN_ACTIVE="$run"
    # The addressing mode the fleet ACTUALLY runs, read from EVERY agent container's command line
    # (a half-recreated fleet is mixed, so looking at one container is not enough).
    local observed; observed="$(docker inspect -f '{{range .Config.Cmd}}{{println .}}{{end}}' $(compose ps -q agent) 2>/dev/null | sed -n 's/^--server=//p' | sort -u | paste -sd, -)"
    echo "agents_server=${observed:-unknown}" >> "$run/meta.txt"
    if [ "$observed" != "$addr" ]; then
        fail "agents run with --server=${observed:-unknown}, not the requested $addr: this run is INVALID"
        echo "addressing mode mismatch (observed ${observed:-unknown}, requested $addr)" > "$run/INVALID"
    fi

    # Which gateway holds the server's management connection (HAProxy's own count of live gw_mgmt
    # sessions per backend). A leastconn VIP leaves it on one node for days, so a run whose victim is
    # that node tests "management node = victim" whatever --mgmt says; record it, never assume it.
    local hp_ip mgmt_gw
    hp_ip="$(docker inspect -f '{{(index .NetworkSettings.Networks "'"$SPIKE_PROJECT"'_spike").IPAddress}}' "$(cname haproxy)" 2>/dev/null)"
    mgmt_gw="$(curl -s --max-time 5 "http://$hp_ip:8404/stats;csv" 2>/dev/null | awk -F, '$1=="gw_mgmt" && $2!="BACKEND" && $2!="FRONTEND" && $5+0>0 {printf "%s ", $2}' | sed 's/ $//')"
    echo "mgmt_holder=${mgmt_gw:-unknown}" >> "$run/meta.txt"
    case "$mgmt_gw" in
        "") note "cannot tell which gateway holds the management connection: the run cannot be classed by it";;
        *"${vc#gateway-}"*) note "management connection is ON the victim ($vc, HAProxy backend gw${vc#gateway-}): this run tests management-node = victim";;
        *) note "management connection is on $mgmt_gw, not the victim ($vc)";;
    esac

    sampler_start "$run"
    # packet capture on up to three agents attached to the victim (FIN/RST vs silence)
    local vip_ip; vip_ip="$(docker inspect -f '{{(index .NetworkSettings.Networks "'"$SPIKE_PROJECT"'_spike").IPAddress}}' "$(cname $vc)" 2>/dev/null)"
    local caps=() k=0
    while IFS=, read -r aname acid asess; do
        [ -n "$asess" ] || continue
        [ "$(psql_q "SELECT gateway_node FROM gateway_route_store.agent_routes WHERE session_id='$asess'")" = "$victim" ] || continue
        docker run -d --net "container:$acid" --cap-add NET_ADMIN --name "spike-cap-$$-$k" "$NETFAULT_IMAGE" \
            -c "timeout $((window + 30)) tcpdump -nn -tt -i any -w /tmp/cap.pcap 'tcp and (host $vip_ip or host 10.77.12.20)' >/dev/null 2>&1; tcpdump -nn -tt -r /tmp/cap.pcap 'tcp[tcpflags] & (tcp-rst|tcp-fin) != 0' 2>/dev/null" >/dev/null 2>&1 && caps+=("spike-cap-$$-$k")
        k=$((k + 1)); [ "$k" -ge 3 ] && break
    done < "$run/agent_map.csv"
    note "baseline 15s (capturing on ${#caps[@]} agents)"; sleep 15

    local ifcmd="" ifagent=""
    if [ "$inflight" = 1 ]; then
        local nvict; nvict="$(grep -c . "$run/victim_agents.txt" 2>/dev/null)"
        if [ "${nvict:-0}" -le "${SPIKE_SAMPLE_N:-3}" ]; then
            ifagent=""   # too few agents on the victim for one outside the probe sample
        else
            ifagent="$(sample_victim_agents "$run" "$SEED" "$(( ${SPIKE_SAMPLE_N:-3} + 1 ))" | tail -1)"   # the agent after the probe sample, so no probe lands on it
        fi
        if [ -n "$ifagent" ]; then
            ifcmd="$(inflight_dispatch chargen_start "$ifagent" '{"rate_ms":"1000"}')"
            if [ -n "$ifcmd" ]; then
                echo "inflight_agent=$ifagent inflight_cmd=$ifcmd" >> "$run/meta.txt"
                sleep 8; inflight_observe "$run" "pre_fault" "$ifcmd"
            else
                fail "H9: chargen_start was not accepted; this run has no in-flight command"; echo "inflight dispatch failed" > "$run/INVALID"
            fi
        else
            fail "H9: no agent on the victim to carry the in-flight command"; echo "inflight: empty frame" > "$run/INVALID"
        fi
    fi
    local t0; t0=$(ms); echo "$t0" > "$run/fault_ms"; date -u -d "@$((t0 / 1000))" +%FT%T > "$run/fault_iso"
    local frc=0
    case "$id" in
        NOFAULT) note "no fault injected";;
        F1)  docker kill "$(cname $vc)" >/dev/null || frc=$?;;
        F1g) docker stop -t 40 "$(cname $vc)" >/dev/null & STOP_PID=$!;;
        F2)  netfault "$(cname $vc)" 'iptables -I INPUT -p tcp --dport 50051 -j DROP; iptables -I OUTPUT -p tcp --sport 50051 -j DROP' || frc=$?;;
        F2p) netfault "$(cname $vc)" 'iptables -I INPUT -j DROP; iptables -I OUTPUT -j DROP; iptables -I INPUT -i lo -j ACCEPT; iptables -I OUTPUT -o lo -j ACCEPT' || frc=$?;;
        F3)  netfault "$(cname $vc)" 'iptables -I OUTPUT -p tcp -d 10.77.12.4 --dport 50055 -j DROP' || frc=$?;;
        F3x) netfault "$(cname $vc)" 'iptables -I OUTPUT -d 10.77.12.4 -j DROP; iptables -I INPUT -s 10.77.12.4 -j DROP' || frc=$?;;
        *) sampler_stop "$run"; die "unknown scenario $id";;
    esac
    if [ "$frc" -ne 0 ]; then
        fail "fault $id was NOT injected (exit $frc): this run is INVALID and must not be used"
        echo "fault $id exited $frc" > "$run/INVALID"
    else
        note "fault $id injected at $(cat "$run/fault_iso")Z"
    fi

    # dispatch probes at +10 s, +120 s, +300 s: a seeded sample of the victim's fault-time agents (the
    # "victim-sample" label), one other-node agent, and up to two agents that have re-attached elsewhere.
    local probed=0 sample=""
    sample="$(sample_victim_agents "$run" "$SEED" "${SPIKE_SAMPLE_N:-3}")"
    # fault-time agent id -> container, for the sample and the in-flight agent (the route row still names the
    # pre-fault session here)
    for aid in $sample $(sample_victim_agents "$run" "$SEED" "$(( ${SPIKE_SAMPLE_N:-3} + 1 ))" | tail -1); do
        local fs fc
        fs="$(psql_q "SELECT session_id FROM gateway_route_store.agent_routes WHERE agent_id='$aid'")"
        fc="$(awk -F, -v s="$fs" '$3==s && s!="" {print $2}' "$run/agent_map.csv" | head -1)"
        echo "$aid,$fc" >> "$run/sample_containers.csv"
    done
    echo "sample_seed=$SEED sample_n=${SPIKE_SAMPLE_N:-3} sample=$(echo $sample | tr ' ' '+') churn=off" >> "$run/meta.txt"
    for at in 10 120 300; do
        [ "$at" -lt "$window" ] || continue
        local now_rel=$(( ($(ms) - t0) / 1000 )); [ "$now_rel" -lt "$at" ] && sleep $(( at - now_rel ))
        local aid
        # The SAME seeded sample of agents routed to the victim at fault time is probed at every time (+10, +120,
        # +300 s), whatever its lease, route or reconnect state; the state is recorded beside each probe.
        if [ -n "$sample" ]; then
            for aid in $sample; do
                probe_evidence "$run" "+${at}s victim-sample" "$aid" "${victim#*@}" "$(cat "$run/fault_iso")Z"
                dispatch_probe "$run" "+${at}s victim-sample" "$aid"
            done
        else
            note "+${at}s: the fault-time frame of victim agents is empty; no victim-sample probe"
        fi
        aid="$(psql_q "SELECT agent_id FROM gateway_route_store.agent_routes WHERE gateway_node<>'$victim' AND session_id IS NOT NULL LIMIT 1")"
        [ -n "$aid" ] && dispatch_probe "$run" "+${at}s other-node" "$aid"
        if [ "$at" -ge 120 ]; then   # up to two agents that WERE on the victim and now hold a session elsewhere (13.0 finding 10)
            local k=0 inlist
            inlist="$(sed "s/.*/'&'/" "$run/victim_agents.txt" | paste -sd, -)"
            if [ -n "$inlist" ]; then
                for aid in $(psql_q "SELECT agent_id FROM gateway_route_store.agent_routes WHERE agent_id IN ($inlist) AND gateway_node<>'$victim' AND session_id IS NOT NULL ORDER BY agent_id LIMIT 2"); do
                    dispatch_probe "$run" "+${at}s re-attached" "$aid"; k=$((k + 1))
                done
            fi
            [ "$k" -gt 0 ] || note "+${at}s: no agent from the victim had re-attached yet; no re-attached probe sent"
        fi
        probed=$((probed + 1))
    done
    # The management holder is read once at the start; read it again after the last probe, so a move during the
    # run is visible in meta.txt (a run whose holder changed is not classed by the start value).
    local mgmt_end
    mgmt_end="$(curl -s --max-time 5 "http://$hp_ip:8404/stats;csv" 2>/dev/null | awk -F, '$1=="gw_mgmt" && $2!="BACKEND" && $2!="FRONTEND" && $5+0>0 {printf "%s ", $2}' | sed 's/ $//')"
    echo "mgmt_holder_end=${mgmt_end:-unknown}" >> "$run/meta.txt"
    if [ -z "${mgmt_end:-}" ] || [ -z "${mgmt_gw:-}" ] || [ "$mgmt_gw" = unknown ]; then
        fail "management holder unreadable (start '${mgmt_gw:-unknown}', end '${mgmt_end:-unknown}'): placement is not established, this run is INVALID for placement"
        echo "management holder unreadable (${mgmt_gw:-unknown} -> ${mgmt_end:-unknown})" > "$run/INVALID"
    elif [ "$mgmt_end" != "$mgmt_gw" ]; then
        fail "management holder changed during the run (${mgmt_gw:-unknown} -> ${mgmt_end:-unknown}): this run is INVALID for placement"
        echo "management holder changed (${mgmt_gw:-unknown} -> ${mgmt_end:-unknown})" > "$run/INVALID"
    fi
    local now_rel=$(( ($(ms) - t0) / 1000 )); [ "$now_rel" -lt "$window" ] && sleep $(( window - now_rel ))
    [ -n "$ifcmd" ] && inflight_observe "$run" "end_of_window" "$ifcmd"

    if [ -n "${STOP_PID:-}" ]; then wait "$STOP_PID" || { fail "docker stop failed (exit $?): this run is INVALID"; echo "docker stop failed" > "$run/INVALID"; }; STOP_PID=""; fi
    sampler_stop "$run"
    note "per node after: $(node_counts | tr '\n' ' ')"
    for c in "${caps[@]}"; do
        docker wait "$c" >/dev/null 2>&1   # the capture ends window+30 s after it started
        docker logs "$c" > "$run/$c.fin_rst.txt" 2>&1; docker rm "$c" >/dev/null 2>&1
    done
    # collect agent logs since the baseline
    local since; since="$(date -u -d "@$((t0 / 1000 - 15))" +%FT%TZ)"
    for c in $(compose ps -q agent); do
        docker logs --timestamps --since "$since" "$c" > "$run/agentlog-$(docker inspect -f '{{.Name}}' "$c" | tr -d /).txt" 2>&1
    done
    for n in gateway-1 gateway-2 gateway-3; do
        docker logs --since "$since" "$(cname $n)" > "$run/gwlog-$n.txt" 2>&1
    done
    docker logs --since "$since" "$(cname server)" > "$run/serverlog.txt" 2>&1
    mkdir -p "$run.after" && agent_map "$run.after" && mv "$run.after/agent_map.csv" "$run/agent_map_after.csv" || note "after-map unavailable"
    rm -rf "$run.after"
    analyse "$run" "$id" "$mode"
    case "$id" in
    F2|F2p|F3|F3x)
        # Time the undo: until the victim reports /readyz 200 again, and until every agent is
        # routable again. (Under F3/F3x the agents never moved, so the second is the gateway
        # re-adopting them, not a reconnect.)
        local r0 t_ready t_all; r0=$(date +%s)
        if ! flush_faults; then
            echo "undo failed: fault rules could not be removed" > "$run/recovery.txt"
        else
            local tmo=""
            until [ "$(docker exec "$(cname $vc)" wget -qO- -T 2 -S http://127.0.0.1:8081/readyz 2>&1 | grep -oE 'HTTP/[0-9.]+ [0-9]{3}' | head -1 | cut -d' ' -f2)" = 200 ]; do
                [ $(( $(date +%s) - r0 )) -ge 900 ] && { tmo=" (victim /readyz did not return within 900 s)"; break; }; sleep 1
            done
            t_ready=$(( $(date +%s) - r0 ))
            until [ "$(connected_count)" = "$total" ]; do
                [ $(( $(date +%s) - r0 )) -ge 900 ] && { tmo="$tmo (only $(connected_count)/$total routable within 900 s)"; break; }
                sleep 1
            done
            t_all=$(( $(date +%s) - r0 ))
            if [ -n "$tmo" ]; then
                fail "recovery timed out:$tmo"; echo "undo timed out:$tmo" > "$run/recovery.txt"
            else
                echo "victim_readyz_200_s=$t_ready all_routable_s=$t_all routable=$(connected_count)/$total" > "$run/recovery.txt"
                note "RECOVERY after undoing $id: victim /readyz 200 after ${t_ready}s, $(connected_count)/$total routable after ${t_all}s"
            fi
        fi
        ;;
    esac
    if [ -n "$ifcmd" ]; then
        sleep 10; inflight_observe "$run" "after_undo" "$ifcmd"
        inflight_dispatch chargen_stop "$ifagent" >/dev/null; sleep 6; inflight_observe "$run" "after_stop" "$ifcmd"
    fi
    # INVALID is a file, not a failure of this function; say it in the exit status too, so a driver that loops on
    # the status does not count a voided run as done. (A refused preflight is a die: no run directory exists.)
    [ ! -e "$run/INVALID" ] || { fail "run $(basename "$run") is INVALID: $(cat "$run/INVALID")"; return 3; }
}

# ---- analysis ----------------------------------------------------------------
analyse() {
    python3 -I - "$1" "$2" "$3" <<'PY'
import csv, glob, json, os, re, statistics, sys
from datetime import datetime, timezone
run, sid, mode = sys.argv[1:4]
t0 = int(open(f"{run}/fault_ms").read())
def ts(s):  # docker RFC3339Nano -> ms
    s = s.rstrip("Z"); head, _, frac = s.partition(".")
    dt = datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000) + int((frac + "000")[:3])
lost, regd, recon = {}, {}, {}
for f in glob.glob(f"{run}/agentlog-*.txt"):
    name = os.path.basename(f)[9:-4]
    for line in open(f, errors="replace"):
        m = re.match(r"(\S+)\s", line)
        if not m: continue
        try: t = ts(m.group(1))
        except Exception: continue
        if t < t0: continue
        if ("Connection lost" in line or "Subscribe stream ended" in line) and name not in lost: lost[name] = t - t0
        if "Registered with server" in line and name not in regd: regd[name] = t - t0
        if "Reconnecting in" in line: recon.setdefault(name, []).append(t - t0)
agents = [r[0] for r in csv.reader(open(f"{run}/agent_map.csv"))]
def pct(xs, p):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))] if xs else None
def summ(d):
    v = list(d.values()); return {"n": len(v), "p50": pct(v, 50), "p95": pct(v, 95), "p99": pct(v, 99), "max": max(v) if v else None}
# reversion / movement from the 1 Hz route samples
rows = {}
for r in csv.reader(open(f"{run}/routes.csv")):
    if len(r) < 6: continue
    rows.setdefault(r[1], []).append((int(r[0]), r[2], r[4]))
moved = revert = 0
for a, seq in rows.items():
    nodes = [n for _, n, s in seq if n]
    if len(set(nodes)) > 1: moved += 1
    comp = [n for i, n in enumerate(nodes) if i == 0 or nodes[i - 1] != n]
    if len(comp) >= 3 and comp[0] == comp[2]: revert += 1
import collections
per_s = collections.Counter(v // 1000 for v in regd.values())
refusals = {}
for f in glob.glob(f"{run}/gwlog-*.txt") + [f"{run}/serverlog.txt"]:
    if not os.path.exists(f): continue
    txt = open(f, errors="replace").read().lower()
    refusals[os.path.basename(f)] = {"overloaded": txt.count("overloaded"), "unavailable": txt.count("unavailable"), "refus": txt.count("refus")}
meta = open(f"{run}/meta.txt").read().strip()
mv = re.search(r"victim=yuzu_gw@([0-9.]+)", meta)
peers = (mv.group(1) if mv else "", "10.77.12.20")   # the victim node, or the VIP in front of it
def from_peer(line):  # the packet's SOURCE must be the gateway side; the agent's own FIN is not a signal
    m = re.search(r"\bIP ([0-9.]+)\.\d+ > ", line)
    return bool(m and m.group(1) in peers)
busy = sum(open(f, errors="replace").read().lower().count("gateway is busy") for f in glob.glob(f"{run}/agentlog-*.txt"))
caps = {}
for f in glob.glob(f"{run}/spike-cap-*.fin_rst.txt"):
    txt = open(f, errors="replace").read()
    pk = [l for l in txt.splitlines() if re.search(r"Flags \[[^\]]*[FR][^\]]*\]", l) and from_peer(l)]
    after = [float(l.split()[0]) * 1000 - t0 for l in pk if re.match(r"\d+\.\d+ ", l) and float(l.split()[0]) * 1000 >= t0]
    caps[os.path.basename(f)] = {"fin_rst_packets": len(pk), "first_fin_rst_ms_after_fault": round(min(after)) if after else None}
gw = {}
for r in csv.reader(open(f"{run}/gw.csv")):
    if len(r) == 4: gw.setdefault(r[1], []).append((int(r[0]) - t0, r[2], r[3]))
def flip_of(v):  # first moment two consecutive samples are not 200 (one failed exec is not a flip)
    v = sorted(v)
    for i in range(len(v) - 1):
        if v[i][0] >= 0 and v[i][1] != "200" and v[i + 1][1] != "200": return v[i][0] // 1000
    return None
readyz_flip = {n: flip_of([(t, rc) for t, rc, _ in v]) for n, v in gw.items()}
out = {
    "scenario": sid, "mode": mode, "agents": len(agents), "meta": meta, "busy_in_agent_logs": busy,
    "label": "single host; timings are not production figures",
    "lost_connection_ms_after_fault": summ(lost),
    "reregistered_ms_after_fault": summ(regd),
    "agents_that_never_reregistered_in_window": len(agents) - len(regd),
    "register_peak_per_s": max(per_s.values()) if per_s else 0,
    "register_per_s_histogram": {str(k): v for k, v in sorted(per_s.items())},
    "log_refusal_counts": refusals,
    "agents_that_changed_gateway_node": moved, "agents_that_reverted_to_first_node": revert,
    "fin_rst_capture": caps, "readyz_first_non200_s_after_fault": readyz_flip,
    "dispatch": [l.strip() for l in open(f"{run}/dispatch.csv")] if os.path.exists(f"{run}/dispatch.csv") else [],
}
json.dump(out, open(f"{run}/summary.json", "w"), indent=2)
print(json.dumps(out, indent=2))
PY
    local rc=$?; [ "$rc" -eq 0 ] || fail "analysis failed ($rc)"
    # prediction checks that need no judgement
    if [ "$2" = NOFAULT ]; then
        local moved; moved="$(python3 -I -c "import json,sys;print(json.load(open('$1/summary.json'))['agents_that_changed_gateway_node'])")"
        [ "$moved" = 0 ] && ok "NOFAULT: no agent changed node" || fail "NOFAULT: $moved agents changed node (sampler or rig is not quiet)"
    fi
}

main() {
    local sub="${1:-}"; shift || true
    case "$sub" in
        up|scenario|mgmt|haproxy|ramp|restore|down)
            # Two commands acting on one rig at once (a second scenario's settle restarting the agents
            # under a running one) would invalidate both. A lock file under the state root, held for the
            # life of this process.
            mkdir -p "$STATE_ROOT"
            exec 9>"$STATE_ROOT/.lock"
            flock -n 9 || die "another $0 command is already running (lock: $STATE_ROOT/.lock)";;
    esac
    case "$sub" in
        up) cmd_up "$@";; scenario) cmd_scenario "$@";; status) cmd_status;; restore) cmd_restore;; mgmt) cmd_mgmt "$@";; haproxy) cmd_haproxy "$@";; ramp) load_state; ramp "${1:?ramp N}";; report) cmd_report;; export) cmd_export "$@";; down) cmd_down;;
        *) sed -n '2,/^set -uo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2;;
    esac
    [ "$FAILS" -eq 0 ] || { echo "$FAILS check(s) failed"; exit 1; }
}
main "$@"
