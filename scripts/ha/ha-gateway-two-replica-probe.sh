#!/usr/bin/env bash
# ha-gateway-two-replica-probe.sh - HA WS-13 slice 13.6 (#7082): a two-replica dispatch PROBE.
#
# LAB MEASUREMENT RIG, NOT A DEPLOYMENT PATTERN. A second server replica is NOT supported until the
# HA safe-to-scale gate lifts (docs/ha-delivery-matrix.md). This script measures one thing: with a
# gateway node that is UP but cut off from its servers (the 13.0 spike's F3), can an agent still
# attached to that node be dispatched to through each of two server replicas, including the replica
# that does not hold its session? A pass is evidence for this rig only and removes no known gap.
#
# `converge` and `settletime` measure a second thing: the ADR-2002 §7g registration-reconcile criterion (#5649).
#
# Rig: the 13.0 spike rig (deploy/docker/docker-compose.ha-gateway-failover.yml) plus the overlay
# deploy/docker/docker-compose.ha-gateway-two-replica.yml = TWO server replicas on one Postgres and one
# CA, three clustered gateways, HAProxy, CoreDNS and N real agents, all over real TLS. The gateways dial
# ONE upstream endpoint (an L4 VIP over both replicas, so a gateway has one holder replica; `up --upstream vip`,
# the default, slice 13.6) or BOTH replicas as two endpoints of one channel (`up --upstream pair`, #5649). `pair`
# is a MEASUREMENT shape, not a sizing-supported one: the channel's stream-permit sizing assumes one endpoint (#6057). The images are
# built by the caller from the commit under test (`up --tag`); this script builds nothing.
#
#   ha-gateway-two-replica-probe.sh up --tag <image-tag> [--agents N] [--upstream vip|pair]
#   ha-gateway-two-replica-probe.sh scenario NOFAULT|F3-2r [--victim gateway-N] [--sample K]
#                                    [--window SECS] [--recovery SECS]
#   ha-gateway-two-replica-probe.sh converge [--runs N=5] [--settle SECS=1200] [--window SECS=600] [--sample K=20]
#                                    (#5649; needs --upstream pair; --window at least 60)
#   ha-gateway-two-replica-probe.sh settletime [--runs N=6] [--max SECS=1800] [--step SECS=10]   (needs --upstream pair)
#   ha-gateway-two-replica-probe.sh breaker [--runs N=3] [--hang SECS=90] [--recovery SECS=180]
#                                    (#5648; needs --upstream pair; pauses server-2 with `docker pause`)
#   ha-gateway-two-replica-probe.sh chaos ch3 [--trials N=5] [--inside N=3] [--bursts N=3] [--burst-size K=6]
#                                    [--wait SECS=45] [--gap SECS=70]   (#9696; needs --upstream pair)
#   ha-gateway-two-replica-probe.sh chaos cooldown [--trials N=16] [--wait SECS=45] [--gaps "5 20 35 50"]
#   ha-gateway-two-replica-probe.sh chaos degraded-read [--windows N=6] [--window SECS=40] [--gap SECS=70, at least 65]
#   ha-gateway-two-replica-probe.sh chaos back-to-back [--gaps "20 45 75"] [--rounds N=3]   (#9696; each needs --upstream pair)
#   ha-gateway-two-replica-probe.sh scale N | status | holders | restore | down
#
# `breaker` measures a third thing: the per-endpoint upstream circuit breaker (#5648). One replica is HUNG,
# not killed and not cut off: `docker pause` freezes its processes (cgroup freezer) while its sockets stay
# established, so a gateway's calls to it connect and then never answer, which is what the breaker must tell
# from a dead endpoint. (The iptables fault of F3-2r drops gateway->VIP traffic, a blackhole: a different thing.)
#
# F3-2r = the spike's F3 on two replicas: in the victim gateway's network namespace DROP tcp traffic
# to the upstream VIP (HAProxy, :50055) ONLY. The agent edge (:50051) and the management plane (:50063)
# stay up, so a command can still reach the agent and its response can return on the same SendCommand
# stream. Probes (os_info.os_name, read-only) go through BOTH replicas in a control round that immediately
# precedes the fault, then at +60, +120, +300, +420 s, then every ~5 s after the path returns until every clean
# agent is dispatchable through both replicas. Faults are injected from a sidecar that
# joins the node's network namespace (no host root needed) and are classified by a packet capture
# taken IN the victim gateway's namespace.
#
# Platform: Linux with Docker only (bash 5, GNU date, network namespaces, cpusets).
# Credentials are per-rig, random and throwaway; they appear in this host's process list while the rig
# runs, which is acceptable for a local measurement rig and for nothing shared or long-lived.
# State (secrets, enrolment token, raw results) lives under $TWOREP_STATE_ROOT
# (default ~/.local/share/yuzu/ws13-7082/<salt>), never in the repo.

set -uo pipefail
export LC_ALL=C
[ "${BASH_VERSINFO[0]}" -ge 5 ] || { echo "needs bash 5 or newer (EPOCHREALTIME)" >&2; exit 2; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck source=../lib/agent-session-fp.sh
. "$REPO_ROOT/scripts/lib/agent-session-fp.sh"
COMPOSE_BASE="$REPO_ROOT/deploy/docker/docker-compose.ha-gateway-failover.yml"
COMPOSE_OVERLAY="$REPO_ROOT/deploy/docker/docker-compose.ha-gateway-two-replica.yml"
CLIENT="$HERE/ha-two-replica-probe-client.py"
STATE_ROOT="${TWOREP_STATE_ROOT:-$HOME/.local/share/yuzu/ws13-7082}"
PROJECT="yuzu-ha-gw-2r"
NETFAULT_IMAGE="yuzu-spike-netfault:1"
HAPROXY_IP="10.77.12.20"
GATEWAYS=(gateway-1 gateway-2 gateway-3)

FAILS=0
say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  ok\033[0m %s\n' "$*"; }
note() { printf '      %s\n' "$*"; }
fail() { printf '\033[1;31mFAIL\033[0m %s\n' "$*"; FAILS=$((FAILS + 1)); }
die()  { printf '\033[1;31mdie\033[0m %s\n' "$*" >&2; exit 2; }
# Milliseconds from bash's own clock (not `date +%s%3N`: see ha-gateway-failover-spike.sh for why).
ms()   { local t=${EPOCHREALTIME/[.,]/}; echo $(( t / 1000 )); }

# ---- state / compose plumbing ------------------------------------------------
STATE=""
load_state() {
    STATE="${TWOREP_STATE_DIR:-$STATE_ROOT/current}"
    [ -f "$STATE/env" ] || die "no rig state at $STATE (run 'up' first)"
    # shellcheck disable=SC1091
    set -a; . "$STATE/env"; set +a
    # The REST ports are published on random host ports that change when a container is recreated, so
    # never trust a stored value; an empty lookup makes every curl fail rather than reach another listener.
    local p
    p="$(compose port server 8443 2>/dev/null | sed 's/.*://')";   URL1=""; [ -n "$p" ] && URL1="https://127.0.0.1:$p"
    p="$(compose port server-2 8443 2>/dev/null | sed 's/.*://')"; URL2=""; [ -n "$p" ] && URL2="https://127.0.0.1:$p"
}
need_rest() { [ -n "${URL1:-}" ] && [ -n "${URL2:-}" ] || die "a replica's REST port is not published right now (is the rig up?); refusing to send a login anywhere"; }
compose() { docker compose -p "$PROJECT" --env-file "$STATE/env" -f "$COMPOSE_BASE" -f "$COMPOSE_OVERLAY" "$@"; }
cname()   { printf '%s-%s-1' "$PROJECT" "$1"; }
setenv()  { # setenv KEY VALUE : upsert into the state env file (atomic; any failure aborts, nothing is truncated)
    local tmp="$STATE/env.tmp.$$" rc=0
    if [ -f "$STATE/env" ]; then
        grep -v "^$1=" "$STATE/env" > "$tmp"; rc=$?
        [ "$rc" -le 1 ] || { rm -f "$tmp"; die "cannot read $STATE/env while updating $1 (grep exit $rc); the file was left unchanged"; }
    else
        : > "$tmp" || die "cannot create $tmp"
    fi
    printf '%s=%s\n' "$1" "$2" >> "$tmp" && chmod 600 "$tmp" && grep -q "^$1=" "$tmp" && mv "$tmp" "$STATE/env" \
        || { rm -f "$tmp"; die "cannot update $STATE/env ($1); the file was left unchanged"; }
}
psql_q() { # psql_q SQL : tuples-only, comma separated
    # as the postgres superuser over the local socket: the two server replicas can hold most of max_connections between
    # them (about 100 against the default 100 on this rig), and only a superuser can still connect then (the harness must keep reading)
    docker exec -u postgres "$(cname postgres)" \
        psql -U postgres -d yuzu -tA -F, -c "$1" 2>/dev/null
}
gw_http() { docker exec "$(cname "$1")" wget -qO- -T 2 "$2" 2>/dev/null; }
netfault() { docker run --rm --net "container:$1" --cap-add NET_ADMIN "$NETFAULT_IMAGE" -ec "$2"; }
flush_faults() { # remove every injected iptables rule on all three gateways; non-zero if any node could not be flushed
    local g rc=0
    for g in "${GATEWAYS[@]}"; do
        netfault "$(cname "$g")" 'iptables -F INPUT; iptables -F OUTPUT' >/dev/null 2>&1 || { fail "could not flush the fault rules on $g"; rc=1; }
    done
    return $rc
}
wait_for() { # wait_for DESC TIMEOUT cmd...
    local desc="$1" t="$2"; shift 2; local s; s=$(date +%s)
    until "$@" >/dev/null 2>&1; do
        [ $(( $(date +%s) - s )) -ge "$t" ] && { fail "timed out waiting for $desc (${t}s)"; return 1; }
        sleep 1
    done
    note "$desc ready in $(( $(date +%s) - s ))s"
}
connected_count() { psql_q "SELECT count(*) FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL AND lease_until > now()"; }
node_counts()     { psql_q "SELECT coalesce(gateway_node,'-'), count(*) FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL AND lease_until > now() GROUP BY 1 ORDER BY 1"; }
login() { # login URL COOKIEJAR
    curl -ksf -c "$2" "$1/login" -d "username=admin&password=$SPIKE_ADMIN_PASS" -o /dev/null
}

# ---- up ----------------------------------------------------------------------
cmd_up() {
    local tag="" agents=20 upstream=vip
    while [ $# -gt 0 ]; do case "$1" in
        --tag) tag="$2"; shift 2;; --agents) agents="$2"; shift 2;;
        --upstream) upstream="$2"; shift 2;;
        *) die "up: unknown arg $1";; esac; done
    case "$upstream" in vip|pair) ;; *) die "up: --upstream must be vip (one VIP endpoint, one holder replica per gateway; slice 13.6) or pair (both replicas as two endpoints of the gateway channel, calls round-robin; #5649)";; esac
    [ -n "$tag" ] || die "up: --tag <image tag> required (images yuzu-spike-{server,gateway,agent}:<tag>)"
    for i in server gateway agent; do docker image inspect "yuzu-spike-$i:$tag" >/dev/null 2>&1 || die "missing image yuzu-spike-$i:$tag"; done
    docker image inspect yuzu-postgres:local >/dev/null 2>&1 || die "missing image yuzu-postgres:local (docker build -f deploy/docker/Dockerfile.postgres)"
    docker image inspect "$NETFAULT_IMAGE" >/dev/null 2>&1 \
        || docker build -q -t "$NETFAULT_IMAGE" -f "$REPO_ROOT/deploy/docker/ha-gateway-failover/Dockerfile.netfault" "$REPO_ROOT/deploy/docker/ha-gateway-failover" >/dev/null \
        || die "cannot build $NETFAULT_IMAGE"
    # The rig's addresses are fixed (10.77.12.0/22) so the DNS zone can be static: refuse if ANY resource of
    # this rig or of the spike rig exists, or any docker network already holds that subnet.
    for p in "$PROJECT" yuzu-ha-gw-spike; do
        if [ -n "$(docker network ls -q -f "name=$p")" ] || [ -n "$(docker ps -aq -f "name=$p")" ] || [ -n "$(docker volume ls -q -f "name=$p")" ]; then
            die "resources of the $p project already exist (a rig is up or was not removed with 'down')"
        fi
    done
    if docker network ls -q | xargs -r docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null | grep -q '10\.77\.12\.'; then
        die "another docker network already uses 10.77.12.0/22"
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
    # 0644: the servers run as a different uid in their containers; the file holds a throwaway PBKDF2
    # hash for a rig-only admin account.
    chmod 644 "$STATE/yuzu-server.cfg"
    # The gateways' sys.config = the shipped reference with ONE change: the upstream endpoint host is the
    # L4 VIP over both replicas (gw-srv.ha.test), so each gateway has one upstream connection (pool_size 1).
    if [ "$upstream" = pair ]; then
        # #5649: the stated production shape (ADR-2002 7g): the channel lists BOTH replicas, so the channel
        # picks a replica per call and a gateway's register, replay, re-announce and heartbeat verdict can each
        # land on a different one. The second endpoint is the first one's stanza with the host swapped.
        python3 -I - "$REPO_ROOT/deploy/docker/reference-gateway-sys.config" > "$STATE/gateway-sys.config" <<'PY' || die "could not build the two-endpoint gateway sys.config (the reference file changed shape)"
import sys
s = open(sys.argv[1]).read()
a = s.index('{https, "server", 50055,')
b = s.index(']}], #{}}', a) + 2
blk = s[a:b]
assert s.count('{https, "server", 50055,') == 1 and blk.count('{https,') == 1
sys.stdout.write(s[:b] + ",\n            " + blk.replace('"server"', '"server-2"', 1) + s[b:])
PY
        [ "$(grep -c '{https, "server' "$STATE/gateway-sys.config")" = 2 ] || die "the two-endpoint gateway sys.config does not list two endpoints"
    else
        sed 's|{https, "server", 50055|{https, "gw-srv.ha.test", 50055|' "$REPO_ROOT/deploy/docker/reference-gateway-sys.config" > "$STATE/gateway-sys.config"
        grep -q '"gw-srv.ha.test", 50055' "$STATE/gateway-sys.config" || die "could not point the gateway sys.config at gw-srv.ha.test (the reference file changed shape)"
    fi
    chmod 644 "$STATE/gateway-sys.config"
    local ncpu; ncpu="$(nproc)"; [ "$ncpu" -ge 4 ] || die "need at least 4 CPUs (found $ncpu)"
    local infra_cpus="0-$((ncpu / 2 - 1))" agent_cpus="$((ncpu / 2))-$((ncpu - 1))"
    cat > "$STATE/env" <<EOF
SPIKE_PROJECT=$PROJECT
SPIKE_TAG=$tag
SPIKE_MGMT_ADDR=gw-mgmt.ha.test:50063
SPIKE_COREFILE=Corefile.fixed
SPIKE_HAPROXY_CFG=haproxy-two-replica.cfg
SPIKE_GW_SYSCONFIG=$STATE/gateway-sys.config
SPIKE_INFRA_CPUS=$infra_cpus
SPIKE_AGENT_CPUS=$agent_cpus
SPIKE_SERVER_CFG=$STATE/yuzu-server.cfg
SPIKE_ADMIN_PASS=$admin_pass
YUZU_POSTGRES_PASSWORD=$(openssl rand -hex 24)
YUZU_DB_PASSWORD=$(openssl rand -hex 24)
YUZU_GW_COOKIE=$(openssl rand -hex 32)
SPIKE_ENROLL_TOKEN=pending
SPIKE_SERVER_ADDR=gw-vip.ha.test:50051
TWOREP_UPSTREAM=$upstream
EOF
    chmod 600 "$STATE/env"; load_state
    say "rig up (tag $tag, two replicas, upstream $upstream) state=$STATE"
    compose up -d postgres coredns || die "compose up postgres failed"
    # server-2 depends_on server healthy, so the first replica migrates the schema alone first
    compose up -d server server-2 ca-export "${GATEWAYS[@]}" haproxy || die "compose up infra failed"
    load_state
    wait_for "server REST" 120 curl -ksf "$URL1/login"
    wait_for "server-2 REST" 120 curl -ksf "$URL2/login"
    for n in "${GATEWAYS[@]}"; do wait_for "$n /readyz" 90 gw_http "$n" http://127.0.0.1:8081/readyz; done
    need_rest
    # The probe client verifies the servers' chain against the rig's own install CA. The curl logins below
    # go to loopback-published ports of a throwaway rig and keep -k, as the 13.0 spike runner does.
    docker cp "$(cname server):/etc/yuzu/certs/default-ca.pem" "$STATE/ca.pem" || die "cannot export the rig CA"
    setenv TWOREP_CA "$STATE/ca.pem"; load_state
    login "$URL1" "$STATE/cookies1" || die "admin login failed on replica 1"
    login "$URL2" "$STATE/cookies2" || die "admin login failed on replica 2"
    local html tok
    html="$(curl -ksf -b "$STATE/cookies1" -X POST "$URL1/api/settings/enrollment-tokens" \
        -H "Origin: $URL1" -d "label=probe&max_uses=100000&ttl_hours=72")" || die "token request failed"
    tok="$(printf '%s' "$html" | grep -oE '[a-f0-9]{64}' | head -1)"; [ -n "$tok" ] || die "no token in response"
    setenv SPIKE_ENROLL_TOKEN "$tok"; load_state
    ramp "$agents"
    say "up complete"; cmd_status
}

ramp() { # ramp N : bring the agent count up in batches of 50
    case "${1:-}" in ''|*[!0-9]*|0|0[0-9]*) die "ramp: the agent count must be a positive integer without a leading zero (got '${1:-}')";; esac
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
    done
    setenv SPIKE_AGENTS "$k"
}

# HAProxy's view of the upstream VIP: current sessions per replica (srv1 = server, srv2 = server-2)
upstream_sessions() {
    docker run --rm --net "container:$(cname haproxy)" "$NETFAULT_IMAGE" -c \
        "wget -qO- 'http://127.0.0.1:8404/stats;csv'" 2>/dev/null \
        | awk -F, '$1=="srv_upstream" && ($2=="srv1"||$2=="srv2"){print $2"="$5"(status "$18")"}' | tr '\n' ' '
}

cmd_status() {
    load_state
    say "containers"; compose ps --format '{{.Name}} {{.State}}' | sed 's/^/      /'
    say "agents per gateway_node"; node_counts | sed 's/^/      /'
    for n in "${GATEWAYS[@]}"; do
        printf '      %s /readyz=%s agents_current=%s\n' "$n" \
            "$(docker exec "$(cname "$n")" wget -qO- -T 2 -S http://127.0.0.1:8081/readyz 2>&1 | grep -oE 'HTTP/[0-9.]+ [0-9]{3}' | head -1 | cut -d' ' -f2)" \
            "$(gw_http "$n" http://127.0.0.1:9568/metrics | awk '/^yuzu_gw_agents_current/{print $2; exit}')"
    done
    say "upstream VIP sessions per replica: $(upstream_sessions)"
}

cmd_restore() {
    load_state
    flush_faults || return 1
    chaos_server_faults_undo || return 1
    for n in "${GATEWAYS[@]}"; do wait_for "$n /readyz" 90 gw_http "$n" http://127.0.0.1:8081/readyz; done
    ok "faults undone"; cmd_status
}

cmd_down() {
    load_state
    # `down -v` destroys the containers and their logs: keep them in the state dir first
    mkdir -p "$STATE/down-logs"
    for c in $(compose ps -a --format '{{.Name}}' 2>/dev/null | grep -v -- '-agent-'); do docker logs "$c" > "$STATE/down-logs/$c.log" 2>&1; done
    if compose down -v --remove-orphans; then
        rm -f "$STATE_ROOT/current"; ok "rig removed (state kept in $STATE)"
    else
        fail "compose down failed: the rig may still be running (state kept, 'current' link kept)"
    fi
}

# ---- holders -----------------------------------------------------------------
# holders RUN : which replica holds each agent's session. Two independent methods, both recorded:
#  (1) each replica's own agent listing (GET /api/agents; the manual says it is local-only, and this
#      records whether that holds on THIS rig: if both replicas list every agent, method 1 is void);
#  (2) which replica's own log holds the agent's CURRENT session id (the route directory's session_id) in a
#      `ProxyRegister succeeded` line. The agent id alone is NOT enough: an agent's first enrolment can register
#      it through two gateways within milliseconds (the per-agent certificate is issued, the agent reconnects),
#      leaving a stale session on the replica of the first gateway; settle_fleet restarts the agents so a run
#      starts from one clean registration each. Method 2 is the attribution; method 1 is a cross-check.
# Written to RUN/holders.csv: agent_id,gateway_node,hostname,listed_on_1,listed_on_2,logged_on_1,logged_on_2
holders() {
    local run="$1"
    python3 -I "$CLIENT" holders --run "$run" --url1 "$URL1" --url2 "$URL2" \
        --cookies1 "$STATE/cookies1" --cookies2 "$STATE/cookies2" \
        --routes <(psql_q "SELECT agent_id, coalesce(gateway_node,''), session_id FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL") \
        --log1 <(docker logs "$(cname server)" 2>&1) --log2 <(docker logs "$(cname server-2)" 2>&1)
}

# ---- sampling ----------------------------------------------------------------
sampler_start() { # routes.jsonl (every column of agent_routes + DB now()), gw.csv, upstream.csv at 1 Hz
    local run="$1"
    ( exec 9>&-
      while :; do
        t=$(ms)
        psql_q "SELECT $t, now(), row_to_json(r) FROM gateway_route_store.agent_routes r ORDER BY agent_id" >> "$run/routes.csv"
        for n in "${GATEWAYS[@]}"; do
            rc="$(timeout 3 docker exec "$(cname "$n")" wget -qO- -T 2 -S http://127.0.0.1:8081/readyz 2>&1 | grep -oE 'HTTP/[0-9.]+ [0-9]{3}' | head -1 | cut -d' ' -f2)"
            ac="$(gw_http "$n" http://127.0.0.1:9568/metrics | awk '/^yuzu_gw_agents_current/{print $2; exit}')"
            echo "$t,$n,${rc:-down},${ac:-na}" >> "$run/gw.csv"
        done
        echo "$t,$(upstream_sessions)" >> "$run/upstream.csv"
        sleep 1
      done ) & echo $! > "$run/sampler.pid"
}
sampler_stop() {
    [ -f "$1/sampler.pid" ] || return 0
    kill "$(cat "$1/sampler.pid")" 2>/dev/null; rm -f "$1/sampler.pid"; wait 2>/dev/null; return 0
}

agent_map() { # container,agent id,session per agent (session via the route table, joined on the agent log session_fp)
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

# settle_fleet : undo faults and restart the agents so every scenario starts from the same shape
settle_fleet() {
    local n; n="$(compose ps -q agent | wc -l)"
    say "settling: undo faults, restart $n agents"
    flush_faults || die "settle: could not remove the injected faults; refusing to measure on a faulted rig"
    for g in "${GATEWAYS[@]}"; do wait_for "$g /readyz" 90 gw_http "$g" http://127.0.0.1:8081/readyz; done
    sleep 12
    local ids; ids=($(compose ps -q agent)); local i=0
    while [ "$i" -lt "${#ids[@]}" ]; do
        docker restart -t 5 "${ids[@]:$i:50}" >/dev/null 2>&1; i=$((i + 50)); sleep 3
    done
    local s; s=$(date +%s)
    until [ "$(connected_count)" = "$n" ]; do
        [ $(( $(date +%s) - s )) -ge 300 ] && { fail "settle: only $(connected_count)/$n registered after 300s"; return 1; }
        sleep 2
    done
    sleep 20
    local w=0
    while [ "$w" -lt 300 ] && awk '{exit !($1 > 12)}' /proc/loadavg; do sleep 5; w=$((w + 5)); done
    note "settled: $(node_counts | tr '\n' ' ') (load $(cut -d' ' -f1-3 /proc/loadavg), waited ${w}s for it)"
}

RUN_ACTIVE=""
RUN_FINISHED=0
FAULT_INJECTED=0   # set only by the process that injected a fault; the EXIT trap never flushes a fault it did not inject
scenario_cleanup() {
    [ -n "$RUN_ACTIVE" ] && sampler_stop "$RUN_ACTIVE"
    # an interrupted run is marked, so that no later export summarises it as if it had completed
    [ -n "$RUN_ACTIVE" ] && [ "$RUN_FINISHED" -ne 1 ] && [ ! -e "$RUN_ACTIVE/INVALID" ] && echo "interrupted before the run completed" > "$RUN_ACTIVE/INVALID"
    docker rm -f "spike-2r-cap-$$" >/dev/null 2>&1
    # never leave a fault THIS process injected behind (a process that never injected one touches nothing)
    [ "$FAULT_INJECTED" -eq 1 ] && [ -n "${STATE:-}" ] && flush_faults >/dev/null 2>&1
    [ "$FAULT_INJECTED" -eq 1 ] && [ -n "${STATE:-}" ] && chaos_server_faults_undo >/dev/null 2>&1
    return 0
}

# probe RUN LABEL : send one probe round through both replicas to the sample and score it
probe() {
    python3 -I "$CLIENT" probe --run "$1" --label "$2" --t0 "$(cat "$1/fault_ms" 2>/dev/null || echo 0)" \
        --url1 "$URL1" --url2 "$URL2" --cookies1 "$STATE/cookies1" --cookies2 "$STATE/cookies2" \
        --agents "$1/sample.txt" --deadline "${PROBE_DEADLINE:-30}" || fail "probe $2 failed to run"
}

cmd_scenario() {
    local id="${1:-}" window=480 sample=10 recovery=600 victim_c=""; shift || true
    while [ $# -gt 0 ]; do case "$1" in
        --window) window="$2"; shift 2;; --sample) sample="$2"; shift 2;;
        --recovery) recovery="$2"; shift 2;; --victim) victim_c="$2"; shift 2;;
        *) die "scenario: unknown arg $1";; esac; done
    case "$id" in NOFAULT|F3-2r) ;; *) die "usage: scenario NOFAULT|F3-2r [--victim gateway-N] [--sample K] [--window S] [--recovery S]";; esac
    for v in "$window" "$sample" "$recovery"; do
        case "$v" in ''|*[!0-9]*|0[0-9]*) die "scenario: --window, --sample and --recovery must be plain non-negative integers without a leading zero (got '$v')";; esac
    done
    [ "$window" -ge 60 ] && [ "$sample" -ge 1 ] || die "scenario: --window must be at least 60 and --sample at least 1"
    if [ -n "$victim_c" ]; then
        case " ${GATEWAYS[*]} " in *" $victim_c "*) ;; *) die "scenario: --victim must be one of: ${GATEWAYS[*]}";; esac
    fi
    trap 'scenario_cleanup' EXIT
    trap 'scenario_cleanup; exit 130' INT TERM
    load_state; need_rest
    login "$URL1" "$STATE/cookies1" && login "$URL2" "$STATE/cookies2" || die "login failed"
    settle_fleet || die "settle failed: the fleet is not fully registered, so the run would not start from the shape it states; refusing to measure"
    login "$URL1" "$STATE/cookies1" && login "$URL2" "$STATE/cookies2" || die "login failed after settle"

    local run="$STATE/run-$id-$(date +%H%M%S)"; mkdir -p "$run"; RUN_ACTIVE="$run"
    local total; total="$(compose ps -q agent | wc -l)"
    say "scenario $id agents=$total window=${window}s sample=$sample -> $run"
    agent_map "$run" || die "agent_map failed; refusing to measure on a partial agent map"

    # victim = the requested gateway, else the one holding the most agents
    local vc="$victim_c" victim_node=""
    if [ -z "$vc" ]; then
        local top; top="$(node_counts | sort -t, -k2 -nr | head -1 | cut -d, -f1)"
        for n in "${GATEWAYS[@]}"; do
            docker exec "$(cname "$n")" sh -c 'ip -4 -o addr show scope global' 2>/dev/null | grep -q "${top#*@}\b" && vc="$n"
        done
    fi
    [ -n "$vc" ] || { fail "cannot determine the victim gateway"; return 1; }
    local vip; vip="$(docker inspect -f '{{(index .NetworkSettings.Networks "'"$PROJECT"'_spike").IPAddress}}' "$(cname "$vc")")"
    victim_node="yuzu_gw@$vip"
    note "victim: $vc ($victim_node); per node: $(node_counts | tr '\n' ' ')"
    note "upstream VIP sessions per replica: $(upstream_sessions)"

    holders "$run" || fail "holder attribution failed"
    # the sample: agents attached to the victim (agent_id and hostname, one per line)
    python3 -I "$CLIENT" sample --run "$run" --victim-node "$victim_node" --k "$sample" --stale 2
    [ -s "$run/sample.txt" ] || { fail "no agents are attached to $victim_node"; return 1; }
    echo "id=$id victim=$vc victim_node=$victim_node total=$total window=$window sample=$(wc -l < "$run/sample.txt") tag=$SPIKE_TAG script_sha=$(git -C "$REPO_ROOT" hash-object "${BASH_SOURCE[0]}" 2>/dev/null | cut -c1-12) client_sha=$(git -C "$REPO_ROOT" hash-object "$CLIENT" 2>/dev/null | cut -c1-12) overlay_sha=$(git -C "$REPO_ROOT" hash-object "$COMPOSE_OVERLAY" 2>/dev/null | cut -c1-12) load=$(cut -d' ' -f1-3 /proc/loadavg) upstream=$(upstream_sessions)" > "$run/meta.txt"

    sampler_start "$run"
    # capture IN the victim gateway's namespace on the upstream VIP port: an agent sees nothing of this fault
    docker run -d --net "container:$(cname "$vc")" --cap-add NET_ADMIN --name "spike-2r-cap-$$" "$NETFAULT_IMAGE" \
        -c "timeout $((window + recovery + 60)) tcpdump -nn -tt -i any -w /tmp/cap.pcap 'tcp and port 50055' >/dev/null 2>&1; tcpdump -nn -tt -r /tmp/cap.pcap 'tcp[tcpflags] & (tcp-rst|tcp-fin) != 0' 2>/dev/null; echo ---COUNTS---; tcpdump -nn -tt -r /tmp/cap.pcap 2>/dev/null | awk '{t=int(\$1/10)*10; if (\$3 == \"Out\") o[t]++; else i[t]++} END {for (k in o) print \"out10s\",k,o[k]; for (k in i) print \"in10s\",k,i[k]}'" >/dev/null 2>&1
    note "control probe in 20 s"; sleep 20
    echo "$(ms)" > "$run/control_ms"
    PROBE_DEADLINE=30 probe "$run" control

    local t0; t0=$(ms); echo "$t0" > "$run/fault_ms"; date -u -d "@$((t0 / 1000))" +%FT%T > "$run/fault_iso"
    local frc=0
    case "$id" in
        NOFAULT) note "no fault injected";;
        F3-2r)   FAULT_INJECTED=1; netfault "$(cname "$vc")" "iptables -I OUTPUT -p tcp -d $HAPROXY_IP --dport 50055 -j DROP" || frc=$?;;
    esac
    if [ "$frc" -ne 0 ]; then
        fail "fault $id was NOT injected (exit $frc): this run is INVALID and must not be used"; echo "fault $id exited $frc" > "$run/INVALID"
    else
        note "fault $id injected at $(cat "$run/fault_iso")Z"
    fi
    for at in 60 120 300 420; do
        [ "$at" -lt "$window" ] || continue
        local rel=$(( ($(ms) - t0) / 1000 )); [ "$rel" -lt "$at" ] && sleep $(( at - rel ))
        probe "$run" "+${at}s"
    done
    local rel=$(( ($(ms) - t0) / 1000 )); [ "$rel" -lt "$window" ] && sleep $(( window - rel ))

    if [ "$id" = F3-2r ] && [ "$recovery" -gt 0 ]; then
        say "undoing the fault; recovery probes about every 5 s for up to ${recovery}s"
        local u0; u0=$(ms); echo "$u0" > "$run/undo_ms"
        if ! flush_faults; then echo "undo failed" > "$run/INVALID"; fail "fault rules could not be removed"; else
            while [ $(( ($(ms) - u0) / 1000 )) -lt "$recovery" ]; do
                PROBE_DEADLINE=10 probe "$run" "recovery+$(( ($(ms) - u0) / 1000 ))s"
                python3 -I "$CLIENT" recovered --run "$run" >/dev/null 2>&1 && { note "all sampled agents dispatchable through both replicas"; break; }
                sleep 5
            done
        fi
    fi
    sampler_stop "$run"
    # a server-synthesised terminal can arrive up to the 300 s SendCommand deadline after the send: re-read every send now
    python3 -I "$CLIENT" resolve --run "$run" --url1 "$URL1" --url2 "$URL2" --cookies1 "$STATE/cookies1" --cookies2 "$STATE/cookies2" \
        || fail "resolve failed: late terminals were not re-read"
    docker wait "spike-2r-cap-$$" >/dev/null 2>&1; docker logs "spike-2r-cap-$$" > "$run/cap-victim-50055.txt" 2>&1; docker rm "spike-2r-cap-$$" >/dev/null 2>&1
    local since; since="$(date -u -d "@$((t0 / 1000 - 60))" +%FT%TZ)"
    for c in $(compose ps -q agent); do
        docker logs --timestamps --since "$since" "$c" > "$run/agentlog-$(docker inspect -f '{{.Name}}' "$c" | tr -d /).txt" 2>&1
    done
    for n in "${GATEWAYS[@]}"; do docker logs --since "$since" "$(cname "$n")" > "$run/gwlog-$n.txt" 2>&1; done
    docker logs --since "$since" "$(cname server)"   > "$run/serverlog-1.txt" 2>&1
    docker logs --since "$since" "$(cname server-2)" > "$run/serverlog-2.txt" 2>&1
    # the registration lines of every sampled agent on BOTH replicas, from the full container logs (these are
    # destroyed by `down -v`, and the first-enrolment pair behind the stale cohort is in no windowed log)
    while IFS=, read -r aid _; do
        for r in server server-2; do
            docker logs "$(cname "$r")" 2>&1 | grep -F "$aid" | sed "s/^/$r: /"
        done
    done < "$run/sample.txt" > "$run/registrations.txt"
    [ -s "$run/registrations.txt" ] || fail "registrations.txt is empty: the sampled agents' registration lines were not captured"
    python3 -I "$CLIENT" analyse --run "$run" || fail "analyse failed"
    if [ "$FAILS" -eq 0 ]; then
        sha256sum "$run/probes.jsonl" | cut -d' ' -f1 > "$run/COMPLETE"; RUN_FINISHED=1   # the marker seals probes.jsonl
    else
        echo "the run finished with $FAILS failure(s); see the log" > "$run/INVALID"; RUN_FINISHED=1
    fi
}

# ---- converge: #5649 (ADR-2002 7g), the registration reconcile on two replicas ----------------------------
# One run = churn the fleet through BOTH replicas (restart the agents, then each gateway in turn, so every
# registration, replay, re-announce and heartbeat verdict goes through the two-endpoint channel), wait the
# settle time, then over the window require on EVERY replica:
#   increase(yuzu_server_gateway_route_desync_total{op="renew_leases",outcome="unknown_session"}) == 0
#   increase(yuzu_server_gateway_route_desync_total{op="batch_heartbeat",outcome="replay_no_delivery_path"}) == 0
# (the ADR's gate signature; the second counter is the one a session held with no delivery path shows up in),
# and that a read-only probe command is delivered to every sampled agent through BOTH replicas. It needs a rig
# made with `up --upstream pair`: on the one-VIP rig each gateway has one holder replica, which is the case #5649
# is NOT about. A pass is evidence for this rig and this run count only; the gate stays unlifted.
metric_val() { # metric_val URL COOKIES OP OUTCOME -> the summed counter, "absent" (scraped, no such series) or "unreadable" (scrape failed)
    local body
    body="$(curl -ksf --max-time 10 -b "$2" "$1/metrics")" || { echo unreadable; return 0; }
    printf '%s\n' "$body" | awk -v op="$3" -v oc="$4" '
        index($0, "yuzu_server_gateway_route_desync_total{") == 1 && index($0, "op=\"" op "\"") && index($0, "outcome=\"" oc "\"") { s += $NF; f = 1 }
        END { if (f) print s + 0; else print "absent" }'
}
converge_scrape() { # converge_scrape FILE : one line "replica metric value" per replica and gate counter
    local f="$1" r
    : > "$f"
    for r in 1 2; do
        local u c rn; case "$r" in 1) u="$URL1"; rn=server;; *) u="$URL2"; rn=server-2;; esac; c="$STATE/cookies$r"
        echo "$r unknown_session $(metric_val "$u" "$c" renew_leases unknown_session)"                 >> "$f"
        echo "$r replay_no_delivery_path $(metric_val "$u" "$c" batch_heartbeat replay_no_delivery_path)" >> "$f"
        echo "$r replay_noop $(metric_val "$u" "$c" proxy_register replay_noop)"                          >> "$f"
        echo "$r started $(docker inspect -f '{{.State.StartedAt}}' "$(cname "$rn")" 2>/dev/null || echo unreadable)" >> "$f"
    done
}
converge_churn() { # restart every agent, then each gateway in turn, and wait for the fleet to be registered again
    local total="$1" g s
    settle_fleet || return 1
    for g in "${GATEWAYS[@]}"; do
        say "churn: restarting $g (its sessions replay through the two-endpoint channel)"
        docker restart -t 5 "$(cname "$g")" >/dev/null 2>&1 || { fail "could not restart $g"; return 1; }
        wait_for "$g /readyz" 90 gw_http "$g" http://127.0.0.1:8081/readyz || { fail "churn: $g did not become ready after its restart"; return 1; }
        s=$(date +%s)
        until [ "$(connected_count)" = "$total" ]; do
            [ $(( $(date +%s) - s )) -ge 300 ] && { fail "churn: only $(connected_count)/$total registered 300s after restarting $g"; return 1; }
            sleep 2
        done
    done
}

# The run count (5) and the settle (1200 s) are SET HERE, as ADR-2002 §7g leaves them to the scenario. The settle
# was measured on ONE 20-agent pair rig: over 9 runs the last rise of replay_no_delivery_path came 228-859 s after
# the fleet re-registered (6 runs watched for 900 s, 3 for 1800 s; nothing rose after 538 s in those three; 859 s
# came from a run capped at 900 s, so it is a lower bound), and
# 5 of 5 runs passed at settle 1200 / window 600. That is an empirical lab default for 20 agents on one host: not
# an SLO, not a production convergence bound, and settle time plausibly grows with fleet size, so re-check it on a larger fleet. Both
# replicas stay up throughout: a replica restart or rejoin is NOT exercised (a replica restart INSIDE a window
# invalidates the run: the container start stamp is compared).
relogin() { login "$URL1" "$STATE/cookies1" && login "$URL2" "$STATE/cookies2"; }
cmd_converge() {
    local runs=5 settle=1200 window=600 sample=20
    while [ $# -gt 0 ]; do case "$1" in
        --runs) runs="$2"; shift 2;; --settle) settle="$2"; shift 2;;
        --window) window="$2"; shift 2;; --sample) sample="$2"; shift 2;;
        *) die "converge: unknown arg $1";; esac; done
    for v in "$runs" "$settle" "$window" "$sample"; do
        case "$v" in ''|*[!0-9]*|0|0[0-9]*) die "converge: --runs, --settle, --window and --sample must be positive integers without a leading zero (got '$v')";; esac
    done
    [ "$window" -ge 60 ] || die "converge: --window must be at least 60 (a shorter window proves nothing)"
    trap 'scenario_cleanup' EXIT
    trap 'scenario_cleanup; exit 130' INT TERM
    load_state; need_rest
    [ "${TWOREP_UPSTREAM:-vip}" = pair ] || die "converge needs a rig made with 'up --upstream pair' (this one is '${TWOREP_UPSTREAM:-vip}': each gateway has one holder replica, which is not the case #5649 is about)"
    login "$URL1" "$STATE/cookies1" && login "$URL2" "$STATE/cookies2" || die "login failed"
    local total; total="$(compose ps -q agent | wc -l)"
    [ "$total" = "${SPIKE_AGENTS:-$total}" ] || die "converge: $total agent container(s) are running but the rig was made with ${SPIKE_AGENTS} (an agent has died; refusing to measure a smaller fleet than stated)"
    local need="$sample"; [ "$need" -le "$total" ] || need="$total"
    local out; out="$STATE/converge-$(date +%H%M%S)"; mkdir -p "$out"
    echo "interrupted or unfinished: no summary was written" > "$out/INVALID"   # removed only when the whole command finishes
    echo "runs=$runs settle=$settle window=$window sample=$sample agents=$total tag=$SPIKE_TAG script_sha=$(git -C "$REPO_ROOT" hash-object "${BASH_SOURCE[0]}" 2>/dev/null | cut -c1-12) client_sha=$(git -C "$REPO_ROOT" hash-object "$CLIENT" 2>/dev/null | cut -c1-12) load=$(cut -d' ' -f1-3 /proc/loadavg)" > "$out/meta.txt"
    # what was measured: the commit of the harness, whether the tree was dirty, and the IMAGE IDs behind the free-text tag
    echo "head=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null) dirty_paths=$(git -C "$REPO_ROOT" status --porcelain -- scripts/ha deploy/docker 2>/dev/null | wc -l) image_ids=$(for i in server gateway agent; do docker image inspect --format '{{.Id}}' "yuzu-spike-$i:$SPIKE_TAG" 2>/dev/null | cut -c1-19; done | tr '\n' ',')" >> "$out/meta.txt"
    say "converge: $runs runs, settle ${settle}s, window ${window}s, $total agents -> $out"
    local r passed=0 consecutive=0 best=0
    for r in $(seq 1 "$runs"); do
        local run="$out/run-$r"; mkdir -p "$run"; RUN_ACTIVE="$run"
        local before=$FAILS ok_run=1
        say "run $r/$runs"
        converge_churn "$total" || ok_run=0
        login "$URL1" "$STATE/cookies1" && login "$URL2" "$STATE/cookies2" || { fail "login failed after churn"; ok_run=0; }
        if [ "$ok_run" = 1 ]; then
            note "settling ${settle}s"; sleep "$settle"
            relogin || { fail "run $r: login failed after the settle (session expired?)"; ok_run=0; }
            converge_scrape "$run/metrics-before.txt"
            psql_q "SELECT agent_id || ',clean,' FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL AND lease_until > now() ORDER BY agent_id LIMIT $sample" > "$run/sample.txt"
            [ "$(wc -l < "$run/sample.txt")" -ge "$need" ] || { fail "run $r: only $(wc -l < "$run/sample.txt") of $need agents to sample are registered"; ok_run=0; }
        fi
        if [ "$ok_run" = 1 ]; then
            echo 0 > "$run/fault_ms"
            note "window ${window}s: delivery probes through both replicas at the start, middle and end"
            PROBE_DEADLINE=30 probe "$run" start
            sleep $(( window / 2 )); PROBE_DEADLINE=30 probe "$run" middle
            sleep $(( window - window / 2 )); PROBE_DEADLINE=30 probe "$run" end
            relogin || { fail "run $r: login failed before the closing scrape"; ok_run=0; }
            converge_scrape "$run/metrics-after.txt"
            python3 -I "$CLIENT" resolve --run "$run" --url1 "$URL1" --url2 "$URL2" --cookies1 "$STATE/cookies1" --cookies2 "$STATE/cookies2" \
                || { fail "run $r: resolve failed"; ok_run=0; }
            local rep metric b a
            while read -r rep metric b; do
                a="$(awk -v r="$rep" -v m="$metric" '$1 == r && $2 == m {print $3}' "$run/metrics-after.txt")"
                if [ "$metric" = started ]; then
                    if [ "$a" != "$b" ] || [ "$b" = unreadable ]; then fail "run $r: replica $rep restarted (or its start time was unreadable) during the run (started $b, then $a): its counters reset, so the run proves nothing"; ok_run=0; fi
                    continue
                fi
                if [ "$b" = absent ] || [ "$a" = absent ] || [ "$b" = unreadable ] || [ "$a" = unreadable ]; then
                    case "$metric" in replay_noop) ;; *) fail "run $r: replica $rep $metric could not be read (before=$b after=$a: 'absent' = an image without the #5649 counters, 'unreadable' = the scrape failed)"; ok_run=0;; esac
                    continue
                fi
                case "$metric" in
                    replay_noop) note "replica $rep replay_noop: +$(( a - b )) (informational: replays that took the no-op path)";;
                    *) if [ "$(( a - b ))" -ne 0 ]; then fail "run $r: replica $rep $metric rose by $(( a - b )) over the ${window}s window (must be 0)"; ok_run=0
                       else note "replica $rep $metric: +0"; fi;;
                esac
            done < "$run/metrics-before.txt"
            python3 -I "$CLIENT" recovered --run "$run" >/dev/null 2>&1 \
                && note "every sampled agent was dispatchable through both replicas at the end" \
                || { fail "run $r: a sampled agent was NOT dispatchable through both replicas at the end of the window"; ok_run=0; }
            # no live route may be missing its gateway node
            local noplace; noplace="$(psql_q "SELECT count(*) FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL AND lease_until > now() AND coalesce(gateway_node,'') = ''")"
            [ "${noplace:-x}" = 0 ] || { fail "run $r: ${noplace:-?} live route(s) have no gateway_node"; ok_run=0; }
        fi
        [ "$FAILS" -eq "$before" ] || ok_run=0
        if [ "$ok_run" = 1 ]; then
            passed=$((passed + 1)); consecutive=$((consecutive + 1)); [ "$consecutive" -gt "$best" ] && best="$consecutive"
            echo PASS > "$run/RESULT"; ok "run $r passed"
        else
            consecutive=0; echo FAIL > "$run/RESULT"
            local lc; for lc in server server-2 gateway-1 gateway-2 gateway-3; do docker logs --tail 3000 "$(cname "$lc")" > "$run/log-$lc.txt" 2>&1 || true; done
        fi
        RUN_ACTIVE=""
    done
    { cat "$out/meta.txt"; echo "runs=$runs passed=$passed longest_consecutive=$best"
      echo "lab rig, $total agents, one host: this does not lift the #5649 / ADR-2002 §7g gate; the run count and settle are this script's own defaults"; } | tee "$out/summary.txt"
    echo "meta: $out/meta.txt"
    rm -f "$out/INVALID"
    # COMPLETE seals a manifest of every result file (RESULT, meta, metrics, probes, summary), not just the summary line.
    # SHA-256 with no signature is evidence against an accidental edit, not against an adversary: this is a lab artefact.
    if [ "$passed" -eq "$runs" ]; then
        (cd "$out" && find . -type f ! -name COMPLETE ! -name INVALID ! -name manifest.sha256 ! -name 'log-*' | LC_ALL=C sort | xargs sha256sum) > "$out/manifest.sha256"
        sha256sum "$out/manifest.sha256" | cut -d' ' -f1 > "$out/COMPLETE"; RUN_FINISHED=1
    else echo "$((runs - passed)) of $runs runs failed" > "$out/INVALID"; fi
}

# settletime: how long after the churn do the two gate counters stop moving? Per run: churn (as converge), then
# scrape both replicas' gate counters every STEP seconds for up to MAX seconds and record, per counter, the seconds
# after the fleet was registered again at which it last rose (0 = it never rose). One CSV line per run.
# still_rising=1 means the last rise came within two steps of the end of the observation: the cap, not the counter,
# ended it, so that figure is only a LOWER bound. COMPLETE seals times.csv as the run finished cleanly; it does not
# say every row is a bound, so read the still_rising column.
cmd_settletime() {
    local runs=6 max=1800 step=10
    while [ $# -gt 0 ]; do case "$1" in
        --runs) runs="$2"; shift 2;; --max) max="$2"; shift 2;; --step) step="$2"; shift 2;;
        *) die "settletime: unknown arg $1";; esac; done
    for v in "$runs" "$max" "$step"; do
        case "$v" in ''|*[!0-9]*|0|0[0-9]*) die "settletime: --runs, --max and --step must be positive integers without a leading zero (got '$v')";; esac
    done
    [ "$max" -ge $(( step * 3 )) ] || die "settletime: --max must be at least three steps"
    trap 'scenario_cleanup' EXIT
    trap 'scenario_cleanup; exit 130' INT TERM
    load_state; need_rest
    [ "${TWOREP_UPSTREAM:-vip}" = pair ] || die "settletime needs a rig made with 'up --upstream pair'"
    local total; total="$(compose ps -q agent | wc -l)"
    [ "$total" = "${SPIKE_AGENTS:-$total}" ] || die "settletime: $total agent container(s) are running but the rig was made with ${SPIKE_AGENTS} (an agent has died)"
    local out; out="$STATE/settletime-$(date +%H%M%S)"; mkdir -p "$out"
    echo "interrupted or unfinished" > "$out/INVALID"
    echo "run,unknown_session_last_rise_s,replay_no_delivery_path_last_rise_s,unknown_session_total,replay_no_delivery_path_total,still_rising" > "$out/times.csv"
    local r bad=0
    for r in $(seq 1 "$runs"); do
        say "settletime run $r/$runs"
        local before=$FAILS
        converge_churn "$total" || { fail "run $r: churn failed"; echo "$r,INVALID,INVALID,,," | tee -a "$out/times.csv"; bad=1; continue; }
        relogin || { fail "run $r: login failed"; echo "$r,INVALID,INVALID,,," | tee -a "$out/times.csv"; bad=1; continue; }
        local t0 el prev_u prev_n u n lu=0 ln=0 u0 n0 ok_run=1
        t0=$(date +%s)
        converge_scrape "$out/s.txt"
        # every gate counter must be a number on both replicas: an unreadable or absent one must never be summed as 0
        if grep -E ' (unknown_session|replay_no_delivery_path) ' "$out/s.txt" | awk '$3 !~ /^[0-9]+$/ {bad=1} END{exit !bad}'; then
            fail "run $r: a gate counter could not be read at the start"; ok_run=0
        fi
        if grep -q ' started unreadable$' "$out/s.txt"; then fail "run $r: a replica's start time could not be read, so a restart could not be detected"; ok_run=0; fi
        prev_u=$(awk '$2=="unknown_session"{s+=$3} END{print s+0}' "$out/s.txt"); prev_n=$(awk '$2=="replay_no_delivery_path"{s+=$3} END{print s+0}' "$out/s.txt")
        u0=$prev_u; n0=$prev_n; cp "$out/s.txt" "$out/s0.txt"
        local lastlogin=$t0
        while [ "$ok_run" = 1 ]; do
            el=$(( $(date +%s) - t0 )); [ "$el" -ge "$max" ] && break
            sleep "$step"
            if [ $(( $(date +%s) - lastlogin )) -ge 300 ]; then   # a 1800 s observation must not depend on one cookie's lifetime
                relogin || { fail "run $r: login failed during the observation"; ok_run=0; break; }
                lastlogin=$(date +%s)
            fi
            converge_scrape "$out/s.txt"; el=$(( $(date +%s) - t0 ))
            if grep -E ' (unknown_session|replay_no_delivery_path) ' "$out/s.txt" | awk '$3 !~ /^[0-9]+$/ {bad=1} END{exit !bad}'; then
                fail "run $r: a gate counter could not be read at +${el}s; the sample is discarded and the run is invalid"; ok_run=0; break
            fi
            if [ "$(awk '$2=="started"{print $1":"$3}' "$out/s.txt" | sort | tr '\n' ' ')" != "$(awk '$2=="started"{print $1":"$3}' "$out/s0.txt" 2>/dev/null | sort | tr '\n' ' ')" ] && [ -f "$out/s0.txt" ]; then
                fail "run $r: a replica restarted during the measurement at +${el}s; its counters reset"; ok_run=0; break
            fi
            u=$(awk '$2=="unknown_session"{s+=$3} END{print s+0}' "$out/s.txt"); n=$(awk '$2=="replay_no_delivery_path"{s+=$3} END{print s+0}' "$out/s.txt")
            [ "$u" -ge "$prev_u" ] && [ "$n" -ge "$prev_n" ] || { fail "run $r: a gate counter went DOWN at +${el}s (a replica restarted)"; ok_run=0; break; }
            [ "$u" -gt "$prev_u" ] && lu=$el; [ "$n" -gt "$prev_n" ] && ln=$el
            prev_u=$u; prev_n=$n
        done
        [ "$FAILS" -eq "$before" ] || ok_run=0
        if [ "$ok_run" = 1 ]; then
            # still rising: the last rise came within two steps of the end of the observation, so the cap, not the
            # counter, ended the measurement and the figure is only a lower bound
            local sr=0; [ "$lu" -gt $(( el - 2 * step )) ] && [ "$lu" -gt 0 ] && sr=1; [ "$ln" -gt $(( el - 2 * step )) ] && [ "$ln" -gt 0 ] && sr=1
            echo "$r,$lu,$ln,$((prev_u - u0)),$((prev_n - n0)),$sr" | tee -a "$out/times.csv"
        else
            echo "$r,INVALID,INVALID,,," | tee -a "$out/times.csv"; bad=1
        fi
    done
    rm -f "$out/INVALID"
    if [ "$bad" = 0 ] && [ "$FAILS" -eq 0 ]; then sha256sum "$out/times.csv" | cut -d' ' -f1 > "$out/COMPLETE"; RUN_FINISHED=1
    else echo "one or more runs were invalid; see the log" > "$out/INVALID"; fi
}


# ---- breaker: #5648, the per-endpoint upstream circuit breaker with one replica HUNG ----------------------
# One run = settle the fleet; scrape every gateway; `docker pause` server-2; restart the agents so the fleet
# registers and syncs through the two-endpoint channel while server-2 hangs (a heartbeat-only run proves
# nothing: heartbeat flushes do not feed the breaker); hold the hang; require, on EVERY gateway:
#   - the healthy endpoint's breaker stays closed: its yuzu_gw_upstream_endpoint_state is never 1 or 2 at a
#     poll, and increase(yuzu_gw_upstream_circuit_transitions_total{endpoint="server:50055",state="open"}) is 0
#     (read from ITS OWN series);
#   - /readyz stays ready at every poll (the gateway has one usable endpoint throughout);
# and over the whole hang, summed over the gateways:
#   - yuzu_gw_upstream_rpc_errors_total rises for an rpc_name OTHER than batch_heartbeat with a transport,
#     timeout or server-fault code (not an encode error, a stream-limit refusal or a request-fault status), so
#     the hang really cost calls;
#   - at least one gateway opened the HUNG endpoint's breaker (otherwise nothing was exercised);
# then `docker unpause`, and within the recovery time every gateway's two endpoints read closed again, every
# agent is registered again (no route loss). The two ADR-2002 §7g gate counters (unknown_session and
# replay_no_delivery_path) are REPORTED per replica, not required flat: this scenario restarts the whole fleet
# while a replica hangs, so they rise and drain over minutes, longer than the recovery window; their criterion
# is `converge`, after its settle time.
# It needs a rig made with `up --upstream pair`. The RUN COUNT is part of the result (runs=, passed=): one run is
# an anecdote. A pass is evidence for this rig, this fleet size and this run count only; it advances #5648 and
# lifts no gate. Run history: docs/ha-spikes/ws13-6-two-replica-probe.md (five attempts of three runs: 0, 0, 0, 3 and
# 3 passed; the last two under changed pass conditions).
HUNG_REPLICA=server-2
HUNG_ENDPOINT="server-2:50055"
HEALTHY_ENDPOINT="server:50055"
breaker_unpause() { docker unpause "$(cname "$HUNG_REPLICA")" >/dev/null 2>&1; return 0; }
gw_scrape() { # gw_scrape GATEWAY FILE : the gateway's own /metrics (empty file and non-zero if it cannot be read)
    gw_http "$1" http://127.0.0.1:9568/metrics > "$2" && [ -s "$2" ]
}
prom_value() { # prom_value FILE NAME LABEL_FRAGMENT... : the summed value of a series, "absent" when none matches
    local f="$1" name="$2"; shift 2
    awk -v name="$name" -v frags="$*" '
        BEGIN { n = split(frags, want, " ") }
        index($0, name "{") == 1 || index($0, name " ") == 1 {
            ok = 1
            for (i = 1; i <= n; i++) if (index($0, want[i]) == 0) ok = 0
            if (ok) { s += $NF; found = 1 }
        }
        END { if (found) print s + 0; else print "absent" }' "$f"
}
breaker_errors() { # breaker_errors FILE : failures that cost a call, any rpc_name but batch_heartbeat, by the codes that blame the server
    awk '
        index($0, "yuzu_gw_upstream_rpc_errors_total{") == 1 {
            if (index($0, "rpc_name=\"batch_heartbeat\"")) next
            if (match($0, /code="[^"]*"/)) {
                code = substr($0, RSTART + 6, RLENGTH - 7)
                if (code ~ /^(encode|too_many_streams|3|5|6|9|11)$/) next
                s += $NF
            }
        }
        END { print s + 0 }' "$1"
}
breaker_ready() { # breaker_ready GATEWAY : 0 when /readyz answers 200
    local rc
    rc="$(timeout 5 docker exec "$(cname "$1")" wget -qO- -T 3 -S http://127.0.0.1:8081/readyz 2>&1 | grep -oE 'HTTP/[0-9.]+ [0-9]{3}' | head -1 | cut -d' ' -f2)"
    [ "$rc" = 200 ]
}
cmd_breaker() {
    local runs=3 hang=90 recovery=180
    while [ $# -gt 0 ]; do case "$1" in
        --runs) runs="$2"; shift 2;; --hang) hang="$2"; shift 2;; --recovery) recovery="$2"; shift 2;;
        *) die "breaker: unknown arg $1";; esac; done
    for v in "$runs" "$hang" "$recovery"; do
        case "$v" in ''|*[!0-9]*|0|0[0-9]*) die "breaker: --runs, --hang and --recovery must be positive integers without a leading zero (got '$v')";; esac
    done
    [ "$hang" -ge 30 ] || die "breaker: --hang must be at least 30 (the breaker needs the threshold of failed calls, each one an RPC timeout)"
    trap 'breaker_unpause; scenario_cleanup' EXIT
    trap 'breaker_unpause; scenario_cleanup; exit 130' INT TERM
    load_state; need_rest
    [ "${TWOREP_UPSTREAM:-vip}" = pair ] || die "breaker needs a rig made with 'up --upstream pair' (this one is '${TWOREP_UPSTREAM:-vip}': with one VIP endpoint there is no second endpoint for the breaker to keep closed)"
    login "$URL1" "$STATE/cookies1" && login "$URL2" "$STATE/cookies2" || die "login failed"
    local total; total="$(compose ps -q agent | wc -l)"
    [ "$total" = "${SPIKE_AGENTS:-$total}" ] || die "breaker: $total agent container(s) are running but the rig was made with ${SPIKE_AGENTS} (an agent has died; refusing to measure a smaller fleet than stated)"
    local out; out="$STATE/breaker-$(date +%H%M%S)"; mkdir -p "$out"
    echo "interrupted or unfinished: no summary was written" > "$out/INVALID"
    echo "runs=$runs hang=$hang recovery=$recovery agents=$total tag=$SPIKE_TAG hung=$HUNG_ENDPOINT healthy=$HEALTHY_ENDPOINT script_sha=$(git -C "$REPO_ROOT" hash-object "${BASH_SOURCE[0]}" 2>/dev/null | cut -c1-12) load=$(cut -d' ' -f1-3 /proc/loadavg)" > "$out/meta.txt"
    echo "head=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null) dirty_paths=$(git -C "$REPO_ROOT" status --porcelain -- scripts/ha deploy/docker gateway 2>/dev/null | wc -l) image_ids=$(for i in server gateway agent; do docker image inspect --format '{{.Id}}' "yuzu-spike-$i:$SPIKE_TAG" 2>/dev/null | cut -c1-19; done | tr '\n' ',')" >> "$out/meta.txt"
    say "breaker: $runs runs, hang ${hang}s, recovery ${recovery}s, $total agents -> $out"
    local r passed=0
    for r in $(seq 1 "$runs"); do
        local run="$out/run-$r"; mkdir -p "$run"; RUN_ACTIVE="$run"
        local before=$FAILS ok_run=1 g
        say "run $r/$runs"
        settle_fleet || ok_run=0
        relogin || { fail "run $r: login failed after settling"; ok_run=0; }
        if [ "$ok_run" = 1 ]; then
            # the series must exist before the fault: an unseeded or missing one makes every later check vacuous
            for g in "${GATEWAYS[@]}"; do
                gw_scrape "$g" "$run/before-$g.prom" || { fail "run $r: cannot read $g's metrics"; ok_run=0; continue; }
                local sv; sv="$(prom_value "$run/before-$g.prom" yuzu_gw_upstream_circuit_transitions_total "endpoint=\"$HEALTHY_ENDPOINT\"" 'state="open"')"
                [ "$sv" != absent ] || { fail "run $r: $g has no yuzu_gw_upstream_circuit_transitions_total series for $HEALTHY_ENDPOINT (an image without #5648, or the rig is not a pair)"; ok_run=0; }
            done
            converge_scrape "$run/metrics-before.txt"
        fi
        if [ "$ok_run" = 1 ]; then
            say "hanging $HUNG_REPLICA (docker pause) and restarting the agents so the fleet registers through the pair"
            date +%s > "$run/hang_start"
            docker pause "$(cname "$HUNG_REPLICA")" >/dev/null 2>&1 || { fail "run $r: could not pause $HUNG_REPLICA"; ok_run=0; }
        fi
        local opened_hung=0 t0 polls=0
        if [ "$ok_run" = 1 ]; then
            local ids i=0; mapfile -t ids < <(compose ps -q agent)
            while [ "$i" -lt "${#ids[@]}" ]; do docker restart -t 5 "${ids[@]:$i:50}" >/dev/null 2>&1; i=$((i + 50)); sleep 3; done
            t0=$(date +%s)
            local waves=0
            while [ $(( $(date +%s) - t0 )) -lt "$hang" ]; do
                polls=$((polls + 1))
                # More registration waves while the replica hangs (at +30 s and +60 s): a single restart at the
                # start can register the whole fleet before a call reaches the hung endpoint, and then nothing
                # is exercised. Each wave sends every agent's registration through the pair again.
                if [ "$(( ($(date +%s) - t0) / 30 ))" -gt "$waves" ] && [ "$waves" -lt 2 ]; then
                    waves=$((waves + 1)); i=0
                    while [ "$i" -lt "${#ids[@]}" ]; do docker restart -t 5 "${ids[@]:$i:50}" >/dev/null 2>&1; i=$((i + 50)); sleep 3; done
                fi
                for g in "${GATEWAYS[@]}"; do
                    breaker_ready "$g" || { fail "run $r: $g /readyz was not ready at +$(( $(date +%s) - t0 ))s with one usable endpoint"; ok_run=0; }
                    gw_scrape "$g" "$run/poll.prom" || { fail "run $r: cannot read $g's metrics at +$(( $(date +%s) - t0 ))s"; ok_run=0; continue; }
                    local hs es
                    hs="$(prom_value "$run/poll.prom" yuzu_gw_upstream_endpoint_state "endpoint=\"$HEALTHY_ENDPOINT\"")"
                    es="$(prom_value "$run/poll.prom" yuzu_gw_upstream_endpoint_state "endpoint=\"$HUNG_ENDPOINT\"")"
                    [ "$hs" = 0 ] || { fail "run $r: $g's HEALTHY endpoint $HEALTHY_ENDPOINT breaker state was $hs (must stay 0 = closed) at +$(( $(date +%s) - t0 ))s"; ok_run=0; }
                    [ "$es" = 1 ] && opened_hung=1
                    echo "$(( $(date +%s) - t0 )) $g healthy=$hs hung=$es" >> "$run/polls.txt"
                done
                sleep 5
            done
            for g in "${GATEWAYS[@]}"; do gw_scrape "$g" "$run/during-$g.prom" || { fail "run $r: cannot read $g's metrics at the end of the hang"; ok_run=0; }; done
            local errs=0 e0 e1
            for g in "${GATEWAYS[@]}"; do
                e0="$(breaker_errors "$run/before-$g.prom")"; e1="$(breaker_errors "$run/during-$g.prom")"
                errs=$(( errs + e1 - e0 ))
                local o0 o1
                o0="$(prom_value "$run/before-$g.prom" yuzu_gw_upstream_circuit_transitions_total "endpoint=\"$HEALTHY_ENDPOINT\"" 'state="open"')"
                o1="$(prom_value "$run/during-$g.prom" yuzu_gw_upstream_circuit_transitions_total "endpoint=\"$HEALTHY_ENDPOINT\"" 'state="open"')"
                if [ "$o0" = absent ] || [ "$o1" = absent ] || [ "$(( o1 - o0 ))" -ne 0 ]; then
                    fail "run $r: $g opened the HEALTHY endpoint's breaker ($HEALTHY_ENDPOINT open transitions $o0 -> $o1)"; ok_run=0
                else note "$g: $HEALTHY_ENDPOINT open transitions +0 (its own series)"; fi
                # The state gauge is sampled every telemetry_gauge_interval_ms (10 s) and an open window can fall between two
                # samples, so the hung endpoint's own OPEN transitions counter is the deterministic evidence that it opened.
                local h0 h1
                h0="$(prom_value "$run/before-$g.prom" yuzu_gw_upstream_circuit_transitions_total "endpoint=\"$HUNG_ENDPOINT\"" 'state="open"')"
                h1="$(prom_value "$run/during-$g.prom" yuzu_gw_upstream_circuit_transitions_total "endpoint=\"$HUNG_ENDPOINT\"" 'state="open"')"
                if [ "$h0" != absent ] && [ "$h1" != absent ] && [ "$(( h1 - h0 ))" -gt 0 ]; then
                    opened_hung=1; note "$g: $HUNG_ENDPOINT open transitions +$(( h1 - h0 ))"
                fi
            done
            [ "$errs" -gt 0 ] || { fail "run $r: yuzu_gw_upstream_rpc_errors_total did not rise for any rpc_name but batch_heartbeat while $HUNG_REPLICA hung: the hang cost no registration, inventory or notification call, so nothing was exercised"; ok_run=0; }
            note "non-heartbeat upstream RPC errors during the hang, summed over the gateways: +$errs"
            [ "$opened_hung" = 1 ] || { fail "run $r: no gateway opened the hung endpoint's breaker ($HUNG_ENDPOINT: no open transition and its state was never seen as 1)"; ok_run=0; }
        fi
        # undo the hang whatever happened above, then check recovery
        breaker_unpause
        if [ "$ok_run" = 1 ]; then
            say "unpaused $HUNG_REPLICA; waiting up to ${recovery}s for the pair to close and the fleet to be registered"
            local s closed_all=0; s=$(date +%s)
            while [ $(( $(date +%s) - s )) -lt "$recovery" ]; do
                closed_all=1
                for g in "${GATEWAYS[@]}"; do
                    gw_scrape "$g" "$run/poll.prom" || { closed_all=0; continue; }
                    [ "$(prom_value "$run/poll.prom" yuzu_gw_upstream_endpoint_state "endpoint=\"$HUNG_ENDPOINT\"")" = 0 ] || closed_all=0
                    [ "$(prom_value "$run/poll.prom" yuzu_gw_upstream_endpoint_state "endpoint=\"$HEALTHY_ENDPOINT\"")" = 0 ] || closed_all=0
                done
                [ "$closed_all" = 1 ] && [ "$(connected_count)" = "$total" ] && break
                closed_all=0; sleep 5
            done
            [ "$closed_all" = 1 ] || { fail "run $r: ${recovery}s after the unpause the pair was not closed on every gateway, or only $(connected_count)/$total agents were registered (route loss)"; ok_run=0; }
            relogin || { fail "run $r: login failed after the recovery"; ok_run=0; }
            converge_scrape "$run/metrics-after.txt"
            local rep metric b a
            while read -r rep metric b; do
                a="$(awk -v r="$rep" -v m="$metric" '$1 == r && $2 == m {print $3}' "$run/metrics-after.txt")"
                case "$metric" in
                    started) if [ "$a" != "$b" ] || [ "$b" = unreadable ]; then fail "run $r: replica $rep restarted during the run (started $b, then $a): its counters reset"; ok_run=0; fi;;
                    unknown_session|replay_no_delivery_path)
                        if [ "$b" = absent ] || [ "$a" = absent ] || [ "$b" = unreadable ] || [ "$a" = unreadable ]; then
                            fail "run $r: replica $rep $metric could not be read (before=$b after=$a)"; ok_run=0
                        else
                            # REPORTED, not gated: this scenario restarts the whole fleet while one replica hangs, so
                            # sessions are re-registered against a replica that cannot answer, and these counters rise
                            # and drain over minutes (the settle time `settletime` measures), far longer than this
                            # scenario's recovery window. Their criterion is `converge` (#5649), after its settle time.
                            note "replica $rep $metric: +$(( a - b )) (reported, not a pass condition here)"
                        fi;;
                esac
            done < "$run/metrics-before.txt"
        fi
        [ "$FAILS" -eq "$before" ] || ok_run=0
        if [ "$ok_run" = 1 ]; then
            passed=$((passed + 1)); echo PASS > "$run/RESULT"; ok "run $r passed ($polls polls of every gateway during the hang)"
        else
            echo FAIL > "$run/RESULT"
            local lc; for lc in server server-2 gateway-1 gateway-2 gateway-3; do docker logs --tail 3000 "$(cname "$lc")" > "$run/log-$lc.txt" 2>&1 || true; done
        fi
        RUN_ACTIVE=""
    done
    { cat "$out/meta.txt"; echo "runs=$runs passed=$passed"
      echo "lab rig, $total agents, one host, runs=$runs: this advances #5648 and lifts no gate; the run count and hang length are this script's own defaults"; } | tee "$out/summary.txt"
    rm -f "$out/INVALID"
    if [ "$passed" -eq "$runs" ]; then
        (cd "$out" && find . -type f ! -name COMPLETE ! -name INVALID ! -name manifest.sha256 ! -name 'log-*' | LC_ALL=C sort | xargs sha256sum) > "$out/manifest.sha256"
        sha256sum "$out/manifest.sha256" | cut -d' ' -f1 > "$out/COMPLETE"; RUN_FINISHED=1
    else echo "$((runs - passed)) of $runs runs failed" > "$out/INVALID"; fi
}

# ---- chaos: the #9214 chaos scenarios that were not run (#9696) --------------------------------------------
# ch3 (the governance run's UP-6): can a heartbeat verdict that names ONE session the route directory does not know
# start a FULL replay (trigger server_lost_state) although no server lost any state? The gateway's rule
# (yuzu_gw_upstream:maybe_full_replay/3) is: unknown >= 1 and the list truncated, OR unknown*2 >= batch and
# unknown >= verdict_floor (1 per 64 agents held, at least 1), and no full replay ended in the last 60 s. On a fleet
# of under 128 agents the floor is 1 and a batch holds one or two ids, so one unknown id can satisfy it.
#   1. induced, outside the cooldown: delete ONE live route row of an agent held by gateway-1 (its session is then
#      unknown to the directory while every server is up and nothing was lost) and see whether gateway-1 starts a full
#      replay. The trial waits long enough for that agent's next heartbeat. Repeated, spaced past the cooldown.
#   2. induced, inside the cooldown: right after a full replay, delete a second row; the 60 s cooldown should hold.
#   3. natural: restart K agents at once so their registrations race live heartbeats, with no server restart and no
#      injected unknown, and count full replays across all three gateways.
# At the end every agent must still be dispatchable through both replicas. The counts are OBSERVATIONS, not a pass or
# fail of the product: this command fails only when the harness is invalid (a replica restarted, the fleet did not
# come back, a counter could not be read, an agent was not dispatchable). Deleting a route row is a fault injected
# into this disposable rig's database; it is NOT something a deployment does.
gw_ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{"\n"}}{{end}}' "$(cname "$1")" 2>/dev/null | grep '^10\.77\.' | head -1; }
gw_trigger() { # gw_trigger GATEWAY TRIGGER : yuzu_gw_registration_replay_triggered_total{trigger=TRIGGER} of one gateway ("unreadable" if it cannot be read)
    local f v; f="$(mktemp "$STATE/trig.XXXXXX")" || { echo unreadable; return 0; }
    if gw_scrape "$1" "$f"; then v="$(prom_value "$f" yuzu_gw_registration_replay_triggered_total "trigger=\"$2\"")"; else v=unreadable; fi
    rm -f "$f"; case "$v" in ''|*[!0-9]*) echo unreadable;; *) echo "$v";; esac
}
gw_trigger_all() { # sum over the three gateways; "unreadable" if any is
    local g v s=0
    for g in "${GATEWAYS[@]}"; do v="$(gw_trigger "$g" server_lost_state)"; [ "$v" != unreadable ] || { echo unreadable; return 0; }; s=$((s + v)); done
    echo "$s"
}
live_routes() { psql_q "SELECT count(*) FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL AND lease_until > now()"; }
# wait_for runs its command afresh on every poll; a "$(...)" written into its arguments is evaluated ONCE, so these are functions
fleet_registered() { [ "$(live_routes)" = "$CH_TOTAL" ]; }
rows_at_least() { local n; n="$(chaos_rows_on "$1")"; [ -n "$n" ] && [ "$n" -ge "$2" ]; }
chaos_drop_route() { # chaos_drop_route NODE_IP : delete ONE live route row of an agent that gateway holds; prints the agent id
    # the node is matched by its exact tail ('@<ip>'), not by substring: '10.77.12.1' must not match '10.77.12.11'
    local a; a="$(psql_q "SELECT agent_id FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL AND lease_until > now() AND gateway_node LIKE '%@$1' ORDER BY random() LIMIT 1")"
    [ -n "$a" ] || return 1
    case "$a" in *[!A-Za-z0-9_.:-]*) return 1;; esac   # the id goes into SQL: refuse anything but plain characters
    psql_q "DELETE FROM gateway_route_store.agent_routes WHERE agent_id = '$a'" >/dev/null || return 1
    printf '%s\n' "$a"
}
gw_started() { for g in "${GATEWAYS[@]}"; do docker inspect -f '{{.State.StartedAt}}' "$(cname "$g")" 2>/dev/null || echo unreadable; done | tr '\n' ' '; }
route_back() { [ "$(psql_q "SELECT count(*) FROM gateway_route_store.agent_routes WHERE agent_id = '$1' AND session_id IS NOT NULL")" = 1 ]; }
chaos_poll_trigger() { # chaos_poll_trigger GATEWAY BEFORE SECS : 0 as soon as the gateway's server_lost_state count exceeds BEFORE
    local g="$1" before="$2" secs="$3" t=$SECONDS v
    while [ $((SECONDS - t)) -lt "$secs" ]; do
        v="$(gw_trigger "$g" server_lost_state)"; [ "$v" != unreadable ] || return 2
        [ "$v" -gt "$before" ] && return 0
        sleep 2
    done
    return 1
}
# ---- chaos: cooldown, degraded-read, back-to-back (#9696) --------------------------------------------------
# What these are and are not (docs/ha-spikes/ws9696-chaos-remaining.md): the only trace of the original scenario numbers is the #9214
# ledger row chaos-1-scenarios-not-run, which is not enough to recover them; the faults below are named here by FAULT, not by an invented CH number. All counts are OBSERVATIONS: a command fails only
# when the harness is invalid. A fault is injected in this disposable rig only; none of it is a deployment event.
gw_other_all() { # the other two full-walk triggers (notify_loss, manual) summed over the gateways; "unreadable" if any read fails
    local g t v s=0
    for g in "${GATEWAYS[@]}"; do for t in notify_loss manual; do v="$(gw_trigger "$g" "$t")"; [ "$v" != unreadable ] || { echo unreadable; return 0; }; s=$((s + v)); done; done
    echo "$s"
}
chaos_server_faults_undo() { # flush the OUTPUT rules chaos_server_fault added; a marker file survives a killed run
    local f="${STATE:-}/chaos-server-fault-active" c rc=0
    [ -n "${STATE:-}" ] && [ -f "$f" ] || return 0
    while read -r c; do
        [ -n "$c" ] || continue
        netfault "$(cname "$c")" 'iptables -F OUTPUT' >/dev/null 2>&1 || { fail "could not flush the server-side fault on $c"; rc=1; }
    done < "$f"
    [ "$rc" = 0 ] && rm -f "$f"
    return $rc
}
chaos_server_fault() { # chaos_server_fault on|off : REJECT (tcp-reset) the servers' connections to Postgres, both replicas
    local pg c
    if [ "$1" = on ]; then
        pg="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{"\n"}}{{end}}' "$(cname postgres)" 2>/dev/null | grep '^10\.77\.' | head -1)"
        [ -n "$pg" ] || { fail "cannot read postgres's address on the rig network"; return 1; }
        printf '%s\n' server server-2 > "$STATE/chaos-server-fault-active"; FAULT_INJECTED=1
        for c in server server-2; do
            netfault "$(cname "$c")" "iptables -I OUTPUT -p tcp -d $pg --dport 5432 -j REJECT --reject-with tcp-reset" >/dev/null 2>&1 \
                || { fail "could not inject the Postgres fault on $c"; return 1; }
        done
    else chaos_server_faults_undo; fi
}
chaos_all_labels() { # chaos_all_labels OUTFILE : every gateway's full /metrics, one file per gateway; non-zero if any is unreadable
    local g rc=0
    for g in "${GATEWAYS[@]}"; do
        gw_scrape "$g" "$1.$g" || { fail "cannot read $g's metrics"; rc=1; continue; }
        [ "$(prom_value "$1.$g" yuzu_gw_registration_replay_triggered_total 'trigger="server_lost_state"')" != absent ] \
            || { fail "$g's metrics have no server_lost_state series"; rc=1; }
    done
    return $rc
}
chaos_trig_sum() { # chaos_trig_sum PREFIX LABEL : sum over the gateways' scrapes of replay_triggered{trigger=LABEL} ("" -> every label)
    local g v s=0 frag=(); [ -z "$2" ] || frag=("trigger=\"$2\"")
    for g in "${GATEWAYS[@]}"; do
        v="$(prom_value "$1.$g" yuzu_gw_registration_replay_triggered_total "${frag[@]}")"; [ "$v" = absent ] && v=0
        s=$((s + v))
    done
    echo "$s"
}
chaos_server_metric() { # chaos_server_metric NAME LABEL_FRAGMENT : summed over both replicas ("unreadable" if either scrape fails)
    local r u c body s=0 v
    for r in 1 2; do
        case "$r" in 1) u="$URL1";; *) u="$URL2";; esac; c="$STATE/cookies$r"
        body="$(curl -ksf --max-time 10 -b "$c" "$u/metrics")" || { echo unreadable; return 0; }
        v="$(printf '%s\n' "$body" | awk -v n="$1" -v frag="$2" 'index($0, n "{") == 1 && (frag == "" || index($0, frag)) { s += $NF; f = 1 } END { print f ? s + 0 : 0 }')"
        s=$((s + ${v%.*}))
    done
    echo "$s"
}
chaos_drop_all_routes() { # chaos_drop_all_routes NODE_IP : delete every live route row of the agents that gateway holds; prints the count
    psql_q "WITH d AS (DELETE FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL AND lease_until > now() AND gateway_node LIKE '%@$1' RETURNING 1) SELECT count(*) FROM d"
}
chaos_rows_on() { psql_q "SELECT count(*) FROM gateway_route_store.agent_routes WHERE gateway_node LIKE '%@$1' AND session_id IS NOT NULL AND lease_until > now()"; }
chaos_replay_idle() { # chaos_replay_idle GATEWAY : 0 when its replay queue is empty (the walk and the queue are finished)
    local f v=; f="$(mktemp "$STATE/q.XXXXXX")" || return 1
    gw_scrape "$1" "$f" && v="$(prom_value "$f" yuzu_gw_registration_replay_queue_depth)"; rm -f "$f"
    [ "$v" = 0 ] || [ "$v" = absent ]
}
chaos_begin() { # chaos_begin NAME [meta...] : the checks and the output directory every chaos scenario shares; sets CH_OUT CH_TOTAL CH_IP CH_G1
    local name="$1"; shift
    trap 'scenario_cleanup' EXIT
    trap 'scenario_cleanup; exit 130' INT TERM
    load_state; need_rest
    [ "${TWOREP_UPSTREAM:-vip}" = pair ] || die "chaos $name needs a rig made with 'up --upstream pair' (this one is '${TWOREP_UPSTREAM:-vip}')"
    chaos_server_faults_undo || die "chaos $name: a fault from an earlier run could not be undone; run 'restore' first"
    login "$URL1" "$STATE/cookies1" && login "$URL2" "$STATE/cookies2" || die "login failed"
    CH_TOTAL="$(compose ps -q agent | wc -l)"
    [ "$CH_TOTAL" = "${SPIKE_AGENTS:-$CH_TOTAL}" ] || die "chaos $name: $CH_TOTAL agent container(s) are running but the rig was made with ${SPIKE_AGENTS}"
    [ "$(live_routes)" = "$CH_TOTAL" ] || die "chaos $name: only $(live_routes) of $CH_TOTAL agents are registered; wait for the fleet first"
    CH_G1="${GATEWAYS[0]}"; CH_IP="$(gw_ip "$CH_G1")"; [ -n "$CH_IP" ] || die "chaos $name: cannot read $CH_G1's address"
    [ "$(chaos_rows_on "$CH_IP")" -ge 3 ] || die "chaos $name: $CH_G1 holds fewer than 3 agents"
    CH_OUT="$STATE/chaos-$name-$(date +%H%M%S)"; mkdir -p "$CH_OUT"
    CH_SLS_BASE=""; CH_SLS_SEEN=0   # whole-run server_lost_state accounting, set by a scenario (see chaos_end)
    CH_OTHER_BASE="$(gw_other_all)"
    echo "interrupted or unfinished: no summary was written" > "$CH_OUT/INVALID"
    echo "scenario=$name $* agents=$CH_TOTAL tag=$SPIKE_TAG head=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null) script_sha=$(git -C "$REPO_ROOT" hash-object "${BASH_SOURCE[0]}" 2>/dev/null | cut -c1-12) dirty_paths=$(git -C "$REPO_ROOT" status --porcelain -- scripts/ha deploy/docker gateway 2>/dev/null | wc -l) image_ids=$(for i in server gateway agent; do docker image inspect --format '{{.Id}}' "yuzu-spike-$i:$SPIKE_TAG" 2>/dev/null | cut -c1-19; done | tr '\n' ',')" > "$CH_OUT/meta.txt"
}
chaos_end() { # chaos_end GATEWAYS_BEFORE : the closing probe, the summary and the manifest
    local gw_before="$1"
    [ "$(gw_started)" = "$gw_before" ] && [ "${gw_before#*unreadable}" = "$gw_before" ] \
        || fail "a gateway restarted (or its start time was unreadable) during the run: its counters reset, so every count is void"
    relogin || fail "login failed before the closing checks"
    mkdir -p "$CH_OUT/final"
    psql_q "SELECT agent_id || ',clean,' FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL AND lease_until > now() ORDER BY agent_id" > "$CH_OUT/final/sample.txt"
    [ "$(wc -l < "$CH_OUT/final/sample.txt")" = "$CH_TOTAL" ] || fail "only $(wc -l < "$CH_OUT/final/sample.txt") of $CH_TOTAL agents hold a live route at the end"
    echo 0 > "$CH_OUT/final/fault_ms"
    PROBE_DEADLINE=30 probe "$CH_OUT/final" end
    python3 -I "$CLIENT" resolve --run "$CH_OUT/final" --url1 "$URL1" --url2 "$URL2" --cookies1 "$STATE/cookies1" --cookies2 "$STATE/cookies2" || fail "resolve failed"
    python3 -I "$CLIENT" recovered --run "$CH_OUT/final" >/dev/null 2>&1 \
        && note "every agent was dispatchable through both replicas at the end" \
        || fail "an agent was NOT dispatchable through both replicas at the end"
    # A full replay that no window, round or trial counted: the gateways' total rise since the scenario started, less what it recorded.
    # Read after the closing probe, so a replay that landed after the last one is seen too. It FAILS the run: what that replay belongs
    # to is unknown, so no recorded outcome near it can be trusted.
    if [ -n "$CH_SLS_BASE" ]; then
        local now un; now="$(gw_trigger_all)"
        if [ "$now" = unreadable ]; then fail "cannot read the gateways' full-replay count at the end"
        else
            un=$((now - CH_SLS_BASE - CH_SLS_SEEN))
            echo "full replays (server_lost_state, all gateways) not counted by any window, round or trial: $un" >> "$CH_OUT/results.txt"
            [ "$un" = 0 ] || fail "$un full replay(s) not counted by any window, round or trial"
        fi
        local other; other="$(gw_other_all)"
        { [ "$other" != unreadable ] && [ "$CH_OTHER_BASE" != unreadable ]; } && other=$((other - CH_OTHER_BASE)) || other=unreadable
        echo "full walks by the other triggers (notify_loss, manual), all gateways, whole run; not in the counts above: $other" >> "$CH_OUT/results.txt"
    fi
    { cat "$CH_OUT/meta.txt"; cat "$CH_OUT/results.txt" 2>/dev/null
      echo "harness failures: $FAILS"
      echo "lab rig, $CH_TOTAL agents, one host: this does not lift the #5649 / ADR-2002 §7g gate; every fault is injected into a disposable rig"; } | tee "$CH_OUT/summary.txt"
    if [ "$FAILS" -eq 0 ]; then
        rm -f "$CH_OUT/INVALID"; RUN_FINISHED=1
        (cd "$CH_OUT" && find . -type f ! -name COMPLETE ! -name INVALID ! -name manifest.sha256 | LC_ALL=C sort | xargs sha256sum) > "$CH_OUT/manifest.sha256"
        sha256sum "$CH_OUT/manifest.sha256" | cut -d' ' -f1 > "$CH_OUT/COMPLETE"
    else echo "$FAILS harness failure(s)" > "$CH_OUT/INVALID"; fi
}
chaos_posint() { case "$2" in ''|*[!0-9]*|0|0[0-9]*) die "chaos: $1 must be a positive integer without a leading zero (got '$2')";; esac; }

# cooldown (UP-4): can a SECOND full replay start inside the 60 s cooldown that follows a first one?
# Each trial: wait until the cooldown since the last full replay has surely run out, delete EVERY live route row of
# gateway-1 (every session it holds is then unknown, so unknown*2 >= batch for any batch size: the evidence test cannot
# be what suppresses the replay), wait for the full replay to start and for its queue to drain (that instant, measured
# at the gateway's metrics at about 2 s resolution, stands for 'the replay ended'), wait the trial's nominal gap, delete
# every row again and see whether a second full replay starts. The verdict that names the unknown sessions arrives at
# the next heartbeat (up to 30 s after the delete), so the MEASURED gap is the instant the outcome was seen minus the
# instant the first replay ended; trials are binned by that measured gap, not by the nominal one.
chaos_cooldown() {
    local trials=16 wait_s=45 gaps="5 20 35 50"
    while [ $# -gt 0 ]; do case "$1" in --trials) trials="$2"; shift 2;; --wait) wait_s="$2"; shift 2;; --gaps) gaps="$2"; shift 2;; *) die "chaos cooldown: unknown arg $1";; esac; done
    chaos_posint --trials "$trials"; chaos_posint --wait "$wait_s"
    [ "$wait_s" -ge 40 ] || die "chaos cooldown: --wait must be at least 40 (a heartbeat comes every 30 s)"
    chaos_begin cooldown "trials=$trials wait=$wait_s gaps=\"$gaps\""
    local out="$CH_OUT" g1="$CH_G1" ip="$CH_IP" gw_before; gw_before="$(gw_started)"
    say "chaos cooldown: $trials trial(s), nominal gaps '$gaps' -> $out"
    local t=0 ga gap v0 v1 rc e1 fired_first=0 void=0 n_short_fire=0 n_short_hold=0 n_long_fire=0 n_long_hold=0 n_short_void=0 n_long_void=0 m s
    read -r -a ga <<< "$gaps"
    local base; base="$(chaos_rows_on "$ip")"; [ "$base" -ge 3 ] || die "chaos cooldown: $g1 holds fewer than 3 live rows"; base=$((base - 1))   # a row count that means the whole gateway is registered again, not just the first few ids
    local last_v=""   # gateway-1's count at the end of the last resolved trial: a rise before the next one was missed by that trial
    CH_SLS_BASE="$(gw_trigger_all)"; [ "$CH_SLS_BASE" != unreadable ] || die "chaos cooldown: cannot read the gateways' full-replay count"
    local last_end=$((SECONDS - 70)); : > "$out/trials.csv"; echo "trial,nominal_gap,measured_gap,first_fired,second_outcome" >> "$out/trials.csv"
    while [ "$t" -lt "$trials" ]; do
        gap="${ga[$((t % ${#ga[@]}))]}"; t=$((t + 1))
        while [ $((SECONDS - last_end)) -lt 70 ]; do sleep 1; done          # the cooldown since the last replay has run out
        [ "$(chaos_rows_on "$ip")" -ge 3 ] || { fail "trial $t: $g1 holds fewer than 3 live rows before the first drop"; break; }
        chaos_all_labels "$out/pre-$t" || break
        v0="$(gw_trigger "$g1" server_lost_state)"; [ "$v0" != unreadable ] || { fail "trial $t: counter unreadable"; break; }
        if [ -n "$last_v" ] && [ "$v0" -gt "$last_v" ]; then
            fail "trial $t: unattributed full replay between trials ($g1 $last_v -> $v0): the previous trial's outcome may be wrong"
            echo "$t,$gap,na,na,void_unattributed_replay_before" >> "$out/trials.csv"; last_v=""; last_end=$SECONDS; continue
        fi
        chaos_drop_all_routes "$ip" >/dev/null || { fail "trial $t: the first drop failed"; break; }
        chaos_poll_trigger "$g1" "$v0" "$wait_s"; rc=$?
        [ "$rc" != 2 ] || { fail "trial $t: counter unreadable"; break; }
        if [ "$rc" != 0 ]; then void=$((void + 1)); echo "$t,$gap,na,0,void_first_did_not_fire" >> "$out/trials.csv"; last_v=""; note "trial $t: void: the first drop started no full replay in ${wait_s}s"; last_end=$SECONDS; wait_for "gateway-1's rows to come back" 90 rows_at_least "$ip" "$base"; continue; fi
        fired_first=$((fired_first + 1))
        s=$SECONDS; until chaos_replay_idle "$g1"; do [ $((SECONDS - s)) -lt 60 ] || break; sleep 1; done
        e1=$SECONDS; last_end=$e1
        s=$SECONDS; until [ "$(chaos_rows_on "$ip")" -ge "$base" ]; do [ $((SECONDS - s)) -lt 240 ] || break; sleep 1; done
        echo "trial $t: nominal gap ${gap}s: rows back ${rows_back_s:=$((SECONDS - e1))}s after the replay ended (target >= $base rows)" >> "$out/restore.txt"; unset rows_back_s
        [ "$(chaos_rows_on "$ip")" -ge "$base" ] || { fail "trial $t: gateway-1 rows not back 240s after the first full replay ended"; break; }
        [ $((SECONDS - e1)) -lt "$gap" ] && sleep $((gap - (SECONDS - e1)))
        v1="$(gw_trigger "$g1" server_lost_state)"; [ "$v1" != unreadable ] || { fail "trial $t: counter unreadable"; break; }
        chaos_drop_all_routes "$ip" >/dev/null || { fail "trial $t: the second drop failed"; break; }
        # the outcome is seen when a second full replay starts, or when the rows are back (a replay by id, no full replay)
        local seen="" m_out=""; s=$SECONDS
        while [ $((SECONDS - s)) -lt $((wait_s + 15)) ]; do
            v0="$(gw_trigger "$g1" server_lost_state)"; [ "$v0" != unreadable ] || { fail "trial $t: counter unreadable"; break 2; }
            if [ "$v0" -gt "$v1" ]; then m_out=fire; seen=$SECONDS; break; fi
            if [ "$(chaos_rows_on "$ip")" -ge "$base" ]; then m_out=hold; seen=$SECONDS; break; fi
            sleep 1
        done
        if [ -z "$m_out" ]; then echo "$t,$gap,na,1,void_second_not_resolved" >> "$out/trials.csv"; note "trial $t: void: the second drop was not resolved in time"; if [ "$gap" -lt 35 ]; then n_short_void=$((n_short_void + 1)); else n_long_void=$((n_long_void + 1)); fi; last_end=$SECONDS; last_v=""; continue; fi
        # "Rows back" alone is not a hold: ids named by the verdict are replayed by id while a full replay can still be waiting out its
        # start jitter, and the last row (base is one short of all) may not have heartbeated yet. Watch for a whole heartbeat interval.
        if [ "$m_out" = hold ]; then
            s=$SECONDS
            while [ $((SECONDS - s)) -lt 35 ]; do
                v0="$(gw_trigger "$g1" server_lost_state)"; [ "$v0" != unreadable ] || { fail "trial $t: counter unreadable"; break 2; }
                if [ "$v0" -gt "$v1" ]; then
                    echo "trial $t: rows were back $((seen - e1))s after the first replay ended; the second full replay was seen at $((SECONDS - e1))s (binned on the latter)" >> "$out/restore.txt"
                    m_out=fire; seen=$SECONDS; break
                fi
                sleep 1
            done
        fi
        m=$((seen - e1)); echo "$t,$gap,$m,1,$m_out" >> "$out/trials.csv"
        note "trial $t: nominal gap ${gap}s, measured gap ${m}s -> second replay: $m_out"
        if [ "$m_out" = fire ]; then
            s=$SECONDS; until chaos_replay_idle "$g1"; do [ $((SECONDS - s)) -lt 60 ] || break; sleep 1; done; last_end=$SECONDS
            wait_for "gateway-1's rows to come back" 90 rows_at_least "$ip" "$base" || break
        fi
        if [ "$m" -lt 60 ]; then [ "$m_out" = fire ] && n_short_fire=$((n_short_fire + 1)) || n_short_hold=$((n_short_hold + 1))
        else [ "$m_out" = fire ] && n_long_fire=$((n_long_fire + 1)) || n_long_hold=$((n_long_hold + 1)); fi
        last_v="$(gw_trigger "$g1" server_lost_state)"; [ "$last_v" != unreadable ] || { fail "trial $t: counter unreadable"; break; }
        chaos_all_labels "$out/post-$t" || break
    done
    CH_SLS_SEEN=$((fired_first + n_short_fire + n_long_fire))
    {   echo "trials started=$t first_fired=$fired_first first_void=$void"
        echo "second replay, measured gap < 60 s (inside the cooldown): held=$n_short_hold fired=$n_short_fire (a fire here means the cooldown did NOT hold) unresolved=$n_short_void"
        echo "second replay, measured gap >= 60 s: held=$n_long_hold fired=$n_long_fire unresolved=$n_long_void (a hold here is not a cooldown result: the evidence was every session unknown)"
        echo "per-trial rows: trials.csv; per-gateway metrics before and after each trial: pre-N.<gateway>, post-N.<gateway> (every trigger label)"
    } > "$out/results.txt"
    chaos_end "$gw_before"
}

# degraded-read (UP-3): while the servers cannot read the route directory, is the verdict still honest, and does anything
# start a full replay although no server lost state? The fault is a fast failure, not a hang: both replicas' outgoing
# connections to Postgres are REJECTed with a TCP reset for a bounded window (a paused Postgres would hang the call and
# exercise the breaker and the notify_loss path instead, which is a different experiment). The window is VOID unless
# the server counted a failed session lookup AND a degraded batch heartbeat during it. Arm A: no unknown session. Arm B:
# ONE route row is deleted before the fault (an unknown session the degraded read must not report) and the row must be
# replayed after the fault is undone.
chaos_degraded_read() {
    local windows=6 win=40 gap=70
    while [ $# -gt 0 ]; do case "$1" in --windows) windows="$2"; shift 2;; --window) win="$2"; shift 2;; --gap) gap="$2"; shift 2;; *) die "chaos degraded-read: unknown arg $1";; esac; done
    chaos_posint --windows "$windows"; chaos_posint --window "$win"; chaos_posint --gap "$gap"
    [ "$win" -ge 35 ] || die "chaos degraded-read: --window must be at least 35 (a heartbeat comes every 30 s)"
    # the replay can follow the restored row by a heartbeat, and arm B's next drop must not be judged inside the 60 s cooldown of it
    [ "$gap" -ge 65 ] || die "chaos degraded-read: --gap must be at least 65 (the full-replay cooldown is 60 s)"
    chaos_begin degraded-read "windows=$windows window=$win gap=$gap"
    local out="$CH_OUT" ip="$CH_IP" gw_before arm w a f0 f1 d0 d1 t0 s rows0 rows1 full_before full_after voidn=0; gw_before="$(gw_started)"
    say "chaos degraded-read: $windows window(s) per arm of ${win}s -> $out"
    : > "$out/windows.csv"; echo "arm,window,proven_degraded,lookup_failed_delta,degraded_batches_delta,full_replays_delta,all_triggers_delta,rows_before,rows_after_fault,row_back_after_undo_s,unknown_agent" >> "$out/windows.csv"
    local proven_a=0 proven_b=0 full_a=0 full_b=0 back_b=0
    # A window runs from one snapshot to the next, so no full replay falls between two windows.
    local prev="$out/pre-A1"; chaos_all_labels "$prev" || die "chaos degraded-read: cannot read the gateways' metrics"
    CH_SLS_BASE="$(chaos_trig_sum "$prev" server_lost_state)"
    for arm in A B; do
        for w in $(seq 1 "$windows"); do
            a=""
            f0="$(chaos_server_metric yuzu_server_gateway_route_write_failed_total 'op="session_lookup"')"
            d0="$(chaos_server_metric yuzu_server_gateway_batch_heartbeat_duration_seconds_count 'outcome="degraded"')"
            { [ "$f0" != unreadable ] && [ "$d0" != unreadable ]; } || { fail "arm $arm window $w: a server metric is unreadable"; break 2; }
            if [ "$arm" = B ]; then a="$(chaos_drop_route "$ip")" || { fail "arm B window $w: no live route to delete on $ip (live routes: total=$(live_routes) on this gateway=$(chaos_rows_on "$ip"); per node: $(node_counts | tr '\n' ' '))"; break 2; }; fi
            rows0="$(chaos_rows_on "$ip")"
            chaos_server_fault on || break 2
            sleep "$win"
            rows1="$(chaos_rows_on "$ip")"
            chaos_server_fault off || break 2
            t0=$SECONDS
            # the REST scrape needs the session store: it works again once the fault is off
            s=$SECONDS; until relogin; do [ $((SECONDS - s)) -lt 60 ] || break; sleep 2; done
            relogin || { fail "arm $arm window $w: login failed after the fault was undone"; break 2; }
            f1="$(chaos_server_metric yuzu_server_gateway_route_write_failed_total 'op="session_lookup"')"
            d1="$(chaos_server_metric yuzu_server_gateway_batch_heartbeat_duration_seconds_count 'outcome="degraded"')"
            { [ "$f1" != unreadable ] && [ "$d1" != unreadable ]; } || { fail "arm $arm window $w: a server metric is unreadable after the window"; break 2; }
            local back=na
            if [ "$arm" = B ]; then
                until route_back "$a"; do [ $((SECONDS - t0)) -lt 60 ] || break; sleep 1; done
                route_back "$a" && back=$((SECONDS - t0))
            else sleep 40; fi
            if ! wait_for "the fleet to be registered again" 120 fleet_registered; then
                echo "$arm,$w,na,$((f1 - f0)),$((d1 - d0)),na,na,$rows0,$rows1,$back,${a:--}" >> "$out/windows.csv"; break 2
            fi
            sleep "$gap"
            chaos_all_labels "$out/post-$arm$w" || break 2
            full_after="$(chaos_trig_sum "$out/post-$arm$w" server_lost_state)"; full_before="$(chaos_trig_sum "$prev" server_lost_state)"
            local all_d=$(( $(chaos_trig_sum "$out/post-$arm$w" "") - $(chaos_trig_sum "$prev" "") )) proven=0
            prev="$out/post-$arm$w"; CH_SLS_SEEN=$((CH_SLS_SEEN + full_after - full_before))
            { [ $((f1 - f0)) -gt 0 ] && [ $((d1 - d0)) -gt 0 ]; } && proven=1
            echo "$arm,$w,$proven,$((f1 - f0)),$((d1 - d0)),$((full_after - full_before)),$all_d,$rows0,$rows1,$back,${a:--}" >> "$out/windows.csv"
            note "arm $arm window $w: proven_degraded=$proven lookup_failed+$((f1 - f0)) degraded_batches+$((d1 - d0)) full_replays+$((full_after - full_before)) all_triggers+$all_d rows $rows0 -> $rows1 row_back=$back"
            if [ "$proven" = 1 ]; then
                if [ "$arm" = A ]; then proven_a=$((proven_a + 1)); [ $((full_after - full_before)) -gt 0 ] && full_a=$((full_a + 1))
                else proven_b=$((proven_b + 1)); [ $((full_after - full_before)) -gt 0 ] && full_b=$((full_b + 1)); [ "$back" != na ] && back_b=$((back_b + 1)); fi
            else voidn=$((voidn + 1)); fi
        done
    done
    {   echo "windows: proven degraded arm A=$proven_a arm B=$proven_b of $windows each; voided (no failed lookup or no degraded batch seen)=$voidn"
        echo "arm A (no unknown session): proven windows with a full replay (server_lost_state)=$full_a of $proven_a"
        echo "arm B (one route row deleted before the fault): proven windows with a full replay=$full_b of $proven_b; the deleted row was replayed after the fault was undone in $back_b of $proven_b"
        echo "a window's replay counts run from the end of the previous window to the end of its own ${gap}s gap"
        echo "per-window rows: windows.csv; the fault is a REJECT with tcp-reset of both replicas' connections to Postgres for ${win}s; lease rows before and after the fault are in the CSV (a window long enough to expire a lease is visible there)"
    } > "$out/results.txt"
    chaos_end "$gw_before"
}

chaos_replicas_running() {
    local c; for c in "$(cname server)" "$(cname server-2)"; do
        [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = true ] || return 1
    done
}

# back-to-back (UP-13): restart BOTH server replicas (directory intact), then again after a gap, ROUNDS times per gap.
# Expectation stated up front, from the CH-1 result and the gateway's rule: a restart with the directory intact lists
# replay-only ids, so ZERO full replays; this is a restart-convergence observation, not a cooldown test. A server
# restart is the SUBJECT here, so the harness only fails if a GATEWAY restarted or the fleet did not come back.
chaos_back_to_back() {
    local gaps="20 45 75" rounds=3
    while [ $# -gt 0 ]; do case "$1" in --gaps) gaps="$2"; shift 2;; --rounds) rounds="$2"; shift 2;; *) die "chaos back-to-back: unknown arg $1";; esac; done
    chaos_posint --rounds "$rounds"
    [ -n "${gaps//[[:space:]]/}" ] || die "chaos back-to-back: --gaps is empty, so no round would run"
    local g; for g in $gaps; do chaos_posint "--gaps entry" "$g"; done
    chaos_begin back-to-back "gaps=\"$gaps\" rounds=$rounds"
    local out="$CH_OUT" gw_before r gp t0 conv; gw_before="$(gw_started)"
    say "chaos back-to-back: gaps '$gaps', $rounds round(s) each -> $out"
    echo "gap,round,full_replays_delta,all_triggers_delta,seconds_to_all_registered" > "$out/rounds.csv"
    local prev="$out/pre-first"; chaos_all_labels "$prev" || die "chaos back-to-back: cannot read the gateways' metrics"
    CH_SLS_BASE="$(chaos_trig_sum "$prev" server_lost_state)"
    local full_d all_d
    for gp in $gaps; do
        for r in $(seq 1 "$rounds"); do
            # docker restart revives an exited replica, so one that died on its own must be caught before each restart
            chaos_replicas_running || { fail "gap $gp round $r: a server replica had exited on its own before the first restart"; echo "$gp,$r,na,na,na" >> "$out/rounds.csv"; break 2; }
            docker restart -t 10 "$(cname server)" "$(cname server-2)" >/dev/null 2>&1 || { fail "gap $gp round $r: could not restart the servers"; break 2; }
            t0=$SECONDS
            sleep "$gp"
            chaos_replicas_running || { fail "gap $gp round $r: a server replica had exited on its own before the second restart"; echo "$gp,$r,na,na,na" >> "$out/rounds.csv"; break 2; }
            docker restart -t 10 "$(cname server)" "$(cname server-2)" >/dev/null 2>&1 || { fail "gap $gp round $r: could not restart the servers the second time"; break 2; }
            # the REST ports are republished on restart: read them again, then log in again
            # NOTE: the route rows persist in Postgres across a server restart, so live_routes is full as soon as the servers
            # answer; conv below therefore times "REST answers and login works again", not agents re-registering.
            load_state; need_rest
            local s=$SECONDS up=0
            until [ "$(live_routes)" = "$CH_TOTAL" ] && relogin && up=1; do [ $((SECONDS - s)) -lt 240 ] || break; sleep 3; done
            # a replica that never answers again means this round did not run the stated fault (both replicas back)
            if [ "$up" != 1 ]; then
                fail "gap $gp round $r: both replicas did not accept a login with the fleet's routes live within 240 s of the second restart"
                echo "$gp,$r,na,na,na" >> "$out/rounds.csv"; break 2
            fi
            conv=$((SECONDS - t0))
            sleep 40
            if ! wait_for "the fleet to be registered again" 240 fleet_registered; then echo "$gp,$r,na,na,$conv" >> "$out/rounds.csv"; break 2; fi
            sleep 70
            chaos_all_labels "$out/post-$gp-$r" || break 2
            full_d=$(( $(chaos_trig_sum "$out/post-$gp-$r" server_lost_state) - $(chaos_trig_sum "$prev" server_lost_state) ))
            all_d=$(( $(chaos_trig_sum "$out/post-$gp-$r" "") - $(chaos_trig_sum "$prev" "") ))
            prev="$out/post-$gp-$r"; CH_SLS_SEEN=$((CH_SLS_SEEN + full_d))
            echo "$gp,$r,$full_d,$all_d,$conv" >> "$out/rounds.csv"
            note "gap $gp round $r: $(tail -1 "$out/rounds.csv")"
        done
    done
    { echo "expectation (stated before the run): zero full replays, every agent registered again; observations in rounds.csv (columns: gap between the two restarts, round, full replays, all replay triggers, seconds from the first restart until the REST API answers and login works again, not agent re-registration)"
      awk -F, 'NR > 1 { n++; if ($3 == "na") u++; else if ($3 > 0) f++ } END { printf "rounds=%d with_a_full_replay=%d not_measured=%d\n", n, f, u }' "$out/rounds.csv"; } > "$out/results.txt"
    chaos_end "$gw_before"
}

cmd_chaos() {
    local which="${1:-}"; shift || true
    case "$which" in
        ch3) ;;
        cooldown) chaos_cooldown "$@"; return;;
        degraded-read) chaos_degraded_read "$@"; return;;
        back-to-back) chaos_back_to_back "$@"; return;;
        *) die "chaos: one of ch3 | cooldown | degraded-read | back-to-back (the stale-verdict interleaving and CH-2 at scale are NOT run, see docs/ha-spikes/ws9696-chaos-remaining.md): chaos ch3 [--trials N=5] [--inside N=3] [--bursts N=3] [--burst-size K=6] [--wait SECS=45] [--gap SECS=70]";;
    esac
    local trials=5 inside=3 bursts=3 bsize=6 wait_s=45 gap=70
    while [ $# -gt 0 ]; do case "$1" in
        --trials) trials="$2"; shift 2;; --inside) inside="$2"; shift 2;; --bursts) bursts="$2"; shift 2;;
        --burst-size) bsize="$2"; shift 2;; --wait) wait_s="$2"; shift 2;; --gap) gap="$2"; shift 2;;
        *) die "chaos ch3: unknown arg $1";; esac; done
    for v in "$trials" "$inside" "$bursts" "$bsize" "$wait_s" "$gap"; do
        case "$v" in ''|*[!0-9]*|0|0[0-9]*) die "chaos ch3: every count and time must be a positive integer without a leading zero (got '$v')";; esac
    done
    [ "$wait_s" -ge 35 ] || die "chaos ch3: --wait must be at least 35 (an agent heartbeats every 30 s; a shorter wait can miss the verdict)"
    [ "$gap" -ge 65 ] || die "chaos ch3: --gap must be at least 65 (the full-replay cooldown is 60 s; a shorter gap makes the 'outside the cooldown' trials meaningless)"
    trap 'scenario_cleanup' EXIT
    trap 'scenario_cleanup; exit 130' INT TERM
    load_state; need_rest
    [ "${TWOREP_UPSTREAM:-vip}" = pair ] || die "chaos ch3 needs a rig made with 'up --upstream pair' (this one is '${TWOREP_UPSTREAM:-vip}')"
    login "$URL1" "$STATE/cookies1" && login "$URL2" "$STATE/cookies2" || die "login failed"
    local total; total="$(compose ps -q agent | wc -l)"
    [ "$total" = "${SPIKE_AGENTS:-$total}" ] || die "chaos ch3: $total agent container(s) are running but the rig was made with ${SPIKE_AGENTS}; refusing to measure a smaller fleet"
    [ "$bsize" -lt "$total" ] || die "chaos ch3: --burst-size must be smaller than the fleet ($total)"
    [ "$(live_routes)" = "$total" ] || die "chaos ch3: only $(live_routes) of $total agents are registered; wait for the fleet first"
    local ip g1="${GATEWAYS[0]}"; ip="$(gw_ip "$g1")"; [ -n "$ip" ] || die "chaos ch3: cannot read $g1's address on the rig network"
    [ "$(psql_q "SELECT count(*) FROM gateway_route_store.agent_routes WHERE gateway_node LIKE '%@$ip' AND session_id IS NOT NULL AND lease_until > now()")" -ge 3 ] \
        || die "chaos ch3: $g1 ($ip) holds fewer than 3 agents; the trials need agents to choose from"
    local out; out="$STATE/chaos-ch3-$(date +%H%M%S)"; mkdir -p "$out"
    echo "interrupted or unfinished: no summary was written" > "$out/INVALID"
    echo "trials=$trials inside=$inside bursts=$bursts burst_size=$bsize wait=$wait_s gap=$gap agents=$total tag=$SPIKE_TAG head=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null) script_sha=$(git -C "$REPO_ROOT" hash-object "${BASH_SOURCE[0]}" 2>/dev/null | cut -c1-12) dirty_paths=$(git -C "$REPO_ROOT" status --porcelain -- scripts/ha deploy/docker gateway 2>/dev/null | wc -l) image_ids=$(for i in server gateway agent; do docker image inspect --format '{{.Id}}' "yuzu-spike-$i:$SPIKE_TAG" 2>/dev/null | cut -c1-19; done | tr '\n' ',')" > "$out/meta.txt"
    say "chaos ch3: $trials outside-cooldown trial(s), $inside inside-cooldown trial(s), $bursts burst(s) of $bsize agents; $total agents -> $out"
    converge_scrape "$out/server-before.txt"
    local gw_before; gw_before="$(gw_started)"
    local fired=0 not_fired=0 void=0 t v0 v1 a rc
    # -- 1. induced, outside the cooldown
    for t in $(seq 1 "$trials"); do
        v0="$(gw_trigger "$g1" server_lost_state)"; [ "$v0" != unreadable ] || { fail "trial $t: cannot read $g1's trigger counter"; break; }
        a="$(chaos_drop_route "$ip")" || { fail "trial $t: no live route to delete on $g1"; break; }
        chaos_poll_trigger "$g1" "$v0" "$wait_s"; rc=$?
        if [ "$rc" = 0 ]; then fired=$((fired + 1)); echo "trial $t fired" >> "$out/outside.txt"; note "trial $t: a full replay started ($g1 server_lost_state $v0 -> $(gw_trigger "$g1" server_lost_state))"
        elif [ "$rc" = 2 ]; then fail "trial $t: $g1's counter became unreadable"; break
        elif route_back "$a"; then not_fired=$((not_fired + 1)); echo "trial $t not_fired (the session was replayed by id, no full replay)" >> "$out/outside.txt"; note "trial $t: the unknown session was replayed by id and NO full replay started"
        else void=$((void + 1)); echo "trial $t void (no verdict named the session within ${wait_s}s)" >> "$out/outside.txt"; note "trial $t: void: no verdict named the session within ${wait_s}s"; fi
        [ "$t" -lt "$trials" ] && { note "waiting ${gap}s (past the 60 s cooldown)"; sleep "$gap"; } || true
    done
    sleep "$gap"
    # -- 2. induced, inside the cooldown
    local held=0 broke=0 ivoid=0 b
    for t in $(seq 1 "$inside"); do
        v0="$(gw_trigger "$g1" server_lost_state)"; [ "$v0" != unreadable ] || { fail "inside $t: cannot read $g1's trigger counter"; break; }
        a="$(chaos_drop_route "$ip")" || { fail "inside $t: no live route to delete on $g1"; break; }
        chaos_poll_trigger "$g1" "$v0" "$wait_s"; rc=$?
        [ "$rc" != 2 ] || { fail "inside $t: $g1's counter became unreadable"; break; }
        if [ "$rc" != 0 ]; then ivoid=$((ivoid + 1)); echo "inside $t void (the first drop started no full replay, so there is no cooldown to test)" >> "$out/inside.txt"; note "inside $t: void: the first drop started no full replay"; sleep "$gap"; continue; fi
        v1="$(gw_trigger "$g1" server_lost_state)"; [ "$v1" != unreadable ] || { fail "inside $t: $g1's counter became unreadable"; break; }
        # let the first replay finish walking first: a walk still running would re-register the second agent itself and
        # make the trial read 'held' without the cooldown ever being exercised. A walk over a few agents takes well under 1 s.
        sleep 8
        b="$(chaos_drop_route "$ip")" || { fail "inside $t: no second live route to delete"; break; }
        sleep 40   # the second verdict arrives within 30 s, so 8 s + 40 s after the first replay is still inside its 60 s cooldown
        v0="$(gw_trigger "$g1" server_lost_state)"; [ "$v0" != unreadable ] || { fail "inside $t: $g1's counter became unreadable"; break; }
        if [ "$v0" -gt "$v1" ]; then broke=$((broke + 1)); echo "inside $t cooldown did NOT hold (a second full replay started within 60 s)" >> "$out/inside.txt"; note "inside $t: a SECOND full replay started inside the cooldown"
        elif route_back "$b"; then held=$((held + 1)); echo "inside $t held (second unknown replayed by id, no second full replay)" >> "$out/inside.txt"; note "inside $t: the cooldown held"
        else ivoid=$((ivoid + 1)); echo "inside $t void (the second unknown was not reported within 40s)" >> "$out/inside.txt"; note "inside $t: void: the second unknown was not reported in time"; fi
        sleep "$gap"
    done
    # -- 3. natural: simultaneous agent restarts, no injected unknown, no server restart
    local base nat=unreadable r k ids n; base="$(gw_trigger_all)"; [ "$base" != unreadable ] || fail "cannot read the gateways' trigger counters before the bursts"
    for r in $(seq 1 "$bursts"); do
        ids=""; for k in $(seq 1 "$bsize"); do n=$(( (k * total) / bsize )); ids="$ids $PROJECT-agent-$n"; done
        # shellcheck disable=SC2086
        docker restart -t 2 $ids >/dev/null 2>&1 || { fail "burst $r: could not restart the agents"; break; }
        # the old route rows keep live leases across a restart, so the row count proves nothing here: check the containers
        # are running again and give the agents time to register (the closing probe proves every agent is dispatchable)
        for k in $ids; do [ "$(docker inspect -f '{{.State.Running}}' "$k" 2>/dev/null)" = true ] || { fail "burst $r: $k is not running after its restart"; break 2; }; done
        note "burst $r: $bsize agents restarted together; watching the gateways for ${gap}s"
        sleep "$gap"
    done
    v1="$(gw_trigger_all)"
    if [ "$v1" != unreadable ] && [ "$base" != unreadable ]; then nat=$((v1 - base)); else fail "the gateways' trigger counters could not be read around the bursts"; fi
    # -- harness validity and integrity
    [ "$(gw_started)" = "$gw_before" ] && [ "${gw_before#*unreadable}" = "$gw_before" ] \
        || fail "a gateway restarted (or its start time was unreadable) during the run: its counters reset, so every count above is void"
    relogin || fail "login failed before the closing checks"
    converge_scrape "$out/server-after.txt"
    local rep metric bb aa
    while read -r rep metric bb; do
        aa="$(awk -v r="$rep" -v m="$metric" '$1 == r && $2 == m {print $3}' "$out/server-after.txt")"
        case "$metric" in
            started) { [ "$aa" = "$bb" ] && [ "$bb" != unreadable ]; } || fail "replica $rep restarted during the run (started $bb, then $aa): its counters reset";;
            *) case "$bb$aa" in *absent*|*unreadable*) :;; *) note "replica $rep $metric: +$(( aa - bb )) (informational; the injected route deletes are expected to move unknown_session and replay_no_delivery_path)";; esac;;
        esac
    done < "$out/server-before.txt"
    mkdir -p "$out/final"
    psql_q "SELECT agent_id || ',clean,' FROM gateway_route_store.agent_routes WHERE session_id IS NOT NULL AND lease_until > now() ORDER BY agent_id" > "$out/final/sample.txt"
    echo 0 > "$out/final/fault_ms"
    PROBE_DEADLINE=30 probe "$out/final" end
    python3 -I "$CLIENT" resolve --run "$out/final" --url1 "$URL1" --url2 "$URL2" --cookies1 "$STATE/cookies1" --cookies2 "$STATE/cookies2" || fail "resolve failed"
    python3 -I "$CLIENT" recovered --run "$out/final" >/dev/null 2>&1 \
        && note "every agent was dispatchable through both replicas at the end" \
        || fail "an agent was NOT dispatchable through both replicas at the end"
    { cat "$out/meta.txt"
      echo "induced outside the cooldown: fired=$fired not_fired=$not_fired void=$void (of $trials)"
      echo "induced inside the cooldown: held=$held broke=$broke void=$ivoid (of $inside)"
      echo "natural: $nat full replay(s) from $bursts burst(s) of $bsize simultaneous agent restarts (a restart makes a new session: this does not construct the heartbeat-races-ProxyRegister interleaving)"
      echo "harness failures: $FAILS"
      echo "lab rig, $total agents, one host: this does not lift the #5649 / ADR-2002 §7g gate; deleting a route row is an injected fault, not a deployment event"; } | tee "$out/summary.txt"
    if [ "$FAILS" -eq 0 ]; then
        rm -f "$out/INVALID"; RUN_FINISHED=1
        # a manifest of every result file, as converge writes: SHA-256 with no signature is evidence against an accidental edit only
        (cd "$out" && find . -type f ! -name COMPLETE ! -name INVALID ! -name manifest.sha256 | LC_ALL=C sort | xargs sha256sum) > "$out/manifest.sha256"
        sha256sum "$out/manifest.sha256" | cut -d' ' -f1 > "$out/COMPLETE"
    else echo "$FAILS harness failure(s)" > "$out/INVALID"; fi
}

# One command at a time per rig: a second scenario, a `down` or a `scale` against a rig that is mid-run would
# invalidate it without a trace. The lock is held on fd 9 for the life of the command; the sampler and the other
# background children close it (`exec 9>&-`) so an orphan can never block the next command.
take_lock() {
    # keyed to the PROJECT, not to a state root: the project name, the subnet and the containers are global, so a
    # second command with another $TWOREP_STATE_ROOT must be refused too (and never get to flush a live run's fault)
    # a FIXED path (not $TMPDIR, which differs per shell and would let two commands both take "the" lock), opened
    # for append and refused if it is a symlink (a plain `>` would truncate the link's target)
    local lock="/tmp/yuzu-ws13-7082-$PROJECT.lock"
    [ ! -L "$lock" ] || die "$lock is a symlink; refusing to use it"
    exec 9>>"$lock" || die "cannot open $lock"
    flock -n 9 || die "another command already holds the rig lock ($lock)"
}

main() {
    local sub="${1:-}"; shift || true
    case "$sub" in up|scenario|converge|settletime|breaker|chaos|scale|restore|down|holders) take_lock;; esac
    case "$sub" in
        up) cmd_up "$@";;
        scenario) cmd_scenario "$@";;
        converge) cmd_converge "$@";;
        settletime) cmd_settletime "$@";;
        breaker) cmd_breaker "$@";;
        chaos) cmd_chaos "$@";;
        scale) load_state; ramp "${1:-}";;
        status) cmd_status;;
        holders) load_state; need_rest; login "$URL1" "$STATE/cookies1"; login "$URL2" "$STATE/cookies2"; mkdir -p "$STATE/holders-$$"; holders "$STATE/holders-$$"; cat "$STATE/holders-$$/holders.csv";;
        restore) cmd_restore;;
        down) cmd_down;;
        *) sed -n '2,/^$/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2;;
    esac
    [ "$FAILS" -eq 0 ] || { echo "$FAILS failure(s)" >&2; exit 1; }
}
main "$@"
