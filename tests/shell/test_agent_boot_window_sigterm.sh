#!/usr/bin/env bash
# test_agent_boot_window_sigterm.sh — #2181 regression harness: SIGTERM into the agent
# daemon's BOOT WINDOW.
#
# main() spawns the self-pipe ShutdownWatcher thread BEFORE AgentImpl::run(), so a SIGTERM
# in the first moments of life runs Agent::stop() on the watcher thread while run()'s boot
# block is still storing guardian_ / dex_observer_ / spark_engine_ on the main thread. Before
# #2181 stop() read the first two ungated (a data race, TSan-confirmed: 5 hits in 480 uniform-
# mode iterations on the unfixed code); stop() now gates all three on boot_done_ and run()'s
# ScopeExit stops them instead. The race is only visible to ThreadSanitizer, so only a TSan
# run of this test is evidence for #2181, and a pass there is probabilistic. On a plain
# build it is a liveness check only: it cannot see the race, and it asserts the property that
# must hold however the signal lands - the agent exits promptly with code 0.
#
# Two delay modes, each a loop of ITERS agent launches (a REAL plugin symlink farm, an
# unreachable server, a throwaway data dir):
#   uniform  SIGTERM a uniformly random 0-400 ms after spawn.
#   kvstore  wait for data/kv_store.db to appear (run() opens it just before the guardian_ and
#            dex_observer_ stores), then SIGTERM a uniformly random 0-150 ms later.
# In both modes the signal is held back until the process has actually installed its SIGTERM
# handler (/proc/<pid>/status SigCgt): a SIGTERM before that point kills the process with the
# default action (exit 143), which is not the window under test.
#
# Per iteration, asserts: (1) the process exits within BOUND_MS of the signal; (2) exit code
# is exactly 0 (never 3/4 - the agent's startup/shutdown-failure codes - and never TSan's 66);
# (3) the stderr capture contains no "ThreadSanitizer".
#
# Linux-only (/proc/<pid>/status). Run:
#   bash tests/shell/test_agent_boot_window_sigterm.sh <BUILDDIR>
# Environment overrides:
#   YUZU_BOOT_SIGTERM_FUZZ_ITERS     iterations PER MODE (default 4; raise it on the TSan leg;
#                                    for a soak, run several copies with different seeds)
#   YUZU_BOOT_SIGTERM_FUZZ_SEED      $RANDOM seed (default: random, printed so a red run replays)
#   YUZU_BOOT_SIGTERM_FUZZ_BOUND_MS  exit bound after the signal (default 15000)
#
# TIMING (measured, debug, TSan and ASan builds): iterations exit 2, 4 or 6 s after the signal,
# because run() reaches its cloud-identity probes (AWS/Azure/GCP metadata, up to 2 s each, not
# interruptible) within a few ms of the boot block; the BOUND default is 2.5x the 6 s worst case
# and below the agent's 20 s shutdown watchdog, so the harness reports a wedge itself before
# that watchdog hard-exits (a watchdog exit, code 4, would fail the exit-code check anyway). The boot
# block itself is only a few ms wide, so most of the 0-400 ms uniform range lands after boot_done_;
# the kvstore mode concentrates on the window.
# TSAN_OPTIONS defaults to halt_on_error=1 when unset (the first race ends the process, exit 66).

set -uo pipefail

(( $# >= 1 )) || { echo "usage: $0 <BUILDDIR>" >&2; exit 2; }
BUILDDIR="$(cd "$1" 2>/dev/null && pwd)" || { echo "missing build dir: $1" >&2; exit 2; }
BIN="$BUILDDIR/agents/core/yuzu-agent"
[ -x "$BIN" ] || { echo "missing agent binary: $BIN" >&2; exit 2; }
[ -r /proc/self/status ] || { echo "SKIP: no /proc/self/status"; exit 77; }

ITERS="${YUZU_BOOT_SIGTERM_FUZZ_ITERS:-4}"
BOUND_MS="${YUZU_BOOT_SIGTERM_FUZZ_BOUND_MS:-15000}"
SEED="${YUZU_BOOT_SIGTERM_FUZZ_SEED:-$(( $(date +%s%N) % 32768 ))}"
for v in "$ITERS" "$BOUND_MS" "$SEED"; do
  [[ "$v" =~ ^[0-9]+$ ]] || { echo "non-numeric override: $v" >&2; exit 2; }
done
RANDOM=$SEED
export TSAN_OPTIONS="${TSAN_OPTIONS:-halt_on_error=1}"

WORKROOT="$(mktemp -d "${TMPDIR:-/tmp}/yuzu_test_agent_boot_sigterm.XXXXXX")"
[[ -n "$WORKROOT" && -d "$WORKROOT" ]] || { echo "mktemp -d failed" >&2; exit 2; }

PLUGINS="$WORKROOT/plugins"
mkdir -p "$PLUGINS"
for so in "$BUILDDIR"/agents/plugins/*/*.so; do
  [ -e "$so" ] || continue
  ln -sf "$so" "$PLUGINS/$(basename "$so")"
done

CURRENT_PID=""
cleanup() {
  [ -n "$CURRENT_PID" ] && kill -9 "$CURRENT_PID" 2>/dev/null
  rm -rf "$WORKROOT" 2>/dev/null || true
}
trap cleanup EXIT

PASS=0
FAIL=0
now_ms() { local t="${EPOCHREALTIME/./}"; echo $(( t / 1000 )); }

# True once the process has SIGTERM in its caught-signal mask (bit 15 -> 0x4000).
sigterm_caught() {
  local mask
  mask="$(sed -n 's/^SigCgt:[[:space:]]*//p' "/proc/$1/status" 2>/dev/null)" || return 1
  [ -n "$mask" ] && (( (0x$mask & 0x4000) != 0 ))
}

# run_one <mode> <n>
run_one() {
  local mode="$1" n="$2" label="$1#$2"
  local dir="$WORKROOT/$mode-$n"
  mkdir -p "$dir/data"
  local errf="$dir/stderr.log"

  "$BIN" --server 127.0.0.1:1 --no-tls --data-dir "$dir/data" --plugin-dir "$PLUGINS" \
    >"$dir/stdout.log" 2>"$errf" &
  local pid=$!
  CURRENT_PID="$pid"

  local delay_ms i
  if [ "$mode" = uniform ]; then
    delay_ms=$(( RANDOM % 400 ))
    sleep "$(printf '0.%03d' "$delay_ms")"
  else
    delay_ms=$(( RANDOM % 150 ))
    for ((i = 0; i < 10000; i++)); do   # 1 ms polls: the window is a few ms wide
      [ -e "$dir/data/kv_store.db" ] && break
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.001
    done
    sleep "$(printf '0.%03d' "$delay_ms")"
  fi

  for ((i = 0; i < 1000; i++)); do   # 10 s
    sigterm_caught "$pid" && break
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.005
  done

  local rc t0 elapsed alive=1
  if kill -0 "$pid" 2>/dev/null; then
    t0="$(now_ms)"
    kill -TERM "$pid" 2>/dev/null
    while (( $(now_ms) - t0 < BOUND_MS )); do
      kill -0 "$pid" 2>/dev/null || { alive=0; break; }
      sleep 0.005
    done
    elapsed=$(( $(now_ms) - t0 ))
  else
    # Exited before the signal was ever sent: not the scenario, and not a pass.
    wait "$pid" 2>/dev/null; rc=$?
    CURRENT_PID=""
    FAIL=$((FAIL+1))
    printf '  FAIL: %s: agent exited by itself (code %s) before SIGTERM (delay %s ms)\n' "$label" "$rc" "$delay_ms"
    tail -n 20 "$errf" | sed 's/^/    /'
    return
  fi

  if (( alive )); then
    kill -9 "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    CURRENT_PID=""
    FAIL=$((FAIL+1))
    printf '  FAIL: %s: still alive %s ms after SIGTERM (bound %s ms, delay %s ms)\n' "$label" "$elapsed" "$BOUND_MS" "$delay_ms"
    tail -n 20 "$errf" | sed 's/^/    /'
    return
  fi
  wait "$pid" 2>/dev/null; rc=$?
  CURRENT_PID=""

  local problems=""
  [ "$rc" = "0" ] || problems+=" exit code $rc (want 0);"
  if grep -qF "ThreadSanitizer" "$errf"; then
    problems+=" ThreadSanitizer report in stderr;"
  fi
  if [ -n "$problems" ]; then
    FAIL=$((FAIL+1))
    printf '  FAIL: %s: delay %s ms, exited in %s ms:%s\n' "$label" "$delay_ms" "$elapsed" "$problems"
    grep -nF -m1 -A30 "WARNING: ThreadSanitizer" "$errf" | cut -c1-220 | sed 's/^/    /'
    return
  fi
  PASS=$((PASS+1))
  printf '  PASS: %s: delay %s ms, exited in %s ms (code 0)\n' "$label" "$delay_ms" "$elapsed"
}

echo "agent boot-window SIGTERM fuzz: iters/mode=$ITERS seed=$SEED bound=${BOUND_MS}ms TSAN_OPTIONS=$TSAN_OPTIONS"
for mode in uniform kvstore; do
  echo "== $mode =="
  for ((n = 1; n <= ITERS; n++)); do
    run_one "$mode" "$n"
  done
done

echo "  PASS: $PASS  FAIL: $FAIL  (seed $SEED)"
(( FAIL == 0 ))
