#!/usr/bin/env bash
# scripts/ci/sweep-test-databases.sh against a fake psql that answers the way
# Windows psql.exe does, with CRLF line endings (#8231). Before the fix, every
# name but the last in a multi-row pass kept a trailing \r, the bash charset
# guard refused it with a warning, and the run still exited 0: Wee Tam would
# have dropped one database per pass. Also checks that a name the bash guard
# refuses, a failed superuser check, or a failed FORCE drop turns the run red.
#
# Hermetic: no Postgres, no docker. A fake docker on PATH keeps the script's
# container branch off (so a developer's real yuzu-ci-postgres containers are
# never touched), and a throwaway listener satisfies the DSN branch's TCP probe.
# Exit 77 (skip) without python3, which provides the listener.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="$ROOT/scripts/ci/sweep-test-databases.sh"

command -v python3 >/dev/null 2>&1 || { echo "SKIP: python3 not found"; exit 77; }

work=$(mktemp -d "${TMPDIR:-/tmp}/yuzu_test_sweep_crlf.XXXXXX")
listener_pid=""
cleanup() {
  if [[ -n "$listener_pid" ]]; then kill "$listener_pid" 2>/dev/null || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/bin"

# docker that is never usable, so `docker info` fails and the container pass is skipped.
cat > "$work/bin/docker" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF

# psql: route on the SQL text (the -c argument is last), answer with CRLF rows,
# record every DROP. Rows come from files the test writes per case.
cat > "$work/bin/psql" <<'EOF'
#!/usr/bin/env bash
sql="${!#}"
rows() { while IFS= read -r line; do printf '%s\r\n' "$line"; done < "$1"; }
case "$sql" in
  *WITH\ \(FORCE\)) [[ -f "$FAKE_DIR/fail_force" ]] && exit 124  # as timeout 60 reports
                    printf '%s\n' "$sql" >> "$FAKE_DIR/drops"; exit 0 ;;
  DROP\ DATABASE*) [[ -f "$FAKE_DIR/fail_plain" ]] && { echo "ERROR: database is being accessed by other users" >&2; exit 1; }
                    printf '%s\n' "$sql" >> "$FAKE_DIR/drops"; exit 0 ;;
  *rolsuper*) [[ -f "$FAKE_DIR/fail_super" ]] && { echo "fake psql: timeout" >&2; exit 124; }
              printf 't\r\n' ;;
  *count\(\*\)*NOT\ \(*) printf '0\r\n' ;;
  *count\(\*\)*) printf '9\r\n' ;;
  *pg_stat_file*) rows "$FAKE_DIR/pass_b" ;;
  *ORDER\ BY\ datname*) rows "$FAKE_DIR/pass_a" ;;
  *) echo "fake psql: unexpected SQL: $sql" >&2; exit 3 ;;
esac
EOF
chmod +x "$work/bin/docker" "$work/bin/psql"

# Listener for tcp_probe; it prints its port once bound.
python3 -c '
import socket, sys, time
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(16)
print(s.getsockname()[1], flush=True)
while True: time.sleep(60)
' > "$work/port" &
listener_pid=$!
for _ in $(seq 1 50); do [[ -s "$work/port" ]] && break; sleep 0.1; done
port=$(tr -d '\r' < "$work/port")  # a Windows python writes CRLF
[[ "$port" =~ ^[0-9]+$ ]] || { echo "FAIL: listener did not start"; exit 1; }

failures=0
run_case() { # name expected_rc expected_drop_count
  local name="$1" want_rc="$2" want_drops="$3" rc=0 drops
  : > "$work/drops"
  PATH="$work/bin:$PATH" FAKE_DIR="$work" \
    YUZU_TEST_POSTGRES_DSN="postgresql://yuzu:yuzu@127.0.0.1:${port}/yuzu_test" \
    GITHUB_STEP_SUMMARY="" \
    bash "$SCRIPT" --agents 1 > "$work/out" 2>&1 || rc=$?
  drops=$(wc -l < "$work/drops" | tr -d ' ')
  if [[ "$rc" == "$want_rc" && "$drops" == "$want_drops" ]]; then
    echo "PASS: $name (rc=$rc, drops=$drops)"
  else
    echo "FAIL: $name: want rc=$want_rc drops=$want_drops, got rc=$rc drops=$drops"
    sed 's/^/    /' "$work/out"
    sed 's/^/    drop: /' "$work/drops"
    failures=$((failures + 1))
  fi
}

# 1. Three stale names in pass A and two in pass B, all CRLF: all five dropped, green.
printf '%s\n' yuzu_test_1700000000_a yuzu_test_1700000000_b yuzu_test_tpl_1700000000_c > "$work/pass_a"
printf '%s\n' yuzu_test_old_x yuzu_test_old_y > "$work/pass_b"
run_case "CRLF multi-row passes drop every name" 0 5
grep -qx 'DROP DATABASE IF EXISTS "yuzu_test_1700000000_a" WITH (FORCE)' "$work/drops" \
  || { echo "FAIL: pass A's first name was not dropped with FORCE"; failures=$((failures + 1)); }
grep -qx 'DROP DATABASE IF EXISTS "yuzu_test_old_x"' "$work/drops" \
  || { echo "FAIL: pass B's first name was not dropped without FORCE"; failures=$((failures + 1)); }

# 2. A name the bash guard refuses (SQL and bash disagree): the rest are still
#    dropped, and the run is red.
printf '%s\n' yuzu_test_1700000000_a 'yuzu_test_1700000000_B' yuzu_test_1700000000_c > "$work/pass_a"
: > "$work/pass_b"
run_case "a refused name turns the run red" 1 2
grep -q "refusing suspicious name" "$work/out" \
  || { echo "FAIL: no refusal warning for the refused name"; failures=$((failures + 1)); }

# 3. The superuser check fails: pass A still drops, pass B is not run, and the
#    run is red (a failed read must not look like "not a superuser").
printf '%s\n' yuzu_test_1700000000_a yuzu_test_1700000000_b > "$work/pass_a"
printf '%s\n' yuzu_test_old_x > "$work/pass_b"
touch "$work/fail_super"
run_case "a failed superuser check turns the run red" 1 2
rm -f "$work/fail_super"

# 4. Pass A's FORCE drops time out (or fail on privileges, a server error): pass B's
#    drop still runs, and the run is red. (Pass B failing without FORCE is the
#    designed veto of a racing connection and stays green.)
printf '%s\n' yuzu_test_1700000000_a yuzu_test_1700000000_b > "$work/pass_a"
printf '%s\n' yuzu_test_old_x > "$work/pass_b"
touch "$work/fail_force"
run_case "a failed FORCE drop turns the run red" 1 1
grep -q "FORCE drop of yuzu_test_1700000000_a failed (timed out after 60 s)" "$work/out" \
  || { echo "FAIL: the FORCE-drop warning does not say it timed out"; failures=$((failures + 1)); }
rm -f "$work/fail_force"

# 5. Pass B's drop (no FORCE) fails because a connection raced in: that is the
#    designed veto, so the database stays and the run stays green.
printf '%s\n' yuzu_test_1700000000_a > "$work/pass_a"
printf '%s\n' yuzu_test_old_x > "$work/pass_b"
touch "$work/fail_plain"
run_case "a vetoed pass-B drop stays green" 0 1
rm -f "$work/fail_plain"

if (( failures )); then
  echo "$failures failure(s)"
  exit 1
fi
echo "all sweep CRLF checks passed"
