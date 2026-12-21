#!/usr/bin/env bash
# test_cflite_corpus_check.sh - contract net for cflite-pr.yml's "Check stored
# corpora" step (#10137). Runs the real step body against a stub `gh`, and
# pins that run_fuzzers gets the real token only when the step says so.
#
# Run:  bash tests/shell/test_cflite_corpus_check.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WF="$ROOT/.github/workflows/cflite-pr.yml"
command -v jq >/dev/null 2>&1 || { echo "  [skip] jq not installed"; exit 0; }
TMP="$(mktemp -d "${TMPDIR:-/tmp}/yuzu-cflite-corpus.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
pass=0 fail=0
check() { if [ "$2" = "$3" ]; then printf '  [pass] %s\n' "$1"; pass=$((pass+1)); else printf '  [FAIL] %s\n         expected: %s\n         actual:   %s\n' "$1" "$2" "$3"; fail=$((fail+1)); fi; }

python3 "$ROOT/tests/shell/extract_run_block.py" "$WF" "$TMP/step.sh" --name "Check stored corpora" || exit 2

mkdir -p "$TMP/bin"
# LIVE: targets with a live corpus. EXPIRED: only an expired one. BROKEN: HTTP error.
cat > "$TMP/bin/gh" <<'STUB'
#!/usr/bin/env bash
echo "$2" >> "$LOG"
[ "$1" = api ] && [ "$3" = --jq ] || exit 99
t="${2#*name=cifuzz-corpus-}"; t="${t%%&*}"
case " ${BROKEN:-} " in *" $t "*) echo "HTTP 403" >&2; exit 1;; esac
body='{"total_count":0,"artifacts":[]}'
case " ${EXPIRED:-} " in *" $t "*) body='{"total_count":1,"artifacts":[{"expired":true}]}';; esac
case " ${LIVE:-} " in *" $t "*) body='{"total_count":2,"artifacts":[{"expired":true},{"expired":false}]}';; esac
printf '%s' "$body" | jq -r "$4"
STUB
chmod +x "$TMP/bin/gh"

run_step() { # run_step <target>...   (env LIVE / EXPIRED / BROKEN)
  rm -rf "$TMP/ws"; mkdir -p "$TMP/ws/build-out"; : > "$TMP/log"; : > "$TMP/output"
  local t
  for t in "$@"; do touch "$TMP/ws/build-out/$t" "$TMP/ws/build-out/${t}_seed_corpus.zip" "$TMP/ws/build-out/$t.options"; done
  PATH="$TMP/bin:$PATH" GITHUB_REPOSITORY=o/r GITHUB_WORKSPACE="$TMP/ws" GITHUB_OUTPUT="$TMP/output" LOG="$TMP/log" \
    LIVE="${LIVE:-}" EXPIRED="${EXPIRED:-}" BROKEN="${BROKEN:-}" bash "$TMP/step.sh" >"$TMP/out" 2>"$TMP/err"
  rc=$?
}
calls() { wc -l < "$TMP/log" | tr -d ' '; }

LIVE="fuzz_a fuzz_b" run_step fuzz_a fuzz_b
check "all stored: exit 0"             "0" "$rc"
check "all stored: download"           "download=true" "$(cat "$TMP/output")"
check "all stored: one call per target" "2" "$(calls)"

LIVE="fuzz_a" run_step fuzz_a fuzz_new
check "one missing: exit 0"            "0" "$rc"
check "one missing: skipped"           "download=false" "$(cat "$TMP/output")"
check "one missing: names the target"  "1" "$(grep -c 'fuzz_new has no stored corpus' "$TMP/out")"

EXPIRED="fuzz_a" run_step fuzz_a
check "only expired: skipped"          "download=false" "$(cat "$TMP/output")"

LIVE="fuzz_b" BROKEN="fuzz_a" run_step fuzz_a fuzz_b
check "API error: exit 0"              "0" "$rc"
check "API error: skipped"             "download=false" "$(cat "$TMP/output")"
check "API error: stops at once"       "1" "$(calls)"

run_step
check "no targets: skipped"            "download=false" "$(cat "$TMP/output")"
check "no targets: no API call"        "0" "$(calls)"

echo "-- wiring --"
wiring=$(python3 - "$WF" <<'PY'
import sys, yaml
steps = yaml.safe_load(open(sys.argv[1]))["jobs"]["fuzz"]["steps"]
names = [s.get("name") for s in steps]
b, c, r = (names.index(n) for n in ("Build fuzzers", "Check stored corpora", "Run fuzzers"))
want = "${{ steps.corpora.outputs.download == 'true' && secrets.GITHUB_TOKEN || 'corpus-download-skipped' }}"
print("ok" if b < c < r and steps[c]["id"] == "corpora" and steps[r]["with"]["github-token"] == want else "broken")
PY
)
check "run_fuzzers token follows the step" "ok" "$wiring"

echo "  ---"
echo "  ${pass} passed, ${fail} failed"
[ "$fail" = 0 ]
