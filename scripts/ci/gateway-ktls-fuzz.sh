#!/usr/bin/env bash
# Runs the gateway kTLS handshake fuzz harness (gateway/apps/yuzu_gw/c_src/fuzz/)
# under libFuzzer with AddressSanitizer + UndefinedBehaviorSanitizer (LeakSanitizer
# included), for .github/workflows/gateway-ktls-fuzz.yml and for running by hand.
#
#   scripts/ci/gateway-ktls-fuzz.sh <seconds-per-mode> <work-dir>
#
# Both harness modes run at the same time, each for <seconds-per-mode>:
#   raw    (MODE 1) raw peer bytes cut into TLS records, seeded by seedgen;
#   client (MODE 2) a real OpenSSL client whose records are mutated in flight.
# <work-dir>/corpus/{raw,client} is read as the starting corpus if present (the
# workflow restores it from the cache), grown, then merge-minimised in place, so
# it is safe to save afterwards. Inputs that crash land in <work-dir>/crashes/,
# logs in <work-dir>/logs/.
#
# Exit status: non-zero when either mode finds a crash, leak, sanitizer report or
# timeout, AND when a run looks hollow (no runs at all, or a client run that never
# completed a handshake), so a harness that silently stops reaching the deep
# states fails rather than passing green.
#
# Needs clang with libFuzzer (Ubuntu: clang + libclang-rt-<ver>-dev), OpenSSL 3
# headers (libssl-dev), <linux/tls.h> (linux-libc-dev), openssl(1). Linux only.
# CC overrides the compiler. KTLS_FUZZ_REDACT_INPUTS=1 (a public run) prints no
# log text, only each mode's statistics, and strips input bytes from
# every log (libFuzzer's hex, escaped and Base64 dumps of a crashing input and
# the bytes of dictionary entries) before any is printed, and again on exit
# however the script ends, failing closed: a log it cannot redact is replaced by
# a placeholder. The workflow sets it on every run, since its logs are public
# (SECURITY.md). GITHUB_STEP_SUMMARY, when set, gets each mode's statistics and
# corpus size.
set -euo pipefail

if [ $# -ne 2 ] || ! [[ "$1" =~ ^[1-9][0-9]*$ ]]; then
    echo "usage: $0 <seconds-per-mode> <work-dir>" >&2
    exit 2
fi
secs=$1
work=$2
cc=${CC:-clang}
fuzz_src="$(cd "$(dirname "$0")/../../gateway/apps/yuzu_gw/c_src/fuzz" && pwd)"

mkdir -p "$work"/{bin,certs,corpus/raw,corpus/client,crashes,logs}
work="$(cd "$work" && pwd)"

# A throwaway self-signed P-256 certificate: the server's certificate, the
# witnessing contexts' CA (KTLS_CA defaults to it) and the certificate the
# client presents. Generated per run, never committed.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=yuzu-ktls-fuzz -keyout "$work/certs/key.pem" -out "$work/certs/cert.pem" 2>/dev/null
export KTLS_CERT="$work/certs/cert.pem" KTLS_KEY="$work/certs/key.pem"

read -r -a ssl_cflags <<<"$(pkg-config --cflags openssl 2>/dev/null || true)"
read -r -a ssl_libs <<<"$(pkg-config --libs openssl 2>/dev/null || echo "-lssl -lcrypto")"
# -fno-sanitize-recover: a UBSan report aborts the input instead of printing and
# carrying on, so libFuzzer records it as a crash.
san=(-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined -DKTLS_FUZZ)
"$cc" "${san[@]}" -fsanitize=fuzzer -DMODE=1 "${ssl_cflags[@]}" "$fuzz_src/ktls_fuzz.c" -o "$work/bin/fuzz_raw" "${ssl_libs[@]}"
"$cc" "${san[@]}" -fsanitize=fuzzer -DMODE=2 "${ssl_cflags[@]}" "$fuzz_src/ktls_fuzz.c" -o "$work/bin/fuzz_client" "${ssl_libs[@]}"
"$cc" "${san[@]}" "${ssl_cflags[@]}" "$fuzz_src/seedgen.c" -o "$work/bin/seedgen" "${ssl_libs[@]}"

export ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:symbolize=1"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"

# Seeds: complete client->server handshakes (seedgen's header). Fixed names, so
# a restored corpus is refreshed rather than accumulating copies.
"$work/bin/seedgen" "$work/corpus/raw" 2>"$work/logs/seedgen.log"

run_mode() { # <mode> <binary>
    "$work/bin/$2" -max_total_time="$secs" -timeout=10 -rss_limit_mb=2048 \
        -print_final_stats=1 -artifact_prefix="$work/crashes/$1-" \
        "$work/corpus/$1" >"$work/logs/$1.log" 2>&1
}
run_mode raw fuzz_raw &
raw_pid=$!
run_mode client fuzz_client &
client_pid=$!
rc=0
wait "$raw_pid" || { echo "::error title=kTLS fuzz::raw mode failed (exit $?); reproduce locally, a public run publishes no logs" >&2; rc=1; }
wait "$client_pid" || { echo "::error title=kTLS fuzz::client mode failed (exit $?); reproduce locally, a public run publishes no logs" >&2; rc=1; }

redact() {
    # libFuzzer prints a crashing unit of up to 256 bytes as a hex array, then as
    # an escaped string on the next line, and later as "Base64: ..."; mutation
    # lines name dictionary entries with their bytes (DE: "...")
    if ! awk 'skip { skip = 0; print "[input redacted]"; next }
              /^0x[0-9a-fA-F]+(,0x[0-9a-fA-F]+)*,?$/ { skip = 1; print "[input redacted]"; next }
              /^Base64: / { print "Base64: [redacted]"; next }
              { gsub(/DE: "[^"]*"/, "DE: \"[redacted]\""); print }' "$1" >"$1.tmp" \
            || ! mv "$1.tmp" "$1"; then
        rm -f "$1.tmp"
        echo "[log withheld: redaction failed]" >"$1" || rm -f "$1"
    fi
}
redact_all() {
    local f
    for f in "$work"/logs/*.log; do
        [ -e "$f" ] && redact "$f"
    done
    return 0
}
if [ "${KTLS_FUZZ_REDACT_INPUTS:-0}" = 1 ]; then
    trap redact_all EXIT
    redact_all
fi

for mode in raw client; do
    # A public run prints no log text: a sanitizer report names the faulting
    # function and line of a pre-authentication parser (SECURITY.md); its
    # statistics line below is all it shows. A local run prints the tail.
    if [ "${KTLS_FUZZ_REDACT_INPUTS:-0}" != 1 ]; then
        tail -n 40 "$work/logs/$mode.log"
    fi
    # The harness prints, at exit: runs=N steps continue=C tx_ready=T done=D error=E
    stats=$(grep -E '^ktls_fuzz: runs=' "$work/logs/$mode.log" | tail -n 1 || true)
    runs=$(sed -nE 's/.*runs=([0-9]+).*/\1/p' <<<"$stats")
    done_n=$(sed -nE 's/.* done=([0-9]+).*/\1/p' <<<"$stats")
    echo "$mode: ${stats:-no harness statistics line}"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        echo "- $mode: ${stats:-no harness statistics line}" >>"$GITHUB_STEP_SUMMARY"
    fi
    if [ "$rc" -eq 0 ]; then
        if [ -z "$runs" ] || [ "$runs" -eq 0 ]; then
            echo "::error title=kTLS fuzz::$mode mode reported no runs (hollow run)" >&2; rc=1
        elif [ "$mode" = client ] && { [ -z "$done_n" ] || [ "$done_n" -eq 0 ]; }; then
            echo "::error title=kTLS fuzz::client mode completed no handshake (hollow run)" >&2; rc=1
        fi
    fi
done
[ "$rc" -eq 0 ] || exit "$rc"

# Merge-minimise each corpus so what is saved stays small.
for mode in raw client; do
    bin=fuzz_raw; [ "$mode" = client ] && bin=fuzz_client
    rm -rf "$work/corpus/$mode.min" && mkdir "$work/corpus/$mode.min"
    "$work/bin/$bin" -merge=1 "$work/corpus/$mode.min" "$work/corpus/$mode" >"$work/logs/$mode-merge.log" 2>&1
    rm -rf "$work/corpus/$mode" && mv "$work/corpus/$mode.min" "$work/corpus/$mode"
    line="$mode corpus: $(find "$work/corpus/$mode" -type f | wc -l) files, $(du -sh "$work/corpus/$mode" | cut -f1)"
    echo "$line"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "- $line" >>"$GITHUB_STEP_SUMMARY"; fi
done
