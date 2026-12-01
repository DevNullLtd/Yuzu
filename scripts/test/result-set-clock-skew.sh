#!/usr/bin/env bash
# Run the result-set clock checks with a skewed client and a separate PostgreSQL server.
# Usage: bash scripts/test/result-set-clock-skew.sh BUILD_DIR /absolute/path/to/libfaketime.so.1
set -euo pipefail

if [[ $# != 2 || ! -x "$1/tests/yuzu_server_tests" || "$2" != /* || ! -r "$2" ]]; then
    echo "usage: $0 BUILD_DIR /absolute/path/to/libfaketime.so.1" >&2
    exit 2
fi
: "${YUZU_TEST_POSTGRES_DSN:?set the DSN of the test PostgreSQL server}"
binary="$1/tests/yuzu_server_tests"
shim="$2"
filter='[result_set][clock_skew],ResultSetStore: async create -> materialize*'
for days in +2 -2; do
    real=$(date +%s)
    (
        export LD_PRELOAD="$shim" FAKETIME="${days}d" FAKETIME_DONT_FAKE_MONOTONIC=1
        observed=$(date +%s)
        error=$((observed - real - days * 86400))
        if (( error < -2 || error > 2 )); then
            echo "libfaketime did not apply the expected ${days}-day offset" >&2
            exit 1
        fi
        echo "Testing with application clock offset ${days} days"
        "$binary" "$filter"
    )
done
