#!/usr/bin/env bash
# Build and test Grit (the C log watcher). The web app lives in the web-llm repository.
#   ./run.sh build         compile build/grit
#   ./run.sh test          compile and run every test
#   ./run.sh run [args]    run the watcher (see: ./run.sh run --help)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BUILD_DIR=build
CC="${CC:-gcc}"
# Needs libsqlite3 headers: Debian/Ubuntu `apt install libsqlite3-dev`, Arch `pacman -S sqlite`.
# C23 needs a recent compiler. If your gcc rejects -std=c23, run: STD=gnu2x ./run.sh test
STD="${STD:-c23}"
FLAGS=(-std="$STD" -O2 -Wall -Wextra -Wpedantic -pthread -Isrc)   # -O2 on purpose: some warnings only appear when optimizing
CORE=(src/core/watcher.c src/core/tracker.c src/db/db.c)

build() {
    mkdir -p "$BUILD_DIR"
    "$CC" "${FLAGS[@]}" -O2 src/main.c "${CORE[@]}" -lsqlite3 -o "$BUILD_DIR/grit"
    echo "built $BUILD_DIR/grit"
}

run_test() {   # run_test <name> <sources...>
    local name=$1; shift
    "$CC" "${FLAGS[@]}" -g tests/test_"$name".c "$@" -lsqlite3 -o "$BUILD_DIR/test_$name"
    echo "== $name"
    "$BUILD_DIR/test_$name"
}

case "${1:-}" in
    build) build ;;
    run) build; shift; exec "$BUILD_DIR/grit" "$@" ;;
    test)
        mkdir -p "$BUILD_DIR"
        for n in watcher_guard watcher_tail log_parser tracker redaction db pipeline; do
            run_test "$n" "${CORE[@]}" src/mentor/command_guard.c
        done
        run_test command_guard src/mentor/command_guard.c
        echo "ALL TESTS PASSED"
        ;;
    *) sed -n '2,6p' "$0"; exit 2 ;;
esac
