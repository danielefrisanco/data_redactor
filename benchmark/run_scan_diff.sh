#!/bin/sh
# Check that the engine finds the same matches with and without its fast way over
# long runs (benchmark/ci_scan_diff.c). Used by CI and runnable from the repo root:
#
#   benchmark/run_scan_diff.sh                      the CI gate, seed 0
#   benchmark/run_scan_diff.sh fuzz N SEED          N more inputs
#   benchmark/run_scan_diff.sh recorded FILE        inputs from a file
#   benchmark/run_scan_diff.sh time FILE...         speed on whole files
#
# AGAINST=main (any git revision) compares with the engine of that revision.
# Without it, the reference is today's matcher.c without next_match_remembering.
#
# The CI gate runs under ASan/UBSan, then breaks the engine on purpose, one way at
# a time, and fails if the comparison doesn't notice.
#
# POSIX sh (not bash): kept consistent with run_asan_fuzz.sh.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EXT="$ROOT/ext/data_redactor"
SRC="$EXT/matcher.c"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
CC="${CC:-cc}"

# patched OUT SED-EXPRESSION: a copy of matcher.c with one line changed.
patched() {
  sed "$2" "$SRC" > "$TMP/$1"
  if [ "$(diff "$SRC" "$TMP/$1" | grep -c '^>')" != 1 ]; then
    echo "run_scan_diff.sh: '$2' must change exactly one line of matcher.c" >&2
    exit 2
  fi
}

# copy OBJECT PREFIX SOURCE FLAGS: matcher.c compiled with its public names prefixed.
copy() {
  names=""
  for name in init add remove clear_custom scan resolve pattern_name pattern_count; do
    names="$names -Dmm_$name=$2_mm_$name"
  done
  # shellcheck disable=SC2086
  "$CC" $4 -D_GNU_SOURCE -I"$EXT" $names -c "$3" -o "$TMP/$1"
}

# build BINARY ENGINE-SOURCE FLAGS [EXTRA OBJECTS]
build() {
  # shellcheck disable=SC2086
  "$CC" $3 -D_GNU_SOURCE -I"$EXT" -DMATCHER_SRC="\"$2\"" "$ROOT/benchmark/ci_scan_diff.c" \
    "$EXT/patterns.c" ${4:-"$TMP/ref.o"} -lpthread -o "$TMP/$1"
}

if [ -n "${AGAINST:-}" ]; then
  git -C "$ROOT" show "$AGAINST:ext/data_redactor/matcher.c" > "$TMP/reference.c"
else
  patched reference.c 's/^#define LONG_RUN 32$/#define LONG_RUN ((size_t)-1)/'
fi
REF="$TMP/reference.c"

if [ $# -gt 0 ]; then
  # Ruby builds the gem with -O3 -fPIC, and a loss can be small at -O2 and large there.
  # Where the linker puts a function also changes its speed, even between identical
  # copies. Starting each one on a cache line makes that smaller.
  FAST="-O3 -fPIC -falign-functions=64"
  copy ref.o ref "$REF" "$FAST"
  copy ctl.o ctl "$REF" "$FAST"
  build scan_diff "$SRC" "$FAST -DWITH_CONTROL" "$TMP/ref.o $TMP/ctl.o"
  "$TMP/scan_diff" "$@"
  exit
fi

SAN="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all"
copy ref_san.o ref "$REF" "$SAN"
build scan_diff_san "$SRC" "$SAN" "$TMP/ref_san.o"
copy ref.o ref "$REF" -O2

# broken NAME WHAT SED-EXPRESSION
broken() {
  patched "$1.c" "$3"
  build "$1" "$TMP/$1.c" -O2
  status=0
  "$TMP/$1" fuzz 5000 2>/dev/null || status=$?
  if [ "$status" != 1 ]; then
    echo "FAIL: not noticed when broken on purpose: $2 (exit $status)" >&2
    return 1
  fi
  echo "PASS: noticed when broken on purpose: $2" >&2
}

# The parts don't depend on each other: run them side by side.
pids=""
for seed in 1 2 3; do
  ASAN_OPTIONS="halt_on_error=1:abort_on_error=1:detect_leaks=0" \
  UBSAN_OPTIONS="halt_on_error=1:abort_on_error=1:print_stacktrace=1" \
  "$TMP/scan_diff_san" fuzz 1000 "$seed" & pids="$pids $!"
done
broken state "ignores the remembered state" \
  's/else if (states\[sp\] == st) break;/else break;/' & pids="$pids $!"
broken late_over "starts remembering a byte late" \
  's/if (sp - pos >= LONG_RUN) { \*at = pos;/if (sp - pos >= LONG_RUN) { *at = pos + 1;/' & pids="$pids $!"
broken late_match "goes on a byte late after a match in a remembered run" \
  's/pos = (span == 0) ? pos + 1 : resume;/pos = (span == 0) ? pos + 1 : resume + (resume < memo.hi);/' & pids="$pids $!"
broken late_fail "goes on a byte late after a failed attempt in a remembered run" \
  's/^            pos++;$/            pos += 1 + (pos < memo.hi);/' & pids="$pids $!"
failed=0
for pid in $pids; do wait "$pid" || failed=1; done
exit "$failed"
