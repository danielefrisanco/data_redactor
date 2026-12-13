#!/bin/sh
# TASK-005 spike: build and run benchmark/spike_fwd_rev.c (reverse-pass gate vs
# today's scan_one). Prototype only. From the repo root, after
# `bundle exec rake compile`:
#
#   benchmark/run_spike_fwd_rev.sh [n_fuzz]
#
# Inputs land in benchmark/spike_out/ (untracked; delete when done).
# scan_one is copied out of matcher.c at build time and patched in two places,
# so the prototype always runs today's exact forward logic; the build stops if
# either patch no longer applies.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EXT="$ROOT/ext/data_redactor"
OUT="$ROOT/benchmark/spike_out"
mkdir -p "$OUT"

if [ ! -f "$OUT/samples.bin" ]; then
  (cd "$ROOT" && SPIKE_SAMPLES_OUT="$OUT/samples.bin" bundle exec rspec spec/patterns_spec.rb \
     -r ./benchmark/spike_fwd_rev_samples.rb >/dev/null)
fi
if [ ! -f "$OUT/corpus_log.bin" ]; then
  (cd "$ROOT" && bundle exec ruby -r ./benchmark/support/corpus -e '
     File.binwrite(ARGV[0], Corpus.log_file(mb: 1))
     j = Corpus.json_blob
     File.binwrite(ARGV[1], (j + "\n") * (1_048_576 / (j.bytesize + 1)))' \
     "$OUT/corpus_log.bin" "$OUT/corpus_json.bin")
fi

python3 - "$EXT/matcher.c" "$ROOT/benchmark/spike_fwd_rev.c" "$OUT/spike_fwd_rev_gen.c" <<'PY'
import sys
matcher, proto, out = sys.argv[1:4]
src = open(matcher).read()
start = src.index("static size_t scan_one(int p,")
end = src.index("\n}\n", start) + 3
fn = src[start:end]

def patch(old, new):
    global fn
    assert fn.count(old) == 1, "patch no longer applies: " + old[:60]
    fn = fn.replace(old, new)

patch("static size_t scan_one(int p, scan_state_t *state, const char *input, size_t len,\n"
      "                       mm_match_t *out, size_t max, size_t count) {",
      "static size_t scan_one_fr(int p, scan_state_t *state, const char *input, size_t len,\n"
      "                       mm_match_t *out, size_t max, size_t count,\n"
      "                       const uint8_t *starts, int mode) {")
# Gate: skip positions where no match can start (after today's filters ran).
patch("        size_t match_end = (size_t)-1;\n        size_t sp = pos;\n",
      "        if (starts && !starts[pos]) {\n"
      "            pos++;\n"
      "            while (pos <= len && !starts[pos]) pos++;\n"
      "            continue;\n"
      "        }\n"
      "        size_t match_end = (size_t)-1;\n        size_t sp = pos;\n")
# Lazy mode: the first failed attempt longer than LAZY_THRESHOLD turns the gate on.
patch("        } else {\n            pos++;\n        }\n    }\n    return count;",
      "        } else {\n"
      "            if (mode == 2 && !starts && sp - pos > LAZY_THRESHOLD)\n"
      "                starts = rev_starts(p, input, len);\n"
      "            pos++;\n"
      "        }\n    }\n    return count;")

p = open(proto).read()
assert p.count("/*@@SCAN_ONE_FR@@*/") == 1
open(out, "w").write(p.replace("/*@@SCAN_ONE_FR@@*/", fn))
PY

cc -O2 -D_GNU_SOURCE -I"$EXT" -I"$ROOT/benchmark" \
   -DMATCHER_SRC="\"$EXT/matcher.c\"" \
   "$OUT/spike_fwd_rev_gen.c" "$EXT/patterns.c" -lpthread -o "$OUT/spike_fwd_rev"

"$OUT/spike_fwd_rev" "$OUT/corpus_log.bin" "$OUT/corpus_json.bin" "$OUT/samples.bin" "${1:-2000}"
