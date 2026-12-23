#!/bin/sh
# TASK-005 spike: build and run benchmark/spike_fwd_rev.c (reverse-pass gate vs
# today's scan_one). Prototype only. From the repo root, after
# `bundle exec rake compile`:
#
#   benchmark/run_spike_fwd_rev.sh [part] [n_fuzz] [seed]
#
# part: all (default), diff, shapes, whole, corpus, cost, runs, limits, or build (compile only,
# then run benchmark/spike_out/spike_fwd_rev directly, e.g. several diff seeds at once).
# The worst-case search counts DFA steps instead of time:
#   benchmark/spike_out/spike_steps <corpora> <samples> prefixes [shards] [shard]
#
# Inputs land in benchmark/spike_out/ (untracked; delete when done).
# scan_one is copied out of matcher.c at build time and patched, once for the
# reverse-pass gate (modes 1 and 2), once for the failed-state memo (mode 3) and
# once for the fast path both hand over from, so the prototype always runs today's exact forward logic; the build stops if a
# patch no longer applies.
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
original = src[start:end]
fn = original

def patch(old, new):
    global fn
    assert fn.count(old) == 1, "patch no longer applies: " + old[:60]
    fn = fn.replace(old, new)

SIG = ("static size_t scan_one(int p, scan_state_t *state, const char *input, size_t len,\n"
       "                       mm_match_t *out, size_t max, size_t count) {")
ARGS = ("(int p, scan_state_t *state, const char *input, size_t len,\n"
        "                       mm_match_t *out, size_t max, size_t count, ")
SLOW = "static __attribute__((noinline)) size_t "

# Modes 2 and 3: today's loop, handing the rest of the input to a slow function
# after the first attempt that read more than LAZY_THRESHOLD bytes for nothing:
# all of a failed attempt, or what a match read past its own end.
patch(SIG, "static size_t scan_one_lazy" + ARGS + "int mode) {")
patch("        } else {\n            pos++;\n        }\n    }\n    return count;",
      "        } else {\n"
      "            if (sp - pos > LAZY_THRESHOLD)\n"
      "                return scan_rest(mode, p, state, input, len, out, max, count, pos + 1);\n"
      "            pos++;\n"
      "        }\n    }\n    return count;")
patch("            pos = (span == 0) ? pos + 1 : resume;\n",
      "            pos = (span == 0) ? pos + 1 : resume;\n"
      "            if (sp > pos + LAZY_THRESHOLD)\n"
      "                return scan_rest(mode, p, state, input, len, out, max, count, pos);\n")
lazy = fn

# Reverse gate: skip positions where no match can start (after today's filters ran).
fn = original
patch(SIG, SLOW + "scan_one_fr" + ARGS + "size_t from,\n                       const uint8_t *starts) {")
patch("    size_t pos = 0;\n", "    size_t pos = from;\n")
patch("        size_t match_end = (size_t)-1;\n        size_t sp = pos;\n",
      "        if (!starts[pos]) {\n"
      "            pos++;\n"
      "            while (pos <= len && !starts[pos]) pos++;\n"
      "            continue;\n"
      "        }\n"
      "        size_t match_end = (size_t)-1;\n        size_t sp = pos;\n")
gate = fn

# Mode 3, TASK-006: remember the DFA state each failed attempt had at each
# position. A later attempt in the same state at the same position has the same
# future, so it cannot match either.
fn = original
patch(SIG, SLOW + "scan_one_memo" + ARGS + "size_t from) {")
patch("    size_t pos = 0;\n    while (pos <= len) {\n",
      "    size_t m_lo = 0, m_hi = 0;   /* memo[] is valid in [m_lo, m_hi) */\n"
      "    size_t pos = from;\n    while (pos <= len) {\n")
patch("""            int st = 0;
            while (st != DFA_DEAD) {
                if (d->matched[st] && sp - pos >= eng->min_len) match_end = sp;
                if (sp == len) break;
                int next = d->trans[st * 256 + (unsigned char)input[sp]];
                if (next == TRANS_UNFILLED)
                    next = dfa_compute_trans(eng, sst, st, (unsigned char)input[sp]);
                st = next;
                sp++;
            }
""", """            int st = 0;
            if (pos >= m_hi) {   /* nothing remembered ahead: today's loop, capped */
                size_t cap = len - pos > LAZY_THRESHOLD ? pos + LAZY_THRESHOLD : len;
                while (st != DFA_DEAD) {
                    if (d->matched[st] && sp - pos >= eng->min_len) match_end = sp;
                    if (sp == cap) break;
                    int next = d->trans[st * 256 + (unsigned char)input[sp]];
                    if (next == TRANS_UNFILLED)
                        next = dfa_compute_trans(eng, sst, st, (unsigned char)input[sp]);
                    st = next;
                    sp++;
                }
                if (st != DFA_DEAD && sp < len) { memo_reserve(len); m_lo = m_hi = sp; }
            }
            if (st != DFA_DEAD && (sp < len || sp < m_hi)) {
                int *memo = g_memo;
                while (st != DFA_DEAD) {
                    if (d->matched[st] && sp - pos >= eng->min_len) match_end = sp;
                    if (sp >= m_lo) {
                        if (sp < m_hi) { if (MEMO_HIT(memo[sp], st)) break; }
                        else m_hi = sp + 1;
                        memo[sp] = st;
                    }
                    if (sp == len) break;
                    int next = d->trans[st * 256 + (unsigned char)input[sp]];
                    if (next == TRANS_UNFILLED)
                        next = dfa_compute_trans(eng, sst, st, (unsigned char)input[sp]);
                    st = next;
                    sp++;
                }
            }
            /* States up to a match do lead to one: forget them. */
            if (match_end != (size_t)-1 && match_end + 1 > m_lo) {
                m_lo = match_end + 1;
                if (m_hi < m_lo) m_hi = m_lo = 0;
            }
""")
memo = fn

p = open(proto).read()
copy = original.replace("static size_t scan_one(int p,", "static size_t scan_one_copy(int p,")
for mark, body in (("/*@@SCAN_ONE_FR@@*/", gate), ("/*@@SCAN_ONE_MEMO@@*/", memo),
                   ("/*@@SCAN_ONE_LAZY@@*/", lazy), ("/*@@SCAN_ONE_COPY@@*/", copy)):
    body = body.replace("sp++;", "sp++; STEP();")   # counted only with -DCOUNT_STEPS
    assert p.count(mark) == 1
    p = p.replace(mark, body)
open(out, "w").write(p)
PY

build() {   # name, extra flags
  cc -O2 -D_GNU_SOURCE $2 -I"$EXT" -I"$ROOT/benchmark" \
     -DMATCHER_SRC="\"$EXT/matcher.c\"" \
     "$OUT/spike_fwd_rev_gen.c" "$EXT/patterns.c" -lpthread -o "$OUT/$1"
}
build spike_fwd_rev ""
build spike_steps "-DCOUNT_STEPS"
build spike_t256 "-DLAZY_THRESHOLD=256"
build spike_t64 "-DLAZY_THRESHOLD=64"
build spike_broken "-DMEMO_HIT(a,b)=1"

[ "${1:-all}" = build ] && exit 0
"$OUT/spike_fwd_rev" "$OUT/corpus_log.bin" "$OUT/corpus_json.bin" "$OUT/samples.bin" "${1:-all}" "${2:-2000}" "${3:-1}"
