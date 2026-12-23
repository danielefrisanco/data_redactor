# TASK-005 spike: a linear scan for the engine

**Status: complete. The user chose option 1 on 2026-12-23.** Measured 2026-12-13 and
2026-12-23 against `scan_one` as it is on `main` after 0.18.1's TASK-008.

**Recommendation: option 1, the failed-state memo (TASK-006), with a hand-over after an
attempt that reads more than 32 bytes for nothing.** Both candidates give today's exact output
and are linear for every built-in on every shape tried. The memo costs a few percent on normal
text and is the much smaller change.

## Problem

`scan_one` (`ext/data_redactor/matcher.c`) tries a match at every start byte and runs the
DFA until it dies. When a failed attempt runs far, the next start repeats almost all of
it, and the cost is quadratic in the length of the run.

**Four built-ins are affected, not two.** The first profiling used runs of one letter and
found `email` and `uri_with_password`. Repeating a pattern's own opening text finds two
more:

| pattern | input that triggers it | cost |
|---|---|---|
| `email`, `uri_with_password` | `xxxx…` | 2.2 s for the two at 32 KB |
| `keyname_anchored_secret` | `tokentoken…` | 410 steps per byte at 4 KB, doubles with the size |
| `aws_s3_presigned_url` | `https://mybucket.s3.amazonaws.com/` repeated | 61 steps per byte at 4 KB, doubles with the size |

`jwt` on `eyJeyJ…` costs up to 84 steps per byte, but that is a constant: its segments are
capped at 255.

## Options measured

Options 1 and 3b keep today's loop and hand the rest of the input to a separate slow function
after the first attempt that read more than 32 bytes for nothing: all of a failed attempt, or
what a match read past its own end. An earlier version had the checks inside the hot loop and
cost 9% (reverse) and 16% (memo) on normal text; the hand-over removed most of that.

- **Option 1, memo (mode 3).** Remember the DFA state each attempt had at each position. A
  later attempt in the same state at the same position has the same future, and its span is
  shorter, so `min_len` cannot rescue it: stop there. After a match, forget the states up to
  its end.
- **Option 3a, reverse pass always (mode 1).** Run the reversed pattern backwards over the
  input first, marking every position where a match can start; skip the others.
- **Option 3b, reverse pass on demand (mode 2).** The same, but only after the hand-over.

Option 2 (skip the leading run for two patterns) was rejected as an engine fix, and the two
new patterns confirm it: it would not have covered them. Option 4 is to change nothing.

## Results

All numbers are for the final design unless a line says otherwise.

**Output.** 0 mismatches against today's engine for modes 1, 2 and 3, each with the 89
built-ins and again with 7 more patterns added:

- 1,500 random inputs (9 seeds), 106 spec samples and both 1 MB corpora;
- 45,792 targeted inputs: a long run that fails, joined to a cut sample and then a whole one,
  so that a real match starts inside text an earlier attempt already read.

The targeted inputs are there because random ones are a weak test of the memo: with a memo
broken on purpose to ignore the state, only 1 of 258 inputs of the earlier check differed. The
same broken memo now fails on 91 of 5,088 targeted inputs (`spike_broken`). An earlier version also
passed 5,000 random inputs for modes 1 and 2; that output was not kept.

**Linearity**, 16 KB → 32 KB (4 is quadratic, 2 is linear):

| shape | today | 3a always | 3b on demand | 1 memo |
|---|---|---|---|---|
| `x…x` | 4.14 | 1.83 | 1.93 | 2.03 |
| `x…x@x` | 3.96 | 1.86 | 2.06 | 2.03 |
| `a…a://b` | 3.99 | 1.93 | 2.03 | 2.03 |
| random base64 | 1.93 | 1.92 | 2.06 | 2.04 |

A search over 15,603 inputs (every sample cut at each word start, at every length up to 48,
repeated to 4 KB), counting DFA steps per pattern, found nothing quadratic with 3b or the
memo. The worst was `jwt` at 84 steps per byte with the memo; `email` reached 23 with either.

**Normal text**, 1 MB, best of 15, runs rotated, two runs:

| corpus | today | 3a always | 3b on demand | 1 memo | control |
|---|---|---|---|---|---|
| log | 96.4 / 101.9 ms | +52% / +50% | +2.1% / +2.4% | +1.6% / +2.5% | −0.9% / −5.7% |
| JSON | 89.8 / 97.2 ms | +60% / +58% | −12.3% / −12.0% | +3.5% / +3.5% | +0.3% / 0.0% |

The control is today's code compiled the same way as the prototypes. It should read 0%, and
once it was 5.7% off, so differences of a few percent are not reliable. Measured against the
control, the memo cost up to 9% on the log corpus in that run. Earlier versions of the
hand-over, at thresholds 32 to 256, cost +2% to +7% against today.

**One call on 1 MB, no windows:**

| input | today | 3b on demand | 1 memo |
|---|---|---|---|
| `x…x` | about 34 min (extrapolated in TODO.md) | 32 ms | 44 ms |
| `passwordpassword…` | not measured | 39 ms | 56 ms |
| `eyJeyJ…` | not measured | 45 ms | 455 ms (`jwt`'s constant) |
| random base64 | not measured | 111 ms | 141 ms |
| log | not measured | 105 ms | 104 ms |

**Threshold**, 256 KB of `x` runs of one length:

| run length | today | memo, 256 | memo, 64 | memo, 32 |
|---|---|---|---|---|
| 60 | 39 ms | 38 ms | 39 ms | 15 ms |
| 250 | 136 ms | 132 ms | 16 ms | 11 ms |
| 1000 | 510 ms | 41 ms | 11 ms | 10 ms |

Below the threshold nothing changes, so a low one matters. In the earlier runs 32 cost no more
than 256 on normal text.

## Questions

1. **Does it reproduce `scan_one` byte for byte?** Yes in every check above. The forward scan
   is today's code, so resuming, trimming, `min_len`, anchors and the NFA fallback stay as they
   are; both options only skip attempts that would have failed. The digit and IBAN group passes
   are separate functions and are not touched. The question's three-DFA design was not needed.
2. **What does the reversed program cost?** Swapping the children of each concatenation and
   reusing `emit_node` is enough. It takes 1 ms at load and a second 412 KB of programs. The
   reverse DFA reached about 7,400 states on these inputs, at 1 KB each: about 7.4 MB per thread.
   Other inputs can add more, so it would need a cap. The memo needs neither, only 4 bytes per
   input byte (256 KB per thread for a 64 KB window), allocated the first time it is needed.
3. **Does it hold for custom patterns?** It gives the same output for the 7 tried, but
   `add_pattern` patterns do not use this engine: they run through POSIX `regexec`. Neither
   option speeds them up.
4. **Throughput and linearity?** See the tables.
5. **Can the built-ins drop the windows?** Time no longer prevents it, but two things still do:
   the output buffer is sized at 11 bytes per input byte (default placeholder) and the event
   buffer at 6, for the whole call, and custom patterns share the same call. What a linear scan
   allows at once is a much larger overlap, and a window that grows without a quadratic
   penalty, which closes most of the long-match leak at cuts. Dropping the windows is a
   separate task.

## Limits

Neither option makes every possible pattern linear. No built-in has these shapes, so this
limits future patterns, not today's. 8 KB → 16 KB, one pattern:

| pattern, input | today | 3b on demand | 1 memo |
|---|---|---|---|
| `[a-z]+_[0-9]+$` on `x…` | 2,248 ms, ratio 4.0 | 0.3 ms, ratio 2.0 | **2,205 ms, ratio 4.0** |
| `a([ax]*b)?` on `a…` | 256 ms, ratio 4.0 | **256 ms, ratio 4.0** | 0.2 ms, ratio 2.0 |

- **An unbounded pattern ending in `$`** always runs on the NFA, which has no single state to
  remember. The memo does nothing there. 0 of the 89 built-ins always run on the NFA.
- **A short match that reads far past its end** defeats the reverse pass, because every start
  is a real one. The memo handles it only because the hand-over also counts what a match read
  past its end.
- **One state per position.** A pattern whose attempts reach different states at the same
  position, over and over, could still be slow with the memo. No built-in did in the search.

New built-ins should be run through the search.

## Why option 1

| | memo | reverse on demand |
|---|---|---|
| Output identical | yes | yes |
| Normal text, final design | +2% to +4% | −12% to +2% |
| Worst case for the built-ins | linear, `jwt` constant stays | linear, 1.3 to 2.3 times faster, 10 times on `eyJ…` |
| New code | about 50 lines around one loop | a reversed compiler path, a second lazy DFA, a gate |
| Extra memory per thread | 4 bytes per input byte, on demand | 1 byte per input byte, plus a DFA that reached 7.4 MB and needs a cap |

The gain that matters is from minutes to milliseconds, and both give it. The reverse pass is
faster on hostile input and on JSON, but it adds a second automaton to maintain. If the memo
ever proves too slow, the reverse pass can take its place in the slow function without touching
the fast path.

## What follows

- TASK-006 now covers all four patterns, with timing-ratio specs on an `x` run, `tokentoken…`
  and a repeated S3 host. It accepts up to 5% on normal text instead of "not worse than before".
- The TODO.md entry still suspects `aws_secret_access_key` and the digit patterns. They are not
  quadratic. TASK-006 or TASK-007, whichever ships first, corrects it.
- TASK-007 has to list the four patterns if it ships before TASK-006.
- The prototype stops working once `scan_one` changes, so TASK-006 decides whether to delete it.

## Reproducing

`benchmark/run_spike_fwd_rev.sh [part]` builds and runs the prototype
(`benchmark/spike_fwd_rev.c`, samples from `benchmark/spike_fwd_rev_samples.rb`). It copies
`scan_one` out of `matcher.c` and patches it at build time, so it stops if the engine changes.
Nothing under `ext/` is modified. Generated files go to `benchmark/spike_out/`, untracked.
