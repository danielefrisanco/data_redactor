# TASK-005 spike: a linear scan for the engine

**Status: complete. The user chose option 1 on 2026-12-23.** Measured 2026-12-13 and 2026-12-23 against
`scan_one` as it is on `main` after 0.18.1's TASK-008.

**Recommendation: option 1, the failed-state memo (TASK-006), with a hand-over after a
failed attempt longer than 32 bytes.** Both candidates give today's exact output and are
linear on every shape tried. They cost the same on normal text, so the simpler one wins.

## Problem

`scan_one` (`ext/data_redactor/matcher.c`) tries a match at every start byte and runs the
DFA until it dies. When a failed attempt runs far, the next start repeats almost all of
it, and the cost is quadratic in the length of the run.

**Four built-ins are affected, not two.** The first profiling used runs of one letter and
found `email` and `uri_with_password`. Repeating a pattern's own opening text finds two
more:

| pattern | input that triggers it | 32 KB, or steps per byte at 4 KB |
|---|---|---|
| `email`, `uri_with_password` | `xxxx…` | 2.3 s for the two at 32 KB |
| `keyname_anchored_secret` | `tokentoken…` | 410 steps per byte, doubles with the size |
| `aws_s3_presigned_url` | `https://mybucket.s3.amazonaws.com/` repeated | 61 steps per byte, doubles with the size |

`jwt` on `eyJeyJ…` costs up to 84 steps per byte, but that is a constant: its segments are
capped at 255.

## Options measured

Both keep today's loop and hand the rest of the input to a separate slow function after the
first failed attempt longer than a threshold. An earlier version had the checks inside the
hot loop and cost 9% (reverse) and 16% (memo) on normal text; the hand-over removed most of
that.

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

**Output.** 0 mismatches against today's engine for modes 1, 2 and 3, at the final
threshold: 1,500 random inputs (10 seeds), 106 spec samples and both 1 MB corpora, each with
the 89 built-ins and again with 6 anchored patterns added. The random inputs include runs of
`token`, `password`, `eyJ`, `https://` and S3 hosts. The first design also passed 5,000
random inputs for modes 1 and 2.

**Linearity**, 16 KB → 32 KB (4 is quadratic, 2 is linear):

| shape | today | 3a always | 3b on demand | 1 memo |
|---|---|---|---|---|
| `x…x` | 3.97 | 1.73 | 1.96 | 2.02 |
| `x…x@x` | 4.12 | 1.92 | 1.98 | 1.99 |
| `a…a://b` | 4.09 | 1.87 | 1.82 | 1.99 |
| random base64 | 1.87 | 1.90 | 2.00 | 2.07 |

A search over 15,603 inputs (every sample cut at each word start, at every length up to 48,
repeated to 4 KB), counting DFA steps per pattern at the final threshold, found nothing
quadratic with 3b or the memo. The worst was `jwt` at 84 steps per byte with the memo;
`email` reached 23 with either.

**Normal text**, 1 MB, best of 15, runs rotated. "Copy" is today's code compiled the same way
as the prototypes, to rule out an effect of the copying; it stayed within 2.4% of today in every run.

| corpus | today | 3a always | 3b on demand | 1 memo |
|---|---|---|---|---|
| log | 106.6 ms | +50% | +5.1% | +4.4% |
| JSON | 100.1 ms | +54% | −10.1% | +5.6% |

Across five runs at thresholds 32 to 256 the memo cost between +2% and +7%, and 3b between −10%
and +6%. The difference between them on the log corpus is within that spread.

**One call on 1 MB, no windows:**

| input | today | 3b on demand | 1 memo |
|---|---|---|---|
| `x…x` | about 34 min (extrapolated in TODO.md) | 33 ms | 45 ms |
| `passwordpassword…` | not measured | 40 ms | 57 ms |
| `eyJeyJ…` | not measured | 47 ms | 461 ms (`jwt`'s constant) |
| random base64 | not measured | 116 ms | 148 ms |
| log | not measured | 111 ms | 110 ms |

**Threshold**, 256 KB of `x` runs of one length:

| run length | today | memo, 256 | memo, 64 | memo, 32 |
|---|---|---|---|---|
| 60 | 40 ms | 43 ms | 42 ms | 16 ms |
| 250 | 135 ms | 149 ms | 17 ms | 11 ms |
| 1000 | 504 ms | 57 ms | 12 ms | 10 ms |

Below the threshold nothing changes, so a low one matters. 32 cost no more than 256 on normal
text.

## Questions

1. **Does it reproduce `scan_one` byte for byte?** Yes in every check above. The forward scan
   is today's code, so resuming, trimming, `min_len`, anchors and the NFA fallback stay as they
   are; both options only skip attempts that would have failed. The digit and IBAN group passes
   are separate functions and are not touched. The question's three-DFA design was not needed.
2. **What does the reversed program cost?** Swapping the children of each concatenation and
   reusing `emit_node` is enough. It takes 0.9 ms at load and a second 412 KB of programs. The
   reverse DFA reaches 5,500 to 6,600 states if every pattern triggers it, at 1 KB each: up to
   6.6 MB per thread, so it would need a cap. The memo needs neither, only 4 bytes per input
   byte (256 KB per thread for a 64 KB window), allocated the first time it is needed.
3. **Does it hold for custom patterns?** It gives the same output for the 6 tried, but
   `add_pattern` patterns do not use this engine: they run through POSIX `regexec`. Neither
   option speeds them up.
4. **Throughput and linearity?** See the tables.
5. **Can the built-ins drop the windows?** Time no longer prevents it, but two things still do:
   the output buffer is sized at 11 bytes per input byte (default placeholder) and the event buffer at 6, for
   the whole call, and custom patterns share the same call. What a linear scan allows at once
   is a much larger overlap, and a window that grows without a quadratic penalty, which closes
   most of the long-match leak at cuts. Dropping the windows is a separate task.

## Why option 1

| | memo | reverse on demand |
|---|---|---|
| Output identical | yes | yes |
| Normal text | +2% to +7% | −10% to +6% |
| Worst case | linear, `jwt` constant stays | linear, 1.3 to 2.3 times faster, 10 times on `eyJ…` |
| New code | about 50 lines around one loop | a reversed compiler path, a second lazy DFA, a gate |
| Extra memory per thread | 4 bytes per input byte, on demand | 1 byte per input byte, plus up to 6.6 MB of DFA that needs a cap |

The gain that matters is from minutes to milliseconds, and both give it. The reverse pass is
faster on hostile input, but it adds a second automaton to maintain. If the memo ever proves
too slow, the reverse pass can take its place in the slow function without touching the fast
path.

**Not proven:** the memo keeps one state per position. A pattern whose attempts reach
different states at the same position, over and over, could still be slow. None of the
built-ins did in the search above. New patterns should be checked with it.

## What follows

- TASK-006 now covers all four patterns, with timing-ratio specs on an `x` run, `tokentoken…`
  and a repeated S3 host. It accepts about 5% on normal text instead of "not worse than before".
- The TODO.md entry still suspects `aws_secret_access_key` and the digit patterns. They are not
  quadratic. TASK-006 or TASK-007, whichever ships first, corrects it.
- TASK-007 has to list the four patterns if it ships before TASK-006.
- The prototype stops working once `scan_one` changes, so TASK-006 decides whether to delete it.

## Reproducing

`benchmark/run_spike_fwd_rev.sh [part]` builds and runs the prototype
(`benchmark/spike_fwd_rev.c`, samples from `benchmark/spike_fwd_rev_samples.rb`). It copies
`scan_one` out of `matcher.c` and patches it at build time, so it stops if the engine changes.
Nothing under `ext/` is modified. Generated files go to `benchmark/spike_out/`, untracked.
