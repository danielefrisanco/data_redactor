# TASK-005 spike: forward+reverse linear scan for the engine

**Status: DRAFT.** The measurements below come from the first prototype run (2026-12-13).
Still open: the 5000-input differential run, a repeated corpus timing, an option 1
prototype, the answers to questions 1–5, and the recommendation.

## Problem

`scan_one` (ext/data_redactor/matcher.c) restarts at every start byte and runs the DFA
until it dies. Two built-ins begin with an unbounded class, which keeps the DFA alive
across a long run, so each call costs time quadratic in the run length. They are
`uri_with_password` (#5) and `email` (#50). Every other built-in pattern is linear
(profiled with 16 KB vs 32 KB inputs, one pattern at a time).

## Prototype

Files: `benchmark/spike_fwd_rev.c`, `benchmark/run_spike_fwd_rev.sh`,
`benchmark/spike_fwd_rev_samples.rb`. Nothing under `ext/` changes.

- The prototype reverses each pattern's AST (it swaps CONCAT children) and compiles it
  with the existing `emit_node`.
- The reversed program runs as an unanchored reverse lazy DFA from the end of the input.
  It fills a `starts[]` map of the positions where a match can start.
- Anchors count as always true, so the map is a superset of the real starts, which is
  safe.
- The forward scan is today's `scan_one`, copied unchanged and spliced at build time. It
  gets one added gate that skips positions where `starts[pos] == 0`.
- Modes:
  - 0: today's engine.
  - 1: the reverse pass runs before every scan.
  - 2: lazy; the reverse pass runs only after the first failed attempt longer than
    256 bytes.

Run it with `benchmark/run_spike_fwd_rev.sh [n_fuzz]`. Temporary data goes to
`benchmark/spike_out/`, which is untracked.

## Results so far (first run, 200 fuzz inputs)

**Differential check against today's engine:** 616 inputs (the log corpus, the JSON
corpus, 200 fuzz inputs and 106 spec samples), for modes 1 and 2:

- 89 built-in patterns: **0 mismatches**.
- Built-ins plus 6 anchored custom patterns added with `mm_add`: **0 mismatches**.

**Adversarial shapes**, 16 KB → 32 KB (a ratio near 4 means quadratic, near 2 means
linear):

| shape | mode 0 (today) | mode 1 (always) | mode 2 (lazy) |
|---|---|---|---|
| `x…x` | 3.97 (2209 ms) | 1.78 (5.1 ms) | 2.01 (1.1 ms) |
| `x…x@x` | 3.95 (2203 ms) | 1.87 (5.1 ms) | 2.01 (1.0 ms) |
| `a…a://b` | 4.02 (2193 ms) | 1.84 (5.2 ms) | 1.98 (1.2 ms) |
| random base64 | 1.92 (11.6 ms) | 1.85 (5.5 ms) | 1.83 (4.2 ms) |

**Realistic corpus** (1 MB each):

| corpus | mode 0 | mode 1 | mode 2 |
|---|---|---|---|
| log | 110.5 ms (9.0 MB/s) | 153.9 ms (6.5 MB/s) | 117.3 ms (8.5 MB/s) |
| JSON | 101.2 ms (9.9 MB/s) | 153.6 ms (6.5 MB/s) | 107.3 ms (9.3 MB/s) |

In mode 2 the reverse pass never triggered on either corpus. The +6% is either noise or
the cost of the copied function, and has not been re-measured yet.

**Reverse DFA size:** 5314 states in total across all patterns, and 536 for `jwt` alone,
at 1 KB per transition row. That is about 5 MB per thread if every reverse DFA is built,
so a cache cap would be needed.

## Options (none chosen yet)

**Option 1: failed-attempt memo (TASK-006)**
- How it works: when an attempt fails, record the DFA state it reached at each position.
  A later attempt that reaches the same state at the same position must also fail: it
  starts later, so its span is shorter and `min_len` cannot rescue it. Stop that attempt
  there.
- Pros:
  - Small change inside `scan_one`.
  - No second compiled program and no extra DFA cache.
  - Memory is one int per input byte, in a reusable buffer.
- Cons:
  - Not prototyped or measured yet.
  - Does not cover the NFA fallback path (boundary-wrapped patterns at pos 0, and near
    end of line). Whether that matters is not checked.

**Option 2: skip to the end of the leading run for `email` / `uri_with_password`**
- Rejected as an engine fix.
- Kept only as advice to users: `except: ["email", "uri_with_password"]` (TASK-007).

**Option 3a: reverse pass every time (mode 1)**
- Measured: 0 mismatches, and all four shapes are linear.
- Cons:
  - About 45% slower on the realistic corpus.
  - A second compiled program per pattern.
  - Reverse DFAs with no cap (about 5 MB).
  - A start map of one byte per input byte on every call.

**Option 3b: lazy reverse pass (mode 2)**
- Measured: 0 mismatches, and all four shapes are linear (about 1 ms at 32 KB).
- The reverse pass never triggered on the realistic corpus.
- Cons:
  - The same extra code and reverse DFA as 3a.
  - The reverse DFA is built only for patterns that hit a long failed attempt.
  - The start map is needed only when the pass triggers.

**Option 4: no engine change**
- Only document the cost (TASK-007), and keep the 64 KB windows as the cap.
- Cons: the quadratic cost and the long-match leak at window cuts both stay.

## Notes for finishing

- Overscan with the start gate: an attempt from a real start can still run past its
  match end until the DFA dies.
  - For `email`, the bytes it runs over after the match cannot contain `@`, which is not
    a domain character. So the next real start's match reaches past the point where that
    DFA died. Each byte is then scanned at most about twice. A similar argument holds for
    `uri_with_password`.
  - In general this is not proven. Contrived patterns could stay quadratic.
- Question 3 (custom patterns): user patterns added with `add_pattern` do not use this
  engine. They go through POSIX `regcomp`/`regexec` (redact.c, scan.c,
  custom_patterns.c), so the fix only concerns built-ins.
- Still to answer:
  - Q2: the cost of compiling the reversed program. It reuses `emit_node`; only an AST
    reversal is needed.
  - Q5: whether windowing can be dropped.
